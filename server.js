const http = require("http");
const { parse } = require("url");
const db = require("./db");
const bcrypt = require("bcrypt");
const { generateToken, verifyToken } = require("./helpers");
const crypto = require("crypto");

// Helpers
const sendJSON = (res, status, data) => {
    res.writeHead(status, { "Content-Type": "application/json" });
    res.end(JSON.stringify(data));
};

const getRequestBody = (req) => {
    return new Promise((resolve, reject) => {
        let body = "";
        req.on("data", chunk => body += chunk);
        req.on("end", () => {
            try { resolve(JSON.parse(body)); }
            catch { reject("Invalid JSON"); }
        });
    });
};

const  logRequest = (req) => {
    console.log(`[${new Date().toISOString()}] ${req.method} ${req.url}`);
};

const authenticate = (req) => {
    const authHeader = req.headers["authorization"];
    if (!authHeader) return null;
    const token = authHeader.split(" ")[1];
    return verifyToken(token);
};

const authorize = (user, roles) => {
    return user && roles.includes(user.role);
};

// Server 
const server = http.createServer(async (req, res) => {
    logRequest(req);
   
    const { pathname, query } = parse(req.url, true);
    

    //  REGISTER 
    if (req.method === "POST" && pathname === "/register") {
        try {
            const { username, email, password, role } = await getRequestBody(req);

            if (!username || !email || !password) return sendJSON(res, 400, { error: "All fields required" });

            // Check unique username/email
            db.query("SELECT * FROM users WHERE username=? OR email=?", [username, email], async (err, results) => {
                if (err) return sendJSON(res, 500, { error: err.message });
                if (results.length) return sendJSON(res, 400, { error: "Username or email already exists" });

                const hash = await bcrypt.hash(password, 10);
                db.query("INSERT INTO users (username,email,password,role) VALUES (?,?,?,?)",
                    [username, email, hash, role || "user"], (err2) => {
                        if (err2) return sendJSON(res, 500, { error: err2.message });
                        sendJSON(res, 201, { message: "User registered successfully" });
                    });
            });
        } catch (err) {
            sendJSON(res, 400, { error: err });
        }
    }

    //  LOGIN 
    else if (req.method === "POST" && pathname === "/login") {
        try {
            const { email, password } = await getRequestBody(req);
            if (!email || !password) return sendJSON(res, 400, { error: "Email & password required" });

            db.query("SELECT * FROM users WHERE email=?", [email], async (err, results) => {
                if (err) return sendJSON(res, 500, { error: err.message });
                if (!results.length) return sendJSON(res, 404, { error: "User not found" });

                const user = results[0];
                const match = await bcrypt.compare(password, user.password);
                if (!match) return sendJSON(res, 401, { error: "Invalid password" });

                const token = generateToken(user);
                sendJSON(res, 200, { token });
            });
        } catch (err) { sendJSON(res, 400, { error: err }); }
    }

    //  PASSWORD RESET REQUEST 
    else if (req.method === "POST" && pathname === "/reset-password") {
        try {
            const { email } = await getRequestBody(req);
            if (!email) return sendJSON(res, 400, { error: "Email required" });

            const token = crypto.randomBytes(20).toString("hex");
            const expires = new Date(Date.now() + 3600*1000); // 1 hour

            db.query("UPDATE users SET reset_token=?, reset_expires=? WHERE email=?", [token, expires, email], (err) => {
                if (err) return sendJSON(res, 500, { error: err.message });
                console.log(`Password reset link: http://localhost:3000/reset-password/${token}`);
                sendJSON(res, 200, { message: "Password reset email sent (check console for link)" });
            });
        } catch (err) { sendJSON(res, 400, { error: err }); }
    }

    //  PASSWORD RESET USING TOKEN 
    else if (req.method === "POST" && pathname.startsWith("/reset-password/")) {
        try {
            const token = pathname.split("/")[2];
            const { newPassword } = await getRequestBody(req);
            if (!newPassword) return sendJSON(res, 400, { error: "New password required" });

            db.query("SELECT * FROM users WHERE reset_token=? AND reset_expires>NOW()", [token], async (err, results) => {
                if (err) return sendJSON(res, 500, { error: err.message });
                if (!results.length) return sendJSON(res, 400, { error: "Invalid or expired token" });

                const hash = await bcrypt.hash(newPassword, 10);
                db.query("UPDATE users SET password=?, reset_token=NULL, reset_expires=NULL WHERE id=?", [hash, results[0].id], () => {
                    sendJSON(res, 200, { message: "Password updated successfully" });
                });
            });
        } catch (err) { sendJSON(res, 400, { error: err }); }
    }

    //  CREATE TASK 
    else if (req.method === "POST" && pathname === "/tasks") {
        const user = authenticate(req);
        if (!user) return sendJSON(res, 401, { error: "Unauthorized" });

        try {
            const { title, description, status } = await getRequestBody(req);
            if (!title) return sendJSON(res, 400, { error: "Title required" });

            db.query("INSERT INTO tasks (user_id,title,description,status) VALUES (?,?,?,?)",
                [user.id, title, description || "", status || "To Do"],
                (err) => {
                    if (err) return sendJSON(res, 500, { error: err.message });
                    sendJSON(res, 201, { message: "Task created" });
                });
        } catch (err) { sendJSON(res, 400, { error: err }); }
    }

    //  GET TASKS WITH SEARCH, SORT, PAGINATION 
    else if (req.method === "GET" && pathname === "/tasks") {
        const user = authenticate(req);
        if (!user) return sendJSON(res, 401, { error: "Unauthorized" });

        let sql = "SELECT * FROM tasks WHERE user_id=?";
        const params = [user.id];

        if (query.status) { sql += " AND status=?"; params.push(query.status); }
        if (query.q) { sql += " AND (title LIKE ? OR description LIKE ?)"; params.push(`%${query.q}%`, `%${query.q}%`); }
        if (query.sortBy) { sql += ` ORDER BY ${query.sortBy} ${query.order==="asc"?"ASC":"DESC"}`; }

        const page = parseInt(query.page) || 1;
        const limit = parseInt(query.limit) || 10;
        const offset = (page-1)*limit;
        sql += ` LIMIT ${limit} OFFSET ${offset}`;

        db.query(sql, params, (err, results) => {
            if (err) return sendJSON(res, 500, { error: err.message });
            sendJSON(res, 200, { status:"success", data: results });
        });
    }

    //  UPDATE TASK 
    else if ((req.method==="PUT" || req.method==="PATCH") && pathname.startsWith("/tasks/")) {
        const user = authenticate(req);
        if (!user) return sendJSON(res, 401, { error: "Unauthorized" });

        const id = pathname.split("/")[2]; 1
        const body = await getRequestBody(req);

        db.query("SELECT * FROM tasks WHERE id=? AND user_id=?", [id,user.id], (err, results) => {
            if (err) return sendJSON(res, 500, { error: err.message });
            if (!results.length) return sendJSON(res, 404, { error: "Task not found" });

            const task = results[0];
            const updatedTitle = body.title || task.title;
            const updatedDesc = body.description || task.description;
            const updatedStatus = body.status || task.status;

            db.query("UPDATE tasks SET title=?, description=?, status=? WHERE id=?",
                [updatedTitle, updatedDesc, updatedStatus, id], (err2) => {
                    if (err2) return sendJSON(res, 500, { error: err2.message });
                    sendJSON(res, 200, { message: "Task updated" });
                });
        });
    }

    //  DELETE TASK 
    else if (req.method==="DELETE" && pathname.startsWith("/tasks/")) {
        const user = authenticate(req);
        if (!user) return sendJSON(res, 401, { error: "Unauthorized" });

        const id = pathname.split("/")[2];
        db.query("DELETE FROM tasks WHERE id=? AND user_id=?", [id,user.id], (err, results) => {
            if (err) return sendJSON(res, 500, { error: err.message });
            if (results.affectedRows === 0) return sendJSON(res, 404, { error: "Task not found" });
            sendJSON(res, 200, { message: "Task deleted" });
        });
    }

    //  ADMIN ROUTES 
    else if (req.method==="GET" && pathname==="/admin/users") {
        const user = authenticate(req);
        if (!authorize(user,["admin"])) return sendJSON(res, 403,{ error: "Forbidden" });

        db.query("SELECT id, username, email, role, created_at FROM users", [], (err, results) => {
            if (err) return sendJSON(res, 500,{ error: err.message });
            sendJSON(res, 200, { status:"success", data: results });
        });
    }
    else if (req.method==="GET" && pathname==="/admin/tasks") {
        const user = authenticate(req);
        if (!authorize(user,["admin"])) return sendJSON(res, 403,{ error: "Forbidden" });

        db.query("SELECT * FROM tasks", [], (err, results) => {
            if (err) return sendJSON(res, 500,{ error: err.message });
            sendJSON(res, 200, { status:"success", data: results });
        });

         
    }

    //  DEFAULT 404 
    else sendJSON(res, 404, { error: "Route not found" });

});

server.listen(3000, () => console.log("Server running at http://localhost:3000"));
