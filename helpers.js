const jwt = require("jsonwebtoken");
const SECRET_KEY='la-taknatu-mi-rrahmatillah'
// Generate JWT
const generateToken = (user) => {
  return jwt.sign({ id: user.id, role: user.role }, SECRET_KEY, { expiresIn: "1h" });
};

// Verify JWT
const verifyToken = (token) => {
  try {
    return jwt.verify(token, SECRET_KEY);
  } catch {
    return null;
  }
};

module.exports = { generateToken, verifyToken };
