import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";
import { config } from "./config.js";
import { db } from "./db.js";

function loadUserAuthContext(userId) {
  const user = db
    .prepare(
      `SELECT users.id, users.username, users.display_name AS displayName, roles.id AS roleId,
              roles.name AS roleName, roles.description AS roleDescription
       FROM users
       JOIN roles ON roles.id = users.role_id
       WHERE users.id = ?`,
    )
    .get(userId);

  if (!user) {
    return null;
  }

  const permissions = db
    .prepare("SELECT permission FROM role_permissions WHERE role_id = ?")
    .all(user.roleId)
    .map((row) => row.permission);

  return {
    ...user,
    permissions,
  };
}

export function authenticate(username, password) {
  const row = db.prepare("SELECT * FROM users WHERE username = ?").get(username);
  if (!row || !bcrypt.compareSync(password, row.password_hash)) {
    return null;
  }
  return loadUserAuthContext(row.id);
}

export function issueToken(user) {
  return jwt.sign({ sub: user.id }, config.jwtSecret, { expiresIn: "12h" });
}

export function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : null;
  if (!token) {
    return res.status(401).json({ error: "Missing token" });
  }

  try {
    const payload = jwt.verify(token, config.jwtSecret);
    const user = loadUserAuthContext(Number(payload.sub));
    if (!user) {
      return res.status(401).json({ error: "Invalid token" });
    }
    req.user = user;
    next();
  } catch {
    return res.status(401).json({ error: "Invalid token" });
  }
}

export function requirePermission(permission) {
  return (req, res, next) => {
    if (req.user.roleName === "admin" || req.user.permissions.includes(permission)) {
      return next();
    }
    return res.status(403).json({ error: `Missing permission: ${permission}` });
  };
}

export function getCurrentUser(userId) {
  return loadUserAuthContext(userId);
}
