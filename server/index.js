import fs from "node:fs";
import path from "node:path";
import http from "node:http";
import net from "node:net";
import express from "express";
import cors from "cors";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import multer from "multer";
import { Server as SocketServer } from "socket.io";
import { Client as SSHClient } from "ssh2";
import { WebSocketServer } from "ws";
import { z } from "zod";
import { initDb, db } from "./db.js";
import { authenticate, getCurrentUser, issueToken, requireAuth, requirePermission } from "./auth.js";
import {
  buildRecordingPath,
  buildRdpFileContent,
  completeSession,
  consumeNativeLaunchToken,
  createAccessRequest,
  createAuditEvent,
  createNativeLaunchToken,
  createSecret,
  createSession,
  createTarget,
  decideAccessRequest,
  getActiveApprovedRequest,
  getNativeTunnelPayload,
  getPolicyForTarget,
  getSecretDetails,
  getTargetForLaunch,
  getTargetSummary,
  listAccessRequests,
  listAuditLogs,
  listConnectors,
  listPermissionCatalog,
  listPolicies,
  listRoles,
  listSecretsForUser,
  listSessions,
  listShadowAccounts,
  listTargets,
  listUsers,
  mfaProviderSchema,
  identitySourceSchema,
  rolePermissionUpdateSchema,
  updateSessionStatus,
  updateIdentitySource,
  updateMfaProvider,
  updateRolePermissions,
  userSchema,
} from "./services.js";
import { config } from "./config.js";

initDb();

const app = express();
const server = http.createServer(app);
const brokerServer = net.createServer();
const io = new SocketServer(server, {
  cors: {
    origin: true,
    credentials: true,
  },
});
const nativeTunnelWss = new WebSocketServer({ noServer: true });
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 25 * 1024 * 1024 },
});

app.use(cors());
app.use(express.json());

app.post("/api/auth/login", (req, res) => {
  const body = z.object({ username: z.string(), password: z.string() }).safeParse(req.body);
  if (!body.success) {
    return res.status(400).json({ error: "Invalid payload" });
  }
  const user = authenticate(body.data.username, body.data.password);
  if (!user) {
    return res.status(401).json({ error: "Wrong username or password" });
  }
  return res.json({
    token: issueToken(user),
    user,
  });
});

app.get("/api/auth/me", requireAuth, (req, res) => {
  res.json({ user: req.user });
});

app.get("/api/bootstrap", requireAuth, (req, res) => {
  const users =
    req.user.roleName === "admin" || req.user.permissions.includes("users.manage") ? listUsers() : [];
  res.json({
    user: req.user,
    features: {
      nativeLauncherEnabled: config.nativeLauncherEnabled,
      nativeLauncherMode: config.nativeLauncherMode,
      rdpBridgeRequired: config.rdpBridgeRequired,
      brokerPort: config.brokerPort,
    },
    roles: listRoles(),
    permissions: listPermissionCatalog(),
    users,
    secrets: listSecretsForUser(req.user),
    targets: listTargets(req.user),
    sessions: listSessions(req.user),
    policies: listPolicies(),
    accessRequests: listAccessRequests(req.user),
    shadowAccounts: listShadowAccounts(),
    connectors: listConnectors(),
    auditLogs: listAuditLogs(50),
  });
});

app.get("/api/roles", requireAuth, (_req, res) => {
  res.json(listRoles());
});

app.put("/api/roles/:id/permissions", requireAuth, requirePermission("roles.manage"), (req, res) => {
  const parsed = rolePermissionUpdateSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: parsed.error.flatten() });
  }
  updateRolePermissions(Number(req.params.id), parsed.data);
  createAuditEvent(req.user.id, null, "", "role.permissions.updated", "success", `role:${req.params.id}`);
  return res.json({ ok: true });
});

app.get("/api/users", requireAuth, requirePermission("users.manage"), (_req, res) => {
  res.json(listUsers());
});

app.post("/api/users", requireAuth, requirePermission("users.manage"), (req, res) => {
  const parsed = userSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: parsed.error.flatten() });
  }
  const exists = db.prepare("SELECT id FROM users WHERE username = ?").get(parsed.data.username);
  if (exists) {
    return res.status(409).json({ error: "Username already exists" });
  }
  const info = db
    .prepare(
      `INSERT INTO users (username, display_name, password_hash, role_id, auth_source, ldap_dn, status)
       VALUES (?, ?, ?, ?, 'local', '', 'active')`,
    )
    .run(
      parsed.data.username,
      parsed.data.displayName,
      bcrypt.hashSync(parsed.data.password, 10),
      parsed.data.roleId,
    );
  createAuditEvent(req.user.id, null, "", "user.created", "success", parsed.data.username);
  res.status(201).json({ id: Number(info.lastInsertRowid) });
});

app.get("/api/secrets", requireAuth, (req, res) => {
  res.json(listSecretsForUser(req.user));
});

app.get("/api/secrets/:id", requireAuth, (req, res) => {
  const details = getSecretDetails(req.user, Number(req.params.id));
  if (details === null) {
    return res.status(404).json({ error: "Secret not found" });
  }
  if (details === false) {
    return res.status(403).json({ error: "Not allowed to view this secret" });
  }
  return res.json(details);
});

app.post("/api/secrets", requireAuth, requirePermission("secrets.manage"), (req, res) => {
  try {
    const id = createSecret(req.user, req.body);
    res.status(201).json({ id });
  } catch (error) {
    if (error instanceof z.ZodError) {
      return res.status(400).json({ error: error.flatten() });
    }
    return res.status(500).json({ error: "Failed to create secret" });
  }
});

app.get("/api/targets", requireAuth, (req, res) => {
  res.json(listTargets(req.user));
});

app.post("/api/targets", requireAuth, requirePermission("targets.manage"), (req, res) => {
  try {
    const id = createTarget(req.body);
    createAuditEvent(req.user.id, id, "", "target.created", "success", req.body.name || "");
    res.status(201).json({ id });
  } catch (error) {
    if (error instanceof z.ZodError) {
      return res.status(400).json({ error: error.flatten() });
    }
    return res.status(500).json({ error: "Failed to create target" });
  }
});

app.get("/api/policies", requireAuth, (req, res) => {
  if (!(req.user.roleName === "admin" || req.user.permissions.includes("policies.manage") || req.user.permissions.includes("sessions.read"))) {
    return res.status(403).json({ error: "Forbidden" });
  }
  return res.json(listPolicies());
});

app.put("/api/connectors/identity-sources/:id", requireAuth, requirePermission("connectors.manage"), (req, res) => {
  const parsed = identitySourceSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: parsed.error.flatten() });
  }
  const ok = updateIdentitySource(Number(req.params.id), parsed.data);
  if (!ok) {
    return res.status(404).json({ error: "Identity source not found" });
  }
  createAuditEvent(req.user.id, null, "", "connector.ldap.updated", "success", parsed.data.name);
  return res.json({ ok: true });
});

app.put("/api/connectors/mfa-providers/:id", requireAuth, requirePermission("connectors.manage"), (req, res) => {
  const parsed = mfaProviderSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: parsed.error.flatten() });
  }
  const ok = updateMfaProvider(Number(req.params.id), parsed.data);
  if (!ok) {
    return res.status(404).json({ error: "MFA provider not found" });
  }
  createAuditEvent(req.user.id, null, "", "connector.mfa.updated", "success", parsed.data.name);
  return res.json({ ok: true });
});

app.get("/api/access-requests", requireAuth, (req, res) => {
  res.json(listAccessRequests(req.user));
});

app.post("/api/access-requests", requireAuth, requirePermission("requests.create"), (req, res) => {
  try {
    const result = createAccessRequest(req.user, req.body);
    res.status(201).json(result);
  } catch (error) {
    if (error instanceof z.ZodError) {
      return res.status(400).json({ error: error.flatten() });
    }
    return res.status(500).json({ error: "Failed to create access request" });
  }
});

app.post("/api/access-requests/:id/approve", requireAuth, requirePermission("requests.approve"), (req, res) => {
  const result = decideAccessRequest(Number(req.params.id), req.user, "approved", req.body?.decisionNote || "");
  if (result === null) {
    return res.status(404).json({ error: "Access request not found" });
  }
  if (result === false) {
    return res.status(403).json({ error: "You are not permitted to approve this request" });
  }
  if (result === "sod_violation") {
    return res.status(409).json({ error: "Separation of duties violation: requester cannot self-approve" });
  }
  return res.json({ ok: true });
});

app.post("/api/access-requests/:id/deny", requireAuth, requirePermission("requests.approve"), (req, res) => {
  const result = decideAccessRequest(Number(req.params.id), req.user, "denied", req.body?.decisionNote || "");
  if (result === null) {
    return res.status(404).json({ error: "Access request not found" });
  }
  if (result === false) {
    return res.status(403).json({ error: "You are not permitted to deny this request" });
  }
  if (result === "sod_violation") {
    return res.status(409).json({ error: "Separation of duties violation: requester cannot self-deny" });
  }
  return res.json({ ok: true });
});

app.post("/api/targets/:id/launch", requireAuth, requirePermission("sessions.open"), (req, res) => {
  const target = getTargetForLaunch(req.user, Number(req.params.id));
  if (target === null) {
    return res.status(404).json({ error: "Target not found" });
  }
  if (target === false) {
    return res.status(403).json({ error: "You cannot use this target" });
  }

  const policy = getPolicyForTarget(Number(req.params.id));
  const activeApprovedRequest = getActiveApprovedRequest(req.user.id, Number(req.params.id));

  if (policy?.requireApproval && req.user.roleName !== "admin" && !activeApprovedRequest) {
    return res.status(403).json({
      error: "Target requires approved JIT access before launch",
      policy,
      needsApproval: true,
    });
  }

  const session = createSession(req.user, target, activeApprovedRequest?.id ?? null, {
    status: "issued",
    notes: "RDP file issued for external launch",
  });
  const summary = getTargetSummary(req.user, Number(req.params.id));
  const recordingPath =
    target.recordingMode === "native" && target.protocol === "ssh"
      ? buildRecordingPath(session.sessionKey, target.protocol)
      : "";

  db.prepare("UPDATE sessions SET recording_path = ? WHERE session_key = ?").run(recordingPath, session.sessionKey);

  const launchUrl = target.protocol === "rdp" ? target.gatewayUrl || config.guacamoleBaseUrl || "" : "";
  if (target.protocol === "rdp" && config.rdpBridgeRequired && !launchUrl) {
    completeSession(session.sessionKey, { status: "failed", notes: "RDP bridge is required but no gateway URL is configured" });
    return res.status(409).json({
      error: "RDP bridge is required. Configure a gateway URL on the PAM server before launching this target.",
    });
  }

  createAuditEvent(req.user.id, target.id, session.sessionKey, "launcher.issued", "success", target.protocol);

  return res.json({
    sessionKey: session.sessionKey,
    target: {
      ...summary,
      launchUrl,
      policy,
    },
    shadowUsername: session.shadowUsername,
    accessRequestId: activeApprovedRequest?.id ?? null,
  });
});

app.post("/api/targets/:id/rdp-file", requireAuth, requirePermission("sessions.open"), (req, res) => {
  if (config.rdpBridgeRequired) {
    return res.status(409).json({
      error: "Direct RDP file download is disabled because this deployment requires A -> B -> C bridging through the PAM server.",
    });
  }
  const targetId = Number(req.params.id);
  const target = getTargetForLaunch(req.user, targetId);
  if (target === null) {
    return res.status(404).json({ error: "Target not found" });
  }
  if (target === false) {
    return res.status(403).json({ error: "You cannot use this target" });
  }
  if (target.protocol !== "rdp") {
    return res.status(400).json({ error: "RDP file is only available for RDP targets" });
  }

  const policy = getPolicyForTarget(targetId);
  const activeApprovedRequest = getActiveApprovedRequest(req.user.id, targetId);
  if (policy?.requireApproval && req.user.roleName !== "admin" && !activeApprovedRequest) {
    return res.status(403).json({
      error: "Target requires approved JIT access before .rdp download",
      policy,
      needsApproval: true,
    });
  }

  const session = createSession(req.user, target, activeApprovedRequest?.id ?? null);
  const rdpContent = buildRdpFileContent(target, {
    username: target.secret.username,
    promptForCredentials: false,
  });

  createAuditEvent(req.user.id, target.id, session.sessionKey, "rdp.file.downloaded", "success", target.name);

  res.setHeader("Content-Type", "application/x-rdp");
  res.setHeader("Content-Disposition", `attachment; filename="${target.name.replace(/[^a-zA-Z0-9-_]/g, "_")}.rdp"`);
  return res.send(rdpContent);
});

app.post("/api/targets/:id/native-launch", requireAuth, requirePermission("sessions.open"), (req, res) => {
  const targetId = Number(req.params.id);
  const target = getTargetForLaunch(req.user, targetId);
  if (target === null) {
    return res.status(404).json({ error: "Target not found" });
  }
  if (target === false) {
    return res.status(403).json({ error: "You cannot use this target" });
  }
  if (target.protocol !== "rdp") {
    return res.status(400).json({ error: "Native MSTSC launcher is only available for RDP targets" });
  }
  if (!config.nativeLauncherEnabled) {
    return res.status(409).json({ error: "Native launcher is in beta hold. Enable NATIVE_LAUNCHER_ENABLED=true after broker validation." });
  }

  const policy = getPolicyForTarget(targetId);
  const activeApprovedRequest = getActiveApprovedRequest(req.user.id, targetId);
  if (policy?.requireApproval && req.user.roleName !== "admin" && !activeApprovedRequest) {
    return res.status(403).json({
      error: "Target requires approved JIT access before native launcher issuance",
      policy,
      needsApproval: true,
    });
  }

  const session = createSession(req.user, target, activeApprovedRequest?.id ?? null, {
    status: "issued",
    notes: `Native launcher issued in ${config.nativeLauncherMode} mode`,
  });
  const launchToken = createNativeLaunchToken(req.user, target, session.sessionKey);
  const baseUrl = `${req.protocol}://${req.get("host")}`;
  const requestHost = req.hostname || req.get("host")?.split(":")[0] || "localhost";
  const brokerHost = config.brokerHost || requestHost;

  createAuditEvent(req.user.id, target.id, session.sessionKey, "native.launcher.issued", "success", target.name);

  return res.json({
    sessionKey: session.sessionKey,
    shadowUsername: session.shadowUsername,
    token: launchToken.token,
    expiresAt: launchToken.expiresAt,
    launchUrl: `${baseUrl}/api/native-launch/${launchToken.token}`,
    brokerHost,
    brokerPort: config.brokerPort,
    protocolLaunchUrl: `${config.nativeLauncherScheme}://launch?payload=${encodeURIComponent(`${baseUrl}/api/native-launch/${launchToken.token}`)}`,
    launcherArgs: `"${baseUrl}/api/native-launch/${launchToken.token}"`,
  });
});

app.get("/api/native-launch/:token", (req, res) => {
  const payload = consumeNativeLaunchToken(req.params.token);
  if (payload === null) {
    return res.status(404).json({ error: "Launch token not found" });
  }
  if (payload === false) {
    return res.status(409).json({ error: "Launch token already consumed" });
  }
  if (payload === "expired") {
    return res.status(410).json({ error: "Launch token expired" });
  }

  return res.json({
    sessionKey: payload.sessionKey,
    protocol: payload.protocol,
    username: payload.username,
    password: payload.password,
    rdpContent: payload.rdpContent,
    expiresAt: payload.expiresAt,
    nativeMode: config.nativeLauncherMode,
    brokerHost: config.brokerHost || req.hostname || req.get("host")?.split(":")[0] || "localhost",
    brokerPort: config.brokerPort,
    brokerToken: payload.tunnelToken,
  });
});

app.get("/api/sessions", requireAuth, (req, res) => {
  res.json(listSessions(req.user));
});

app.post("/api/sessions/:sessionKey/close", requireAuth, (req, res) => {
  const session = db.prepare("SELECT * FROM sessions WHERE session_key = ?").get(req.params.sessionKey);
  if (!session) {
    return res.status(404).json({ error: "Session not found" });
  }
  if (session.user_id !== req.user.id && req.user.roleName !== "admin") {
    return res.status(403).json({ error: "Forbidden" });
  }
  completeSession(req.params.sessionKey, { status: "closed" });
  return res.json({ ok: true });
});

app.get("/api/sessions/:sessionKey/recording", requireAuth, (req, res) => {
  const session = db
    .prepare("SELECT recording_path AS recordingPath, user_id AS userId FROM sessions WHERE session_key = ?")
    .get(req.params.sessionKey);
  if (!session) {
    return res.status(404).json({ error: "Session not found" });
  }
  if (req.user.roleName !== "admin" && req.user.roleName !== "auditor" && session.userId !== req.user.id) {
    return res.status(403).json({ error: "Forbidden" });
  }
  if (!session.recordingPath || !fs.existsSync(session.recordingPath)) {
    return res.status(404).json({ error: "Recording not available" });
  }
  return res.download(session.recordingPath);
});

app.get("/api/targets/:id/sftp/list", requireAuth, requirePermission("sessions.open"), async (req, res) => {
  const target = getTargetForLaunch(req.user, Number(req.params.id));
  if (target === null) {
    return res.status(404).json({ error: "Target not found" });
  }
  if (target === false) {
    return res.status(403).json({ error: "Forbidden" });
  }
  if (target.protocol !== "ssh" || !target.fileTransferEnabled) {
    return res.status(400).json({ error: "SFTP is not enabled for this target" });
  }

  const remotePath = String(req.query.path || target.remoteUploadPath || "/tmp");
  const ssh = new SSHClient();

  try {
    const items = await new Promise((resolve, reject) => {
      ssh
        .on("ready", () => {
          ssh.sftp((err, sftp) => {
            if (err) {
              reject(err);
              return;
            }
            sftp.readdir(remotePath, (readErr, list) => {
              if (readErr) {
                reject(readErr);
                return;
              }
              resolve(
                list.map((item) => ({
                  filename: item.filename,
                  longname: item.longname,
                  size: item.attrs?.size ?? 0,
                  modifiedAt: item.attrs?.mtime ?? 0,
                })),
              );
              ssh.end();
            });
          });
        })
        .on("error", reject)
        .connect({
          host: target.host,
          port: target.port,
          username: target.secret.username,
          password: target.secret.password,
          readyTimeout: 20000,
        });
    });
    createAuditEvent(req.user.id, target.id, "", "sftp.list", "success", remotePath);
    res.json({ path: remotePath, items });
  } catch (error) {
    ssh.end();
    res.status(500).json({ error: error.message || "Failed to list remote files" });
  }
});

app.post(
  "/api/targets/:id/sftp/upload",
  requireAuth,
  requirePermission("sessions.open"),
  upload.single("file"),
  async (req, res) => {
    const target = getTargetForLaunch(req.user, Number(req.params.id));
    if (target === null) {
      return res.status(404).json({ error: "Target not found" });
    }
    if (target === false) {
      return res.status(403).json({ error: "Forbidden" });
    }
    if (target.protocol !== "ssh" || !target.fileTransferEnabled) {
      return res.status(400).json({ error: "SFTP is not enabled for this target" });
    }
    if (!req.file) {
      return res.status(400).json({ error: "Missing file" });
    }

    const uploadPath = String(req.body.remotePath || target.remoteUploadPath || "/tmp");
    const remoteFilePath = path.posix.join(uploadPath, req.file.originalname);
    const ssh = new SSHClient();

    try {
      await new Promise((resolve, reject) => {
        ssh
          .on("ready", () => {
            ssh.sftp((err, sftp) => {
              if (err) {
                reject(err);
                return;
              }
              const stream = sftp.createWriteStream(remoteFilePath);
              stream.on("close", () => {
                ssh.end();
                resolve();
              });
              stream.on("error", reject);
              stream.end(req.file.buffer);
            });
          })
          .on("error", reject)
          .connect({
            host: target.host,
            port: target.port,
            username: target.secret.username,
            password: target.secret.password,
            readyTimeout: 20000,
          });
      });

      createAuditEvent(req.user.id, target.id, "", "sftp.upload", "success", remoteFilePath);
      res.status(201).json({
        ok: true,
        remoteFilePath,
        size: req.file.size,
      });
    } catch (error) {
      ssh.end();
      res.status(500).json({ error: error.message || "Upload failed" });
    }
  },
);

io.use((socket, next) => {
  const token = socket.handshake.auth?.token;
  const targetId = Number(socket.handshake.auth?.targetId);
  const sessionKey = socket.handshake.auth?.sessionKey;
  if (!token || !targetId || !sessionKey) {
    return next(new Error("Missing auth data"));
  }
  try {
    const payload = jwt.verify(token, config.jwtSecret);
    const user = getCurrentUser(Number(payload.sub));
    if (!user) {
      return next(new Error("Invalid token"));
    }
    const session = db
      .prepare(
        `SELECT session_key AS sessionKey, user_id AS userId, target_id AS targetId, status
         FROM sessions
         WHERE session_key = ?`,
      )
      .get(sessionKey);
    if (!session || session.userId !== user.id || session.targetId !== targetId || session.status !== "active") {
      return next(new Error("Invalid session"));
    }
    socket.data.user = user;
    socket.data.targetId = targetId;
    socket.data.sessionKey = sessionKey;
    return next();
  } catch {
    return next(new Error("Invalid token"));
  }
});

io.on("connection", (socket) => {
  const launch = getTargetForLaunch(socket.data.user, socket.data.targetId);
  if (launch === null || launch === false || launch.protocol !== "ssh") {
    socket.emit("terminal:error", "Target unavailable for SSH launch");
    completeSession(socket.data.sessionKey, { status: "failed" });
    socket.disconnect(true);
    return;
  }

  const ssh = new SSHClient();
  let stream = null;
  let recordingStream = null;

  if (launch.recordingMode === "native") {
    const recordingPath = buildRecordingPath(socket.data.sessionKey, launch.protocol);
    recordingStream = fs.createWriteStream(recordingPath, { flags: "a" });
    recordingStream.write(JSON.stringify({ type: "session.start", at: new Date().toISOString() }) + "\n");
  }

  function writeRecording(type, payload) {
    if (!recordingStream) {
      return;
    }
    recordingStream.write(
      JSON.stringify({
        type,
        at: new Date().toISOString(),
        payload,
      }) + "\n",
    );
  }

  ssh
    .on("ready", () => {
      ssh.shell({ term: "xterm-256color", cols: 120, rows: 32 }, (err, sshStream) => {
        if (err) {
          writeRecording("session.error", err.message);
          completeSession(socket.data.sessionKey, { status: "failed" });
          socket.emit("terminal:error", `Shell failed: ${err.message}`);
          socket.disconnect(true);
          ssh.end();
          return;
        }
        stream = sshStream;
        socket.emit("terminal:ready", {
          clipboardEnabled: launch.clipboardEnabled,
          fileTransferEnabled: launch.fileTransferEnabled,
          remoteUploadPath: launch.remoteUploadPath,
          commandFilterProfile: launch.policy?.commandFilterProfile || "",
        });
        sshStream.on("data", (data) => {
          writeRecording("terminal.output", data.toString("utf8"));
          socket.emit("terminal:data", data.toString("utf8"));
        });
        sshStream.stderr?.on("data", (data) => {
          writeRecording("terminal.stderr", data.toString("utf8"));
          socket.emit("terminal:data", data.toString("utf8"));
        });
        sshStream.on("close", () => {
          writeRecording("session.close", "remote stream closed");
          completeSession(socket.data.sessionKey, { status: "closed" });
          recordingStream?.end();
          socket.emit("terminal:exit");
          socket.disconnect(true);
          ssh.end();
        });
      });
    })
    .on("error", (error) => {
      writeRecording("session.error", error.message);
      completeSession(socket.data.sessionKey, { status: "failed" });
      recordingStream?.end();
      socket.emit("terminal:error", error.message);
      socket.disconnect(true);
    })
    .connect({
      host: launch.host,
      port: launch.port,
      username: launch.secret.username,
      password: launch.secret.password,
      readyTimeout: 20000,
    });

  socket.on("terminal:input", (payload) => {
    writeRecording("terminal.input", payload);
    stream?.write(payload);
  });

  socket.on("terminal:resize", ({ cols, rows }) => {
    if (stream && cols && rows) {
      stream.setWindow(rows, cols, rows * 16, cols * 8);
    }
  });

  socket.on("terminal:clipboard", (payload) => {
    writeRecording("clipboard.paste", payload);
    stream?.write(payload);
  });

  socket.on("disconnect", () => {
    writeRecording("session.disconnect", "client disconnected");
    recordingStream?.end();
    stream?.close();
    ssh.end();
    completeSession(socket.data.sessionKey, { status: "closed" });
  });
});

server.on("upgrade", (request, socket, head) => {
  const url = new URL(request.url, `http://${request.headers.host}`);
  if (url.pathname !== "/native-tunnel") {
    return;
  }

  const tunnelToken = url.searchParams.get("tunnelToken");
  if (!tunnelToken) {
    socket.destroy();
    return;
  }

  const tunnel = getNativeTunnelPayload(tunnelToken);
  if (!tunnel || tunnel === "expired") {
    socket.destroy();
    return;
  }

  nativeTunnelWss.handleUpgrade(request, socket, head, (ws) => {
    nativeTunnelWss.emit("connection", ws, request, tunnel);
  });
});

nativeTunnelWss.on("connection", (ws, _request, tunnel) => {
  const upstream = net.createConnection({
    host: tunnel.host,
    port: tunnel.port,
  });

  createAuditEvent(null, tunnel.targetId, tunnel.sessionKey, "rdp.tunnel.open", "success", `${tunnel.host}:${tunnel.port}`);

  upstream.on("connect", () => {
    updateSessionStatus(tunnel.sessionKey, "active", `Native RDP tunnel connected to ${tunnel.host}:${tunnel.port}`);
    ws.send(JSON.stringify({ type: "connected" }));
  });

  upstream.on("data", (chunk) => {
    if (ws.readyState === 1) {
      ws.send(chunk, { binary: true });
    }
  });

  upstream.on("error", (error) => {
    updateSessionStatus(tunnel.sessionKey, "failed", error.message);
    createAuditEvent(null, tunnel.targetId, tunnel.sessionKey, "rdp.tunnel.error", "error", error.message);
    if (ws.readyState === 1) {
      ws.send(JSON.stringify({ type: "error", message: error.message }));
      ws.close();
    }
  });

  upstream.on("close", () => {
    if (ws.readyState === 1) {
      ws.close();
    }
  });

  ws.on("message", (data, isBinary) => {
    if (isBinary) {
      upstream.write(data);
      return;
    }
    try {
      const message = JSON.parse(data.toString());
      if (message.type === "close") {
        upstream.end();
      }
    } catch {
      // ignore invalid control messages
    }
  });

  ws.on("close", () => {
    upstream.end();
    completeSession(tunnel.sessionKey, { status: "closed", notes: "Native RDP tunnel closed" });
    createAuditEvent(null, tunnel.targetId, tunnel.sessionKey, "rdp.tunnel.close", "success", "client disconnected");
  });
});

brokerServer.on("connection", (clientSocket) => {
  let handshakeBuffer = Buffer.alloc(0);
  let upstream = null;
  let ready = false;

  function fail(message) {
    try {
      clientSocket.write(`ERROR ${message}\n`);
    } catch {
      // ignore write failures during teardown
    }
    clientSocket.destroy();
    upstream?.destroy();
  }

  clientSocket.on("data", (chunk) => {
    if (ready) {
      upstream?.write(chunk);
      return;
    }

    handshakeBuffer = Buffer.concat([handshakeBuffer, chunk]);
    const newlineIndex = handshakeBuffer.indexOf(10);
    if (newlineIndex === -1) {
      if (handshakeBuffer.length > 4096) {
        fail("invalid-handshake");
      }
      return;
    }

    const header = handshakeBuffer.subarray(0, newlineIndex).toString("utf8").trim();
    const remaining = handshakeBuffer.subarray(newlineIndex + 1);
    let brokerToken = "";
    try {
      const parsed = JSON.parse(header);
      brokerToken = parsed?.brokerToken || "";
    } catch {
      fail("invalid-json");
      return;
    }

    const tunnel = getNativeTunnelPayload(brokerToken);
    if (!tunnel || tunnel === "expired") {
      fail("invalid-token");
      return;
    }

    upstream = net.createConnection({
      host: tunnel.host,
      port: tunnel.port,
    });

    upstream.on("connect", () => {
      ready = true;
      updateSessionStatus(tunnel.sessionKey, "active", `Native RDP broker connected to ${tunnel.host}:${tunnel.port}`);
      createAuditEvent(null, tunnel.targetId, tunnel.sessionKey, "rdp.broker.open", "success", `${tunnel.host}:${tunnel.port}`);
      if (remaining.length) {
        upstream.write(remaining);
      }
    });

    upstream.on("data", (data) => {
      clientSocket.write(data);
    });

    upstream.on("error", (error) => {
      updateSessionStatus(tunnel.sessionKey, "failed", error.message);
      createAuditEvent(null, tunnel.targetId, tunnel.sessionKey, "rdp.broker.error", "error", error.message);
      fail(error.message);
    });

    upstream.on("close", () => {
      completeSession(tunnel.sessionKey, { status: "closed", notes: "Native RDP broker connection closed" });
      createAuditEvent(null, tunnel.targetId, tunnel.sessionKey, "rdp.broker.close", "success", "upstream closed");
      clientSocket.end();
    });
  });

  clientSocket.on("error", () => {
    upstream?.destroy();
  });

  clientSocket.on("close", () => {
    upstream?.end();
  });
});

const distDir = path.resolve("dist");
if (fs.existsSync(distDir)) {
  app.use(express.static(distDir));
  app.get(/.*/, (_req, res) => {
    res.sendFile(path.join(distDir, "index.html"));
  });
}

server.listen(config.port, () => {
  console.log(`PAM server listening on http://localhost:${config.port}`);
});

brokerServer.listen(config.brokerPort, () => {
  console.log(`PAM broker listening on tcp://0.0.0.0:${config.brokerPort}`);
});
