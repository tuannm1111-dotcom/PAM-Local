import crypto from "node:crypto";
import path from "node:path";
import { z } from "zod";
import { db } from "./db.js";
import { decryptSecret, encryptSecret } from "./crypto.js";

const targetProtocolSchema = z.enum(["ssh", "rdp"]);
const recordingModeSchema = z.enum(["native", "gateway"]);

export const userSchema = z.object({
  username: z.string().min(3),
  displayName: z.string().min(2),
  password: z.string().min(8),
  roleId: z.coerce.number().int().positive(),
});

export const secretSchema = z.object({
  name: z.string().min(2),
  accountLabel: z.string().min(2),
  username: z.string().min(1),
  password: z.string().min(1),
  notes: z.string().default(""),
  grants: z.array(
    z.object({
      roleId: z.coerce.number().int().positive(),
      canView: z.boolean(),
      canUse: z.boolean(),
      canManage: z.boolean(),
    }),
  ),
});

export const targetSchema = z.object({
  name: z.string().min(2),
  host: z.string().min(1),
  port: z.coerce.number().int().positive().max(65535),
  description: z.string().default(""),
  secretId: z.coerce.number().int().positive(),
  protocol: targetProtocolSchema.default("ssh"),
  gatewayUrl: z.string().default(""),
  recordingMode: recordingModeSchema.default("native"),
  clipboardEnabled: z.boolean().default(false),
  fileTransferEnabled: z.boolean().default(false),
  remoteUploadPath: z.string().default("/tmp"),
});

export const accessRequestSchema = z.object({
  targetId: z.coerce.number().int().positive(),
  justification: z.string().min(10),
  ticketRef: z.string().default(""),
  durationMinutes: z.coerce.number().int().positive().max(480).default(60),
});

export const identitySourceSchema = z.object({
  name: z.string().min(2),
  type: z.string().min(2).default("ldap"),
  host: z.string().min(1),
  port: z.coerce.number().int().positive().max(65535),
  baseDn: z.string().default(""),
  bindDn: z.string().default(""),
  syncMode: z.string().min(2).default("group-sync"),
  status: z.string().min(2).default("configured"),
});

export const mfaProviderSchema = z.object({
  name: z.string().min(2),
  type: z.string().min(2).default("privacyidea"),
  endpoint: z.string().min(1),
  realm: z.string().default(""),
  status: z.string().min(2).default("configured"),
});

export const rolePermissionUpdateSchema = z.object({
  permissions: z.array(z.string().min(3)),
});

function mapTargetRow(row, user) {
  const policy = getPolicyForTarget(row.id);
  return {
    id: row.id,
    name: row.name,
    host: row.host,
    port: row.port,
    protocol: row.protocol,
    description: row.description,
    secretId: row.secret_id,
    secretName: row.secretName,
    gatewayUrl: row.gateway_url,
    recordingMode: row.recording_mode,
    clipboardEnabled: Boolean(row.clipboard_enabled),
    fileTransferEnabled: Boolean(row.file_transfer_enabled),
    remoteUploadPath: row.remote_upload_path,
    canLaunch: canAccessSecret(user, row.secret_id, "use"),
    policy,
  };
}

function getPermissionsByRoleId(roleId) {
  return db
    .prepare("SELECT permission FROM role_permissions WHERE role_id = ? ORDER BY permission")
    .all(roleId)
    .map((row) => row.permission);
}

function getRoleIdByName(name) {
  return db.prepare("SELECT id FROM roles WHERE name = ?").get(name)?.id ?? null;
}

export function listRoles() {
  const roles = db.prepare("SELECT * FROM roles ORDER BY id").all();
  return roles.map((role) => ({
    ...role,
    permissions: getPermissionsByRoleId(role.id),
    scopes: db
      .prepare(
        `SELECT resource_type AS resourceType, match_type AS matchType, match_value AS matchValue
         FROM resource_scopes
         WHERE role_id = ?
         ORDER BY id`,
      )
      .all(role.id),
  }));
}

export function listPermissionCatalog() {
  return db.prepare("SELECT code, resource_type AS resourceType, action, description FROM permissions ORDER BY code").all();
}

export function listUsers() {
  return db
    .prepare(
      `SELECT users.id, users.username, users.display_name AS displayName, roles.id AS roleId, roles.name AS roleName,
              users.auth_source AS authSource, users.status, users.ldap_dn AS ldapDn
       FROM users
       JOIN roles ON roles.id = users.role_id
       ORDER BY users.id`,
    )
    .all();
}

function getSecretGrant(secretId, roleId) {
  return db
    .prepare(
      `SELECT can_view AS canView, can_use AS canUse, can_manage AS canManage
       FROM secret_role_permissions
       WHERE secret_id = ? AND role_id = ?`,
    )
    .get(secretId, roleId);
}

export function canAccessSecret(user, secretId, action) {
  if (user.roleName === "admin") {
    return true;
  }
  const grant = getSecretGrant(secretId, user.roleId);
  if (!grant) {
    return false;
  }
  if (action === "view") {
    return Boolean(grant.canView || grant.canManage);
  }
  if (action === "use") {
    return Boolean(grant.canUse || grant.canManage);
  }
  if (action === "manage") {
    return Boolean(grant.canManage);
  }
  return false;
}

export function listSecretsForUser(user) {
  const query =
    user.roleName === "admin"
      ? `SELECT secrets.*, users.display_name AS createdBy
         FROM secrets
         JOIN users ON users.id = secrets.created_by
         ORDER BY secrets.id DESC`
      : `SELECT DISTINCT secrets.*, users.display_name AS createdBy
         FROM secrets
         JOIN secret_role_permissions ON secret_role_permissions.secret_id = secrets.id
         JOIN users ON users.id = secrets.created_by
         WHERE secret_role_permissions.role_id = ?
           AND (secret_role_permissions.can_view = 1 OR secret_role_permissions.can_manage = 1 OR secret_role_permissions.can_use = 1)
         ORDER BY secrets.id DESC`;

  const rows = user.roleName === "admin" ? db.prepare(query).all() : db.prepare(query).all(user.roleId);
  return rows.map((row) => {
    const grant = user.roleName === "admin" ? { canView: 1, canUse: 1, canManage: 1 } : getSecretGrant(row.id, user.roleId);
    return {
      id: row.id,
      name: row.name,
      accountLabel: row.account_label,
      notes: row.notes,
      kind: row.kind,
      createdAt: row.created_at,
      createdBy: row.createdBy,
      permissions: {
        canView: Boolean(grant?.canView),
        canUse: Boolean(grant?.canUse),
        canManage: Boolean(grant?.canManage),
      },
    };
  });
}

export function getSecretDetails(user, secretId) {
  const row = db.prepare("SELECT * FROM secrets WHERE id = ?").get(secretId);
  if (!row) {
    return null;
  }
  if (!canAccessSecret(user, secretId, "view")) {
    return false;
  }
  const payload =
    canAccessSecret(user, secretId, "use") || canAccessSecret(user, secretId, "manage")
      ? decryptSecret(row)
      : null;
  const grants = db
    .prepare(
      `SELECT roles.id AS roleId, roles.name AS roleName,
              can_view AS canView, can_use AS canUse, can_manage AS canManage
       FROM secret_role_permissions
       JOIN roles ON roles.id = secret_role_permissions.role_id
       WHERE secret_id = ?
       ORDER BY roles.id`,
    )
    .all(secretId);
  return {
    id: row.id,
    name: row.name,
    accountLabel: row.account_label,
    notes: row.notes,
    credentials: payload,
    grants,
  };
}

export function createSecret(user, input) {
  const data = secretSchema.parse(input);
  const encrypted = encryptSecret({
    username: data.username,
    password: data.password,
  });

  const tx = db.transaction(() => {
    const info = db
      .prepare(
        `INSERT INTO secrets (name, account_label, kind, iv, tag, ciphertext, notes, created_by)
         VALUES (?, ?, 'password', ?, ?, ?, ?, ?)`,
      )
      .run(
        data.name,
        data.accountLabel,
        encrypted.iv,
        encrypted.tag,
        encrypted.ciphertext,
        data.notes,
        user.id,
      );

    const insertGrant = db.prepare(
      `INSERT INTO secret_role_permissions (secret_id, role_id, can_view, can_use, can_manage)
       VALUES (?, ?, ?, ?, ?)`,
    );
    for (const grant of data.grants) {
      insertGrant.run(
        info.lastInsertRowid,
        grant.roleId,
        grant.canView ? 1 : 0,
        grant.canUse ? 1 : 0,
        grant.canManage ? 1 : 0,
      );
    }

    createAuditEvent(user.id, null, "", "secret.created", "success", data.name);
    return Number(info.lastInsertRowid);
  });

  return tx();
}

export function listTargets(user) {
  const query =
    user.roleName === "admin"
      ? `SELECT targets.*, secrets.name AS secretName
         FROM targets
         JOIN secrets ON secrets.id = targets.secret_id
         ORDER BY targets.id DESC`
      : `SELECT DISTINCT targets.*, secrets.name AS secretName
         FROM targets
         JOIN secrets ON secrets.id = targets.secret_id
         JOIN secret_role_permissions ON secret_role_permissions.secret_id = targets.secret_id
         WHERE secret_role_permissions.role_id = ?
           AND (secret_role_permissions.can_use = 1 OR secret_role_permissions.can_manage = 1)
         ORDER BY targets.id DESC`;
  const rows = user.roleName === "admin" ? db.prepare(query).all() : db.prepare(query).all(user.roleId);
  return rows.map((row) => mapTargetRow(row, user));
}

export function createTarget(input) {
  const data = targetSchema.parse({
    ...input,
    port: input.port || (input.protocol === "rdp" ? 3389 : 22),
  });
  const info = db
    .prepare(
      `INSERT INTO targets (
        name, host, port, description, secret_id, protocol, gateway_url,
        recording_mode, clipboard_enabled, file_transfer_enabled, remote_upload_path
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(
      data.name,
      data.host,
      data.port,
      data.description,
      data.secretId,
      data.protocol,
      data.gatewayUrl,
      data.recordingMode,
      data.clipboardEnabled ? 1 : 0,
      data.fileTransferEnabled ? 1 : 0,
      data.remoteUploadPath,
    );

  const ldapSourceId = db.prepare("SELECT id FROM identity_sources ORDER BY id LIMIT 1").get()?.id ?? null;
  const mfaProviderId = db.prepare("SELECT id FROM mfa_providers ORDER BY id LIMIT 1").get()?.id ?? null;
  db.prepare(
    `INSERT INTO access_policies (
      target_id, require_mfa, require_approval, just_in_time, duration_minutes, shadow_mode,
      command_filter_profile, session_recording_required, network_zone, identity_source_id, mfa_provider_id, approver_role_name
    ) VALUES (?, ?, ?, 1, ?, 'required', ?, 1, ?, ?, ?, ?)`,
  ).run(
    info.lastInsertRowid,
    1,
    data.protocol === "rdp" ? 0 : 1,
    60,
    data.protocol === "ssh" ? "default-linux-safe" : "rdp-proxy-default",
    data.protocol === "ssh" ? "jump-segment-a" : "rdp-broker-zone",
    ldapSourceId,
    mfaProviderId,
    "admin",
  );

  return Number(info.lastInsertRowid);
}

function getTargetRow(targetId) {
  return db
    .prepare(
      `SELECT targets.*, secrets.name AS secretName
       FROM targets
       JOIN secrets ON secrets.id = targets.secret_id
       WHERE targets.id = ?`,
    )
    .get(targetId);
}

export function getTargetForLaunch(user, targetId) {
  const row = getTargetRow(targetId);
  if (!row) {
    return null;
  }
  if (!canAccessSecret(user, row.secret_id, "use")) {
    return false;
  }
  const secret = db.prepare("SELECT * FROM secrets WHERE id = ?").get(row.secret_id);
  const policy = getPolicyForTarget(targetId);
  return {
    id: row.id,
    name: row.name,
    host: row.host,
    port: row.port,
    protocol: row.protocol,
    secret: decryptSecret(secret),
    gatewayUrl: row.gateway_url,
    recordingMode: row.recording_mode,
    clipboardEnabled: Boolean(row.clipboard_enabled),
    fileTransferEnabled: Boolean(row.file_transfer_enabled),
    remoteUploadPath: row.remote_upload_path,
    policy,
  };
}

export function getTargetSummary(user, targetId) {
  const row = getTargetRow(targetId);
  if (!row) {
    return null;
  }
  if (!canAccessSecret(user, row.secret_id, "use")) {
    return false;
  }
  return mapTargetRow(row, user);
}

export function buildRdpFileContent(target, options = {}) {
  const lines = [
    `full address:s:${target.host}:${target.port}`,
    `prompt for credentials:i:${options.promptForCredentials ? 1 : 0}`,
    `promptcredentialonce:i:${options.promptForCredentials ? 1 : 0}`,
    `authentication level:i:2`,
    `enablecredsspsupport:i:1`,
    `negotiate security layer:i:1`,
    `screen mode id:i:2`,
    `use multimon:i:0`,
    `desktopwidth:i:1600`,
    `desktopheight:i:900`,
    `session bpp:i:32`,
    `compression:i:1`,
    `audiomode:i:0`,
    `redirectprinters:i:0`,
    `redirectcomports:i:0`,
    `redirectsmartcards:i:0`,
    `redirectclipboard:i:${target.clipboardEnabled ? 1 : 0}`,
    `drivestoredirect:s:${target.fileTransferEnabled ? "*" : ""}`,
    `autoreconnection enabled:i:1`,
  ];

  if (options.username) {
    lines.push(`username:s:${options.username}`);
  }

  if (target.gatewayUrl) {
    lines.push(`alternate shell:s:`);
    lines.push(`remoteapplicationmode:i:0`);
  }

  return `${lines.join("\r\n")}\r\n`;
}

export function createNativeLaunchToken(user, target, sessionKey) {
  const token = crypto.randomUUID();
  const tunnelToken = crypto.randomUUID();
  const expiresAt = new Date(Date.now() + 2 * 60 * 1000).toISOString();
  const username = target.secret.username;
  const password = target.secret.password;
  const rdpContent = target.protocol === "rdp" ? buildRdpFileContent(target, { username }) : "";
  db.prepare(
    `INSERT INTO native_launch_tokens (
      token, tunnel_token, target_id, user_id, session_key, protocol, username, password, rdp_content, expires_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(token, tunnelToken, target.id, user.id, sessionKey, target.protocol, username, password, rdpContent, expiresAt);
  return {
    token,
    tunnelToken,
    expiresAt,
  };
}

export function consumeNativeLaunchToken(token) {
  const row = db.prepare("SELECT * FROM native_launch_tokens WHERE token = ?").get(token);
  if (!row) {
    return null;
  }
  if (row.consumed_at) {
    return false;
  }
  if (new Date(row.expires_at).getTime() < Date.now()) {
    return "expired";
  }
  db.prepare("UPDATE native_launch_tokens SET consumed_at = CURRENT_TIMESTAMP WHERE token = ?").run(token);
  return {
    token: row.token,
    tunnelToken: row.tunnel_token,
    targetId: row.target_id,
    userId: row.user_id,
    sessionKey: row.session_key,
    protocol: row.protocol,
    username: row.username,
    password: row.password,
    rdpContent: row.rdp_content,
    expiresAt: row.expires_at,
  };
}

export function getNativeTunnelPayload(tunnelToken) {
  const row = db
    .prepare(
      `SELECT native_launch_tokens.*, targets.host, targets.port
       FROM native_launch_tokens
       JOIN targets ON targets.id = native_launch_tokens.target_id
       WHERE tunnel_token = ?`,
    )
    .get(tunnelToken);
  if (!row) {
    return null;
  }
  if (new Date(row.expires_at).getTime() < Date.now()) {
    return "expired";
  }
  return {
    tunnelToken: row.tunnel_token,
    targetId: row.target_id,
    sessionKey: row.session_key,
    protocol: row.protocol,
    host: row.host,
    port: row.port,
  };
}

export function getPolicyForTarget(targetId) {
  const row = db
    .prepare(
      `SELECT access_policies.*, identity_sources.name AS identitySourceName, mfa_providers.name AS mfaProviderName
       FROM access_policies
       LEFT JOIN identity_sources ON identity_sources.id = access_policies.identity_source_id
       LEFT JOIN mfa_providers ON mfa_providers.id = access_policies.mfa_provider_id
       WHERE target_id = ?`,
    )
    .get(targetId);
  if (!row) {
    return null;
  }
  return {
    id: row.id,
    targetId: row.target_id,
    requireMfa: Boolean(row.require_mfa),
    requireApproval: Boolean(row.require_approval),
    justInTime: Boolean(row.just_in_time),
    durationMinutes: row.duration_minutes,
    shadowMode: row.shadow_mode,
    commandFilterProfile: row.command_filter_profile,
    sessionRecordingRequired: Boolean(row.session_recording_required),
    networkZone: row.network_zone,
    approverRoleName: row.approver_role_name,
    identitySourceName: row.identitySourceName || "",
    mfaProviderName: row.mfaProviderName || "",
  };
}

export function listPolicies() {
  return db
    .prepare(
      `SELECT access_policies.id, access_policies.target_id AS targetId, targets.name AS targetName,
              require_mfa AS requireMfa, require_approval AS requireApproval, just_in_time AS justInTime,
              duration_minutes AS durationMinutes, shadow_mode AS shadowMode,
              command_filter_profile AS commandFilterProfile, network_zone AS networkZone,
              approver_role_name AS approverRoleName, identity_sources.name AS identitySourceName,
              mfa_providers.name AS mfaProviderName
       FROM access_policies
       JOIN targets ON targets.id = access_policies.target_id
       LEFT JOIN identity_sources ON identity_sources.id = access_policies.identity_source_id
       LEFT JOIN mfa_providers ON mfa_providers.id = access_policies.mfa_provider_id
       ORDER BY targets.name`,
    )
    .all()
    .map((row) => ({
      ...row,
      requireMfa: Boolean(row.requireMfa),
      requireApproval: Boolean(row.requireApproval),
      justInTime: Boolean(row.justInTime),
    }));
}

export function listConnectors() {
  return {
    identitySources: db
      .prepare(
        `SELECT id, name, type, host, port, base_dn AS baseDn, sync_mode AS syncMode, status
         FROM identity_sources
         ORDER BY id`,
      )
      .all(),
    mfaProviders: db
      .prepare(
        `SELECT id, name, type, endpoint, realm, status
         FROM mfa_providers
         ORDER BY id`,
      )
      .all(),
  };
}

export function updateIdentitySource(id, input) {
  const data = identitySourceSchema.parse(input);
  const result = db.prepare(
    `UPDATE identity_sources
     SET name = ?, type = ?, host = ?, port = ?, base_dn = ?, bind_dn = ?, sync_mode = ?, status = ?
     WHERE id = ?`,
  ).run(data.name, data.type, data.host, data.port, data.baseDn, data.bindDn, data.syncMode, data.status, id);
  return result.changes > 0;
}

export function updateMfaProvider(id, input) {
  const data = mfaProviderSchema.parse(input);
  const result = db.prepare(
    `UPDATE mfa_providers
     SET name = ?, type = ?, endpoint = ?, realm = ?, status = ?
     WHERE id = ?`,
  ).run(data.name, data.type, data.endpoint, data.realm, data.status, id);
  return result.changes > 0;
}

export function updateRolePermissions(roleId, input) {
  const data = rolePermissionUpdateSchema.parse(input);
  const tx = db.transaction(() => {
    db.prepare("DELETE FROM role_permissions WHERE role_id = ?").run(roleId);
    const insert = db.prepare("INSERT INTO role_permissions (role_id, permission) VALUES (?, ?)");
    for (const permission of data.permissions) {
      insert.run(roleId, permission);
    }
  });
  tx();
  return true;
}

export function createAccessRequest(user, input) {
  const data = accessRequestSchema.parse(input);
  const policy = getPolicyForTarget(data.targetId);
  const startAt = new Date();
  const endAt = new Date(startAt.getTime() + data.durationMinutes * 60 * 1000);
  const info = db
    .prepare(
      `INSERT INTO access_requests (
        requester_id, target_id, justification, ticket_ref, start_at, end_at, status
      ) VALUES (?, ?, ?, ?, ?, ?, 'pending')`,
    )
    .run(
      user.id,
      data.targetId,
      data.justification,
      data.ticketRef,
      startAt.toISOString(),
      endAt.toISOString(),
    );
  createAuditEvent(user.id, data.targetId, "", "request.created", "success", data.justification);
  return {
    id: Number(info.lastInsertRowid),
    status: "pending",
    policy,
  };
}

export function listAccessRequests(user) {
  const rows = db
    .prepare(
      `SELECT access_requests.id, access_requests.target_id AS targetId, access_requests.requester_id AS requesterId,
              access_requests.justification, access_requests.ticket_ref AS ticketRef,
              access_requests.start_at AS startAt, access_requests.end_at AS endAt,
              access_requests.status, access_requests.decision_note AS decisionNote,
              access_requests.created_at AS createdAt, access_requests.decided_at AS decidedAt,
              requesters.display_name AS requesterName, targets.name AS targetName, policies.approver_role_name AS approverRoleName
       FROM access_requests
       JOIN users AS requesters ON requesters.id = access_requests.requester_id
       JOIN targets ON targets.id = access_requests.target_id
       LEFT JOIN access_policies AS policies ON policies.target_id = targets.id
       ORDER BY access_requests.id DESC`,
    )
    .all();

  return rows.filter((row) => user.roleName === "admin" || row.requesterId === user.id).map((row) => ({
    ...row,
    canApprove: user.roleName === "admin" || user.roleName === row.approverRoleName,
  }));
}

export function decideAccessRequest(requestId, approver, decision, decisionNote = "") {
  const request = db.prepare("SELECT * FROM access_requests WHERE id = ?").get(requestId);
  if (!request) {
    return null;
  }
  const targetPolicy = getPolicyForTarget(request.target_id);
  const approverRoleId = getRoleIdByName(targetPolicy?.approverRoleName || "admin");
  if (approver.roleName !== "admin" && approver.roleId !== approverRoleId) {
    return false;
  }
  if (request.requester_id === approver.id) {
    return "sod_violation";
  }
  db.prepare(
    `UPDATE access_requests
     SET status = ?, decided_by = ?, decided_at = CURRENT_TIMESTAMP, decision_note = ?
     WHERE id = ?`,
  ).run(decision, approver.id, decisionNote, requestId);
  createAuditEvent(approver.id, request.target_id, "", `request.${decision}`, "success", decisionNote);
  return true;
}

export function getActiveApprovedRequest(userId, targetId) {
  return db
    .prepare(
      `SELECT *
       FROM access_requests
       WHERE requester_id = ?
         AND target_id = ?
         AND status = 'approved'
         AND datetime(end_at) >= datetime('now')
       ORDER BY id DESC
       LIMIT 1`,
    )
    .get(userId, targetId);
}

export function createShadowAccount(user, target, sessionKey) {
  const shadowUsername = `shd_${user.username}_${sessionKey.slice(0, 6)}`;
  const expiresAt = new Date(Date.now() + (target.policy?.durationMinutes || 60) * 60 * 1000).toISOString();
  db.prepare(
    `INSERT INTO shadow_accounts (
      session_key, real_user_id, target_id, platform, shadow_username, mapped_privilege_profile, status, expires_at
    ) VALUES (?, ?, ?, ?, ?, ?, 'active', ?)`,
  ).run(
    sessionKey,
    user.id,
    target.id,
    target.protocol === "rdp" ? "windows" : "linux",
    shadowUsername,
    target.protocol === "rdp" ? "rdp-shadow-standard" : "sudo-jit-standard",
    expiresAt,
  );
  createAuditEvent(user.id, target.id, sessionKey, "shadow.created", "success", shadowUsername);
  return shadowUsername;
}

export function retireShadowAccount(sessionKey) {
  db.prepare(
    `UPDATE shadow_accounts
     SET status = 'deleted', deleted_at = CURRENT_TIMESTAMP
     WHERE session_key = ? AND status = 'active'`,
  ).run(sessionKey);
}

export function listShadowAccounts() {
  return db
    .prepare(
      `SELECT shadow_accounts.id, shadow_accounts.session_key AS sessionKey, shadow_accounts.platform,
              shadow_accounts.shadow_username AS shadowUsername, shadow_accounts.mapped_privilege_profile AS mappedPrivilegeProfile,
              shadow_accounts.status, shadow_accounts.created_at AS createdAt, shadow_accounts.expires_at AS expiresAt,
              users.display_name AS realUserName, targets.name AS targetName
       FROM shadow_accounts
       JOIN users ON users.id = shadow_accounts.real_user_id
       JOIN targets ON targets.id = shadow_accounts.target_id
       ORDER BY shadow_accounts.id DESC`,
    )
    .all();
}

export function createSession(user, target, accessRequestId = null, options = {}) {
  const sessionKey = crypto.randomUUID();
  const status = options.status || "active";
  const shadowUsername = target.policy?.shadowMode === "required" ? createShadowAccount(user, target, sessionKey) : "";
  const info = db
    .prepare(
      `INSERT INTO sessions (
        session_key, user_id, target_id, protocol, status, recording_mode, recording_path,
        clipboard_enabled, file_transfer_enabled, notes, access_request_id, shadow_username,
        command_filter_profile, mfa_verified
      ) VALUES (?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(
      sessionKey,
      user.id,
      target.id,
      target.protocol,
      status,
      target.recordingMode,
      target.clipboardEnabled ? 1 : 0,
      target.fileTransferEnabled ? 1 : 0,
      options.notes ||
        (target.policy?.justInTime
          ? "JIT session issued via approval workflow"
          : "Direct session launch"),
      accessRequestId,
      shadowUsername,
      target.policy?.commandFilterProfile || "",
      target.policy?.requireMfa ? 1 : 0,
    );

  createAuditEvent(user.id, target.id, sessionKey, "session.created", "success", shadowUsername);

  return {
    id: Number(info.lastInsertRowid),
    sessionKey,
    shadowUsername,
  };
}

export function updateSessionStatus(sessionKey, status, notes = null) {
  const current = db.prepare("SELECT notes FROM sessions WHERE session_key = ?").get(sessionKey);
  if (!current) {
    return false;
  }
  db.prepare(
    `UPDATE sessions
     SET status = ?, notes = ?
     WHERE session_key = ?`,
  ).run(status, notes ?? current.notes, sessionKey);
  return true;
}

export function completeSession(sessionKey, updates = {}) {
  const current = db
    .prepare(
      "SELECT recording_path AS recordingPath, notes, target_id AS targetId, user_id AS userId FROM sessions WHERE session_key = ?",
    )
    .get(sessionKey);
  if (!current) {
    return;
  }
  db.prepare(
    `UPDATE sessions
     SET status = ?, ended_at = CURRENT_TIMESTAMP, recording_path = ?, notes = ?
     WHERE session_key = ?`,
  ).run(
    updates.status || "closed",
    updates.recordingPath ?? current.recordingPath,
    updates.notes ?? current.notes,
    sessionKey,
  );
  retireShadowAccount(sessionKey);
  createAuditEvent(current.userId, current.targetId, sessionKey, "session.closed", "success", updates.status || "closed");
}

export function listSessions(user) {
  const rows = db
    .prepare(
      `SELECT sessions.id, sessions.session_key AS sessionKey, sessions.protocol, sessions.status,
              sessions.recording_mode AS recordingMode, sessions.recording_path AS recordingPath,
              sessions.clipboard_enabled AS clipboardEnabled, sessions.file_transfer_enabled AS fileTransferEnabled,
              sessions.started_at AS startedAt, sessions.ended_at AS endedAt, sessions.shadow_username AS shadowUsername,
              sessions.command_filter_profile AS commandFilterProfile, sessions.mfa_verified AS mfaVerified,
              users.display_name AS userDisplayName, targets.name AS targetName, targets.host, targets.port
       FROM sessions
       JOIN users ON users.id = sessions.user_id
       JOIN targets ON targets.id = sessions.target_id
       ORDER BY sessions.id DESC
       LIMIT 100`,
    )
    .all();

  return rows
    .filter((row) => user.roleName === "admin" || user.roleName === "auditor" || row.userDisplayName === user.displayName)
    .map((row) => ({
      id: row.id,
      sessionKey: row.sessionKey,
      protocol: row.protocol,
      status: row.status,
      recordingMode: row.recordingMode,
      recordingPath: row.recordingPath,
      clipboardEnabled: Boolean(row.clipboardEnabled),
      fileTransferEnabled: Boolean(row.fileTransferEnabled),
      startedAt: row.startedAt,
      endedAt: row.endedAt,
      userDisplayName: row.userDisplayName,
      targetName: row.targetName,
      endpoint: `${row.host}:${row.port}`,
      shadowUsername: row.shadowUsername,
      commandFilterProfile: row.commandFilterProfile,
      mfaVerified: Boolean(row.mfaVerified),
      canViewRecording: user.roleName === "admin" || user.roleName === "auditor" || user.permissions.includes("recordings.read"),
    }));
}

export function listAuditLogs(limit = 100) {
  return db
    .prepare(
      `SELECT audit_logs.id, audit_logs.event_type AS eventType, audit_logs.outcome, audit_logs.details,
              audit_logs.session_key AS sessionKey, audit_logs.created_at AS createdAt,
              users.display_name AS actorName, targets.name AS targetName
       FROM audit_logs
       LEFT JOIN users ON users.id = audit_logs.actor_user_id
       LEFT JOIN targets ON targets.id = audit_logs.target_id
       ORDER BY audit_logs.id DESC
       LIMIT ?`,
    )
    .all(limit);
}

export function createAuditEvent(actorUserId, targetId, sessionKey, eventType, outcome, details) {
  db.prepare(
    `INSERT INTO audit_logs (actor_user_id, target_id, session_key, event_type, outcome, details)
     VALUES (?, ?, ?, ?, ?, ?)`,
  ).run(actorUserId, targetId, sessionKey, eventType, outcome, details);
}

export function buildRecordingPath(sessionKey, protocol) {
  return path.resolve("data", "recordings", `${protocol}-${sessionKey}.log`);
}
