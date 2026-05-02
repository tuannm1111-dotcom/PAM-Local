import fs from "node:fs";
import path from "node:path";
import Database from "better-sqlite3";
import bcrypt from "bcryptjs";
import { encryptSecret } from "./crypto.js";

const dataDir = path.resolve("data");
fs.mkdirSync(dataDir, { recursive: true });
fs.mkdirSync(path.join(dataDir, "recordings"), { recursive: true });

export const db = new Database(path.join(dataDir, "pam.db"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

export function initDb() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS roles (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL UNIQUE,
      description TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS permissions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      code TEXT NOT NULL UNIQUE,
      resource_type TEXT NOT NULL,
      action TEXT NOT NULL,
      description TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS role_permissions (
      role_id INTEGER NOT NULL,
      permission TEXT NOT NULL,
      PRIMARY KEY (role_id, permission),
      FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      display_name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      role_id INTEGER NOT NULL,
      auth_source TEXT NOT NULL DEFAULT 'local',
      ldap_dn TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'active',
      FOREIGN KEY (role_id) REFERENCES roles(id)
    );

    CREATE TABLE IF NOT EXISTS identity_sources (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL UNIQUE,
      type TEXT NOT NULL DEFAULT 'ldap',
      host TEXT NOT NULL,
      port INTEGER NOT NULL DEFAULT 636,
      base_dn TEXT NOT NULL DEFAULT '',
      bind_dn TEXT NOT NULL DEFAULT '',
      sync_mode TEXT NOT NULL DEFAULT 'group-sync',
      status TEXT NOT NULL DEFAULT 'configured'
    );

    CREATE TABLE IF NOT EXISTS mfa_providers (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL UNIQUE,
      type TEXT NOT NULL DEFAULT 'privacyidea',
      endpoint TEXT NOT NULL,
      realm TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'configured'
    );

    CREATE TABLE IF NOT EXISTS secrets (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      account_label TEXT NOT NULL,
      kind TEXT NOT NULL DEFAULT 'password',
      iv TEXT NOT NULL,
      tag TEXT NOT NULL,
      ciphertext TEXT NOT NULL,
      notes TEXT NOT NULL DEFAULT '',
      created_by INTEGER NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (created_by) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS secret_role_permissions (
      secret_id INTEGER NOT NULL,
      role_id INTEGER NOT NULL,
      can_view INTEGER NOT NULL DEFAULT 0,
      can_use INTEGER NOT NULL DEFAULT 0,
      can_manage INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (secret_id, role_id),
      FOREIGN KEY (secret_id) REFERENCES secrets(id) ON DELETE CASCADE,
      FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS targets (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      host TEXT NOT NULL,
      port INTEGER NOT NULL DEFAULT 22,
      description TEXT NOT NULL DEFAULT '',
      secret_id INTEGER NOT NULL,
      protocol TEXT NOT NULL DEFAULT 'ssh',
      gateway_url TEXT NOT NULL DEFAULT '',
      recording_mode TEXT NOT NULL DEFAULT 'native',
      clipboard_enabled INTEGER NOT NULL DEFAULT 0,
      file_transfer_enabled INTEGER NOT NULL DEFAULT 0,
      remote_upload_path TEXT NOT NULL DEFAULT '/tmp',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (secret_id) REFERENCES secrets(id)
    );

    CREATE TABLE IF NOT EXISTS resource_scopes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      role_id INTEGER NOT NULL,
      resource_type TEXT NOT NULL,
      match_type TEXT NOT NULL,
      match_value TEXT NOT NULL,
      FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS access_policies (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      target_id INTEGER NOT NULL UNIQUE,
      require_mfa INTEGER NOT NULL DEFAULT 1,
      require_approval INTEGER NOT NULL DEFAULT 0,
      just_in_time INTEGER NOT NULL DEFAULT 1,
      duration_minutes INTEGER NOT NULL DEFAULT 60,
      shadow_mode TEXT NOT NULL DEFAULT 'required',
      command_filter_profile TEXT NOT NULL DEFAULT 'default-linux-safe',
      session_recording_required INTEGER NOT NULL DEFAULT 1,
      network_zone TEXT NOT NULL DEFAULT 'jump-segment-a',
      identity_source_id INTEGER,
      mfa_provider_id INTEGER,
      approver_role_name TEXT NOT NULL DEFAULT 'admin',
      FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE,
      FOREIGN KEY (identity_source_id) REFERENCES identity_sources(id),
      FOREIGN KEY (mfa_provider_id) REFERENCES mfa_providers(id)
    );

    CREATE TABLE IF NOT EXISTS access_requests (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      requester_id INTEGER NOT NULL,
      target_id INTEGER NOT NULL,
      justification TEXT NOT NULL,
      ticket_ref TEXT NOT NULL DEFAULT '',
      start_at TEXT NOT NULL,
      end_at TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',
      decided_by INTEGER,
      decided_at TEXT,
      decision_note TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (requester_id) REFERENCES users(id),
      FOREIGN KEY (target_id) REFERENCES targets(id),
      FOREIGN KEY (decided_by) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS shadow_accounts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      session_key TEXT NOT NULL,
      real_user_id INTEGER NOT NULL,
      target_id INTEGER NOT NULL,
      platform TEXT NOT NULL,
      shadow_username TEXT NOT NULL,
      mapped_privilege_profile TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'active',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      expires_at TEXT NOT NULL,
      deleted_at TEXT,
      FOREIGN KEY (real_user_id) REFERENCES users(id),
      FOREIGN KEY (target_id) REFERENCES targets(id)
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      actor_user_id INTEGER,
      target_id INTEGER,
      session_key TEXT NOT NULL DEFAULT '',
      event_type TEXT NOT NULL,
      outcome TEXT NOT NULL,
      details TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (actor_user_id) REFERENCES users(id),
      FOREIGN KEY (target_id) REFERENCES targets(id)
    );

    CREATE TABLE IF NOT EXISTS sessions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      session_key TEXT NOT NULL UNIQUE,
      user_id INTEGER NOT NULL,
      target_id INTEGER NOT NULL,
      protocol TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'active',
      recording_mode TEXT NOT NULL DEFAULT 'native',
      recording_path TEXT NOT NULL DEFAULT '',
      clipboard_enabled INTEGER NOT NULL DEFAULT 0,
      file_transfer_enabled INTEGER NOT NULL DEFAULT 0,
      notes TEXT NOT NULL DEFAULT '',
      access_request_id INTEGER,
      shadow_username TEXT NOT NULL DEFAULT '',
      command_filter_profile TEXT NOT NULL DEFAULT '',
      mfa_verified INTEGER NOT NULL DEFAULT 0,
      started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      ended_at TEXT,
      FOREIGN KEY (user_id) REFERENCES users(id),
      FOREIGN KEY (target_id) REFERENCES targets(id),
      FOREIGN KEY (access_request_id) REFERENCES access_requests(id)
    );

    CREATE TABLE IF NOT EXISTS native_launch_tokens (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      token TEXT NOT NULL UNIQUE,
      tunnel_token TEXT NOT NULL UNIQUE,
      target_id INTEGER NOT NULL,
      user_id INTEGER NOT NULL,
      session_key TEXT NOT NULL,
      protocol TEXT NOT NULL,
      username TEXT NOT NULL,
      password TEXT NOT NULL,
      rdp_content TEXT NOT NULL DEFAULT '',
      expires_at TEXT NOT NULL,
      consumed_at TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (target_id) REFERENCES targets(id),
      FOREIGN KEY (user_id) REFERENCES users(id)
    );
  `);

  dedupeTable("resource_scopes", "role_id, resource_type, match_type, match_value");
  dedupeTable("role_permissions", "role_id, permission");

  ensureColumn("users", "auth_source", "TEXT NOT NULL DEFAULT 'local'");
  ensureColumn("users", "ldap_dn", "TEXT NOT NULL DEFAULT ''");
  ensureColumn("users", "status", "TEXT NOT NULL DEFAULT 'active'");
  ensureColumn("targets", "protocol", "TEXT NOT NULL DEFAULT 'ssh'");
  ensureColumn("targets", "gateway_url", "TEXT NOT NULL DEFAULT ''");
  ensureColumn("targets", "recording_mode", "TEXT NOT NULL DEFAULT 'native'");
  ensureColumn("targets", "clipboard_enabled", "INTEGER NOT NULL DEFAULT 0");
  ensureColumn("targets", "file_transfer_enabled", "INTEGER NOT NULL DEFAULT 0");
  ensureColumn("targets", "remote_upload_path", "TEXT NOT NULL DEFAULT '/tmp'");
  ensureColumn("sessions", "access_request_id", "INTEGER");
  ensureColumn("sessions", "shadow_username", "TEXT NOT NULL DEFAULT ''");
  ensureColumn("sessions", "command_filter_profile", "TEXT NOT NULL DEFAULT ''");
  ensureColumn("sessions", "mfa_verified", "INTEGER NOT NULL DEFAULT 0");
  ensureColumn("native_launch_tokens", "tunnel_token", "TEXT NOT NULL DEFAULT ''");

  seedDefaults();
  dedupeTable("resource_scopes", "role_id, resource_type, match_type, match_value");
  ensurePoliciesForExistingTargets();
  reconcileOrphanSessions();
}

function ensureColumn(tableName, columnName, columnSpec) {
  const columns = db.prepare(`PRAGMA table_info(${tableName})`).all();
  if (!columns.some((column) => column.name === columnName)) {
    db.exec(`ALTER TABLE ${tableName} ADD COLUMN ${columnName} ${columnSpec}`);
  }
}

function dedupeTable(tableName, partitionBy) {
  db.exec(`
    DELETE FROM ${tableName}
    WHERE rowid NOT IN (
      SELECT MIN(rowid)
      FROM ${tableName}
      GROUP BY ${partitionBy}
    )
  `);
}

function seedDefaults() {
  const roles = [
    {
      name: "admin",
      description: "PAM Admin with policy, approval override, launcher, and session governance",
      permissions: [
        "users.manage",
        "roles.manage",
        "permissions.read",
        "secrets.manage",
        "targets.manage",
        "sessions.open",
        "sessions.read",
        "sessions.terminate",
        "recordings.read",
        "requests.approve",
        "requests.manage",
        "policies.manage",
        "shadow.manage",
        "connectors.manage",
      ],
    },
    {
      name: "devops",
      description: "DevOps operator with JIT launch over scoped systems",
      permissions: ["sessions.open", "sessions.read", "requests.create", "recordings.read"],
    },
    {
      name: "vendor",
      description: "External vendor with approval-based temporary access only",
      permissions: ["sessions.open", "requests.create"],
    },
    {
      name: "auditor",
      description: "Read-only visibility on privileged activity and recordings",
      permissions: ["sessions.read", "recordings.read", "audit.read"],
    },
  ];

  const permissionCatalog = [
    ["users.manage", "user", "manage", "Manage PAM users"],
    ["roles.manage", "role", "manage", "Manage roles and assignments"],
    ["permissions.read", "permission", "read", "View permission catalog"],
    ["secrets.manage", "secret", "manage", "Manage secret metadata and grants"],
    ["targets.manage", "system", "manage", "Manage systems, applications, and launch policies"],
    ["sessions.open", "session", "launch", "Launch SSH/RDP/Web/custom sessions"],
    ["sessions.read", "session", "read", "View session activity"],
    ["sessions.terminate", "session", "terminate", "Terminate active sessions"],
    ["recordings.read", "session", "recording.read", "View/download session recordings"],
    ["requests.create", "approval", "request", "Create JIT access request"],
    ["requests.approve", "approval", "approve", "Approve or deny JIT access"],
    ["requests.manage", "approval", "manage", "Override and manage access requests"],
    ["policies.manage", "policy", "manage", "Manage least privilege policies"],
    ["shadow.manage", "shadow", "manage", "Manage shadow identities and mappings"],
    ["connectors.manage", "connector", "manage", "Manage LDAP/MFA connectors"],
    ["audit.read", "audit", "read", "Read audit logs"],
  ];

  const insertRole = db.prepare("INSERT OR IGNORE INTO roles (name, description) VALUES (?, ?)");
  const insertPermission = db.prepare(
    "INSERT OR IGNORE INTO role_permissions (role_id, permission) VALUES (?, ?)",
  );
  const insertPermissionCatalog = db.prepare(
    "INSERT OR IGNORE INTO permissions (code, resource_type, action, description) VALUES (?, ?, ?, ?)",
  );
  const insertScope = db.prepare(
    "INSERT OR IGNORE INTO resource_scopes (role_id, resource_type, match_type, match_value) VALUES (?, ?, ?, ?)",
  );
  const getRoleId = db.prepare("SELECT id FROM roles WHERE name = ?");

  for (const [code, resourceType, action, description] of permissionCatalog) {
    insertPermissionCatalog.run(code, resourceType, action, description);
  }

  for (const role of roles) {
    insertRole.run(role.name, role.description);
    const roleId = getRoleId.get(role.name).id;
    for (const permission of role.permissions) {
      insertPermission.run(roleId, permission);
    }
  }

  const adminRole = getRoleId.get("admin");
  const devopsRole = getRoleId.get("devops");
  const vendorRole = getRoleId.get("vendor");
  const auditorRole = getRoleId.get("auditor");

  insertScope.run(adminRole.id, "system", "all", "*");
  insertScope.run(devopsRole.id, "system", "tag", "env:prod");
  insertScope.run(vendorRole.id, "system", "tag", "zone:vendor");
  insertScope.run(auditorRole.id, "session", "all", "*");

  const ldapExists = db.prepare("SELECT id FROM identity_sources WHERE name = ?").get("Corporate LDAP");
  if (!ldapExists) {
    db.prepare(
      `INSERT INTO identity_sources (name, type, host, port, base_dn, bind_dn, sync_mode, status)
       VALUES (?, 'ldap', ?, ?, ?, ?, ?, ?)`,
    ).run(
      "Corporate LDAP",
      "ldap.corp.local",
      636,
      "DC=corp,DC=local",
      "CN=pam-sync,OU=Svc,DC=corp,DC=local",
      "group-sync",
      "configured",
    );
  }

  const mfaExists = db.prepare("SELECT id FROM mfa_providers WHERE name = ?").get("privacyIDEA Primary");
  if (!mfaExists) {
    db.prepare(
      `INSERT INTO mfa_providers (name, type, endpoint, realm, status)
       VALUES (?, 'privacyidea', ?, ?, ?)`,
    ).run("privacyIDEA Primary", "https://privacyidea.example/api/validate/check", "corp", "configured");
  }

  const adminExists = db.prepare("SELECT id FROM users WHERE username = ?").get("admin");
  if (!adminExists) {
    db.prepare(
      "INSERT INTO users (username, display_name, password_hash, role_id, auth_source, ldap_dn, status) VALUES (?, ?, ?, ?, ?, ?, ?)",
    ).run(
      "admin",
      "Platform Admin",
      bcrypt.hashSync("Admin@12345", 10),
      adminRole.id,
      "local",
      "",
      "active",
    );
  }

  const devopsExists = db.prepare("SELECT id FROM users WHERE username = ?").get("devops");
  if (!devopsExists) {
    db.prepare(
      "INSERT INTO users (username, display_name, password_hash, role_id, auth_source, ldap_dn, status) VALUES (?, ?, ?, ?, ?, ?, ?)",
    ).run(
      "devops",
      "DevOps Team",
      bcrypt.hashSync("DevOps@12345", 10),
      devopsRole.id,
      "ldap",
      "CN=devops,OU=Users,DC=corp,DC=local",
      "active",
    );
  }

  const sampleSecret = db.prepare("SELECT id FROM secrets WHERE name = ?").get("Linux Root");
  if (!sampleSecret) {
    const admin = db.prepare("SELECT id FROM users WHERE username = ?").get("admin");
    const vault = encryptSecret({
      username: "root",
      password: "ChangeMe!",
    });
    const info = db
      .prepare(
        `INSERT INTO secrets (name, account_label, kind, iv, tag, ciphertext, notes, created_by)
         VALUES (?, ?, 'password', ?, ?, ?, ?, ?)`,
      )
      .run(
        "Linux Root",
        "root@production",
        vault.iv,
        vault.tag,
        vault.ciphertext,
        "Demo credential. Rotate before real use.",
        admin.id,
      );

    db.prepare(
      `INSERT INTO secret_role_permissions (secret_id, role_id, can_view, can_use, can_manage)
       VALUES (?, ?, 1, 1, 1), (?, ?, 1, 1, 0), (?, ?, 1, 0, 0)`,
    ).run(info.lastInsertRowid, adminRole.id, info.lastInsertRowid, devopsRole.id, info.lastInsertRowid, auditorRole.id);
  }

  const targetExists = db.prepare("SELECT id FROM targets WHERE name = ?").get("Prod Linux Bastion");
  if (!targetExists) {
    const secret = db.prepare("SELECT id FROM secrets WHERE name = ?").get("Linux Root");
    const targetInfo = db.prepare(
      `INSERT INTO targets (
        name, host, port, description, secret_id, protocol, gateway_url,
        recording_mode, clipboard_enabled, file_transfer_enabled, remote_upload_path
      ) VALUES (?, ?, ?, ?, ?, 'ssh', '', 'native', 1, 1, ?)`,
    ).run("Prod Linux Bastion", "10.20.30.40", 22, "Jump-managed production bastion", secret.id, "/tmp");

    const ldapSource = db.prepare("SELECT id FROM identity_sources WHERE name = ?").get("Corporate LDAP");
    const mfaProvider = db.prepare("SELECT id FROM mfa_providers WHERE name = ?").get("privacyIDEA Primary");
    db.prepare(
      `INSERT INTO access_policies (
        target_id, require_mfa, require_approval, just_in_time, duration_minutes, shadow_mode,
        command_filter_profile, session_recording_required, network_zone, identity_source_id, mfa_provider_id, approver_role_name
      ) VALUES (?, 1, 1, 1, 60, 'required', 'default-linux-safe', 1, 'jump-segment-a', ?, ?, 'admin')`,
    ).run(targetInfo.lastInsertRowid, ldapSource.id, mfaProvider.id);
  }
}

function ensurePoliciesForExistingTargets() {
  const ldapSourceId = db.prepare("SELECT id FROM identity_sources ORDER BY id LIMIT 1").get()?.id ?? null;
  const mfaProviderId = db.prepare("SELECT id FROM mfa_providers ORDER BY id LIMIT 1").get()?.id ?? null;
  const targets = db.prepare("SELECT id, protocol FROM targets").all();
  const insertPolicy = db.prepare(
    `INSERT OR IGNORE INTO access_policies (
      target_id, require_mfa, require_approval, just_in_time, duration_minutes, shadow_mode,
      command_filter_profile, session_recording_required, network_zone, identity_source_id, mfa_provider_id, approver_role_name
    ) VALUES (?, ?, ?, 1, 60, 'required', ?, 1, ?, ?, ?, 'admin')`,
  );
  for (const target of targets) {
    insertPolicy.run(
      target.id,
      1,
      target.protocol === "rdp" ? 0 : 1,
      target.protocol === "ssh" ? "default-linux-safe" : "rdp-proxy-default",
      target.protocol === "ssh" ? "jump-segment-a" : "rdp-broker-zone",
      ldapSourceId,
      mfaProviderId,
    );
  }
}

function reconcileOrphanSessions() {
  db.prepare(
    `UPDATE sessions
     SET status = 'closed',
         ended_at = COALESCE(ended_at, CURRENT_TIMESTAMP),
         notes = CASE
           WHEN notes = '' THEN 'Recovered during startup reconciliation'
           ELSE notes || ' | Recovered during startup reconciliation'
         END
     WHERE status IN ('active', 'issued')
       AND ended_at IS NULL`,
  ).run();
}
