import { useEffect, useMemo, useRef, useState } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { io } from "socket.io-client";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import { api } from "./api";

const navItems = [
  { id: "overview", label: "Overview" },
  { id: "connections", label: "Connections" },
  { id: "requests", label: "Access Requests" },
  { id: "sessions", label: "Sessions" },
  { id: "governance", label: "Governance" },
  { id: "secrets", label: "Secrets" },
  { id: "users", label: "Users" },
];

function LoginPage({ onLogin }) {
  const [form, setForm] = useState({ username: "admin", password: "Admin@12345" });
  const [error, setError] = useState("");

  async function submit(event) {
    event.preventDefault();
    setError("");
    try {
      const { data } = await api.post("/api/auth/login", form);
      localStorage.setItem("pam_token", data.token);
      onLogin(data.user);
    } catch (err) {
      setError(err.response?.data?.error || "Login failed");
    }
  }

  return (
    <div className="login-shell">
      <div className="login-panel">
        <div className="login-brand">
          <p className="caps-label">Delinea-style Control Plane</p>
          <h1>Privileged Access Management</h1>
          <p className="subtle">
            RBAC, least privilege policy, approval workflow, shadow user audit, SSH/RDP launcher, LDAP/MFA posture.
          </p>
        </div>
        <form onSubmit={submit} className="stack">
          <label>
            <span>Username</span>
            <input value={form.username} onChange={(event) => setForm((prev) => ({ ...prev, username: event.target.value }))} />
          </label>
          <label>
            <span>Password</span>
            <input
              type="password"
              value={form.password}
              onChange={(event) => setForm((prev) => ({ ...prev, password: event.target.value }))}
            />
          </label>
          {error ? <div className="notice error">{error}</div> : null}
          <button type="submit">Sign in</button>
        </form>
      </div>
    </div>
  );
}

function Panel({ title, subtitle, actions, children }) {
  return (
    <section className="panel">
      <div className="panel-toolbar">
        <div>
          <h2>{title}</h2>
          {subtitle ? <p className="subtle">{subtitle}</p> : null}
        </div>
        {actions ? <div className="toolbar-actions">{actions}</div> : null}
      </div>
      {children}
    </section>
  );
}

function DataTable({ columns, rows, emptyLabel }) {
  return (
    <div className="table-shell">
      <table>
        <thead>
          <tr>
            {columns.map((column) => (
              <th key={column.key}>{column.label}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.length ? (
            rows.map((row, index) => (
              <tr key={row.id || row.sessionKey || row.code || index}>
                {columns.map((column) => (
                  <td key={column.key}>{column.render ? column.render(row) : row[column.key]}</td>
                ))}
              </tr>
            ))
          ) : (
            <tr>
              <td className="empty-row" colSpan={columns.length}>
                {emptyLabel}
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}

function SummaryPanel({ data }) {
  const pendingRequests = data.accessRequests.filter((item) => item.status === "pending").length;
  const activeSessions = data.sessions.filter((item) => item.status === "active").length;
  const shadowActive = data.shadowAccounts.filter((item) => item.status === "active").length;
  const rdpTargets = data.targets.filter((item) => item.protocol === "rdp").length;
  const sshTargets = data.targets.filter((item) => item.protocol === "ssh").length;

  return (
    <Panel title="Control Center" subtitle="High-level control plane posture for launch, policy, and audit.">
      <div className="summary-hero">
        <div className="summary-hero-card">
          <span className="caps-label">Access posture</span>
          <h3>Launch, policy, and audit are separated into a cleaner control plane.</h3>
          <p className="subtle">
            {data.targets.length} protected targets, {pendingRequests} pending requests, and {activeSessions} active sessions.
          </p>
        </div>
        <div className="summary-hero-grid">
          <div className="summary-card accent">
            <span>Connections</span>
            <strong>{data.targets.length}</strong>
            <p className="subtle">
              {sshTargets} SSH / {rdpTargets} RDP
            </p>
          </div>
          <div className="summary-card">
            <span>Pending approvals</span>
            <strong>{pendingRequests}</strong>
            <p className="subtle">JIT access and separation of duties.</p>
          </div>
          <div className="summary-card">
            <span>Active sessions</span>
            <strong>{activeSessions}</strong>
            <p className="subtle">Recording, clipboard, and command filtering.</p>
          </div>
          <div className="summary-card">
            <span>Shadow users</span>
            <strong>{shadowActive}</strong>
            <p className="subtle">Temporary identities mapped to real operators.</p>
          </div>
        </div>
      </div>
    </Panel>
  );
}

function SecretDrawer({ secretId, onClose }) {
  const [details, setDetails] = useState(null);

  useEffect(() => {
    api.get(`/api/secrets/${secretId}`).then(({ data }) => setDetails(data)).catch(() => setDetails(null));
  }, [secretId]);

  if (!details) {
    return null;
  }

  return (
    <div className="drawer">
      <div className="panel-toolbar">
          <h3>Secret Details</h3>
        <button className="ghost-button" onClick={onClose}>
          Close
        </button>
      </div>
      <div className="detail-grid">
        <div className="detail-card">
          <span>Name</span>
          <strong>{details.name}</strong>
        </div>
        <div className="detail-card">
          <span>Account</span>
          <strong>{details.accountLabel}</strong>
        </div>
        <div className="detail-card">
          <span>Username</span>
          <strong>{details.credentials?.username || "Hidden by RBAC"}</strong>
        </div>
        <div className="detail-card">
          <span>Password</span>
          <strong>{details.credentials?.password || "Hidden by RBAC"}</strong>
        </div>
        <div className="detail-card wide">
          <span>Role grants</span>
          <div className="pill-row">
            {details.grants.map((grant) => (
              <span key={grant.roleId} className="soft-pill">
                {grant.roleName}: view {grant.canView ? "Y" : "N"} / use {grant.canUse ? "Y" : "N"} / manage{" "}
                {grant.canManage ? "Y" : "N"}
              </span>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

function SecretsPanel({ data, roles, canManage, onRefresh }) {
  const [selectedId, setSelectedId] = useState(null);
  const [message, setMessage] = useState("");
  const defaultGrants = useMemo(
    () =>
      roles.map((role) => ({
        roleId: role.id,
        canView: role.name === "admin" || role.name === "auditor",
        canUse: role.name === "admin" || role.name === "devops",
        canManage: role.name === "admin",
      })),
    [roles],
  );
  const [form, setForm] = useState({
    name: "",
    accountLabel: "",
    username: "",
    password: "",
    notes: "",
    grants: defaultGrants,
  });

  useEffect(() => {
    setForm((prev) => ({ ...prev, grants: defaultGrants }));
  }, [defaultGrants]);

  function updateGrant(roleId, field, checked) {
    setForm((prev) => ({
      ...prev,
      grants: prev.grants.map((grant) => (grant.roleId === roleId ? { ...grant, [field]: checked } : grant)),
    }));
  }

  async function submit(event) {
    event.preventDefault();
    setMessage("");
    try {
      await api.post("/api/secrets", form);
      setMessage("Secret saved to the vault.");
      setForm({
        name: "",
        accountLabel: "",
        username: "",
        password: "",
        notes: "",
        grants: defaultGrants,
      });
      onRefresh();
    } catch (err) {
      setMessage(err.response?.data?.error || "Unable to create secret.");
    }
  }

  return (
    <Panel title="Secrets" subtitle="Credential vault with per-role access grants.">
      <div className="split-grid">
        <DataTable
          columns={[
            { key: "name", label: "Name" },
            { key: "accountLabel", label: "Account" },
            {
              key: "permissions",
              label: "Privilege",
              render: (row) => (row.permissions.canManage ? "manage" : row.permissions.canUse ? "use" : "view"),
            },
            {
              key: "action",
              label: "",
              render: (row) => (
                <button className="ghost-button" onClick={() => setSelectedId(row.id)}>
                  View
                </button>
              ),
            },
          ]}
          rows={data}
          emptyLabel="No secrets yet"
        />
        {canManage ? (
          <form className="stack form-shell" onSubmit={submit}>
            <h3>Create secret</h3>
            <label>
              <span>Secret name</span>
              <input value={form.name} onChange={(event) => setForm((prev) => ({ ...prev, name: event.target.value }))} />
            </label>
            <label>
              <span>Account label</span>
              <input value={form.accountLabel} onChange={(event) => setForm((prev) => ({ ...prev, accountLabel: event.target.value }))} />
            </label>
            <label>
              <span>Username</span>
              <input value={form.username} onChange={(event) => setForm((prev) => ({ ...prev, username: event.target.value }))} />
            </label>
            <label>
              <span>Password</span>
              <input type="password" value={form.password} onChange={(event) => setForm((prev) => ({ ...prev, password: event.target.value }))} />
            </label>
            <div className="grant-grid">
              {roles.map((role) => (
                <div key={role.id} className="grant-row">
                  <strong>{role.name}</strong>
                  <label><input type="checkbox" checked={form.grants.find((item) => item.roleId === role.id)?.canView || false} onChange={(event) => updateGrant(role.id, "canView", event.target.checked)} />view</label>
                  <label><input type="checkbox" checked={form.grants.find((item) => item.roleId === role.id)?.canUse || false} onChange={(event) => updateGrant(role.id, "canUse", event.target.checked)} />use</label>
                  <label><input type="checkbox" checked={form.grants.find((item) => item.roleId === role.id)?.canManage || false} onChange={(event) => updateGrant(role.id, "canManage", event.target.checked)} />manage</label>
                </div>
              ))}
            </div>
            {message ? <div className="notice info">{message}</div> : null}
            <button type="submit">Save secret</button>
          </form>
        ) : (
          <div className="empty-card">Your current role cannot create secrets.</div>
        )}
      </div>
      {selectedId ? <SecretDrawer secretId={selectedId} onClose={() => setSelectedId(null)} /> : null}
    </Panel>
  );
}

function ConnectionsPanel({ data, secrets, canManage, onRefresh, onLaunch, features }) {
  const [message, setMessage] = useState("");
  const [search, setSearch] = useState("");
  const [protocolFilter, setProtocolFilter] = useState("all");
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [form, setForm] = useState({
    name: "",
    host: "",
    port: 22,
    description: "",
    secretId: secrets[0]?.id ?? "",
    protocol: "ssh",
    gatewayUrl: "",
    recordingMode: "native",
    clipboardEnabled: true,
    fileTransferEnabled: true,
    remoteUploadPath: "/tmp",
  });

  useEffect(() => {
    setForm((prev) => ({ ...prev, secretId: secrets[0]?.id ?? "" }));
  }, [secrets]);

  const filteredTargets = useMemo(() => {
    return data.filter((row) => {
      const matchesProtocol = protocolFilter === "all" || row.protocol === protocolFilter;
      const keyword = search.trim().toLowerCase();
      const matchesSearch =
        !keyword ||
        row.name.toLowerCase().includes(keyword) ||
        row.host.toLowerCase().includes(keyword) ||
        row.description.toLowerCase().includes(keyword);
      return matchesProtocol && matchesSearch;
    });
  }, [data, protocolFilter, search]);

  const nativeLauncherAvailable = Boolean(features?.nativeLauncherEnabled);
  const rdpBridgeRequired = Boolean(features?.rdpBridgeRequired);

  async function submit(event) {
    event.preventDefault();
    setMessage("");
    try {
      await api.post("/api/targets", form);
      setMessage("Connection created.");
      onRefresh();
    } catch (err) {
      setMessage(err.response?.data?.error || "Unable to create connection.");
    }
  }

  async function downloadRdp(row) {
    try {
      const response = await api.post(`/api/targets/${row.id}/rdp-file`, {}, { responseType: "blob" });
      const url = URL.createObjectURL(response.data);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `${row.name}.rdp`;
      anchor.click();
      URL.revokeObjectURL(url);
      setMessage("RDP file downloaded.");
      onRefresh();
    } catch (err) {
      setMessage(err.response?.data?.error || "Unable to download the RDP file.");
    }
  }

  async function issueNativeLauncher(row) {
    try {
      const { data } = await api.post(`/api/targets/${row.id}/native-launch`);
      window.location.href = data.protocolLaunchUrl;
      setMessage("Native launcher invoked.");
      onRefresh();
    } catch (err) {
      setMessage(err.response?.data?.error || "Unable to issue the native launcher.");
    }
  }

  return (
    <Panel
      title="Connections"
      subtitle="Target catalog with launch path, bridge posture, and access controls."
      actions={
        <div className="toolbar-actions">
          <label className="inline-field">
            <span>Search</span>
            <input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Target, host, note" />
          </label>
          <label className="inline-field small">
            <span>Protocol</span>
            <select value={protocolFilter} onChange={(event) => setProtocolFilter(event.target.value)}>
              <option value="all">All</option>
              <option value="ssh">SSH</option>
              <option value="rdp">RDP</option>
            </select>
          </label>
          {canManage ? (
            <button className="ghost-button" onClick={() => setShowCreateForm((prev) => !prev)}>
              {showCreateForm ? "Hide form" : "New connection"}
            </button>
          ) : null}
        </div>
      }
    >
      <div className={`connection-layout ${showCreateForm && canManage ? "with-form" : ""}`}>
        <div className="connection-stack">
          <div className="connection-grid">
            {filteredTargets.length ? (
              filteredTargets.map((row) => (
                <article key={row.id} className="connection-card">
                  {(() => {
                    const bridgeBlocked = row.protocol === "rdp" && rdpBridgeRequired && !nativeLauncherAvailable && !row.gatewayUrl;
                    const launchReady = row.canLaunch && !bridgeBlocked;
                    return (
                      <>
                  <div className="connection-card-top">
                    <div>
                      <div className="pill-row">
                        <span className={`protocol ${row.protocol}`}>{row.protocol}</span>
                        <span className="soft-pill">{row.recordingMode}</span>
                        {row.policy?.requireApproval ? <span className="soft-pill">approval</span> : null}
                        {row.policy?.requireMfa ? <span className="soft-pill">mfa</span> : null}
                        {!row.canLaunch ? <span className="soft-pill warning">rbac blocked</span> : null}
                        {bridgeBlocked ? <span className="soft-pill warning">bridge missing</span> : null}
                      </div>
                      <h3>{row.name}</h3>
                    </div>
                    <div className="connection-status">
                      <span className={`status-dot ${launchReady ? "ready" : "blocked"}`} />
                      <span>{launchReady ? "Ready" : "Restricted"}</span>
                    </div>
                  </div>

                  <div className="connection-endpoint">{row.host}:{row.port}</div>
                  <p className="subtle connection-description">
                    {bridgeBlocked ? "This RDP target is missing a PAM bridge or gateway URL." : row.description || "No additional notes."}
                  </p>

                  <div className="connection-meta">
                    <div>
                      <span className="section-title">Secret</span>
                      <strong>{row.secretName}</strong>
                    </div>
                    <div>
                      <span className="section-title">Governance</span>
                      <div className="pill-row">
                        <span className="soft-pill">{row.policy?.networkZone || "zone n/a"}</span>
                        <span className="soft-pill">{row.policy?.shadowMode || "shadow n/a"}</span>
                        <span className="soft-pill">{row.policy?.commandFilterProfile || "policy n/a"}</span>
                      </div>
                    </div>
                    <div>
                      <span className="section-title">Features</span>
                      <div className="pill-row">
                        {row.clipboardEnabled ? <span className="soft-pill">clipboard</span> : null}
                        {row.fileTransferEnabled ? <span className="soft-pill">sftp</span> : null}
                        {row.protocol === "rdp" && rdpBridgeRequired ? <span className="soft-pill">pam bridge</span> : null}
                        {row.protocol === "rdp" && nativeLauncherAvailable && !rdpBridgeRequired ? <span className="soft-pill">native launcher</span> : null}
                      </div>
                    </div>
                  </div>

                  <div className="connection-actions">
                    <button
                      onClick={() => {
                        if (row.protocol === "rdp" && rdpBridgeRequired && nativeLauncherAvailable) {
                          issueNativeLauncher(row);
                          return;
                        }
                        onLaunch(row);
                      }}
                      disabled={!launchReady}
                    >
                      Launch
                    </button>
                    {row.protocol === "rdp" && !rdpBridgeRequired ? (
                      <>
                        <button className="ghost-button" onClick={() => downloadRdp(row)} disabled={!row.canLaunch}>
                          RDP file
                        </button>
                        {nativeLauncherAvailable ? (
                          <button className="ghost-button" onClick={() => issueNativeLauncher(row)} disabled={!row.canLaunch}>
                            Native
                          </button>
                        ) : null}
                      </>
                    ) : null}
                  </div>
                      </>
                    );
                  })()}
                </article>
              ))
            ) : (
              <div className="empty-card">
                No targets match the current filters.
              </div>
            )}
          </div>
          {message ? <div className="notice info">{message}</div> : null}
        </div>
        {canManage && showCreateForm ? (
          <form className="stack form-shell form-shell-sticky" onSubmit={submit}>
            <h3>Create connection</h3>
            <label>
              <span>Target name</span>
              <input value={form.name} onChange={(event) => setForm((prev) => ({ ...prev, name: event.target.value }))} />
            </label>
            <div className="form-grid">
              <label>
                <span>Protocol</span>
                <select value={form.protocol} onChange={(event) => setForm((prev) => ({ ...prev, protocol: event.target.value, port: event.target.value === "rdp" ? 3389 : 22, recordingMode: event.target.value === "rdp" ? "gateway" : "native", fileTransferEnabled: event.target.value === "ssh" }))}>
                  <option value="ssh">SSH</option>
                  <option value="rdp">RDP</option>
                </select>
              </label>
              <label>
                <span>Port</span>
                <input type="number" value={form.port} onChange={(event) => setForm((prev) => ({ ...prev, port: event.target.value }))} />
              </label>
            </div>
            <label>
              <span>Host / IP</span>
              <input value={form.host} onChange={(event) => setForm((prev) => ({ ...prev, host: event.target.value }))} />
            </label>
            <label>
              <span>Description</span>
              <textarea value={form.description} onChange={(event) => setForm((prev) => ({ ...prev, description: event.target.value }))} />
            </label>
            <label>
              <span>Secret</span>
              <select value={form.secretId} onChange={(event) => setForm((prev) => ({ ...prev, secretId: event.target.value }))}>
                {secrets.map((secret) => (
                  <option key={secret.id} value={secret.id}>{secret.name}</option>
                ))}
              </select>
            </label>
            {form.protocol === "rdp" ? (
              <label>
                <span>Gateway URL</span>
                <input value={form.gatewayUrl} onChange={(event) => setForm((prev) => ({ ...prev, gatewayUrl: event.target.value }))} />
              </label>
            ) : null}
            <div className="toggle-row">
              <label><input type="checkbox" checked={form.clipboardEnabled} onChange={(event) => setForm((prev) => ({ ...prev, clipboardEnabled: event.target.checked }))} />Clipboard</label>
              <label><input type="checkbox" checked={form.fileTransferEnabled} disabled={form.protocol !== "ssh"} onChange={(event) => setForm((prev) => ({ ...prev, fileTransferEnabled: event.target.checked }))} />SFTP</label>
            </div>
            {message ? <div className="notice info">{message}</div> : null}
            <button type="submit">Save connection</button>
          </form>
        ) : null}
      </div>
    </Panel>
  );
}

function RequestsPanel({ data, targets, user, onRefresh }) {
  const [message, setMessage] = useState("");
  const [form, setForm] = useState({
    targetId: targets[0]?.id ?? "",
    justification: "",
    ticketRef: "",
    durationMinutes: 60,
  });

  useEffect(() => {
    setForm((prev) => ({ ...prev, targetId: targets[0]?.id ?? "" }));
  }, [targets]);

  async function submit(event) {
    event.preventDefault();
    setMessage("");
    try {
      await api.post("/api/access-requests", form);
      setMessage("Access request created.");
      setForm((prev) => ({ ...prev, justification: "", ticketRef: "", durationMinutes: 60 }));
      onRefresh();
    } catch (err) {
      setMessage(err.response?.data?.error || "Unable to create the access request.");
    }
  }

  async function decide(id, action) {
    await api.post(`/api/access-requests/${id}/${action}`, { decisionNote: `${action} via governance console` });
    onRefresh();
  }

  return (
    <Panel title="Access Requests" subtitle="JIT access requests, approvals, and separation of duties.">
      <div className="split-grid">
        <DataTable
          columns={[
            { key: "targetName", label: "Target" },
            { key: "requesterName", label: "Requester" },
            { key: "status", label: "Status" },
            { key: "startAt", label: "Start" },
            { key: "endAt", label: "End" },
            {
              key: "action",
              label: "",
              render: (row) =>
                row.status === "pending" && row.canApprove ? (
                  <div className="pill-row">
                    <button className="ghost-button" onClick={() => decide(row.id, "approve")}>Approve</button>
                    <button className="ghost-button" onClick={() => decide(row.id, "deny")}>Deny</button>
                  </div>
                ) : (
                  row.decisionNote || "-"
                ),
            },
          ]}
          rows={data}
          emptyLabel="No access requests yet"
        />
        {user.permissions.includes("requests.create") || user.roleName === "admin" ? (
          <form className="stack form-shell" onSubmit={submit}>
            <h3>Create JIT request</h3>
            <label>
              <span>Target</span>
              <select value={form.targetId} onChange={(event) => setForm((prev) => ({ ...prev, targetId: event.target.value }))}>
                {targets.map((target) => (
                  <option key={target.id} value={target.id}>{target.name}</option>
                ))}
              </select>
            </label>
            <label>
              <span>Ticket ref</span>
              <input value={form.ticketRef} onChange={(event) => setForm((prev) => ({ ...prev, ticketRef: event.target.value }))} />
            </label>
            <label>
              <span>Duration (minutes)</span>
              <input type="number" value={form.durationMinutes} onChange={(event) => setForm((prev) => ({ ...prev, durationMinutes: event.target.value }))} />
            </label>
            <label>
              <span>Justification</span>
              <textarea value={form.justification} onChange={(event) => setForm((prev) => ({ ...prev, justification: event.target.value }))} />
            </label>
            {message ? <div className="notice info">{message}</div> : null}
            <button type="submit">Submit request</button>
          </form>
        ) : (
          <div className="empty-card">Your current role cannot create JIT requests.</div>
        )}
      </div>
    </Panel>
  );
}

function SessionsPanel({ sessions, shadowAccounts, onRefresh }) {
  async function closeSession(sessionKey) {
    await api.post(`/api/sessions/${sessionKey}/close`);
    onRefresh();
  }

  async function downloadRecording(sessionKey) {
    const response = await api.get(`/api/sessions/${sessionKey}/recording`, { responseType: "blob" });
    const url = URL.createObjectURL(response.data);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `${sessionKey}.log`;
    anchor.click();
    URL.revokeObjectURL(url);
  }

  return (
    <Panel title="Sessions" subtitle="Session inventory, shadow identities, command filters, and recordings.">
      <DataTable
        columns={[
          { key: "protocol", label: "Protocol", render: (row) => <span className={`protocol ${row.protocol}`}>{row.protocol}</span> },
          { key: "targetName", label: "Target" },
          { key: "userDisplayName", label: "User" },
          { key: "shadowUsername", label: "Shadow user" },
          { key: "commandFilterProfile", label: "Command filter" },
          { key: "status", label: "Status" },
          {
            key: "recording",
            label: "Recording",
            render: (row) =>
              row.recordingPath ? <button className="ghost-button" onClick={() => downloadRecording(row.sessionKey)}>Download</button> : row.recordingMode,
          },
          {
            key: "action",
            label: "",
            render: (row) => (row.status === "active" ? <button className="ghost-button" onClick={() => closeSession(row.sessionKey)}>Close</button> : "-"),
          },
        ]}
        rows={sessions}
        emptyLabel="No sessions yet"
      />
      <div className="subpanel">
        <h4>Shadow accounts</h4>
        <DataTable
          columns={[
            { key: "shadowUsername", label: "Shadow" },
            { key: "realUserName", label: "Real user" },
            { key: "targetName", label: "Target" },
            { key: "platform", label: "Platform" },
            { key: "status", label: "Status" },
          ]}
          rows={shadowAccounts}
          emptyLabel="No shadow identities yet"
        />
      </div>
    </Panel>
  );
}

function GovernancePanel({ roles, permissions, policies, connectors, auditLogs, onRefresh, canManageGovernance }) {
  const [message, setMessage] = useState("");
  const [selectedRoleId, setSelectedRoleId] = useState(roles[0]?.id ?? null);
  const [rolePermissions, setRolePermissions] = useState(roles[0]?.permissions ?? []);
  const [identityForm, setIdentityForm] = useState(connectors.identitySources[0] || null);
  const [mfaForm, setMfaForm] = useState(connectors.mfaProviders[0] || null);
  const approvalPolicies = policies.filter((item) => item.requireApproval).length;
  const mfaPolicies = policies.filter((item) => item.requireMfa).length;
  const activeConnectors =
    connectors.identitySources.filter((item) => item.status === "configured").length +
    connectors.mfaProviders.filter((item) => item.status === "configured").length;

  useEffect(() => {
    setIdentityForm(connectors.identitySources[0] || null);
    setMfaForm(connectors.mfaProviders[0] || null);
  }, [connectors]);

  useEffect(() => {
    const role = roles.find((item) => item.id === selectedRoleId) || roles[0];
    setSelectedRoleId(role?.id ?? null);
    setRolePermissions(role?.permissions ?? []);
  }, [roles, selectedRoleId]);

  async function saveIdentitySource(event) {
    event.preventDefault();
    if (!identityForm) return;
    await api.put(`/api/connectors/identity-sources/${identityForm.id}`, identityForm);
    setMessage("LDAP connector updated.");
    onRefresh();
  }

  async function saveMfaProvider(event) {
    event.preventDefault();
    if (!mfaForm) return;
    await api.put(`/api/connectors/mfa-providers/${mfaForm.id}`, mfaForm);
    setMessage("MFA provider updated.");
    onRefresh();
  }

  async function saveRolePermissions(event) {
    event.preventDefault();
    if (!selectedRoleId) return;
    await api.put(`/api/roles/${selectedRoleId}/permissions`, { permissions: rolePermissions });
    setMessage("Role permission mapping updated.");
    onRefresh();
  }

  return (
    <Panel title="Governance" subtitle="Least privilege, SoD, LDAP/MFA posture, audit evidence.">
      <div className="stack">
        <div className="governance-overview">
          <div className="summary-card accent">
            <span>Roles</span>
            <strong>{roles.length}</strong>
            <p className="subtle">Primary roles defined in the RBAC catalog.</p>
          </div>
          <div className="summary-card">
            <span>Approval policies</span>
            <strong>{approvalPolicies}</strong>
            <p className="subtle">Targets that require approved JIT access before launch.</p>
          </div>
          <div className="summary-card">
            <span>MFA coverage</span>
            <strong>{mfaPolicies}</strong>
            <p className="subtle">Targets with MFA enforced in policy.</p>
          </div>
          <div className="summary-card">
            <span>Connectors</span>
            <strong>{activeConnectors}</strong>
            <p className="subtle">LDAP and MFA connectors currently configured.</p>
          </div>
        </div>
        {message ? <div className="notice info">{message}</div> : null}
        <div className="subpanel">
          <h4>Role matrix</h4>
          <DataTable
            columns={[
              { key: "name", label: "Role" },
              { key: "description", label: "Description" },
              {
                key: "permissions",
                label: "Permissions",
                render: (row) => (
                  <div className="pill-row">
                    {row.permissions.map((permission) => (
                      <span key={permission} className="soft-pill">
                        {permission}
                      </span>
                    ))}
                  </div>
                ),
              },
              {
                key: "scopes",
                label: "Scopes",
                render: (row) => (
                  <div className="pill-row">
                    {row.scopes.length
                      ? row.scopes.map((scope) => (
                          <span key={`${scope.matchType}-${scope.matchValue}`} className="soft-pill">
                            {scope.matchType}:{scope.matchValue}
                          </span>
                        ))
                      : "-"}
                  </div>
                ),
              },
            ]}
            rows={roles}
            emptyLabel="Chua co role"
          />
        </div>
        {canManageGovernance ? (
          <div className="split-grid">
            <form className="stack form-shell" onSubmit={saveRolePermissions}>
              <h3>Role to permission mapping</h3>
              <label>
                <span>Role</span>
                <select value={selectedRoleId ?? ""} onChange={(event) => setSelectedRoleId(Number(event.target.value))}>
                  {roles.map((role) => (
                    <option key={role.id} value={role.id}>
                      {role.name}
                    </option>
                  ))}
                </select>
              </label>
              <div className="permission-picker">
                {permissions.map((permission) => (
                  <label key={permission.code} className="picker-row">
                    <input
                      type="checkbox"
                      checked={rolePermissions.includes(permission.code)}
                      onChange={(event) =>
                        setRolePermissions((prev) =>
                          event.target.checked ? [...prev, permission.code] : prev.filter((item) => item !== permission.code),
                        )
                      }
                    />
                    <span>{permission.code}</span>
                  </label>
                ))}
              </div>
              <button type="submit">Save role mapping</button>
            </form>
            <div className="stack">
              {identityForm ? (
                <form className="stack form-shell" onSubmit={saveIdentitySource}>
                  <h3>LDAP configuration</h3>
                  <label><span>Name</span><input value={identityForm.name} onChange={(event) => setIdentityForm((prev) => ({ ...prev, name: event.target.value }))} /></label>
                  <label><span>Host</span><input value={identityForm.host} onChange={(event) => setIdentityForm((prev) => ({ ...prev, host: event.target.value }))} /></label>
                  <div className="form-grid">
                    <label><span>Port</span><input type="number" value={identityForm.port} onChange={(event) => setIdentityForm((prev) => ({ ...prev, port: event.target.value }))} /></label>
                    <label><span>Status</span><input value={identityForm.status} onChange={(event) => setIdentityForm((prev) => ({ ...prev, status: event.target.value }))} /></label>
                  </div>
                  <label><span>Base DN</span><input value={identityForm.baseDn || ""} onChange={(event) => setIdentityForm((prev) => ({ ...prev, baseDn: event.target.value }))} /></label>
                  <label><span>Bind DN</span><input value={identityForm.bindDn || ""} onChange={(event) => setIdentityForm((prev) => ({ ...prev, bindDn: event.target.value }))} /></label>
                  <label><span>Sync mode</span><input value={identityForm.syncMode || ""} onChange={(event) => setIdentityForm((prev) => ({ ...prev, syncMode: event.target.value }))} /></label>
                  <button type="submit">Save LDAP</button>
                </form>
              ) : null}
              {mfaForm ? (
                <form className="stack form-shell" onSubmit={saveMfaProvider}>
                  <h3>MFA configuration</h3>
                  <label><span>Name</span><input value={mfaForm.name} onChange={(event) => setMfaForm((prev) => ({ ...prev, name: event.target.value }))} /></label>
                  <label><span>Type</span><input value={mfaForm.type} onChange={(event) => setMfaForm((prev) => ({ ...prev, type: event.target.value }))} /></label>
                  <label><span>Endpoint</span><input value={mfaForm.endpoint} onChange={(event) => setMfaForm((prev) => ({ ...prev, endpoint: event.target.value }))} /></label>
                  <div className="form-grid">
                    <label><span>Realm</span><input value={mfaForm.realm || ""} onChange={(event) => setMfaForm((prev) => ({ ...prev, realm: event.target.value }))} /></label>
                    <label><span>Status</span><input value={mfaForm.status} onChange={(event) => setMfaForm((prev) => ({ ...prev, status: event.target.value }))} /></label>
                  </div>
                  <button type="submit">Save MFA</button>
                </form>
              ) : null}
            </div>
          </div>
        ) : null}
        <div className="subpanel">
          <h4>Access policies</h4>
          <DataTable
            columns={[
              { key: "targetName", label: "Target" },
              { key: "requireMfa", label: "MFA", render: (row) => (row.requireMfa ? "required" : "optional") },
              { key: "requireApproval", label: "Approval", render: (row) => (row.requireApproval ? "required" : "none") },
              { key: "shadowMode", label: "Shadow" },
              { key: "networkZone", label: "Jump zone" },
              { key: "commandFilterProfile", label: "Command filter" },
              { key: "approverRoleName", label: "Approver role" },
            ]}
            rows={policies}
            emptyLabel="No policies yet"
          />
        </div>
        <div className="subpanel">
          <h4>Connector posture</h4>
          <div className="split-grid">
            <DataTable
              columns={[
                { key: "name", label: "LDAP source" },
                { key: "host", label: "Host" },
                { key: "syncMode", label: "Sync mode" },
                { key: "status", label: "Status" },
              ]}
              rows={connectors.identitySources}
              emptyLabel="No LDAP sources"
            />
            <DataTable
              columns={[
                { key: "name", label: "MFA provider" },
                { key: "type", label: "Type" },
                { key: "realm", label: "Realm" },
                { key: "status", label: "Status" },
              ]}
              rows={connectors.mfaProviders}
              emptyLabel="No MFA providers"
            />
          </div>
        </div>
        <div className="subpanel">
          <h4>Permission catalog</h4>
          <DataTable
            columns={[
              { key: "code", label: "Code" },
              { key: "resourceType", label: "Resource" },
              { key: "action", label: "Action" },
              { key: "description", label: "Description" },
            ]}
            rows={permissions}
            emptyLabel="No permissions yet"
          />
        </div>
        <div className="subpanel">
          <h4>Audit trail</h4>
          <DataTable
            columns={[
              { key: "createdAt", label: "At" },
              { key: "actorName", label: "Actor" },
              { key: "targetName", label: "Target" },
              { key: "eventType", label: "Event" },
              { key: "outcome", label: "Outcome" },
              { key: "details", label: "Details" },
            ]}
            rows={auditLogs.slice(0, 20)}
            emptyLabel="No audit events yet"
          />
        </div>
      </div>
    </Panel>
  );
}

function UsersPanel({ data, roles, canManage, onRefresh }) {
  const [message, setMessage] = useState("");
  const [form, setForm] = useState({
    username: "",
    displayName: "",
    password: "",
    roleId: roles[0]?.id ?? "",
  });

  async function submit(event) {
    event.preventDefault();
    setMessage("");
    try {
      await api.post("/api/users", form);
      setMessage("User created.");
      setForm({ username: "", displayName: "", password: "", roleId: roles[0]?.id ?? "" });
      onRefresh();
    } catch (err) {
      setMessage(err.response?.data?.error || "Unable to create user.");
    }
  }

  return (
    <Panel title="Users" subtitle="Local and LDAP identities with primary role assignment.">
      <div className="split-grid">
        <DataTable
          columns={[
            { key: "username", label: "Username" },
            { key: "displayName", label: "Display name" },
            { key: "roleName", label: "Role" },
            { key: "authSource", label: "Auth source" },
            { key: "status", label: "Status" },
          ]}
          rows={data}
          emptyLabel="No users yet"
        />
        {canManage ? (
          <form className="stack form-shell" onSubmit={submit}>
            <h3>Create user</h3>
            <label><span>Username</span><input value={form.username} onChange={(event) => setForm((prev) => ({ ...prev, username: event.target.value }))} /></label>
            <label><span>Display name</span><input value={form.displayName} onChange={(event) => setForm((prev) => ({ ...prev, displayName: event.target.value }))} /></label>
            <label><span>Password</span><input type="password" value={form.password} onChange={(event) => setForm((prev) => ({ ...prev, password: event.target.value }))} /></label>
            <label>
              <span>Role</span>
              <select value={form.roleId} onChange={(event) => setForm((prev) => ({ ...prev, roleId: event.target.value }))}>
                {roles.map((role) => <option key={role.id} value={role.id}>{role.name}</option>)}
              </select>
            </label>
            {message ? <div className="notice info">{message}</div> : null}
            <button type="submit">Create user</button>
          </form>
        ) : (
          <div className="empty-card">Your current role cannot manage users.</div>
        )}
      </div>
    </Panel>
  );
}

function SftpUploader({ target, onRefresh }) {
  const [remotePath, setRemotePath] = useState(target.remoteUploadPath || "/tmp");
  const [remoteItems, setRemoteItems] = useState([]);
  const [message, setMessage] = useState("");
  const fileInputRef = useRef(null);

  async function loadRemoteFiles() {
    try {
      const { data } = await api.get(`/api/targets/${target.id}/sftp/list`, { params: { path: remotePath } });
      setRemoteItems(data.items);
    } catch (err) {
      setMessage(err.response?.data?.error || "Unable to list remote files.");
    }
  }

  useEffect(() => {
    if (target.fileTransferEnabled) {
      loadRemoteFiles();
    }
  }, [target.id]);

  async function uploadFile() {
    const file = fileInputRef.current?.files?.[0];
    if (!file) {
      return;
    }
    const formData = new FormData();
    formData.append("file", file);
    formData.append("remotePath", remotePath);
    try {
      await api.post(`/api/targets/${target.id}/sftp/upload`, formData);
      setMessage("File uploaded to the server.");
      onRefresh();
      await loadRemoteFiles();
    } catch (err) {
      setMessage(err.response?.data?.error || "Upload failed.");
    }
  }

  if (!target.fileTransferEnabled) {
    return (
      <div className="subpanel">
        <h4>SFTP</h4>
        <p className="subtle">SFTP is not enabled for this target.</p>
      </div>
    );
  }

  return (
    <div className="subpanel">
      <div className="panel-toolbar">
        <h4>SFTP Upload</h4>
        <button className="ghost-button" onClick={loadRemoteFiles}>Refresh</button>
      </div>
      <div className="form-grid">
        <label><span>Remote path</span><input value={remotePath} onChange={(event) => setRemotePath(event.target.value)} /></label>
        <label><span>Select file</span><input ref={fileInputRef} type="file" /></label>
      </div>
      <button onClick={uploadFile}>Upload</button>
      {message ? <div className="notice info">{message}</div> : null}
      <div className="remote-list">
        {remoteItems.map((item) => (
          <div key={`${item.filename}-${item.modifiedAt}`} className="remote-item">
            <strong>{item.filename}</strong>
            <span>{item.size} bytes</span>
          </div>
        ))}
      </div>
    </div>
  );
}

function SshSessionModal({ launchState, onClose, onRefresh }) {
  const terminalNodeRef = useRef(null);
  const terminalRef = useRef(null);
  const socketRef = useRef(null);
  const [message, setMessage] = useState("");

  useEffect(() => {
    if (!launchState || !terminalNodeRef.current) {
      return undefined;
    }

    const term = new Terminal({
      cursorBlink: true,
      fontFamily: "IBM Plex Mono, monospace",
      theme: { background: "#0b1220", foreground: "#d9e3ef", cursor: "#7ee787" },
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(terminalNodeRef.current);
    fit.fit();
    terminalRef.current = term;

    const socket = io("/", {
      auth: {
        token: localStorage.getItem("pam_token"),
        targetId: launchState.target.id,
        sessionKey: launchState.sessionKey,
      },
    });
    socketRef.current = socket;

    socket.on("terminal:ready", (payload) => {
      term.writeln(`Connected to ${launchState.target.name} via shadow ${launchState.shadowUsername || "-"}`);
      if (payload?.commandFilterProfile) {
        term.writeln(`[policy] command filter: ${payload.commandFilterProfile}`);
      }
      socket.emit("terminal:resize", { cols: term.cols, rows: term.rows });
    });
    socket.on("terminal:data", (payload) => term.write(payload));
    socket.on("terminal:error", (payload) => setMessage(payload));
    socket.on("terminal:exit", () => onRefresh());

    term.onData((data) => socket.emit("terminal:input", data));
    const onResize = () => {
      fit.fit();
      socket.emit("terminal:resize", { cols: term.cols, rows: term.rows });
    };
    window.addEventListener("resize", onResize);
    setTimeout(onResize, 50);

    return () => {
      window.removeEventListener("resize", onResize);
      socket.disconnect();
      term.dispose();
      api.post(`/api/sessions/${launchState.sessionKey}/close`).catch(() => {});
    };
  }, [launchState]);

  async function pasteClipboard() {
    try {
      const text = await navigator.clipboard.readText();
      socketRef.current?.emit("terminal:clipboard", text);
      setMessage("Clipboard content was injected into the session.");
    } catch {
      setMessage("Unable to read clipboard from the browser.");
    }
  }

  async function copySelection() {
    const selected = terminalRef.current?.getSelection() || "";
    if (!selected) {
      setMessage("No selected text to copy.");
      return;
    }
    await navigator.clipboard.writeText(selected);
    setMessage("Selection copied to clipboard.");
  }

  if (!launchState) {
    return null;
  }

  return (
    <div className="modal">
      <div className="modal-frame">
        <div className="modal-header">
          <div>
            <h3>SSH Session</h3>
            <p className="subtle">
              {launchState.target.name} {launchState.target.host}:{launchState.target.port}
            </p>
          </div>
          <div className="toolbar-actions">
            <span className="meta-chip">shadow:{launchState.shadowUsername || "-"}</span>
            {launchState.target.clipboardEnabled ? (
              <>
                <button className="ghost-button" onClick={pasteClipboard}>Paste clipboard</button>
                <button className="ghost-button" onClick={copySelection}>Copy selection</button>
              </>
            ) : null}
            <button className="ghost-button" onClick={onClose}>Close</button>
          </div>
        </div>
        <div className="viewer-grid">
          <div ref={terminalNodeRef} className="terminal-surface" />
          <SftpUploader target={launchState.target} onRefresh={onRefresh} />
        </div>
        {message ? <div className="notice info">{message}</div> : null}
      </div>
    </div>
  );
}

function RdpSessionModal({ launchState, onClose, onRefresh }) {
  useEffect(() => {
    return () => {
      if (launchState?.sessionKey) {
        api.post(`/api/sessions/${launchState.sessionKey}/close`).catch(() => {});
      }
    };
  }, [launchState?.sessionKey]);

  if (!launchState) {
    return null;
  }

  return (
    <div className="modal">
      <div className="modal-frame rdp-frame">
        <div className="modal-header">
          <div>
            <h3>RDP Session</h3>
            <p className="subtle">
              {launchState.target.name} {launchState.target.host}:{launchState.target.port}
            </p>
          </div>
          <div className="toolbar-actions">
            <span className="meta-chip">shadow:{launchState.shadowUsername || "-"}</span>
            <span className="meta-chip">{launchState.target.policy?.mfaProviderName || "mfa"}</span>
            <button className="ghost-button" onClick={() => { onClose(); onRefresh(); }}>Close</button>
          </div>
        </div>
        {launchState.target.launchUrl ? (
          <iframe title="RDP Gateway" src={launchState.target.launchUrl} className="rdp-iframe" />
        ) : (
          <div className="empty-card">This RDP target does not have a gateway URL configured.</div>
        )}
      </div>
    </div>
  );
}

function Dashboard({ user, onLogout }) {
  const [data, setData] = useState(null);
  const [activeNav, setActiveNav] = useState("overview");
  const [sshLaunch, setSshLaunch] = useState(null);
  const [rdpLaunch, setRdpLaunch] = useState(null);
  const [launchError, setLaunchError] = useState("");

  async function refresh() {
    const { data } = await api.get("/api/bootstrap");
    setData(data);
  }

  useEffect(() => {
    refresh();
  }, []);

  async function launchTarget(target) {
    setLaunchError("");
    try {
      const { data } = await api.post(`/api/targets/${target.id}/launch`);
      if (data.target.protocol === "ssh") {
        setSshLaunch(data);
      } else {
        setRdpLaunch(data);
      }
    } catch (err) {
      setLaunchError(err.response?.data?.error || "Launch failed.");
      if (err.response?.data?.needsApproval) {
        setActiveNav("requests");
      }
    }
  }

  if (!data) {
    return <div className="loading-screen">Loading PAM Console...</div>;
  }

  const canManageUsers = user.permissions.includes("users.manage") || user.roleName === "admin";
  const canManageSecrets = user.permissions.includes("secrets.manage") || user.roleName === "admin";
  const canManageTargets = user.permissions.includes("targets.manage") || user.roleName === "admin";
  const canManageGovernance =
    user.roleName === "admin" ||
    user.permissions.includes("connectors.manage") ||
    user.permissions.includes("roles.manage") ||
    user.permissions.includes("policies.manage");
  const usableSecrets = data.secrets.filter((secret) => secret.permissions.canUse || secret.permissions.canManage);
  const pendingRequests = data.accessRequests.filter((item) => item.status === "pending").length;
  const activeSessions = data.sessions.filter((item) => item.status === "active").length;

  return (
    <div className="enterprise-shell">
      <aside className="left-nav">
        <div className="brand-block">
          <p className="caps-label">Privileged Access Fabric</p>
          <h1>PAM Console</h1>
          <p className="subtle">Control plane for launcher flows, JIT access, and audit.</p>
        </div>
        <div className="profile-card">
          <div>
            <span className="section-title">Operator</span>
            <strong>{user.displayName}</strong>
          </div>
          <div className="profile-meta">
            <span className="soft-pill">{user.roleName}</span>
            <span className="soft-pill">{user.authSource || "local"}</span>
          </div>
        </div>
        <nav className="nav-list">
          {navItems.filter((item) => (item.id === "users" ? canManageUsers : true)).map((item) => (
            <button key={item.id} className={`nav-item ${activeNav === item.id ? "active" : ""}`} onClick={() => setActiveNav(item.id)}>
              {item.label}
            </button>
          ))}
        </nav>
        <div className="nav-footprint">
          <div className="footprint-card">
            <span className="section-title">Quick posture</span>
            <strong>{pendingRequests}</strong>
            <p className="subtle">requests pending approval</p>
          </div>
          <div className="footprint-card">
            <span className="section-title">Session load</span>
            <strong>{activeSessions}</strong>
            <p className="subtle">sessions currently active</p>
          </div>
        </div>
        <button className="ghost-button light" onClick={onLogout}>Sign out</button>
      </aside>
      <main className="workspace">
        <header className="workspace-hero">
          <div className="workspace-hero-copy">
            <p className="caps-label">Operations Cockpit</p>
            <h2>Least privilege, JIT access, approval workflow, shadow users</h2>
            <p className="subtle">
              The refreshed workspace prioritizes quick actions, clear filters, and cleaner governance separation.
            </p>
          </div>
          <div className="hero-rail">
            <div className="hero-card spotlight">
              <span className="section-title">Current role</span>
              <strong>{user.roleName}</strong>
              <p className="subtle">{user.permissions.length} effective permissions</p>
            </div>
            <div className="metric-strip">
              <div className="metric-card">
                <strong>{data.targets.length}</strong>
                <span>Connections</span>
              </div>
              <div className="metric-card">
                <strong>{pendingRequests}</strong>
                <span>Pending approvals</span>
              </div>
              <div className="metric-card">
                <strong>{activeSessions}</strong>
                <span>Active sessions</span>
              </div>
            </div>
          </div>
        </header>

        {launchError ? <div className="notice error">{launchError}</div> : null}

        <div className="workspace-stack">
          {activeNav === "overview" ? <SummaryPanel data={data} /> : null}
          {activeNav === "connections" ? (
            <ConnectionsPanel data={data.targets} secrets={usableSecrets} canManage={canManageTargets} onRefresh={refresh} onLaunch={launchTarget} features={data.features} />
          ) : null}
          {activeNav === "requests" ? (
            <RequestsPanel data={data.accessRequests} targets={data.targets} user={user} onRefresh={refresh} />
          ) : null}
          {activeNav === "sessions" ? <SessionsPanel sessions={data.sessions} shadowAccounts={data.shadowAccounts} onRefresh={refresh} /> : null}
          {activeNav === "governance" ? (
            <GovernancePanel
              roles={data.roles}
              permissions={data.permissions}
              policies={data.policies}
              connectors={data.connectors}
              auditLogs={data.auditLogs}
              onRefresh={refresh}
              canManageGovernance={canManageGovernance}
            />
          ) : null}
          {activeNav === "secrets" ? <SecretsPanel data={data.secrets} roles={data.roles} canManage={canManageSecrets} onRefresh={refresh} /> : null}
          {activeNav === "users" ? <UsersPanel data={data.users} roles={data.roles} canManage={canManageUsers} onRefresh={refresh} /> : null}
        </div>
      </main>
      <SshSessionModal launchState={sshLaunch} onClose={() => { setSshLaunch(null); refresh(); }} onRefresh={refresh} />
      <RdpSessionModal launchState={rdpLaunch} onClose={() => { setRdpLaunch(null); refresh(); }} onRefresh={refresh} />
    </div>
  );
}

export default function App() {
  const [user, setUser] = useState(null);

  useEffect(() => {
    const token = localStorage.getItem("pam_token");
    if (!token) {
      return;
    }
    api
      .get("/api/auth/me")
      .then(({ data }) => setUser(data.user))
      .catch(() => {
        localStorage.removeItem("pam_token");
      });
  }, []);

  function logout() {
    localStorage.removeItem("pam_token");
    setUser(null);
  }

  return (
    <Routes>
      <Route path="/" element={user ? <Dashboard user={user} onLogout={logout} /> : <LoginPage onLogin={setUser} />} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
