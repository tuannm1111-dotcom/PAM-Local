import crypto from "node:crypto";
import path from "node:path";

function ensureEnv(name, fallback) {
  if (process.env[name]) {
    return process.env[name];
  }
  if (fallback) {
    return fallback;
  }
  throw new Error(`Missing required environment variable: ${name}`);
}

function normalizeMasterKey(value) {
  if (/^[a-f0-9]{64}$/i.test(value)) {
    return Buffer.from(value, "hex");
  }
  return crypto.createHash("sha256").update(value).digest();
}

export const config = {
  port: Number(process.env.PORT || 4000),
  brokerPort: Number(process.env.BROKER_PORT || 33950),
  brokerHost: process.env.PAM_BROKER_HOST || "",
  jwtSecret: ensureEnv("JWT_SECRET", "dev-jwt-secret-change-me"),
  masterKey: normalizeMasterKey(ensureEnv("PAM_MASTER_KEY", "dev-master-key-change-me")),
  recordingsDir: path.resolve("data", "recordings"),
  guacamoleBaseUrl: process.env.GUACAMOLE_BASE_URL || "",
  nativeLauncherScheme: process.env.NATIVE_LAUNCHER_SCHEME || "pamnative",
  nativeLauncherEnabled: process.env.NATIVE_LAUNCHER_ENABLED !== "false",
  nativeLauncherMode: process.env.NATIVE_LAUNCHER_MODE || "tcp-broker",
  rdpBridgeRequired: process.env.RDP_BRIDGE_REQUIRED !== "false",
};
