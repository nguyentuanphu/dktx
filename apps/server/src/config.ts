import path from 'node:path';
import {
  DEFAULT_HVR_HUB_ORIGIN,
  extractTailnetSuffix,
  normalizeTailnetSuffix,
} from '@dktx/shared';

export interface ServerConfig {
  host: string;
  port: number;
  dataDir: string;
  dbPath: string;
  masterKeyPath: string;
  setupTokenPath: string;
  rpId: string;
  rpName: string;
  rpOrigin: string;
  allowedOrigins: string[];
  tailnetSuffix: string | null;
  sessionIdleMs: number;
  sessionAbsoluteMs: number;
  syncIntervalMs: number;
  safetyLockDefaultSeconds: number;
  cookieSecure: boolean;
  vapidSubject: string;
  hubOrigin: string;
  hubIssuer?: string;
  hubAuthKeyId?: string;
  hubAuthPublicKeyPem?: string;
  hnmoBackupMaxBytes?: number;
  hnmoBackupBodyTimeoutMs?: number;
  hnmoBackupTotalTimeoutMs?: number;
  localHelperPort?: number;
  localHelperToken?: string;
}

function parseIntegerEnv(
  raw: string | undefined,
  fallback: number,
  name: string,
  min: number,
  max: number,
): number {
  if (raw === undefined || raw.trim() === '') {
    return fallback;
  }
  const parsed = Number(raw.trim());
  if (!Number.isInteger(parsed) || parsed < min || parsed > max) {
    throw new Error(`Invalid integer value for ${name}: expected ${min}..${max}`);
  }
  return parsed;
}

function readOptionalEnv(raw: string | undefined): string | undefined {
  if (raw === undefined) return undefined;
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

/**
 * Loads server configuration from environment variables with safe local defaults,
 * optionally applying explicit overrides (typically in tests or embedded bootstraps).
 */
export function loadConfig(overrides: Partial<ServerConfig> = {}): ServerConfig {
  const host = overrides.host ?? readOptionalEnv(process.env.HOST) ?? '127.0.0.1';
  const port =
    overrides.port ??
    parseIntegerEnv(process.env.PORT, 3410, 'PORT', 1, 65535);

  const dataDir =
    overrides.dataDir ?? readOptionalEnv(process.env.DKTX_DATA_DIR) ?? './data';

  const dbPath =
    overrides.dbPath ??
    readOptionalEnv(process.env.DKTX_DB_PATH) ??
    path.join(dataDir, 'dktx.sqlite');

  const masterKeyPath =
    overrides.masterKeyPath ??
    readOptionalEnv(process.env.DKTX_MASTER_KEY_PATH) ??
    path.join(dataDir, 'master.key');

  const setupTokenPath =
    overrides.setupTokenPath ??
    readOptionalEnv(process.env.DKTX_SETUP_TOKEN_PATH) ??
    path.join(dataDir, 'bootstrap.token');

  const rpId =
    overrides.rpId ?? readOptionalEnv(process.env.DKTX_RP_ID) ?? 'localhost';
  const rpName =
    overrides.rpName ??
    readOptionalEnv(process.env.DKTX_RP_NAME) ??
    'HNMO VPS Remote (HVR)';

  const envRpOrigin = readOptionalEnv(process.env.DKTX_RP_ORIGIN);
  const rpOrigin = overrides.rpOrigin ?? envRpOrigin ?? `http://${rpId}:${port}`;

  const rawAllowedOrigins = readOptionalEnv(process.env.DKTX_ALLOWED_ORIGINS);
  const allowedOrigins =
    overrides.allowedOrigins ??
    (rawAllowedOrigins
      ? rawAllowedOrigins
          .split(',')
          .map((item) => item.trim())
          .filter(Boolean)
      : []);

  const explicitTailnet = readOptionalEnv(process.env.DKTX_TAILNET_SUFFIX);
  const tailnetSuffix =
    overrides.tailnetSuffix !== undefined
      ? normalizeTailnetSuffix(overrides.tailnetSuffix)
      : normalizeTailnetSuffix(explicitTailnet) ?? extractTailnetSuffix(rpId);

  const sessionIdleMs =
    overrides.sessionIdleMs ??
    parseIntegerEnv(
      process.env.DKTX_SESSION_IDLE_MS,
      1_800_000,
      'DKTX_SESSION_IDLE_MS',
      1_000,
      86_400_000 * 30,
    );

  const sessionAbsoluteMs =
    overrides.sessionAbsoluteMs ??
    parseIntegerEnv(
      process.env.DKTX_SESSION_ABS_MS,
      28_800_000,
      'DKTX_SESSION_ABS_MS',
      1_000,
      86_400_000 * 90,
    );

  const syncIntervalMs =
    overrides.syncIntervalMs ??
    parseIntegerEnv(
      process.env.DKTX_SYNC_INTERVAL_MS,
      60_000,
      'DKTX_SYNC_INTERVAL_MS',
      1_000,
      86_400_000,
    );

  const safetyLockDefaultSeconds =
    overrides.safetyLockDefaultSeconds ??
    parseIntegerEnv(
      process.env.DKTX_SAFETY_LOCK_SECONDS,
      120,
      'DKTX_SAFETY_LOCK_SECONDS',
      10,
      3_600,
    );

  const envCookieSecure = readOptionalEnv(process.env.DKTX_COOKIE_SECURE);
  const cookieSecure =
    overrides.cookieSecure ??
    (envCookieSecure !== undefined
      ? envCookieSecure.toLowerCase() === 'true'
      : rpOrigin.startsWith('https://'));

  const vapidSubject =
    overrides.vapidSubject ??
    readOptionalEnv(process.env.DKTX_VAPID_SUBJECT) ??
    'mailto:admin@localhost.invalid';

  const hubOrigin = (
    overrides.hubOrigin ??
    readOptionalEnv(process.env.DKTX_HUB_ORIGIN) ??
    DEFAULT_HVR_HUB_ORIGIN
  ).replace(/\/+$/, '');

  const hubIssuer =
    overrides.hubIssuer ??
    readOptionalEnv(process.env.DKTX_HUB_ISSUER);

  const hubAuthKeyId =
    overrides.hubAuthKeyId ??
    readOptionalEnv(process.env.DKTX_HUB_AUTH_KEY_ID);

  const hubAuthPublicKeyPem =
    overrides.hubAuthPublicKeyPem ??
    readOptionalEnv(process.env.DKTX_HUB_AUTH_PUBLIC_KEY_PEM);

  const hnmoBackupMaxBytes =
    overrides.hnmoBackupMaxBytes ??
    parseIntegerEnv(
      process.env.DKTX_HNMO_BACKUP_MAX_BYTES,
      512 * 1024 * 1024,
      'DKTX_HNMO_BACKUP_MAX_BYTES',
      1024,
      4 * 1024 * 1024 * 1024,
    );

  const hnmoBackupBodyTimeoutMs =
    overrides.hnmoBackupBodyTimeoutMs ??
    parseIntegerEnv(
      process.env.DKTX_HNMO_BACKUP_BODY_TIMEOUT_MS,
      120_000,
      'DKTX_HNMO_BACKUP_BODY_TIMEOUT_MS',
      1_000,
      3_600_000,
    );

  const hnmoBackupTotalTimeoutMs =
    overrides.hnmoBackupTotalTimeoutMs ??
    parseIntegerEnv(
      process.env.DKTX_HNMO_BACKUP_TOTAL_TIMEOUT_MS,
      1_800_000,
      'DKTX_HNMO_BACKUP_TOTAL_TIMEOUT_MS',
      1_000,
      86_400_000,
    );

  const localHelperPort =
    overrides.localHelperPort ??
    (readOptionalEnv(process.env.DKTX_LOCAL_HELPER_PORT)
      ? parseIntegerEnv(
          process.env.DKTX_LOCAL_HELPER_PORT,
          47390,
          'DKTX_LOCAL_HELPER_PORT',
          1,
          65535,
        )
      : undefined);

  const localHelperToken =
    overrides.localHelperToken ??
    readOptionalEnv(process.env.DKTX_LOCAL_HELPER_TOKEN);

  return {
    host,
    port,
    dataDir,
    dbPath,
    masterKeyPath,
    setupTokenPath,
    rpId,
    rpName,
    rpOrigin,
    allowedOrigins,
    tailnetSuffix,
    sessionIdleMs,
    sessionAbsoluteMs,
    syncIntervalMs,
    safetyLockDefaultSeconds,
    cookieSecure,
    vapidSubject,
    hubOrigin,
    hubIssuer,
    hubAuthKeyId,
    hubAuthPublicKeyPem,
    hnmoBackupMaxBytes,
    hnmoBackupBodyTimeoutMs,
    hnmoBackupTotalTimeoutMs,
    localHelperPort,
    localHelperToken,
  };
}
