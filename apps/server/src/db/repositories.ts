import { randomUUID } from 'node:crypto';
import type { DatabaseSync, SQLInputValue } from 'node:sqlite';
import {
  DEFAULT_ALERT_RULES,
  DEFAULT_ALWAYS_FREE_QUOTA,
  isLoopbackHost,
  isRfc1918Ipv4,
  isTailscaleIpv4,
  validatePrivateBridgeUrl,
  type AccountUsageReport,
  type AlertCategory,
  type AlertItem,
  type AlertRuleConfig,
  type AlertSeverity,
  type ControlV2DeviceRole,
  type GeneratedOciKeySummary,
  type HnmoControlStatus,
  type HnmoEncryptedBackupEntry,
  type OrphanEncryptedBackupEntry,
  type HnmoLinkSummary,
  type IdleReclamationRisk,
  type InstanceMetricPoint,
  type OracleAccountCreateInput,
  type OracleAccountKind,
  type OracleAccountSummary,
  type OracleAccountUpdateInput,
  type OracleCompartment,
  type OracleFreeTierQuota,
  type OraclePrivilegeMode,
  type OracleProviderMode,
  type PairedHelperDevice,
  type Role,
  type SafetyLockKind,
  type SafetyLockRecord,
  type SafetyLockStatus,
  type SessionInfo,
  type UserProfile,
  type VolumeSummary,
  type VpsInstance,
  type VpsLifecycleState,
  type VpsOsType,
} from '@dktx/shared';
import { AuditLogger } from '../security/audit.js';
import type { AuthenticatorTransportFuture } from '../security/auth.js';
import { CryptoVault } from '../security/cryptoVault.js';
import { checkpointWalTruncate, withTransaction } from './database.js';

type Row = Record<string, unknown>;

function safeJsonParse<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== 'string' || raw.length === 0) {
    return fallback;
  }
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function asNullableString(val: unknown): string | null {
  return val === null || val === undefined ? null : String(val);
}

function asNullableNumber(val: unknown): number | null {
  return val === null || val === undefined ? null : Number(val);
}

function mergeQuota(
  base: OracleFreeTierQuota,
  patch?: Partial<OracleFreeTierQuota>,
): OracleFreeTierQuota {
  if (!patch) return { ...base };
  return {
    ampereOcpuHoursLimit:
      patch.ampereOcpuHoursLimit ?? base.ampereOcpuHoursLimit,
    ampereGbHoursLimit: patch.ampereGbHoursLimit ?? base.ampereGbHoursLimit,
    amdMicroCountLimit: patch.amdMicroCountLimit ?? base.amdMicroCountLimit,
    blockStorageGbLimit: patch.blockStorageGbLimit ?? base.blockStorageGbLimit,
    volumeBackupsCountLimit:
      patch.volumeBackupsCountLimit ?? base.volumeBackupsCountLimit,
    outboundEgressTbLimit:
      patch.outboundEgressTbLimit ?? base.outboundEgressTbLimit,
  };
}

export interface UserAuthRecord extends UserProfile {
  passwordHash: string;
  totpLastStep: number;
  recoveryCodeHashes: string[];
  googleSub: string | null;
  failedLoginCount: number;
  lockedUntil: string | null;
}

export interface PasskeyRecord {
  id: string;
  userId: string;
  credentialId: string;
  publicKey: Uint8Array<ArrayBuffer>;
  counter: number;
  deviceType: 'singleDevice' | 'multiDevice';
  backedUp: boolean;
  transports: AuthenticatorTransportFuture[];
  label: string;
  createdAt: string;
  lastUsedAt: string | null;
}

export interface SessionRecord {
  id: string;
  userId: string;
  tokenHash: string;
  ipAddress: string;
  userAgent: string;
  deviceLabel: string;
  mfaVerified: boolean;
  createdAt: string;
  lastSeenAt: string;
  expiresAt: string;
  idleExpiresAt: string;
  revokedAt: string | null;
}

export interface PairedDeviceRecord extends PairedHelperDevice {
  userId: string | null;
  publicKeyPem: string;
}

export interface DecryptedOracleCredentials {
  id: string;
  label: string;
  tenancyOcid: string;
  userOcid: string;
  homeRegion: string;
  regions: string[];
  keyFingerprint: string;
  privateKeyPem: string | null;
  privilegeMode: OraclePrivilegeMode;
  providerMode: OracleProviderMode;
  enabled: boolean;
  quota: OracleFreeTierQuota;
}

export interface UpsertInstanceInput {
  id?: string;
  oracleAccountId: string;
  compartmentId: string;
  compartmentName?: string;
  region: string;
  ociInstanceId: string;
  displayName: string;
  shape: string;
  ocpus: number;
  memoryGb: number;
  osType?: VpsOsType;
  osName?: string;
  lifecycleState: VpsLifecycleState;
  tailscaleIp?: string | null;
  tailscaleHostname?: string | null;
  tailscaleNodeId?: string | null;
  privateIp?: string | null;
  publicIp?: string | null;
  sshPort?: number;
  sshUsername?: string;
  rdpPort?: number;
  rdpUsername?: string;
  isAlwaysFreeCandidate?: boolean;
  windowsLicenseNotice?: string | null;
  tlsCheckUrl?: string | null;
  tlsCertExpiresAt?: string | null;
  idleRisk?: IdleReclamationRisk | null;
  lastSeenAt?: string;
}

export interface CreateAlertInput {
  id?: string;
  category: AlertCategory;
  severity: AlertSeverity;
  oracleAccountId?: string | null;
  instanceId?: string | null;
  instanceName?: string | null;
  title: string;
  message: string;
  metricValue?: number | null;
  thresholdValue?: number | null;
  dedupeKey?: string | null;
  createdAt?: string;
}

export interface PushSubscriptionRecord {
  id: string;
  userId: string;
  endpoint: string;
  p256dh: string;
  auth: string;
  userAgent: string;
  createdAt: string;
  lastUsedAt: string | null;
}

export interface CreateSafetyLockInput {
  id?: string;
  instanceId?: string | null;
  kind: SafetyLockKind;
  description: string;
  proposedBy: string;
  deadlineAt: string;
  rollbackSummary: string;
  rollbackPayload?: unknown;
}

export interface DecryptedHnmoCredentials {
  instanceId: string;
  bridgeBaseUrl: string;
  bearerToken: string;
  hostToken: string;
  pairedDeviceId: string | null;
  pairedDeviceName: string | null;
  pairedRole: ControlV2DeviceRole | null;
  authMode: 'bearer';
  enabled: boolean;
}

export class UsersRepository {
  constructor(
    private readonly db: DatabaseSync,
    private readonly vault: CryptoVault,
  ) {}

  create(input: {
    id?: string;
    loginName: string;
    passwordHash: string;
    role: Role;
    googleSub?: string | null;
    googleEmail?: string | null;
    isDisabled?: boolean;
  }): UserProfile {
    const id = input.id ?? randomUUID();
    const now = new Date().toISOString();
    const loginName = input.loginName.trim();
    const googleSub = input.googleSub?.trim() || null;
    const googleEmail = input.googleEmail?.trim().toLowerCase() || null;

    this.db
      .prepare(
        `INSERT INTO users (
          id, login_name, password_hash, role, google_sub, google_email, is_disabled, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        loginName,
        input.passwordHash,
        input.role,
        googleSub,
        googleEmail,
        input.isDisabled ? 1 : 0,
        now,
        now,
      );

    return this.getProfileById(id)!;
  }

  private mapProfile(row: Row): UserProfile {
    const googleSub = asNullableString(row.google_sub);
    const googleEmail = asNullableString(row.google_email);
    return {
      id: String(row.id),
      loginName: String(row.login_name),
      role: String(row.role) as Role,
      totpEnabled: Number(row.totp_enabled) === 1,
      passkeyCount: Number(row.passkey_count ?? 0),
      googleEmail,
      hasGoogleLinked: Boolean(googleSub),
      createdAt: String(row.created_at),
      lastLoginAt: asNullableString(row.last_login_at),
      isDisabled: Number(row.is_disabled) === 1,
    };
  }

  private mapAuthRecord(row: Row): UserAuthRecord {
    return {
      ...this.mapProfile(row),
      passwordHash: String(row.password_hash),
      totpLastStep: Number(row.totp_last_step),
      recoveryCodeHashes: safeJsonParse<string[]>(row.recovery_codes_json, []),
      googleSub: asNullableString(row.google_sub),
      failedLoginCount: Number(row.failed_login_count),
      lockedUntil: asNullableString(row.locked_until),
    };
  }

  findById(id: string): UserAuthRecord | null {
    const row = this.db
      .prepare(
        `SELECT u.*,
                (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = u.id) AS passkey_count
         FROM users u
         WHERE u.id = ?`,
      )
      .get(id) as Row | undefined;
    return row ? this.mapAuthRecord(row) : null;
  }

  findByLoginName(loginName: string): UserAuthRecord | null {
    const row = this.db
      .prepare(
        `SELECT u.*,
                (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = u.id) AS passkey_count
         FROM users u
         WHERE u.login_name = ? COLLATE NOCASE`,
      )
      .get(loginName.trim()) as Row | undefined;
    return row ? this.mapAuthRecord(row) : null;
  }

  findByGoogleSub(googleSub: string): UserAuthRecord | null {
    const sub = googleSub.trim();
    if (!sub) return null;
    const row = this.db
      .prepare(
        `SELECT u.*,
                (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = u.id) AS passkey_count
         FROM users u
         WHERE u.google_sub = ?`,
      )
      .get(sub) as Row | undefined;
    return row ? this.mapAuthRecord(row) : null;
  }

  findByGoogleEmail(googleEmail: string): UserAuthRecord | null {
    const email = googleEmail.trim().toLowerCase();
    if (!email) return null;
    const row = this.db
      .prepare(
        `SELECT u.*,
                (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = u.id) AS passkey_count
         FROM users u
         WHERE lower(u.google_email) = ?`,
      )
      .get(email) as Row | undefined;
    return row ? this.mapAuthRecord(row) : null;
  }

  getProfileById(id: string): UserProfile | null {
    const row = this.db
      .prepare(
        `SELECT u.id, u.login_name, u.role, u.totp_enabled, u.google_sub, u.google_email,
                u.created_at, u.last_login_at, u.is_disabled,
                (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = u.id) AS passkey_count
         FROM users u
         WHERE u.id = ?`,
      )
      .get(id) as Row | undefined;
    return row ? this.mapProfile(row) : null;
  }

  listProfiles(): UserProfile[] {
    const rows = this.db
      .prepare(
        `SELECT u.id, u.login_name, u.role, u.totp_enabled, u.google_sub, u.google_email,
                u.created_at, u.last_login_at, u.is_disabled,
                (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = u.id) AS passkey_count
         FROM users u
         ORDER BY u.created_at ASC`,
      )
      .all() as Row[];
    return rows.map((r) => this.mapProfile(r));
  }

  countUsers(): number {
    const row = this.db
      .prepare('SELECT COUNT(*) AS cnt FROM users')
      .get() as { cnt: number };
    return Number(row.cnt);
  }

  updateRole(id: string, role: Role): UserProfile | null {
    const now = new Date().toISOString();
    const res = this.db
      .prepare('UPDATE users SET role = ?, updated_at = ? WHERE id = ?')
      .run(role, now, id);
    return Number(res.changes) > 0 ? this.getProfileById(id) : null;
  }

  setDisabled(id: string, isDisabled: boolean): UserProfile | null {
    const now = new Date().toISOString();
    const res = this.db
      .prepare('UPDATE users SET is_disabled = ?, updated_at = ? WHERE id = ?')
      .run(isDisabled ? 1 : 0, now, id);
    return Number(res.changes) > 0 ? this.getProfileById(id) : null;
  }

  updatePasswordHash(id: string, passwordHash: string): boolean {
    const now = new Date().toISOString();
    const res = this.db
      .prepare('UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?')
      .run(passwordHash, now, id);
    return Number(res.changes) > 0;
  }

  setGoogleBinding(
    id: string,
    binding: { googleSub?: string | null; googleEmail?: string | null },
  ): UserProfile | null {
    const now = new Date().toISOString();
    const nextSub =
      binding.googleSub === undefined
        ? undefined
        : binding.googleSub?.trim() || null;
    const nextEmail =
      binding.googleEmail === undefined
        ? undefined
        : binding.googleEmail?.trim().toLowerCase() || null;

    if (nextSub === undefined && nextEmail === undefined) {
      return this.getProfileById(id);
    }

    const existing = this.findById(id);
    if (!existing) return null;

    const finalSub = nextSub !== undefined ? nextSub : existing.googleSub;
    const finalEmail =
      nextEmail !== undefined ? nextEmail : (existing.googleEmail ?? null);

    this.db
      .prepare(
        'UPDATE users SET google_sub = ?, google_email = ?, updated_at = ? WHERE id = ?',
      )
      .run(finalSub, finalEmail, now, id);

    return this.getProfileById(id);
  }

  pinGoogleSub(
    id: string,
    googleSub: string,
    googleEmail?: string | null,
  ): UserAuthRecord | null {
    const sub = googleSub.trim();
    if (!sub) return null;
    const now = new Date().toISOString();
    const normalizedEmail =
      googleEmail !== undefined ? googleEmail?.trim().toLowerCase() || null : undefined;

    let changes: number | bigint = 0;
    if (normalizedEmail !== undefined) {
      const info = this.db
        .prepare(
          `UPDATE users
           SET google_sub = ?, google_email = ?, updated_at = ?
           WHERE id = ? AND (google_sub IS NULL OR google_sub = ?)`,
        )
        .run(sub, normalizedEmail, now, id, sub);
      changes = info.changes;
    } else {
      const info = this.db
        .prepare(
          `UPDATE users
           SET google_sub = ?, updated_at = ?
           WHERE id = ? AND (google_sub IS NULL OR google_sub = ?)`,
        )
        .run(sub, now, id, sub);
      changes = info.changes;
    }
    if (Number(changes) === 0) {
      return null;
    }
    return this.findById(id);
  }

  setTotpSecret(id: string, secretBase32: string, enabled = false): void {
    const enc = this.vault.encrypt(secretBase32);
    const now = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE users
         SET totp_secret_enc = ?, totp_enabled = ?, totp_last_step = -1, updated_at = ?
         WHERE id = ?`,
      )
      .run(enc, enabled ? 1 : 0, now, id);
  }

  getDecryptedTotpSecret(id: string): string | null {
    const row = this.db
      .prepare('SELECT totp_secret_enc FROM users WHERE id = ?')
      .get(id) as { totp_secret_enc: string | null } | undefined;
    if (!row || !row.totp_secret_enc) {
      return null;
    }
    return this.vault.decrypt(row.totp_secret_enc);
  }

  enableTotp(
    id: string,
    lastAcceptedStep: number,
    recoveryCodeHashes: string[],
  ): void {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE users
         SET totp_enabled = 1, totp_last_step = ?, recovery_codes_json = ?, updated_at = ?
         WHERE id = ?`,
      )
      .run(lastAcceptedStep, JSON.stringify(recoveryCodeHashes), now, id);
  }

  disableTotp(id: string): void {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE users
         SET totp_enabled = 0, totp_secret_enc = NULL, totp_last_step = -1,
             recovery_codes_json = '[]', updated_at = ?
         WHERE id = ?`,
      )
      .run(now, id);
  }

  updateTotpLastStep(id: string, step: number): void {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE users
         SET totp_last_step = MAX(totp_last_step, ?), updated_at = ?
         WHERE id = ?`,
      )
      .run(step, now, id);
  }

  updateRecoveryCodeHashes(id: string, hashes: string[]): void {
    const now = new Date().toISOString();
    this.db
      .prepare(
        'UPDATE users SET recovery_codes_json = ?, updated_at = ? WHERE id = ?',
      )
      .run(JSON.stringify(hashes), now, id);
  }

  recordFailedLogin(
    id: string,
    failedCount: number,
    lockedUntil: string | null,
  ): void {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE users
         SET failed_login_count = ?, locked_until = ?, updated_at = ?
         WHERE id = ?`,
      )
      .run(failedCount, lockedUntil, now, id);
  }

  recordSuccessfulLogin(
    id: string,
    nowIso: string = new Date().toISOString(),
  ): void {
    this.db
      .prepare(
        `UPDATE users
         SET failed_login_count = 0, locked_until = NULL,
             last_login_at = ?, updated_at = ?
         WHERE id = ?`,
      )
      .run(nowIso, nowIso, id);
  }

  delete(id: string): boolean {
    const res = this.db.prepare('DELETE FROM users WHERE id = ?').run(id);
    return Number(res.changes) > 0;
  }
}

export class PasskeysRepository {
  constructor(private readonly db: DatabaseSync) {}

  private mapRow(row: Row): PasskeyRecord {
    const rawKey = row.public_key;
    const keyCopy =
      rawKey instanceof Uint8Array
        ? Uint8Array.from(rawKey)
        : new Uint8Array();
    return {
      id: String(row.id),
      userId: String(row.user_id),
      credentialId: String(row.credential_id),
      publicKey: keyCopy,
      counter: Number(row.counter),
      deviceType: String(row.device_type) as 'singleDevice' | 'multiDevice',
      backedUp: Number(row.backed_up) === 1,
      transports: safeJsonParse<AuthenticatorTransportFuture[]>(
        row.transports_json,
        [],
      ),
      label: String(row.label),
      createdAt: String(row.created_at),
      lastUsedAt: asNullableString(row.last_used_at),
    };
  }

  create(input: {
    id?: string;
    userId: string;
    credentialId: string;
    publicKey: Uint8Array;
    counter: number;
    deviceType: 'singleDevice' | 'multiDevice';
    backedUp: boolean;
    transports?: AuthenticatorTransportFuture[];
    label?: string;
  }): PasskeyRecord {
    const id = input.id ?? randomUUID();
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO passkeys (
          id, user_id, credential_id, public_key, counter,
          device_type, backed_up, transports_json, label, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.userId,
        input.credentialId,
        Uint8Array.from(input.publicKey),
        input.counter,
        input.deviceType,
        input.backedUp ? 1 : 0,
        JSON.stringify(input.transports ?? []),
        input.label ?? 'Passkey',
        now,
      );
    return this.findByCredentialId(input.credentialId)!;
  }

  findByCredentialId(credentialId: string): PasskeyRecord | null {
    const row = this.db
      .prepare('SELECT * FROM passkeys WHERE credential_id = ?')
      .get(credentialId) as Row | undefined;
    return row ? this.mapRow(row) : null;
  }

  listByUserId(userId: string): PasskeyRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM passkeys WHERE user_id = ? ORDER BY created_at ASC')
      .all(userId) as Row[];
    return rows.map((r) => this.mapRow(r));
  }

  updateCounter(
    credentialId: string,
    counter: number,
    backedUp?: boolean,
  ): void {
    const now = new Date().toISOString();
    if (backedUp === undefined) {
      this.db
        .prepare(
          'UPDATE passkeys SET counter = ?, last_used_at = ? WHERE credential_id = ?',
        )
        .run(counter, now, credentialId);
    } else {
      this.db
        .prepare(
          'UPDATE passkeys SET counter = ?, backed_up = ?, last_used_at = ? WHERE credential_id = ?',
        )
        .run(counter, backedUp ? 1 : 0, now, credentialId);
    }
  }

  deleteForUser(id: string, userId: string): boolean {
    const res = this.db
      .prepare('DELETE FROM passkeys WHERE id = ? AND user_id = ?')
      .run(id, userId);
    return Number(res.changes) > 0;
  }
}

export class SessionsRepository {
  constructor(private readonly db: DatabaseSync) {}

  private mapRow(row: Row): SessionRecord {
    return {
      id: String(row.id),
      userId: String(row.user_id),
      tokenHash: String(row.token_hash),
      ipAddress: String(row.ip_address),
      userAgent: String(row.user_agent),
      deviceLabel: String(row.device_label),
      mfaVerified: Number(row.mfa_verified) === 1,
      createdAt: String(row.created_at),
      lastSeenAt: String(row.last_seen_at),
      expiresAt: String(row.expires_at),
      idleExpiresAt: String(row.idle_expires_at),
      revokedAt: asNullableString(row.revoked_at),
    };
  }

  create(input: {
    id?: string;
    userId: string;
    tokenHash: string;
    ipAddress: string;
    userAgent: string;
    deviceLabel: string;
    mfaVerified?: boolean;
    idleMs: number;
    absoluteMs: number;
    nowMs?: number;
  }): SessionRecord {
    const id = input.id ?? randomUUID();
    const nowMs = input.nowMs ?? Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const expiresAt = new Date(nowMs + input.absoluteMs).toISOString();
    const idleExpiresAt = new Date(
      nowMs + Math.min(input.idleMs, input.absoluteMs),
    ).toISOString();

    this.db
      .prepare(
        `INSERT INTO sessions (
          id, user_id, token_hash, ip_address, user_agent, device_label,
          mfa_verified, created_at, last_seen_at, expires_at, idle_expires_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.userId,
        input.tokenHash,
        input.ipAddress,
        input.userAgent,
        input.deviceLabel,
        input.mfaVerified ? 1 : 0,
        nowIso,
        nowIso,
        expiresAt,
        idleExpiresAt,
      );

    return this.findById(id)!;
  }

  findById(id: string): SessionRecord | null {
    const row = this.db
      .prepare('SELECT * FROM sessions WHERE id = ?')
      .get(id) as Row | undefined;
    return row ? this.mapRow(row) : null;
  }

  findActiveByTokenHash(
    tokenHash: string,
    nowIso: string = new Date().toISOString(),
  ): SessionRecord | null {
    const row = this.db
      .prepare(
        `SELECT * FROM sessions
         WHERE token_hash = ?
           AND revoked_at IS NULL
           AND expires_at > ?
           AND idle_expires_at > ?`,
      )
      .get(tokenHash, nowIso, nowIso) as Row | undefined;
    return row ? this.mapRow(row) : null;
  }

  touch(id: string, idleMs: number, nowMs: number = Date.now()): void {
    const existing = this.findById(id);
    if (!existing) return;
    const nowIso = new Date(nowMs).toISOString();
    const absMs = Date.parse(existing.expiresAt);
    const nextIdleMs = Math.min(absMs, nowMs + idleMs);
    const nextIdleIso = new Date(nextIdleMs).toISOString();
    this.db
      .prepare(
        'UPDATE sessions SET last_seen_at = ?, idle_expires_at = ? WHERE id = ?',
      )
      .run(nowIso, nextIdleIso, id);
  }

  setMfaVerified(id: string, verified: boolean): void {
    this.db
      .prepare('UPDATE sessions SET mfa_verified = ? WHERE id = ?')
      .run(verified ? 1 : 0, id);
  }

  listByUserId(userId: string, currentSessionId?: string): SessionInfo[] {
    const nowIso = new Date().toISOString();
    const rows = this.db
      .prepare(
        `SELECT id, created_at, expires_at, last_seen_at, ip_address, user_agent, device_label
         FROM sessions
         WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ? AND idle_expires_at > ?
         ORDER BY last_seen_at DESC`,
      )
      .all(userId, nowIso, nowIso) as Row[];

    return rows.map((row) => ({
      id: String(row.id),
      createdAt: String(row.created_at),
      expiresAt: String(row.expires_at),
      lastSeenAt: String(row.last_seen_at),
      ipAddress: String(row.ip_address),
      userAgent: String(row.user_agent),
      deviceLabel: String(row.device_label),
      current: currentSessionId !== undefined && String(row.id) === currentSessionId,
    }));
  }

  revoke(id: string, userId?: string): boolean {
    const nowIso = new Date().toISOString();
    const res = userId
      ? this.db
          .prepare(
            'UPDATE sessions SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL',
          )
          .run(nowIso, id, userId)
      : this.db
          .prepare(
            'UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL',
          )
          .run(nowIso, id);
    return Number(res.changes) > 0;
  }

  revokeAllForUser(userId: string, exceptSessionId?: string): number {
    const nowIso = new Date().toISOString();
    const res = exceptSessionId
      ? this.db
          .prepare(
            'UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id != ? AND revoked_at IS NULL',
          )
          .run(nowIso, userId, exceptSessionId)
      : this.db
          .prepare(
            'UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL',
          )
          .run(nowIso, userId);
    return Number(res.changes);
  }

  purgeExpired(nowIso: string = new Date().toISOString()): number {
    const res = this.db
      .prepare(
        'DELETE FROM sessions WHERE expires_at <= ? OR idle_expires_at <= ? OR revoked_at IS NOT NULL',
      )
      .run(nowIso, nowIso);
    return Number(res.changes);
  }
}

export class PairedDevicesRepository {
  constructor(private readonly db: DatabaseSync) {}

  private mapSummary(row: Row): PairedHelperDevice {
    return {
      id: String(row.id),
      deviceName: String(row.device_name),
      publicKeyFingerprint: String(row.public_key_fingerprint),
      roleCap: String(row.role_cap) as Role,
      createdAt: String(row.created_at),
      lastUsedAt: asNullableString(row.last_used_at),
      revokedAt: asNullableString(row.revoked_at),
    };
  }

  private mapFull(row: Row): PairedDeviceRecord {
    return {
      ...this.mapSummary(row),
      userId: asNullableString(row.user_id),
      publicKeyPem: String(row.public_key_pem),
    };
  }

  create(input: {
    id?: string;
    userId?: string | null;
    deviceName: string;
    publicKeyPem: string;
    publicKeyFingerprint: string;
    roleCap: Role;
  }): PairedHelperDevice {
    const id = input.id ?? randomUUID();
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO paired_devices (
          id, user_id, device_name, public_key_pem, public_key_fingerprint,
          role_cap, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.userId ?? null,
        input.deviceName,
        input.publicKeyPem,
        input.publicKeyFingerprint,
        input.roleCap,
        now,
      );
    const row = this.db
      .prepare('SELECT * FROM paired_devices WHERE id = ?')
      .get(id) as Row;
    return this.mapSummary(row);
  }

  findById(id: string): PairedDeviceRecord | null {
    const row = this.db
      .prepare('SELECT * FROM paired_devices WHERE id = ?')
      .get(id) as Row | undefined;
    return row ? this.mapFull(row) : null;
  }

  findByFingerprint(fingerprint: string): PairedDeviceRecord | null {
    const row = this.db
      .prepare('SELECT * FROM paired_devices WHERE public_key_fingerprint = ?')
      .get(fingerprint) as Row | undefined;
    return row ? this.mapFull(row) : null;
  }

  list(): PairedHelperDevice[] {
    const rows = this.db
      .prepare(
        `SELECT id, device_name, public_key_fingerprint, role_cap,
                created_at, last_used_at, revoked_at
         FROM paired_devices
         ORDER BY created_at DESC`,
      )
      .all() as Row[];
    return rows.map((r) => this.mapSummary(r));
  }

  touch(id: string): void {
    this.db
      .prepare('UPDATE paired_devices SET last_used_at = ? WHERE id = ?')
      .run(new Date().toISOString(), id);
  }

  revoke(id: string): boolean {
    const res = this.db
      .prepare(
        'UPDATE paired_devices SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL',
      )
      .run(new Date().toISOString(), id);
    return Number(res.changes) > 0;
  }
}

export class OracleAccountsRepository {
  constructor(
    private readonly db: DatabaseSync,
    private readonly vault: CryptoVault,
  ) {}

  createAccount(input: OracleAccountCreateInput): OracleAccountSummary {
    const id = randomUUID();
    const now = new Date().toISOString();
    const regions =
      input.regions && input.regions.length > 0
        ? [...new Set(input.regions)]
        : [input.homeRegion];
    const quota = mergeQuota(DEFAULT_ALWAYS_FREE_QUOTA, input.quota);
    const hasPrivateKey =
      typeof input.privateKeyPem === 'string' &&
      input.privateKeyPem.trim().length > 0;

    const tenancyEnc = this.vault.encrypt(input.tenancyOcid.trim());
    const userEnc = this.vault.encrypt(input.userOcid.trim());
    const pemEnc = hasPrivateKey
      ? this.vault.encrypt(input.privateKeyPem!)
      : null;

    this.db
      .prepare(
        `INSERT INTO oracle_accounts (
          id, label, tenancy_ocid_enc, tenancy_ocid_masked,
          user_ocid_enc, user_ocid_masked, home_region, regions_json,
          key_fingerprint, private_key_pem_enc, has_private_key,
          privilege_mode, provider_mode, enabled, quota_json,
          last_sync_status, currency, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, 'never', 'USD', ?, ?)`,
      )
      .run(
        id,
        input.label.trim(),
        tenancyEnc,
        CryptoVault.maskOcid(input.tenancyOcid),
        userEnc,
        CryptoVault.maskOcid(input.userOcid),
        input.homeRegion.trim(),
        JSON.stringify(regions),
        input.keyFingerprint.trim(),
        pemEnc,
        hasPrivateKey ? 1 : 0,
        input.privilegeMode ?? 'read_only',
        input.providerMode ?? 'oci',
        JSON.stringify(quota),
        now,
        now,
      );

    return this.getAccountById(id)!;
  }

  private mapAccountSummary(row: Row): OracleAccountSummary {
    const accountId = String(row.id);
    const compartments = this.listCompartments(accountId);
    const counts = this.db
      .prepare(
        `SELECT COUNT(*) AS total,
                SUM(CASE WHEN lifecycle_state = 'RUNNING' THEN 1 ELSE 0 END) AS running
         FROM instances
         WHERE oracle_account_id = ?`,
      )
      .get(accountId) as { total: number; running: number | null };

    const latestUsage = this.db
      .prepare(
        `SELECT total_cost_usd, currency
         FROM account_usages
         WHERE account_id = ?
         ORDER BY period_end DESC
         LIMIT 1`,
      )
      .get(accountId) as { total_cost_usd: number; currency: string } | undefined;

    return {
      id: accountId,
      label: String(row.label),
      tenancyOcidMasked: String(row.tenancy_ocid_masked),
      userOcidMasked: String(row.user_ocid_masked),
      homeRegion: String(row.home_region),
      regions: safeJsonParse<string[]>(row.regions_json, []),
      keyFingerprint: String(row.key_fingerprint),
      hasPrivateKey: Number(row.has_private_key) === 1,
      privilegeMode: String(row.privilege_mode) as OraclePrivilegeMode,
      providerMode: String(row.provider_mode) as OracleProviderMode,
      accountKind: (row.account_kind === 'hnmo_direct' ? 'hnmo_direct' : 'oracle') as OracleAccountKind,
      enabled: Number(row.enabled) === 1,
      quota: mergeQuota(
        DEFAULT_ALWAYS_FREE_QUOTA,
        safeJsonParse<Partial<OracleFreeTierQuota>>(row.quota_json, {}),
      ),
      compartments,
      lastSyncAt: asNullableString(row.last_sync_at),
      lastSyncStatus: String(row.last_sync_status) as 'ok' | 'error' | 'never',
      lastError: asNullableString(row.last_error),
      instanceCount: Number(counts.total ?? 0),
      runningCount: Number(counts.running ?? 0),
      monthlyCostUsd: latestUsage ? Number(latestUsage.total_cost_usd) : null,
      currency: latestUsage ? String(latestUsage.currency) : String(row.currency),
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    };
  }

  /**
   * Lists Oracle account summaries without decrypting private keys or raw OCIDs.
   * The hidden holder of machines paired straight with HNMO is left out unless asked for,
   * so account lists, setup counts and the Oracle sync never see it.
   */
  listAccounts(opts: { includeHnmoDirect?: boolean } = {}): OracleAccountSummary[] {
    const where = opts.includeHnmoDirect ? '' : "WHERE account_kind = 'oracle'";
    const rows = this.db
      .prepare(
        `SELECT id, label, tenancy_ocid_masked, user_ocid_masked, home_region,
                regions_json, key_fingerprint, has_private_key, privilege_mode,
                provider_mode, account_kind, enabled, quota_json, last_sync_at, last_sync_status,
                last_error, currency, created_at, updated_at
         FROM oracle_accounts
         ${where}
         ORDER BY created_at ASC`,
      )
      .all() as Row[];
    return rows.map((row) => this.mapAccountSummary(row));
  }

  /**
   * Returns the id of the hidden local account that holds machines paired straight with HNMO,
   * creating it on first use. It has no Oracle credentials and is never synced with Oracle.
   */
  getOrCreateHnmoDirectAccountId(): string {
    const existing = this.db
      .prepare("SELECT id FROM oracle_accounts WHERE account_kind = 'hnmo_direct' ORDER BY created_at ASC LIMIT 1")
      .get() as { id: string } | undefined;
    if (existing) return String(existing.id);

    const id = randomUUID();
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO oracle_accounts (
          id, label, tenancy_ocid_enc, tenancy_ocid_masked,
          user_ocid_enc, user_ocid_masked, home_region, regions_json,
          key_fingerprint, private_key_pem_enc, has_private_key,
          privilege_mode, provider_mode, account_kind, enabled, quota_json,
          last_sync_status, currency, created_at, updated_at
        ) VALUES (?, 'HNMO', ?, '', ?, '', '', '[]', '', NULL, 0, 'read_only', 'oci', 'hnmo_direct', 1, ?, 'never', 'USD', ?, ?)`,
      )
      .run(
        id,
        this.vault.encrypt('hnmo-direct'),
        this.vault.encrypt('hnmo-direct'),
        JSON.stringify(DEFAULT_ALWAYS_FREE_QUOTA),
        now,
        now,
      );
    return id;
  }

  /**
   * Returns a single Oracle account summary without decrypting private keys or raw OCIDs.
   */
  getAccountById(id: string): OracleAccountSummary | null {
    const row = this.db
      .prepare(
        `SELECT id, label, tenancy_ocid_masked, user_ocid_masked, home_region,
                regions_json, key_fingerprint, has_private_key, privilege_mode,
                provider_mode, account_kind, enabled, quota_json, last_sync_at, last_sync_status,
                last_error, currency, created_at, updated_at
         FROM oracle_accounts
         WHERE id = ?`,
      )
      .get(id) as Row | undefined;
    return row ? this.mapAccountSummary(row) : null;
  }

  /**
   * Only method permitted to decrypt stored OCI tenancy/user OCIDs and private key PEM.
   */
  getDecryptedAccountCredentials(id: string): DecryptedOracleCredentials | null {
    const row = this.db
      .prepare(
        `SELECT id, label, tenancy_ocid_enc, user_ocid_enc, home_region,
                regions_json, key_fingerprint, private_key_pem_enc,
                privilege_mode, provider_mode, enabled, quota_json
         FROM oracle_accounts
         WHERE id = ?`,
      )
      .get(id) as Row | undefined;
    if (!row) return null;

    return {
      id: String(row.id),
      label: String(row.label),
      tenancyOcid: this.vault.decrypt(String(row.tenancy_ocid_enc)),
      userOcid: this.vault.decrypt(String(row.user_ocid_enc)),
      homeRegion: String(row.home_region),
      regions: safeJsonParse<string[]>(row.regions_json, []),
      keyFingerprint: String(row.key_fingerprint),
      privateKeyPem: row.private_key_pem_enc
        ? this.vault.decrypt(String(row.private_key_pem_enc))
        : null,
      privilegeMode: String(row.privilege_mode) as OraclePrivilegeMode,
      providerMode: String(row.provider_mode) as OracleProviderMode,
      enabled: Number(row.enabled) === 1,
      quota: mergeQuota(
        DEFAULT_ALWAYS_FREE_QUOTA,
        safeJsonParse<Partial<OracleFreeTierQuota>>(row.quota_json, {}),
      ),
    };
  }

  updateAccount(
    id: string,
    input: OracleAccountUpdateInput,
  ): OracleAccountSummary | null {
    const existing = this.getAccountById(id);
    if (!existing) return null;

    const sets: string[] = [];
    const params: SQLInputValue[] = [];

    if (input.label !== undefined) {
      sets.push('label = ?');
      params.push(input.label.trim());
    }
    if (input.homeRegion !== undefined) {
      sets.push('home_region = ?');
      params.push(input.homeRegion.trim());
    }
    if (input.regions !== undefined) {
      sets.push('regions_json = ?');
      params.push(JSON.stringify([...new Set(input.regions)]));
    }
    if (input.keyFingerprint !== undefined) {
      sets.push('key_fingerprint = ?');
      params.push(input.keyFingerprint.trim());
    }
    if (input.privateKeyPem !== undefined && input.privateKeyPem.trim().length > 0) {
      sets.push('private_key_pem_enc = ?, has_private_key = 1');
      params.push(this.vault.encrypt(input.privateKeyPem));
    }
    if (input.privilegeMode !== undefined) {
      sets.push('privilege_mode = ?');
      params.push(input.privilegeMode);
    }
    if (input.enabled !== undefined) {
      sets.push('enabled = ?');
      params.push(input.enabled ? 1 : 0);
    }
    if (input.quota !== undefined) {
      sets.push('quota_json = ?');
      params.push(JSON.stringify(mergeQuota(existing.quota, input.quota)));
    }

    if (sets.length === 0) {
      return existing;
    }

    sets.push('updated_at = ?');
    params.push(new Date().toISOString());
    params.push(id);

    let scrubbedPreviousKey = false;
    withTransaction(this.db, () => {
      if (input.privateKeyPem !== undefined && input.privateKeyPem.trim().length > 0) {
        scrubbedPreviousKey = true;
        // Explicitly scrub previous encrypted key before writing replacement ciphertext.
        this.db
          .prepare('UPDATE oracle_accounts SET private_key_pem_enc = NULL, has_private_key = 0 WHERE id = ?')
          .run(id);
        this.db
          .prepare('DELETE FROM generated_oci_keys WHERE consumed_at IS NOT NULL AND fingerprint = ?')
          .run(existing.keyFingerprint);
      }

      this.db
        .prepare(`UPDATE oracle_accounts SET ${sets.join(', ')} WHERE id = ?`)
        .run(...params);
    });
    if (scrubbedPreviousKey) {
      checkpointWalTruncate(this.db);
    }

    return this.getAccountById(id);
  }

  updateSyncStatus(
    id: string,
    status: 'ok' | 'error' | 'never',
    error: string | null,
    syncAt: string = new Date().toISOString(),
  ): void {
    this.db
      .prepare(
        `UPDATE oracle_accounts
         SET last_sync_at = ?, last_sync_status = ?, last_error = ?, updated_at = ?
         WHERE id = ?`,
      )
      .run(syncAt, status, error, syncAt, id);
  }

  deleteAccount(id: string): boolean {
    const deleted = withTransaction(this.db, () => {
      const existing = this.db
        .prepare('SELECT key_fingerprint FROM oracle_accounts WHERE id = ?')
        .get(id) as { key_fingerprint: string } | undefined;
      if (!existing) return false;

      // Scrub sensitive encrypted fields cleanly before deleting the account row.
      this.db
        .prepare(
          `UPDATE oracle_accounts
           SET private_key_pem_enc = NULL,
               has_private_key = 0,
               tenancy_ocid_enc = '',
               user_ocid_enc = ''
           WHERE id = ?`,
        )
        .run(id);
      this.db
        .prepare('DELETE FROM generated_oci_keys WHERE fingerprint = ?')
        .run(existing.key_fingerprint);
      const res = this.db
        .prepare('DELETE FROM oracle_accounts WHERE id = ?')
        .run(id);
      return Number(res.changes) > 0;
    });
    if (deleted) {
      checkpointWalTruncate(this.db);
    }
    return deleted;
  }

  /**
   * Sweeps expired unconsumed generated keys and clears any lingering ciphertext on consumed rows.
   */
  purgeExpiredGeneratedKeys(nowIso: string = new Date().toISOString()): number {
    let scrubbedOrDeleted = false;
    const purgedCount = withTransaction(this.db, () => {
      const nulled = this.db
        .prepare('UPDATE generated_oci_keys SET private_key_pem_enc = NULL WHERE consumed_at IS NOT NULL AND private_key_pem_enc IS NOT NULL')
        .run();
      const res = this.db
        .prepare('DELETE FROM generated_oci_keys WHERE consumed_at IS NULL AND expires_at <= ?')
        .run(nowIso);
      const count = Number(res.changes);
      scrubbedOrDeleted = Number(nulled.changes) > 0 || count > 0;
      return count;
    });
    if (scrubbedOrDeleted) {
      checkpointWalTruncate(this.db);
    }
    return purgedCount;
  }

  /**
   * Stores an encrypted server-generated OCI API signing key pair with explicit expiry and returns
   * strictly the non-secret public metadata (`keyId`, `fingerprint`, `publicKeyPem`, `createdAt`).
   */
  storeGeneratedKey(input: {
    fingerprint: string;
    publicKeyPem: string;
    privateKeyPem: string;
    createdByUserId?: string | null;
    ttlMs?: number;
  }): GeneratedOciKeySummary {
    const keyId = randomUUID();
    const nowMs = Date.now();
    const now = new Date(nowMs).toISOString();
    const ttlMs =
      typeof input.ttlMs === 'number' && Number.isFinite(input.ttlMs) && input.ttlMs > 0
        ? input.ttlMs
        : 60 * 60 * 1000;
    const expiresAt = new Date(nowMs + ttlMs).toISOString();
    const enc = this.vault.encrypt(input.privateKeyPem);

    withTransaction(this.db, () => {
      this.purgeExpiredGeneratedKeys(now);
      this.db
        .prepare(
          `INSERT INTO generated_oci_keys (
            id, fingerprint, public_key_pem, private_key_pem_enc, created_by_user_id, created_at, expires_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          keyId,
          input.fingerprint.trim(),
          input.publicKeyPem,
          enc,
          input.createdByUserId ?? null,
          now,
          expiresAt,
        );
    });

    checkpointWalTruncate(this.db);
    return {
      keyId,
      fingerprint: input.fingerprint.trim(),
      publicKeyPem: input.publicKeyPem,
      createdAt: now,
    };
  }

  /**
   * Retrieves a non-expired pending server-generated key pair internally (for pre-save OCI testing).
   */
  getPendingGeneratedKey(
    keyId: string,
  ): { keyId: string; fingerprint: string; privateKeyPem: string } | null {
    const now = new Date().toISOString();
    this.purgeExpiredGeneratedKeys(now);
    const row = this.db
      .prepare(
        `SELECT id, fingerprint, private_key_pem_enc
         FROM generated_oci_keys
         WHERE id = ?
           AND consumed_at IS NULL
           AND expires_at > ?
           AND private_key_pem_enc IS NOT NULL`,
      )
      .get(keyId, now) as Row | undefined;
    if (!row) return null;
    return {
      keyId: String(row.id),
      fingerprint: String(row.fingerprint),
      privateKeyPem: this.vault.decrypt(String(row.private_key_pem_enc)),
    };
  }

  /**
   * Atomically marks a generated key handle as consumed, nulls `private_key_pem_enc`, and returns
   * its decrypted private PEM + fingerprint so the key binds strictly to one `oracle_accounts` row.
   */
  consumeGeneratedKey(keyId: string): {
    keyId: string;
    fingerprint: string;
    privateKeyPem: string;
  } {
    const pending = withTransaction(this.db, () => {
      const now = new Date().toISOString();
      const found = this.getPendingGeneratedKey(keyId);
      if (!found) {
        throw new Error('Generated OCI key handle was not found, expired, or has already been consumed.');
      }
      const res = this.db
        .prepare(
          `UPDATE generated_oci_keys
           SET consumed_at = ?, private_key_pem_enc = NULL
           WHERE id = ? AND consumed_at IS NULL AND expires_at > ?`,
        )
        .run(now, keyId, now);
      if (Number(res.changes) !== 1) {
        throw new Error('Generated OCI key handle has already been consumed or expired.');
      }
      return found;
    });
    checkpointWalTruncate(this.db);
    return pending;
  }

  upsertCompartments(
    accountId: string,
    compartments: OracleCompartment[],
  ): void {
    const now = new Date().toISOString();
    withTransaction(this.db, () => {
      this.db
        .prepare('DELETE FROM oracle_compartments WHERE oracle_account_id = ?')
        .run(accountId);

      const insert = this.db.prepare(
        `INSERT INTO oracle_compartments (
          id, oracle_account_id, name, description, lifecycle_state, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?)`,
      );
      for (const comp of compartments) {
        insert.run(
          comp.id,
          accountId,
          comp.name,
          comp.description ?? null,
          comp.lifecycleState,
          now,
        );
      }
    });
  }

  listCompartments(accountId: string): OracleCompartment[] {
    const rows = this.db
      .prepare(
        `SELECT id, name, description, lifecycle_state
         FROM oracle_compartments
         WHERE oracle_account_id = ?
         ORDER BY name ASC`,
      )
      .all(accountId) as Row[];

    return rows.map((r) => ({
      id: String(r.id),
      name: String(r.name),
      description: r.description === null ? undefined : String(r.description),
      lifecycleState: String(r.lifecycle_state),
    }));
  }
}

export class InstancesRepository {
  constructor(private readonly db: DatabaseSync) {}

  private mapMetric(row: Row): InstanceMetricPoint {
    return {
      timestampUtc: String(row.timestamp_utc),
      cpuPercent: asNullableNumber(row.cpu_percent),
      memoryPercent: asNullableNumber(row.memory_percent),
      diskUsedPercent: asNullableNumber(row.disk_used_percent),
      diskReadBytesPerSec: asNullableNumber(row.disk_read_bytes_per_sec),
      diskWriteBytesPerSec: asNullableNumber(row.disk_write_bytes_per_sec),
      netInBytesPerSec: asNullableNumber(row.net_in_bytes_per_sec),
      netOutBytesPerSec: asNullableNumber(row.net_out_bytes_per_sec),
      uptimeSeconds: asNullableNumber(row.uptime_seconds),
    };
  }

  private mapVolume(row: Row): VolumeSummary {
    return {
      id: String(row.id),
      displayName: String(row.display_name),
      sizeGb: Number(row.size_gb),
      isBootVolume: Number(row.is_boot_volume) === 1,
      state: String(row.state),
      backupsCount: Number(row.backups_count),
      lastBackupAt: asNullableString(row.last_backup_at),
    };
  }

  private mapInstance(row: Row): VpsInstance {
    const id = String(row.id);
    const latestMetricRow = this.db
      .prepare(
        `SELECT * FROM instance_metrics
         WHERE instance_id = ?
         ORDER BY timestamp_utc DESC, id DESC
         LIMIT 1`,
      )
      .get(id) as Row | undefined;

    const volumes = this.listVolumes(id);

    return {
      id,
      oracleAccountId: String(row.oracle_account_id),
      accountLabel: String(row.account_label ?? ''),
      compartmentId: String(row.compartment_id),
      compartmentName: String(row.compartment_name),
      region: String(row.region),
      ociInstanceId: String(row.oci_instance_id),
      displayName: String(row.display_name),
      shape: String(row.shape),
      ocpus: Number(row.ocpus),
      memoryGb: Number(row.memory_gb),
      osType: String(row.os_type) as VpsOsType,
      osName: String(row.os_name),
      lifecycleState: String(row.lifecycle_state) as VpsLifecycleState,
      tailscaleIp: asNullableString(row.tailscale_ip),
      tailscaleHostname: asNullableString(row.tailscale_hostname),
      tailscaleNodeId: asNullableString(row.tailscale_node_id),
      privateIp: asNullableString(row.private_ip),
      publicIp: asNullableString(row.public_ip),
      sshPort: Number(row.ssh_port),
      sshUsername: String(row.ssh_username),
      rdpPort: Number(row.rdp_port),
      rdpUsername: String(row.rdp_username),
      isAlwaysFreeCandidate: Number(row.is_always_free_candidate) === 1,
      windowsLicenseNotice: asNullableString(row.windows_license_notice),
      tlsCheckUrl: asNullableString(row.tls_check_url),
      tlsCertExpiresAt: asNullableString(row.tls_cert_expires_at),
      hnmoLinked: Number(row.hnmo_linked ?? 0) === 1,
      lastSeenAt: String(row.last_seen_at),
      latestMetric: latestMetricRow ? this.mapMetric(latestMetricRow) : null,
      volumes,
      idleRisk: safeJsonParse<IdleReclamationRisk | null>(
        row.idle_risk_json,
        null,
      ),
    };
  }

  upsertInstance(input: UpsertInstanceInput): VpsInstance {
    const now = new Date().toISOString();
    const lastSeenAt = input.lastSeenAt ?? now;
    const existing = this.findByOciId(
      input.oracleAccountId,
      input.ociInstanceId,
    );

    if (existing) {
      this.db
        .prepare(
          `UPDATE instances SET
            compartment_id = ?, compartment_name = ?, region = ?,
            display_name = ?, shape = ?, ocpus = ?, memory_gb = ?,
            os_type = ?, os_name = ?, lifecycle_state = ?,
            tailscale_ip = COALESCE(?, tailscale_ip),
            tailscale_hostname = COALESCE(?, tailscale_hostname),
            tailscale_node_id = COALESCE(?, tailscale_node_id),
            private_ip = ?, public_ip = ?,
            is_always_free_candidate = ?, windows_license_notice = ?,
            idle_risk_json = ?, last_seen_at = ?, updated_at = ?
          WHERE id = ?`,
        )
        .run(
          input.compartmentId,
          input.compartmentName ?? existing.compartmentName,
          input.region,
          input.displayName,
          input.shape,
          input.ocpus,
          input.memoryGb,
          input.osType ?? existing.osType,
          input.osName ?? existing.osName,
          input.lifecycleState,
          input.tailscaleIp ?? null,
          input.tailscaleHostname ?? null,
          input.tailscaleNodeId ?? null,
          input.privateIp ?? null,
          input.publicIp ?? null,
          input.isAlwaysFreeCandidate !== undefined
            ? input.isAlwaysFreeCandidate
              ? 1
              : 0
            : existing.isAlwaysFreeCandidate
              ? 1
              : 0,
          input.windowsLicenseNotice !== undefined
            ? input.windowsLicenseNotice
            : existing.windowsLicenseNotice,
          input.idleRisk !== undefined
            ? input.idleRisk
              ? JSON.stringify(input.idleRisk)
              : null
            : existing.idleRisk
              ? JSON.stringify(existing.idleRisk)
              : null,
          lastSeenAt,
          now,
          existing.id,
        );
      return this.getInstanceById(existing.id)!;
    }

    const id = input.id ?? randomUUID();
    this.db
      .prepare(
        `INSERT INTO instances (
          id, oracle_account_id, compartment_id, compartment_name, region,
          oci_instance_id, display_name, shape, ocpus, memory_gb,
          os_type, os_name, lifecycle_state,
          tailscale_ip, tailscale_hostname, tailscale_node_id, private_ip, public_ip,
          ssh_port, ssh_username, rdp_port, rdp_username,
          is_always_free_candidate, windows_license_notice,
          tls_check_url, tls_cert_expires_at, idle_risk_json,
          last_seen_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.oracleAccountId,
        input.compartmentId,
        input.compartmentName ?? '',
        input.region,
        input.ociInstanceId,
        input.displayName,
        input.shape,
        input.ocpus,
        input.memoryGb,
        input.osType ?? 'unknown',
        input.osName ?? '',
        input.lifecycleState,
        input.tailscaleIp ?? null,
        input.tailscaleHostname ?? null,
        input.tailscaleNodeId ?? null,
        input.privateIp ?? null,
        input.publicIp ?? null,
        input.sshPort ?? 22,
        input.sshUsername ?? 'ubuntu',
        input.rdpPort ?? 3389,
        input.rdpUsername ?? 'Administrator',
        input.isAlwaysFreeCandidate ? 1 : 0,
        input.windowsLicenseNotice ?? null,
        input.tlsCheckUrl ?? null,
        input.tlsCertExpiresAt ?? null,
        input.idleRisk ? JSON.stringify(input.idleRisk) : null,
        lastSeenAt,
        now,
        now,
      );
    return this.getInstanceById(id)!;
  }

  private baseSelectQuery(whereClause: string): string {
    return `SELECT i.*,
                   oa.label AS account_label,
                   EXISTS(
                     SELECT 1 FROM hnmo_links hl
                     WHERE hl.instance_id = i.id AND hl.enabled = 1
                   ) AS hnmo_linked
            FROM instances i
            JOIN oracle_accounts oa ON oa.id = i.oracle_account_id
            ${whereClause}`;
  }

  listInstances(filter?: { oracleAccountId?: string }): VpsInstance[] {
    const rows = filter?.oracleAccountId
      ? (this.db
          .prepare(
            `${this.baseSelectQuery('WHERE i.oracle_account_id = ?')} ORDER BY i.display_name ASC`,
          )
          .all(filter.oracleAccountId) as Row[])
      : (this.db
          .prepare(`${this.baseSelectQuery('')} ORDER BY i.display_name ASC`)
          .all() as Row[]);
    return rows.map((r) => this.mapInstance(r));
  }

  getInstanceById(id: string): VpsInstance | null {
    const row = this.db
      .prepare(this.baseSelectQuery('WHERE i.id = ?'))
      .get(id) as Row | undefined;
    return row ? this.mapInstance(row) : null;
  }

  findByOciId(
    oracleAccountId: string,
    ociInstanceId: string,
  ): VpsInstance | null {
    const row = this.db
      .prepare(
        this.baseSelectQuery(
          'WHERE i.oracle_account_id = ? AND i.oci_instance_id = ?',
        ),
      )
      .get(oracleAccountId, ociInstanceId) as Row | undefined;
    return row ? this.mapInstance(row) : null;
  }

  updateLifecycleState(id: string, lifecycleState: VpsLifecycleState): void {
    const now = new Date().toISOString();
    this.db
      .prepare(
        'UPDATE instances SET lifecycle_state = ?, updated_at = ? WHERE id = ?',
      )
      .run(lifecycleState, now, id);
  }

  updateConnectionInfo(
    id: string,
    patch: Partial<{
      tailscaleIp: string | null;
      tailscaleHostname: string | null;
      tailscaleNodeId: string | null;
      sshPort: number;
      sshUsername: string;
      rdpPort: number;
      rdpUsername: string;
      tlsCheckUrl: string | null;
      tlsCertExpiresAt: string | null;
    }>,
  ): VpsInstance | null {
    const sets: string[] = [];
    const params: SQLInputValue[] = [];

    if (patch.tailscaleIp !== undefined) {
      sets.push('tailscale_ip = ?');
      params.push(patch.tailscaleIp);
    }
    if (patch.tailscaleHostname !== undefined) {
      sets.push('tailscale_hostname = ?');
      params.push(patch.tailscaleHostname);
    }
    if (patch.tailscaleNodeId !== undefined) {
      sets.push('tailscale_node_id = ?');
      params.push(patch.tailscaleNodeId);
    }
    if (patch.sshPort !== undefined) {
      sets.push('ssh_port = ?');
      params.push(patch.sshPort);
    }
    if (patch.sshUsername !== undefined) {
      sets.push('ssh_username = ?');
      params.push(patch.sshUsername);
    }
    if (patch.rdpPort !== undefined) {
      sets.push('rdp_port = ?');
      params.push(patch.rdpPort);
    }
    if (patch.rdpUsername !== undefined) {
      sets.push('rdp_username = ?');
      params.push(patch.rdpUsername);
    }
    if (patch.tlsCheckUrl !== undefined) {
      sets.push('tls_check_url = ?');
      params.push(patch.tlsCheckUrl);
    }
    if (patch.tlsCertExpiresAt !== undefined) {
      sets.push('tls_cert_expires_at = ?');
      params.push(patch.tlsCertExpiresAt);
    }

    if (sets.length === 0) return this.getInstanceById(id);

    sets.push('updated_at = ?');
    params.push(new Date().toISOString());
    params.push(id);

    this.db
      .prepare(`UPDATE instances SET ${sets.join(', ')} WHERE id = ?`)
      .run(...params);
    return this.getInstanceById(id);
  }

  deleteInstance(id: string): boolean {
    const res = this.db.prepare('DELETE FROM instances WHERE id = ?').run(id);
    return Number(res.changes) > 0;
  }

  recordMetric(instanceId: string, metric: InstanceMetricPoint): void {
    this.db
      .prepare(
        `INSERT INTO instance_metrics (
          instance_id, timestamp_utc, cpu_percent, memory_percent,
          disk_used_percent, disk_read_bytes_per_sec, disk_write_bytes_per_sec,
          net_in_bytes_per_sec, net_out_bytes_per_sec, uptime_seconds
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        instanceId,
        metric.timestampUtc,
        metric.cpuPercent,
        metric.memoryPercent,
        metric.diskUsedPercent,
        metric.diskReadBytesPerSec,
        metric.diskWriteBytesPerSec,
        metric.netInBytesPerSec,
        metric.netOutBytesPerSec,
        metric.uptimeSeconds,
      );
  }

  getMetrics(
    instanceId: string,
    sinceIso?: string,
    limit = 200,
  ): InstanceMetricPoint[] {
    const safeLimit = Math.max(1, Math.min(2000, Math.floor(limit)));
    const rows = sinceIso
      ? (this.db
          .prepare(
            `SELECT * FROM instance_metrics
             WHERE instance_id = ? AND timestamp_utc >= ?
             ORDER BY timestamp_utc ASC
             LIMIT ?`,
          )
          .all(instanceId, sinceIso, safeLimit) as Row[])
      : (this.db
          .prepare(
            `SELECT * FROM (
               SELECT * FROM instance_metrics
               WHERE instance_id = ?
               ORDER BY timestamp_utc DESC, id DESC
               LIMIT ?
             ) ORDER BY timestamp_utc ASC`,
          )
          .all(instanceId, safeLimit) as Row[]);
    return rows.map((r) => this.mapMetric(r));
  }

  pruneOldMetrics(olderThanIso: string): number {
    const res = this.db
      .prepare('DELETE FROM instance_metrics WHERE timestamp_utc < ?')
      .run(olderThanIso);
    return Number(res.changes);
  }

  replaceVolumes(
    instanceId: string,
    oracleAccountId: string,
    volumes: VolumeSummary[],
  ): void {
    const now = new Date().toISOString();
    withTransaction(this.db, () => {
      this.db
        .prepare('DELETE FROM instance_volumes WHERE instance_id = ?')
        .run(instanceId);

      const insert = this.db.prepare(
        `INSERT INTO instance_volumes (
          id, instance_id, oracle_account_id, display_name,
          size_gb, is_boot_volume, state, backups_count, last_backup_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      for (const vol of volumes) {
        insert.run(
          vol.id,
          instanceId,
          oracleAccountId,
          vol.displayName,
          vol.sizeGb,
          vol.isBootVolume ? 1 : 0,
          vol.state,
          vol.backupsCount,
          vol.lastBackupAt,
          now,
        );
      }
    });
  }

  listVolumes(instanceId: string): VolumeSummary[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM instance_volumes
         WHERE instance_id = ?
         ORDER BY is_boot_volume DESC, display_name ASC`,
      )
      .all(instanceId) as Row[];
    return rows.map((r) => this.mapVolume(r));
  }
}

export class AccountUsagesRepository {
  constructor(private readonly db: DatabaseSync) {}

  private mapUsage(row: Row): AccountUsageReport {
    return {
      accountId: String(row.account_id),
      accountLabel: String(row.account_label),
      periodStart: String(row.period_start),
      periodEnd: String(row.period_end),
      totalCostUsd: Number(row.total_cost_usd),
      forecastMonthEndUsd: asNullableNumber(row.forecast_month_end_usd),
      currency: String(row.currency),
      ampereOcpuHoursUsed: Number(row.ampere_ocpu_hours_used),
      ampereGbHoursUsed: Number(row.ampere_gb_hours_used),
      amdMicroCountUsed: Number(row.amd_micro_count_used),
      blockStorageGbUsed: Number(row.block_storage_gb_used),
      volumeBackupsCountUsed: Number(row.volume_backups_count_used),
      outboundEgressGbUsed: Number(row.outbound_egress_gb_used),
      quota: mergeQuota(
        DEFAULT_ALWAYS_FREE_QUOTA,
        safeJsonParse<Partial<OracleFreeTierQuota>>(row.quota_json, {}),
      ),
      usageSource: String(row.usage_source) as AccountUsageReport['usageSource'],
    };
  }

  upsertUsage(report: Omit<AccountUsageReport, 'accountLabel' | 'quota'>): void {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO account_usages (
          account_id, period_start, period_end, total_cost_usd, forecast_month_end_usd,
          currency, ampere_ocpu_hours_used, ampere_gb_hours_used, amd_micro_count_used,
          block_storage_gb_used, volume_backups_count_used, outbound_egress_gb_used,
          usage_source, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(account_id, period_start) DO UPDATE SET
          period_end = excluded.period_end,
          total_cost_usd = excluded.total_cost_usd,
          forecast_month_end_usd = excluded.forecast_month_end_usd,
          currency = excluded.currency,
          ampere_ocpu_hours_used = excluded.ampere_ocpu_hours_used,
          ampere_gb_hours_used = excluded.ampere_gb_hours_used,
          amd_micro_count_used = excluded.amd_micro_count_used,
          block_storage_gb_used = excluded.block_storage_gb_used,
          volume_backups_count_used = excluded.volume_backups_count_used,
          outbound_egress_gb_used = excluded.outbound_egress_gb_used,
          usage_source = excluded.usage_source,
          updated_at = excluded.updated_at`,
      )
      .run(
        report.accountId,
        report.periodStart,
        report.periodEnd,
        report.totalCostUsd,
        report.forecastMonthEndUsd,
        report.currency,
        report.ampereOcpuHoursUsed,
        report.ampereGbHoursUsed,
        report.amdMicroCountUsed,
        report.blockStorageGbUsed,
        report.volumeBackupsCountUsed,
        report.outboundEgressGbUsed,
        report.usageSource,
        now,
      );
  }

  getLatestUsage(accountId: string): AccountUsageReport | null {
    const row = this.db
      .prepare(
        `SELECT u.*, oa.label AS account_label, oa.quota_json
         FROM account_usages u
         JOIN oracle_accounts oa ON oa.id = u.account_id
         WHERE u.account_id = ?
         ORDER BY u.period_end DESC
         LIMIT 1`,
      )
      .get(accountId) as Row | undefined;
    return row ? this.mapUsage(row) : null;
  }

  listLatestUsages(): AccountUsageReport[] {
    const rows = this.db
      .prepare(
        `SELECT u.*, oa.label AS account_label, oa.quota_json
         FROM account_usages u
         JOIN oracle_accounts oa ON oa.id = u.account_id
         WHERE u.id IN (
           SELECT id FROM (
             SELECT id, ROW_NUMBER() OVER (PARTITION BY account_id ORDER BY period_end DESC, id DESC) AS rn
             FROM account_usages
           ) WHERE rn = 1
         )
         ORDER BY oa.created_at ASC`,
      )
      .all() as Row[];
    return rows.map((r) => this.mapUsage(r));
  }
}

export class AlertsRepository {
  constructor(private readonly db: DatabaseSync) {}

  private mapAlert(row: Row): AlertItem {
    return {
      id: String(row.id),
      category: String(row.category) as AlertCategory,
      severity: String(row.severity) as AlertSeverity,
      oracleAccountId: asNullableString(row.oracle_account_id),
      instanceId: asNullableString(row.instance_id),
      instanceName: asNullableString(row.instance_name),
      title: String(row.title),
      message: String(row.message),
      metricValue: asNullableNumber(row.metric_value),
      thresholdValue: asNullableNumber(row.threshold_value),
      createdAt: String(row.created_at),
      acknowledgedAt: asNullableString(row.acknowledged_at),
      acknowledgedBy: asNullableString(row.acknowledged_by),
    };
  }

  createAlert(input: CreateAlertInput): AlertItem {
    const id = input.id ?? randomUUID();
    const createdAt = input.createdAt ?? new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO alerts (
          id, category, severity, oracle_account_id, instance_id, instance_name,
          title, message, metric_value, threshold_value, dedupe_key, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.category,
        input.severity,
        input.oracleAccountId ?? null,
        input.instanceId ?? null,
        input.instanceName ?? null,
        input.title,
        input.message,
        input.metricValue ?? null,
        input.thresholdValue ?? null,
        input.dedupeKey ?? null,
        createdAt,
      );
    return this.getAlertById(id)!;
  }

  getAlertById(id: string): AlertItem | null {
    const row = this.db
      .prepare('SELECT * FROM alerts WHERE id = ?')
      .get(id) as Row | undefined;
    return row ? this.mapAlert(row) : null;
  }

  listAlerts(filter?: {
    unacknowledgedOnly?: boolean;
    severity?: AlertSeverity;
    instanceId?: string;
    limit?: number;
  }): AlertItem[] {
    const conditions: string[] = [];
    const params: SQLInputValue[] = [];

    if (filter?.unacknowledgedOnly) {
      conditions.push('acknowledged_at IS NULL');
    }
    if (filter?.severity) {
      conditions.push('severity = ?');
      params.push(filter.severity);
    }
    if (filter?.instanceId) {
      conditions.push('instance_id = ?');
      params.push(filter.instanceId);
    }

    const where =
      conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    const limit = Math.max(1, Math.min(500, filter?.limit ?? 100));
    params.push(limit);

    const rows = this.db
      .prepare(
        `SELECT * FROM alerts ${where} ORDER BY created_at DESC LIMIT ?`,
      )
      .all(...params) as Row[];
    return rows.map((r) => this.mapAlert(r));
  }

  acknowledgeAlert(id: string, actorLoginName: string): AlertItem | null {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE alerts
         SET acknowledged_at = COALESCE(acknowledged_at, ?),
             acknowledged_by = COALESCE(acknowledged_by, ?)
         WHERE id = ?`,
      )
      .run(now, actorLoginName, id);
    return this.getAlertById(id);
  }

  hasRecentUnackedAlert(dedupeKey: string, withinMinutes = 60): boolean {
    const cutoff = new Date(
      Date.now() - withinMinutes * 60 * 1000,
    ).toISOString();
    const row = this.db
      .prepare(
        `SELECT 1 AS found FROM alerts
         WHERE dedupe_key = ? AND acknowledged_at IS NULL AND created_at >= ?
         LIMIT 1`,
      )
      .get(dedupeKey, cutoff) as { found: number } | undefined;
    return Boolean(row);
  }

  getAlertRules(): AlertRuleConfig {
    const row = this.db
      .prepare("SELECT * FROM alert_rules WHERE id = 'default'")
      .get() as Row | undefined;
    if (!row) {
      return { ...DEFAULT_ALERT_RULES };
    }
    return {
      cpuHighPercent: Number(row.cpu_high_percent),
      memoryHighPercent: Number(row.memory_high_percent),
      diskAlmostFullPercent: Number(row.disk_almost_full_percent),
      unusualDailyCostUsd: Number(row.unusual_daily_cost_usd),
      freeTierWarningPercent: Number(row.free_tier_warning_percent),
      certExpiryWarningDays: Number(row.cert_expiry_warning_days),
      heartbeatStaleSeconds: Number(row.heartbeat_stale_seconds),
    };
  }

  updateAlertRules(
    patch: Partial<AlertRuleConfig>,
    updatedBy?: string,
  ): AlertRuleConfig {
    const current = this.getAlertRules();
    const next: AlertRuleConfig = {
      cpuHighPercent: patch.cpuHighPercent ?? current.cpuHighPercent,
      memoryHighPercent: patch.memoryHighPercent ?? current.memoryHighPercent,
      diskAlmostFullPercent:
        patch.diskAlmostFullPercent ?? current.diskAlmostFullPercent,
      unusualDailyCostUsd:
        patch.unusualDailyCostUsd ?? current.unusualDailyCostUsd,
      freeTierWarningPercent:
        patch.freeTierWarningPercent ?? current.freeTierWarningPercent,
      certExpiryWarningDays:
        patch.certExpiryWarningDays ?? current.certExpiryWarningDays,
      heartbeatStaleSeconds:
        patch.heartbeatStaleSeconds ?? current.heartbeatStaleSeconds,
    };
    const now = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO alert_rules (
          id, cpu_high_percent, memory_high_percent, disk_almost_full_percent,
          unusual_daily_cost_usd, free_tier_warning_percent, cert_expiry_warning_days,
          heartbeat_stale_seconds, updated_at, updated_by
        ) VALUES ('default', ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          cpu_high_percent = excluded.cpu_high_percent,
          memory_high_percent = excluded.memory_high_percent,
          disk_almost_full_percent = excluded.disk_almost_full_percent,
          unusual_daily_cost_usd = excluded.unusual_daily_cost_usd,
          free_tier_warning_percent = excluded.free_tier_warning_percent,
          cert_expiry_warning_days = excluded.cert_expiry_warning_days,
          heartbeat_stale_seconds = excluded.heartbeat_stale_seconds,
          updated_at = excluded.updated_at,
          updated_by = excluded.updated_by`,
      )
      .run(
        next.cpuHighPercent,
        next.memoryHighPercent,
        next.diskAlmostFullPercent,
        next.unusualDailyCostUsd,
        next.freeTierWarningPercent,
        next.certExpiryWarningDays,
        next.heartbeatStaleSeconds,
        now,
        updatedBy ?? null,
      );

    return next;
  }
}

export class PushSubscriptionsRepository {
  constructor(private readonly db: DatabaseSync) {}

  private mapRow(row: Row): PushSubscriptionRecord {
    return {
      id: String(row.id),
      userId: String(row.user_id),
      endpoint: String(row.endpoint),
      p256dh: String(row.p256dh),
      auth: String(row.auth),
      userAgent: String(row.user_agent),
      createdAt: String(row.created_at),
      lastUsedAt: asNullableString(row.last_used_at),
    };
  }

  upsert(input: {
    id?: string;
    userId: string;
    endpoint: string;
    p256dh: string;
    auth: string;
    userAgent?: string;
  }): PushSubscriptionRecord {
    const id = input.id ?? randomUUID();
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO push_subscriptions (
          id, user_id, endpoint, p256dh, auth, user_agent, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(endpoint) DO UPDATE SET
          user_id = excluded.user_id,
          p256dh = excluded.p256dh,
          auth = excluded.auth,
          user_agent = excluded.user_agent`,
      )
      .run(
        id,
        input.userId,
        input.endpoint,
        input.p256dh,
        input.auth,
        input.userAgent ?? '',
        now,
      );
    const row = this.db
      .prepare('SELECT * FROM push_subscriptions WHERE endpoint = ?')
      .get(input.endpoint) as Row;
    return this.mapRow(row);
  }

  listByUserId(userId: string): PushSubscriptionRecord[] {
    const rows = this.db
      .prepare(
        'SELECT * FROM push_subscriptions WHERE user_id = ? ORDER BY created_at DESC',
      )
      .all(userId) as Row[];
    return rows.map((r) => this.mapRow(r));
  }

  listAll(): PushSubscriptionRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM push_subscriptions ORDER BY created_at DESC')
      .all() as Row[];
    return rows.map((r) => this.mapRow(r));
  }

  deleteByEndpoint(endpoint: string, userId?: string): boolean {
    const res = userId
      ? this.db
          .prepare(
            'DELETE FROM push_subscriptions WHERE endpoint = ? AND user_id = ?',
          )
          .run(endpoint, userId)
      : this.db
          .prepare('DELETE FROM push_subscriptions WHERE endpoint = ?')
          .run(endpoint);
    return Number(res.changes) > 0;
  }

  markUsed(endpoint: string): void {
    this.db
      .prepare('UPDATE push_subscriptions SET last_used_at = ? WHERE endpoint = ?')
      .run(new Date().toISOString(), endpoint);
  }
}

export class SafetyLocksRepository {
  constructor(
    private readonly db: DatabaseSync,
    private readonly vault: CryptoVault,
  ) {}

  private mapRecord(row: Row): SafetyLockRecord {
    return {
      id: String(row.id),
      instanceId: asNullableString(row.instance_id),
      kind: String(row.kind) as SafetyLockKind,
      description: String(row.description),
      proposedBy: String(row.proposed_by),
      createdAt: String(row.created_at),
      deadlineAt: String(row.deadline_at),
      status: String(row.status) as SafetyLockStatus,
      resolvedAt: asNullableString(row.resolved_at),
      rollbackSummary: String(row.rollback_summary),
      errorMessage: asNullableString(row.error_message),
    };
  }

  create(input: CreateSafetyLockInput): SafetyLockRecord {
    const id = input.id ?? randomUUID();
    const createdAt = new Date().toISOString();
    const payloadEnc =
      input.rollbackPayload !== undefined
        ? this.vault.encrypt(JSON.stringify(input.rollbackPayload))
        : null;

    this.db
      .prepare(
        `INSERT INTO safety_locks (
          id, instance_id, kind, description, proposed_by, created_at,
          deadline_at, status, rollback_summary, rollback_payload_enc
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`,
      )
      .run(
        id,
        input.instanceId ?? null,
        input.kind,
        input.description,
        input.proposedBy,
        createdAt,
        input.deadlineAt,
        input.rollbackSummary,
        payloadEnc,
      );

    return this.getById(id)!;
  }

  getById(id: string): SafetyLockRecord | null {
    const row = this.db
      .prepare(
        `SELECT id, instance_id, kind, description, proposed_by, created_at,
                deadline_at, status, resolved_at, rollback_summary, error_message
         FROM safety_locks WHERE id = ?`,
      )
      .get(id) as Row | undefined;
    return row ? this.mapRecord(row) : null;
  }

  getDecryptedRollbackPayload(id: string): unknown | null {
    const row = this.db
      .prepare('SELECT rollback_payload_enc FROM safety_locks WHERE id = ?')
      .get(id) as { rollback_payload_enc: string | null } | undefined;
    if (!row || !row.rollback_payload_enc) {
      return null;
    }
    return JSON.parse(this.vault.decrypt(row.rollback_payload_enc)) as unknown;
  }

  list(filter?: {
    status?: SafetyLockStatus;
    limit?: number;
  }): SafetyLockRecord[] {
    const limit = Math.max(1, Math.min(200, filter?.limit ?? 100));
    const rows = filter?.status
      ? (this.db
          .prepare(
            `SELECT id, instance_id, kind, description, proposed_by, created_at,
                    deadline_at, status, resolved_at, rollback_summary, error_message
             FROM safety_locks
             WHERE status = ?
             ORDER BY created_at DESC
             LIMIT ?`,
          )
          .all(filter.status, limit) as Row[])
      : (this.db
          .prepare(
            `SELECT id, instance_id, kind, description, proposed_by, created_at,
                    deadline_at, status, resolved_at, rollback_summary, error_message
             FROM safety_locks
             ORDER BY created_at DESC
             LIMIT ?`,
          )
          .all(limit) as Row[]);
    return rows.map((r) => this.mapRecord(r));
  }

  listDuePending(nowIso: string = new Date().toISOString()): SafetyLockRecord[] {
    const rows = this.db
      .prepare(
        `SELECT id, instance_id, kind, description, proposed_by, created_at,
                deadline_at, status, resolved_at, rollback_summary, error_message
         FROM safety_locks
         WHERE status = 'pending' AND deadline_at <= ?
         ORDER BY deadline_at ASC`,
      )
      .all(nowIso) as Row[];
    return rows.map((r) => this.mapRecord(r));
  }

  resolve(
    id: string,
    status: Exclude<SafetyLockStatus, 'pending'>,
    errorMessage: string | null = null,
  ): SafetyLockRecord | null {
    const now = new Date().toISOString();
    const res = this.db
      .prepare(
        `UPDATE safety_locks
         SET status = ?, resolved_at = ?, error_message = ?
         WHERE id = ? AND status = 'pending'`,
      )
      .run(status, now, errorMessage, id);
    if (Number(res.changes) === 0) {
      return null;
    }
    return this.getById(id);
  }
}

export function normalizeBridgeUrlForCompare(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  try {
    const parsed = new URL(trimmed);
    const cleanPath = parsed.pathname.replace(/\/+$/, '');
    return `${parsed.protocol.toLowerCase()}//${parsed.host.toLowerCase()}${cleanPath}${parsed.search}`;
  } catch {
    return trimmed.replace(/\/+$/, '');
  }
}

export class HnmoLinksRepository {
  constructor(
    private readonly db: DatabaseSync,
    private readonly vault: CryptoVault,
  ) {}

  private mapSummary(row: Row): HnmoLinkSummary {
    const hasToken = Number(row.has_host_token) === 1;
    const pairedDeviceId = asNullableString(row.paired_device_id);
    const hasPairedDevice = hasToken && Boolean(pairedDeviceId);
    const rePairRequired = !hasPairedDevice;
    const rePairReason = rePairRequired
      ? !hasToken
        ? 'Bridge URL changed or paired device token was cleared — re-pair with a one-time pairing code.'
        : 'Legacy link without a paired device — Control API v2 requires re-pairing with a one-time pairing code.'
      : null;
    const pairedRoleRaw = asNullableString(row.paired_role);
    const pairedRole =
      pairedRoleRaw === 'Viewer' ||
      pairedRoleRaw === 'Operator' ||
      pairedRoleRaw === 'Administrator'
        ? pairedRoleRaw
        : null;
    return {
      instanceId: String(row.instance_id),
      bridgeBaseUrl: String(row.bridge_base_url),
      hasHostToken: hasToken,
      hasPairedDevice,
      rePairRequired,
      rePairReason,
      pairedDeviceId,
      pairedDeviceName: asNullableString(row.paired_device_name),
      pairedRole,
      authMode: 'bearer',
      enabled: Number(row.enabled) === 1,
      lastPolledAt: asNullableString(row.last_polled_at),
      lastStatus: safeJsonParse<HnmoControlStatus | null>(
        row.last_status_json,
        null,
      ),
      lastError: asNullableString(row.last_error) ?? rePairReason,
      encryptedBackup: {
        nightlyEnabled: row.nightly_backup_enabled === undefined ? true : Number(row.nightly_backup_enabled) === 1,
        keyId: asNullableString(row.backup_key_id),
        recoveryKeyConfirmedAt: asNullableString(row.backup_key_confirmed_at),
        lastBackupAt: asNullableString(row.last_encrypted_backup_at),
        lastBackupSha256: asNullableString(row.last_encrypted_backup_sha256),
        lastAttemptAt: asNullableString(row.last_encrypted_backup_attempt_at),
        consecutiveFailures: Number(row.encrypted_backup_failures ?? 0),
        lastError: asNullableString(row.last_encrypted_backup_error),
        retainedCount: Number(row.retained_count ?? 0),
        maxRetained: 7,
      },
    };
  }

  upsertPairedLink(input: {
    instanceId: string;
    bridgeBaseUrl: string;
    bearerToken: string;
    pairedDeviceId: string;
    pairedDeviceName: string;
    pairedRole: ControlV2DeviceRole;
    enabled?: boolean;
    allowedTailnetSuffix?: string | null;
  }): HnmoLinkSummary {
    return this.upsertLink({
      instanceId: input.instanceId,
      bridgeBaseUrl: input.bridgeBaseUrl,
      bearerToken: input.bearerToken,
      pairedDeviceId: input.pairedDeviceId,
      pairedDeviceName: input.pairedDeviceName,
      pairedRole: input.pairedRole,
      enabled: input.enabled,
      allowedTailnetSuffix: input.allowedTailnetSuffix,
    });
  }

  upsertLink(input: {
    instanceId: string;
    bridgeBaseUrl: string;
    bearerToken?: string;
    hostToken?: string;
    pairedDeviceId?: string | null;
    pairedDeviceName?: string | null;
    pairedRole?: ControlV2DeviceRole | null;
    enabled?: boolean;
    allowedTailnetSuffix?: string | null;
  }): HnmoLinkSummary {
    const validation = validatePrivateBridgeUrl(input.bridgeBaseUrl, {
      allowLoopback: true,
      allowedTailnetSuffix: input.allowedTailnetSuffix ?? null,
    });
    if (!validation.valid) {
      throw new Error(
        validation.reason ?? 'Invalid private HNMO Bridge base URL.',
      );
    }

    const normalizedUrl = input.bridgeBaseUrl.replace(/\/+$/, '');
    const now = new Date().toISOString();
    const rawToken =
      typeof input.bearerToken === 'string' && input.bearerToken.trim().length > 0
        ? input.bearerToken.trim()
        : typeof input.hostToken === 'string' && input.hostToken.trim().length > 0
          ? input.hostToken.trim()
          : null;
    const existing = this.db
      .prepare('SELECT instance_id, bridge_base_url, enabled FROM hnmo_links WHERE instance_id = ?')
      .get(input.instanceId) as
      | { instance_id: string; bridge_base_url: string; enabled: number }
      | undefined;

    if (!existing) {
      if (!rawToken) {
        throw new Error('Paired device bearerToken is required when creating a new HNMO link.');
      }
      const encToken = this.vault.encrypt(rawToken);
      this.db
        .prepare(
          `INSERT INTO hnmo_links (
            instance_id, bridge_base_url, host_token_enc,
            paired_device_id, paired_device_name, paired_role, auth_mode,
            enabled, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, 'bearer', ?, ?, ?)`,
        )
        .run(
          input.instanceId,
          normalizedUrl,
          encToken,
          input.pairedDeviceId ?? null,
          input.pairedDeviceName ?? null,
          input.pairedRole ?? null,
          input.enabled === false ? 0 : 1,
          now,
          now,
        );
    } else {
      const enabled =
        input.enabled !== undefined
          ? input.enabled
            ? 1
            : 0
          : existing.enabled;

      if (rawToken) {
        const encToken = this.vault.encrypt(rawToken);
        this.db
          .prepare(
            `UPDATE hnmo_links
             SET bridge_base_url = ?, host_token_enc = ?,
                 paired_device_id = COALESCE(?, paired_device_id),
                 paired_device_name = COALESCE(?, paired_device_name),
                 paired_role = COALESCE(?, paired_role),
                 auth_mode = 'bearer',
                 last_error = NULL,
                 enabled = ?, updated_at = ?
             WHERE instance_id = ?`,
          )
          .run(
            normalizedUrl,
            encToken,
            input.pairedDeviceId ?? null,
            input.pairedDeviceName ?? null,
            input.pairedRole ?? null,
            enabled,
            now,
            input.instanceId,
          );
      } else {
        const urlChanged =
          normalizeBridgeUrlForCompare(existing.bridge_base_url) !==
          normalizeBridgeUrlForCompare(normalizedUrl);
        if (urlChanged) {
          this.db
            .prepare(
              `UPDATE hnmo_links
               SET bridge_base_url = ?, host_token_enc = '',
                   paired_device_id = NULL, paired_device_name = NULL, paired_role = NULL,
                   last_status_json = NULL,
                   last_error = ?,
                   enabled = ?, updated_at = ?
               WHERE instance_id = ?`,
            )
            .run(
              normalizedUrl,
              'Bridge URL changed — stored device token was cleared. Re-pair with a one-time pairing code.',
              enabled,
              now,
              input.instanceId,
            );
        } else {
          this.db
            .prepare(
              `UPDATE hnmo_links
               SET bridge_base_url = ?, enabled = ?, updated_at = ?
               WHERE instance_id = ?`,
            )
            .run(normalizedUrl, enabled, now, input.instanceId);
        }
      }
    }

    return this.getLinkByInstanceId(input.instanceId)!;
  }

  /**
   * Returns an HNMO link summary without decrypting or exposing bearer tokens.
   */
  getLinkByInstanceId(instanceId: string): HnmoLinkSummary | null {
    const row = this.db
      .prepare(
        `SELECT instance_id, bridge_base_url,
                (length(host_token_enc) > 0) AS has_host_token,
                paired_device_id, paired_device_name, paired_role, auth_mode,
                enabled, last_polled_at, last_status_json, last_error,
                nightly_backup_enabled, backup_key_id, backup_key_confirmed_at,
                last_encrypted_backup_at, last_encrypted_backup_sha256,
                last_encrypted_backup_attempt_at, encrypted_backup_failures,
                last_encrypted_backup_error,
                (SELECT COUNT(*) FROM hnmo_encrypted_backups b WHERE b.instance_id = hnmo_links.instance_id) AS retained_count
         FROM hnmo_links
         WHERE instance_id = ?`,
      )
      .get(instanceId) as Row | undefined;
    return row ? this.mapSummary(row) : null;
  }

  /**
   * Lists HNMO link summaries without decrypting or exposing bearer tokens.
   */
  listLinks(): HnmoLinkSummary[] {
    const rows = this.db
      .prepare(
        `SELECT instance_id, bridge_base_url,
                (length(host_token_enc) > 0) AS has_host_token,
                paired_device_id, paired_device_name, paired_role, auth_mode,
                enabled, last_polled_at, last_status_json, last_error,
                nightly_backup_enabled, backup_key_id, backup_key_confirmed_at,
                last_encrypted_backup_at, last_encrypted_backup_sha256,
                last_encrypted_backup_attempt_at, encrypted_backup_failures,
                last_encrypted_backup_error,
                (SELECT COUNT(*) FROM hnmo_encrypted_backups b WHERE b.instance_id = hnmo_links.instance_id) AS retained_count
         FROM hnmo_links
         ORDER BY created_at ASC`,
      )
      .all() as Row[];
    return rows.map((r) => this.mapSummary(r));
  }

  /**
   * Only method permitted to decrypt the HNMO Bridge paired bearer token.
   */
  getDecryptedCredentials(instanceId: string): DecryptedHnmoCredentials | null {
    const row = this.db
      .prepare(
        `SELECT instance_id, bridge_base_url, host_token_enc,
                paired_device_id, paired_device_name, paired_role, auth_mode, enabled
         FROM hnmo_links
         WHERE instance_id = ?`,
      )
      .get(instanceId) as Row | undefined;
    if (!row) return null;
    const rawEnc = String(row.host_token_enc ?? '').trim();
    const pairedDeviceId = asNullableString(row.paired_device_id);
    if (!rawEnc || !pairedDeviceId) {
      return null;
    }

    const decryptedToken = this.vault.decrypt(rawEnc);
    const pairedRoleRaw = asNullableString(row.paired_role);
    const pairedRole =
      pairedRoleRaw === 'Viewer' ||
      pairedRoleRaw === 'Operator' ||
      pairedRoleRaw === 'Administrator'
        ? pairedRoleRaw
        : null;

    return {
      instanceId: String(row.instance_id),
      bridgeBaseUrl: String(row.bridge_base_url),
      bearerToken: decryptedToken,
      hostToken: decryptedToken,
      pairedDeviceId,
      pairedDeviceName: asNullableString(row.paired_device_name),
      pairedRole,
      authMode: 'bearer',
      enabled: Number(row.enabled) === 1,
    };
  }

  /**
   * Backwards-compatible alias for `getDecryptedCredentials`.
   */
  getDecryptedHostToken(instanceId: string): DecryptedHnmoCredentials | null {
    return this.getDecryptedCredentials(instanceId);
  }

  updatePollResult(
    instanceId: string,
    status: HnmoControlStatus | null,
    error: string | null,
    polledAt: string = new Date().toISOString(),
  ): void {
    this.db
      .prepare(
        `UPDATE hnmo_links
         SET last_polled_at = ?, last_status_json = COALESCE(?, last_status_json),
             last_error = ?, updated_at = ?
         WHERE instance_id = ?`,
      )
      .run(
        polledAt,
        status ? JSON.stringify(status) : null,
        error,
        polledAt,
        instanceId,
      );
  }

  deleteLink(instanceId: string): boolean {
    const res = this.db
      .prepare('DELETE FROM hnmo_links WHERE instance_id = ?')
      .run(instanceId);
    return Number(res.changes) > 0;
  }

  updateEncryptedBackupConfig(
    instanceId: string,
    input: {
      nightlyEnabled?: boolean;
      keyId?: string | null;
      recoveryKeyConfirmed?: boolean;
    },
  ): HnmoLinkSummary | null {
    const now = new Date().toISOString();
    const sets: string[] = ['updated_at = ?'];
    const params: SQLInputValue[] = [now];
    if (typeof input.nightlyEnabled === 'boolean') {
      sets.push('nightly_backup_enabled = ?');
      params.push(input.nightlyEnabled ? 1 : 0);
    }
    if (input.keyId !== undefined) {
      sets.push('backup_key_id = ?');
      params.push(input.keyId);
    }
    if (input.recoveryKeyConfirmed === true) {
      sets.push('backup_key_confirmed_at = ?');
      params.push(now);
    } else if (input.recoveryKeyConfirmed === false) {
      sets.push('backup_key_confirmed_at = NULL');
    }
    params.push(instanceId);
    this.db
      .prepare(`UPDATE hnmo_links SET ${sets.join(', ')} WHERE instance_id = ?`)
      .run(...params);
    return this.getLinkByInstanceId(instanceId);
  }

  recordEncryptedBackupResult(
    instanceId: string,
    input: {
      lastBackupAt?: string;
      sha256?: string | null;
      keyId?: string | null;
      error?: string | null;
      attemptAt?: string;
    },
  ): void {
    const now = input.attemptAt ?? new Date().toISOString();
    const hasError = typeof input.error === 'string' && input.error.length > 0;
    this.db
      .prepare(
        `UPDATE hnmo_links
         SET last_encrypted_backup_at = COALESCE(?, last_encrypted_backup_at),
             last_encrypted_backup_sha256 = COALESCE(?, last_encrypted_backup_sha256),
             backup_key_id = COALESCE(?, backup_key_id),
             last_encrypted_backup_attempt_at = ?,
             encrypted_backup_failures = CASE WHEN ? THEN COALESCE(encrypted_backup_failures, 0) + 1 ELSE 0 END,
             last_encrypted_backup_error = ?,
             updated_at = ?
         WHERE instance_id = ?`,
      )
      .run(
        input.lastBackupAt ?? null,
        input.sha256 ?? null,
        input.keyId ?? null,
        now,
        hasError ? 1 : 0,
        input.error ?? null,
        now,
        instanceId,
      );
  }

  addEncryptedBackupRecord(input: {
    id?: string;
    instanceId: string;
    instanceLabel?: string | null;
    fileName: string;
    sha256: string;
    sizeBytes: number;
    createdUtc: string;
    storedPath: string;
    keyId?: string | null;
    source?: 'nightly' | 'manual';
    receivedAt?: string;
  }): HnmoEncryptedBackupEntry {
    const id = input.id ?? randomUUID();
    const now = input.receivedAt ?? new Date().toISOString();
    const source = input.source === 'manual' ? 'manual' : 'nightly';
    this.db
      .prepare(
        `INSERT INTO hnmo_encrypted_backups (
           id, instance_id, instance_label, file_name, sha256, size_bytes, created_utc, stored_path, key_id, source, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.instanceId,
        input.instanceLabel ?? null,
        input.fileName,
        input.sha256,
        input.sizeBytes,
        input.createdUtc,
        input.storedPath,
        input.keyId ?? null,
        source,
        now,
      );
    return {
      id,
      instanceId: input.instanceId,
      fileName: input.fileName,
      sha256: input.sha256,
      sizeBytes: input.sizeBytes,
      createdUtc: input.createdUtc,
      keyId: input.keyId ?? null,
      source,
    };
  }

  listEncryptedBackups(
    instanceId: string,
    sourceFilter?: 'nightly' | 'manual',
  ): Array<HnmoEncryptedBackupEntry & { storedPath: string; receivedAt: string }> {
    const sql = sourceFilter
      ? `SELECT id, instance_id, file_name, sha256, size_bytes, created_utc, stored_path, key_id, source, created_at
         FROM hnmo_encrypted_backups
         WHERE instance_id = ? AND source = ?
         ORDER BY created_at DESC, rowid DESC`
      : `SELECT id, instance_id, file_name, sha256, size_bytes, created_utc, stored_path, key_id, source, created_at
         FROM hnmo_encrypted_backups
         WHERE instance_id = ?
         ORDER BY created_at DESC, rowid DESC`;
    const rows = (
      sourceFilter
        ? this.db.prepare(sql).all(instanceId, sourceFilter)
        : this.db.prepare(sql).all(instanceId)
    ) as Row[];
    return rows.map((r) => ({
      id: String(r.id),
      instanceId: String(r.instance_id),
      fileName: String(r.file_name),
      sha256: String(r.sha256),
      sizeBytes: Number(r.size_bytes),
      createdUtc: String(r.created_utc),
      storedPath: String(r.stored_path),
      keyId: asNullableString(r.key_id),
      source: r.source === 'manual' ? 'manual' : 'nightly',
      receivedAt: String(r.created_at),
    }));
  }

  listOrphanEncryptedBackups(): Array<OrphanEncryptedBackupEntry & { storedPath: string; receivedAt: string }> {
    const rows = this.db
      .prepare(
        `SELECT b.id, b.instance_id, b.instance_label, b.file_name, b.sha256, b.size_bytes, b.created_utc, b.stored_path, b.key_id, b.source, b.created_at
         FROM hnmo_encrypted_backups b
         LEFT JOIN instances i ON i.id = b.instance_id
         WHERE i.id IS NULL
         ORDER BY b.created_at DESC, b.rowid DESC`,
      )
      .all() as Row[];
    return rows.map((r) => ({
      id: String(r.id),
      instanceId: String(r.instance_id),
      instanceLabel: asNullableString(r.instance_label),
      fileName: String(r.file_name),
      sha256: String(r.sha256),
      sizeBytes: Number(r.size_bytes),
      createdUtc: String(r.created_utc),
      storedPath: String(r.stored_path),
      keyId: asNullableString(r.key_id),
      source: r.source === 'manual' ? 'manual' : 'nightly',
      receivedAt: String(r.created_at),
    }));
  }

  getEncryptedBackupById(id: string): (HnmoEncryptedBackupEntry & { storedPath: string }) | null {
    const row = this.db
      .prepare(
        `SELECT id, instance_id, file_name, sha256, size_bytes, created_utc, stored_path, key_id
         FROM hnmo_encrypted_backups
         WHERE id = ?`,
      )
      .get(id) as Row | undefined;
    if (!row) return null;
    return {
      id: String(row.id),
      instanceId: String(row.instance_id),
      fileName: String(row.file_name),
      sha256: String(row.sha256),
      sizeBytes: Number(row.size_bytes),
      createdUtc: String(row.created_utc),
      storedPath: String(row.stored_path),
      keyId: asNullableString(row.key_id),
    };
  }

  getEncryptedBackupRecord(
    instanceId: string,
    id: string,
  ): (HnmoEncryptedBackupEntry & { storedPath: string }) | null {
    const row = this.db
      .prepare(
        `SELECT id, instance_id, file_name, sha256, size_bytes, created_utc, stored_path, key_id
         FROM hnmo_encrypted_backups
         WHERE instance_id = ? AND id = ?`,
      )
      .get(instanceId, id) as Row | undefined;
    if (!row) return null;
    return {
      id: String(row.id),
      instanceId: String(row.instance_id),
      fileName: String(row.file_name),
      sha256: String(row.sha256),
      sizeBytes: Number(row.size_bytes),
      createdUtc: String(row.created_utc),
      storedPath: String(row.stored_path),
      keyId: asNullableString(row.key_id),
    };
  }

  deleteEncryptedBackupRecord(id: string): boolean {
    const res = this.db
      .prepare('DELETE FROM hnmo_encrypted_backups WHERE id = ?')
      .run(id);
    return Number(res.changes) > 0;
  }
}

export class KvConfigRepository {
  constructor(
    private readonly db: DatabaseSync,
    private readonly vault: CryptoVault,
  ) {}

  get(key: string): string | null {
    const row = this.db
      .prepare('SELECT value, is_encrypted FROM kv_config WHERE key = ?')
      .get(key) as { value: string; is_encrypted: number } | undefined;
    if (!row) return null;
    return Number(row.is_encrypted) === 1
      ? this.vault.decrypt(String(row.value))
      : String(row.value);
  }

  set(key: string, value: string, encrypt = false): void {
    const stored = encrypt ? this.vault.encrypt(value) : value;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO kv_config (key, value, is_encrypted, updated_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET
           value = excluded.value,
           is_encrypted = excluded.is_encrypted,
           updated_at = excluded.updated_at`,
      )
      .run(key, stored, encrypt ? 1 : 0, now);
  }

  delete(key: string): boolean {
    const res = this.db
      .prepare('DELETE FROM kv_config WHERE key = ?')
      .run(key);
    return Number(res.changes) > 0;
  }

  listByPrefix(prefix: string): Array<{ key: string; value: string; updatedAt: string }> {
    const escaped = prefix.replace(/[\\%_]/g, (m) => `\\${m}`);
    const rows = this.db
      .prepare(
        "SELECT key, value, is_encrypted, updated_at FROM kv_config WHERE key LIKE ? ESCAPE '\\' ORDER BY updated_at ASC",
      )
      .all(`${escaped}%`) as Array<{
      key: string;
      value: string;
      is_encrypted: number;
      updated_at: string;
    }>;
    return rows.map((row) => ({
      key: String(row.key),
      value:
        Number(row.is_encrypted) === 1
          ? this.vault.decrypt(String(row.value))
          : String(row.value),
      updatedAt: String(row.updated_at),
    }));
  }
}

/**
 * Unified repository facade over the SQLite database and encrypted secrets vault.
 */
export class DktxRepositories {
  public readonly db: DatabaseSync;
  public readonly vault: CryptoVault;
  public readonly users: UsersRepository;
  public readonly passkeys: PasskeysRepository;
  public readonly sessions: SessionsRepository;
  public readonly pairedDevices: PairedDevicesRepository;
  public readonly oracleAccounts: OracleAccountsRepository;
  public readonly instances: InstancesRepository;
  public readonly accountUsages: AccountUsagesRepository;
  public readonly alerts: AlertsRepository;
  public readonly pushSubscriptions: PushSubscriptionsRepository;
  public readonly safetyLocks: SafetyLocksRepository;
  public readonly hnmoLinks: HnmoLinksRepository;
  public readonly kvConfig: KvConfigRepository;
  public readonly audit: AuditLogger;

  constructor(db: DatabaseSync, vault: CryptoVault) {
    this.db = db;
    this.vault = vault;
    this.users = new UsersRepository(db, vault);
    this.passkeys = new PasskeysRepository(db);
    this.sessions = new SessionsRepository(db);
    this.pairedDevices = new PairedDevicesRepository(db);
    this.oracleAccounts = new OracleAccountsRepository(db, vault);
    this.instances = new InstancesRepository(db);
    this.accountUsages = new AccountUsagesRepository(db);
    this.alerts = new AlertsRepository(db);
    this.pushSubscriptions = new PushSubscriptionsRepository(db);
    this.safetyLocks = new SafetyLocksRepository(db, vault);
    this.hnmoLinks = new HnmoLinksRepository(db, vault);
    this.kvConfig = new KvConfigRepository(db, vault);
    this.audit = new AuditLogger(db);
  }

  /**
   * Stores a machine paired straight with HNMO (no Oracle account) together with its link,
   * all in one transaction: either the machine and its link are both saved, or nothing is.
   * Pairing the same address again reuses the same machine instead of adding a copy.
   */
  createHnmoPairedMachine(input: {
    serverName: string;
    bridgeBaseUrl: string;
    bearerToken: string;
    pairedDeviceId: string;
    pairedDeviceName: string;
    pairedRole: ControlV2DeviceRole;
    backupKeyId?: string | null;
    backupKeySaved?: boolean;
    allowedTailnetSuffix?: string | null;
  }): { instance: VpsInstance; link: HnmoLinkSummary } {
    const normalizedUrl = normalizeBridgeUrlForCompare(input.bridgeBaseUrl);
    let host = '';
    try {
      host = new URL(input.bridgeBaseUrl.trim()).hostname.replace(/^\[|\]$/g, '');
    } catch {
      host = '';
    }
    const isMeshIp = isTailscaleIpv4(host);
    const isLanIp = isRfc1918Ipv4(host) || (isLoopbackHost(host) && host !== 'localhost');

    return withTransaction(this.db, () => {
      const accountId = this.oracleAccounts.getOrCreateHnmoDirectAccountId();
      const instance = this.instances.upsertInstance({
        oracleAccountId: accountId,
        compartmentId: 'hnmo',
        compartmentName: 'HNMO',
        region: '',
        ociInstanceId: `hnmo:${normalizedUrl}`,
        displayName: input.serverName,
        shape: 'HNMO',
        ocpus: 0,
        memoryGb: 0,
        osType: 'unknown',
        lifecycleState: 'RUNNING',
        tailscaleIp: isMeshIp ? host : null,
        tailscaleHostname: host.endsWith('.ts.net') ? host : null,
        privateIp: isLanIp ? host : null,
        publicIp: null,
      });
      this.hnmoLinks.upsertPairedLink({
        instanceId: instance.id,
        bridgeBaseUrl: input.bridgeBaseUrl,
        bearerToken: input.bearerToken,
        pairedDeviceId: input.pairedDeviceId,
        pairedDeviceName: input.pairedDeviceName,
        pairedRole: input.pairedRole,
        enabled: true,
        allowedTailnetSuffix: input.allowedTailnetSuffix ?? null,
      });
      const link = this.hnmoLinks.updateEncryptedBackupConfig(instance.id, {
        nightlyEnabled: true,
        ...(input.backupKeyId ? { keyId: input.backupKeyId } : {}),
        recoveryKeyConfirmed: Boolean(input.backupKeySaved),
      }) ?? this.hnmoLinks.getLinkByInstanceId(instance.id);
      if (!link) {
        throw new Error('HNMO link was not stored.');
      }
      return {
        instance: this.instances.getInstanceById(instance.id) ?? instance,
        link,
      };
    });
  }

  /**
   * Erases all local database records across tables inside one transaction
   * (used by Settings -> Erase Local Data).
   */
  eraseAllLocalData(): void {
    withTransaction(this.db, () => {
      const tables = [
        'hnmo_links',
        'safety_locks',
        'push_subscriptions',
        'alerts',
        'alert_rules',
        'account_usages',
        'instance_volumes',
        'instance_metrics',
        'instances',
        'oracle_compartments',
        'oracle_accounts',
        'generated_oci_keys',
        'paired_devices',
        'passkeys',
        'sessions',
        'users',
        'kv_config',
        'audit_log',
      ];
      for (const table of tables) {
        this.db.prepare(`DELETE FROM ${table}`).run();
      }
    });
    checkpointWalTruncate(this.db);
  }
}

export function createRepositories(
  db: DatabaseSync,
  vault: CryptoVault,
): DktxRepositories {
  return new DktxRepositories(db, vault);
}
