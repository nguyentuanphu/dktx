import { execFileSync } from 'node:child_process';
import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
} from 'node:crypto';
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir, userInfo } from 'node:os';
import path, { dirname } from 'node:path';
import type {
  LocalStorageFolderCheck,
  LocalStorageSecurityStatus,
} from '@dktx/shared';

const KEY_BYTES = 32;
const IV_BYTES = 12;
const AUTH_TAG_BYTES = 16;
const CIPHERTEXT_VERSION = 'v1';
const SENSITIVE_KEY_PATTERN =
  /password|secret|token|privatekey|private_key|pem|totp|authorization|cookie/i;
const PEM_PRIVATE_KEY_PATTERN =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;

function parseMasterKey(raw: string): Buffer {
  const trimmed = raw.trim();
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return Buffer.from(trimmed, 'hex');
  }

  // Support standard base64 as well as base64url encodings.
  const normalizedB64 = trimmed.replace(/-/g, '+').replace(/_/g, '/');
  if (/^[A-Za-z0-9+/]+={0,2}$/.test(normalizedB64)) {
    const decoded = Buffer.from(normalizedB64, 'base64');
    if (decoded.length === KEY_BYTES) {
      return decoded;
    }
  }

  throw new Error(
    'Master key must be exactly 32 bytes encoded as base64 or 64-char hex',
  );
}

function redactValue(val: unknown, seen: WeakSet<object>): unknown {
  if (val === null || val === undefined) {
    return val;
  }
  if (typeof val === 'string') {
    return val.replace(PEM_PRIVATE_KEY_PATTERN, '[REDACTED_PEM]');
  }
  if (typeof val !== 'object') {
    return val;
  }
  if (val instanceof Date) {
    return val.toISOString();
  }
  if (val instanceof Error) {
    return { name: val.name, message: redactValue(val.message, seen) };
  }
  if (Buffer.isBuffer(val) || ArrayBuffer.isView(val)) {
    return '[BINARY_DATA]';
  }
  if (seen.has(val)) {
    return '[Circular]';
  }
  seen.add(val);

  if (Array.isArray(val)) {
    return val.map((item) => redactValue(item, seen));
  }

  const out: Record<string, unknown> = {};
  for (const [key, entryVal] of Object.entries(val as Record<string, unknown>)) {
    if (SENSITIVE_KEY_PATTERN.test(key)) {
      out[key] = '[REDACTED]';
    } else {
      out[key] = redactValue(entryVal, seen);
    }
  }
  return out;
}

let cachedWindowsSid: string | null | undefined;

function assertNotSymlink(targetPath: string): void {
  try {
    const st = lstatSync(targetPath);
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing to follow symbolic link or junction at "${targetPath}".`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return;
    }
    throw err;
  }
}

export function getCurrentWindowsUserSid(): string | null {
  if (process.platform !== 'win32') return null;
  if (cachedWindowsSid !== undefined) return cachedWindowsSid;
  try {
    const out = execFileSync('whoami', ['/user', '/fo', 'csv', '/nh'], {
      encoding: 'utf8',
      windowsHide: true,
      timeout: 5_000,
    });
    const match = out.match(/(S-1-\d+(?:-\d+)+)/i);
    cachedWindowsSid = match ? match[1]! : null;
  } catch {
    cachedWindowsSid = null;
  }
  return cachedWindowsSid;
}

function getWindowsOwnerGrantPrincipal(): string {
  const sid = getCurrentWindowsUserSid();
  if (sid) {
    return `*${sid}`;
  }
  const username = userInfo().username?.trim();
  const account =
    process.env.USERDOMAIN && username
      ? `${process.env.USERDOMAIN}\\${username}`
      : username;
  if (!account) {
    throw new Error('Unable to determine current Windows user SID or account for ACL lockdown.');
  }
  return account;
}

/**
 * Restricts secret file access to the current owner (`0o600` on POSIX,
 * removed inheritance + current user SID ONLY on Windows). Never follows symlinks.
 */
export function restrictSecretFilePermissions(filePath: string): void {
  assertNotSymlink(filePath);
  if (process.platform !== 'win32') {
    chmodSync(filePath, 0o600);
    return;
  }

  const principal = getWindowsOwnerGrantPrincipal();
  try {
    execFileSync(
      'icacls',
      [filePath, '/inheritance:r', '/grant:r', `${principal}:(F)`],
      { stdio: 'pipe', windowsHide: true, timeout: 5_000 },
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.warn(`[dktx][security] Failed to apply strict NTFS file ACL on ${filePath}: ${msg}`);
    throw err;
  }
}

/**
 * Restricts secret directory access to the current owner (`0o700` on POSIX,
 * removed inheritance + current user SID ONLY on Windows). Never follows symlinks.
 */
export function restrictDirectoryPermissions(dirPath: string): void {
  assertNotSymlink(dirPath);
  if (!existsSync(dirPath)) {
    mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  }
  assertNotSymlink(dirPath);

  if (process.platform !== 'win32') {
    chmodSync(dirPath, 0o700);
    return;
  }

  const principal = getWindowsOwnerGrantPrincipal();
  try {
    execFileSync(
      'icacls',
      [dirPath, '/inheritance:r', '/grant:r', `${principal}:(OI)(CI)F`],
      { stdio: 'pipe', windowsHide: true, timeout: 5_000 },
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.warn(`[dktx][security] Failed to apply strict NTFS folder ACL on ${dirPath}: ${msg}`);
    throw err;
  }
}

const WINDOWS_BROAD_PRINCIPALS = new Set([
  'everyone',
  'users',
  'builtin\\users',
  'authenticated users',
  'nt authority\\authenticated users',
  'guests',
  'builtin\\guests',
  'interactive',
  'nt authority\\interactive',
  'all application packages',
  'application package authority\\all application packages',
  'administrators',
  'builtin\\administrators',
  '*s-1-5-32-544',
]);

/**
 * Pure parser/auditor for Windows `icacls` output confirming no broad groups, Administrators,
 * or non-owner accounts hold permissions on the target directory (matches Windows Helper ACL policy).
 */
export function auditWindowsAclOutput(
  icaclsStdout: string,
  currentUsername?: string | null,
  expectedDirPath?: string | null,
  currentUserSid?: string | null,
): { userOnly: boolean; summary: string; issues: string[] } {
  const issues: string[] = [];
  const principals: string[] = [];
  const cleanUser = currentUsername?.trim().toLowerCase() || '';
  const cleanDir = expectedDirPath?.trim().replace(/[\\/]+$/, '') ?? '';

  const lines = icaclsStdout.split(/\r?\n/);
  const indentedWidth = lines
    .slice(1)
    .map((l) => l.match(/^(\s+)\S/)?.[1]?.length ?? 0)
    .find((n) => n > 0) ?? 0;

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i]!;
    if (!rawLine.trim() || /^\s*successfully processed/i.test(rawLine)) continue;

    let candidate = rawLine;
    if (i === 0 && cleanDir && rawLine.toLowerCase().startsWith(`${cleanDir.toLowerCase()} `)) {
      candidate = rawLine.slice(cleanDir.length + 1);
    } else if (i === 0 && indentedWidth > 0 && !/^\s/.test(rawLine) && rawLine.length > indentedWidth) {
      candidate = rawLine.slice(indentedWidth);
    }
    const trimmed = candidate.trim();

    // Extract `PRINCIPAL:(flags...)` on normalized line, handling unsplit `<path> <principal>` if single-line.
    let aclMatch = trimmed.match(/^(?:S-1-[\d-]+|NT AUTHORITY\\[^:]+|BUILTIN\\[^:]+|APPLICATION PACKAGE AUTHORITY\\[^:]+|[^:\\\s]+\\[^:]+|[^:\s]+):(\([^)]+\).*)$/i);
    if (!aclMatch) {
      aclMatch = trimmed.match(/\s+((?:NT AUTHORITY|BUILTIN|APPLICATION PACKAGE AUTHORITY)\\[^:]+|S-1-[\d-]+|[^:\\\s]+\\[^:]+|[^:\s]+):(\([^)]+\).*)$/i);
      if (aclMatch) {
        aclMatch = [aclMatch[0], aclMatch[1]!, aclMatch[2]!] as unknown as RegExpMatchArray;
      }
    }
    if (!aclMatch) continue;

    let principal = '';
    let rights = '';
    if (aclMatch.length >= 3 && aclMatch[2] !== undefined) {
      principal = aclMatch[1]!.trim();
      rights = aclMatch[2]!.trim();
    } else {
      const colonIdx = trimmed.lastIndexOf(':(');
      if (colonIdx <= 0) continue;
      principal = trimmed.slice(0, colonIdx).trim();
      rights = trimmed.slice(colonIdx + 1).trim();
    }
    const spaceSplit = principal.split(/\s{2,}/);
    if (spaceSplit.length > 1) {
      principal = spaceSplit[spaceSplit.length - 1]!.trim();
    }
    principals.push(`${principal}:${rights}`);

    const lowerPrincipal = principal.toLowerCase();
    const shortName = lowerPrincipal.includes('\\')
      ? lowerPrincipal.split('\\').pop()!
      : lowerPrincipal;

    if (WINDOWS_BROAD_PRINCIPALS.has(lowerPrincipal) || WINDOWS_BROAD_PRINCIPALS.has(shortName)) {
      issues.push(`Broad group "${principal}" has ACL grant ${rights}`);
      continue;
    }

    const cleanSid = currentUserSid?.trim().toLowerCase() || '';
    const isCurrentUserSid =
      Boolean(cleanSid) &&
      (lowerPrincipal === cleanSid || lowerPrincipal === `*${cleanSid}`);
    const isCurrentUser =
      isCurrentUserSid ||
      (Boolean(cleanUser) && (lowerPrincipal === cleanUser || shortName === cleanUser));

    if (!isCurrentUser) {
      issues.push(`Non-owner account "${principal}" holds ACL grant ${rights}`);
    }
  }

  if (principals.length === 0) {
    issues.push('Could not verify any NTFS ACL entries.');
  }

  return {
    userOnly: issues.length === 0,
    summary: principals.join('; ') || 'No ACL entries inspected',
    issues,
  };
}

/**
 * Audits POSIX mode & ownership on a sensitive directory so group/world bits are zero.
 */
export function auditPosixMode(
  mode: number,
  uid: number,
  expectedUid?: number,
): { userOnly: boolean; summary: string; issues: string[] } {
  const permBits = mode & 0o777;
  const octal = permBits.toString(8).padStart(4, '0');
  const issues: string[] = [];
  if ((permBits & 0o077) !== 0) {
    issues.push(`Directory permissions ${octal} allow group or world access (expected 0700).`);
  }
  if (expectedUid !== undefined && uid !== expectedUid) {
    issues.push(`Directory UID ${uid} does not match current process UID ${expectedUid}.`);
  }
  return {
    userOnly: issues.length === 0,
    summary: `mode ${octal}, uid ${uid}`,
    issues,
  };
}

/**
 * Audits permissions of one local data/key directory cleanly on Windows or POSIX.
 */
export function auditLocalFolderPermissions(
  label: string,
  dirPath: string,
): LocalStorageFolderCheck {
  const resolved = path.resolve(dirPath);
  let lst: ReturnType<typeof lstatSync>;
  try {
    lst = lstatSync(resolved);
  } catch {
    return {
      label,
      path: resolved,
      exists: false,
      userOnly: false,
      summary: 'Directory does not exist yet',
      issues: ['Directory has not been created yet.'],
    };
  }

  if (lst.isSymbolicLink()) {
    return {
      label,
      path: resolved,
      exists: true,
      userOnly: false,
      summary: 'Symbolic link / reparse point detected',
      issues: ['Storage directory must not be a symbolic link or junction.'],
    };
  }

  if (process.platform !== 'win32') {
    const currentUid = typeof process.getuid === 'function' ? process.getuid() : lst.uid;
    const audited = auditPosixMode(lst.mode, lst.uid, currentUid);
    return {
      label,
      path: resolved,
      exists: true,
      userOnly: audited.userOnly,
      summary: audited.summary,
      issues: audited.issues,
    };
  }

  try {
    const stdout = execFileSync('icacls', [resolved], {
      encoding: 'utf8',
      windowsHide: true,
      timeout: 5_000,
    });
    let username = process.env.USERNAME ?? null;
    try {
      username = userInfo().username || username;
    } catch {
      // Fallback to USERNAME env.
    }
    const audited = auditWindowsAclOutput(
      stdout,
      username,
      resolved,
      getCurrentWindowsUserSid(),
    );
    return {
      label,
      path: resolved,
      exists: true,
      userOnly: audited.userOnly,
      summary: audited.summary,
      issues: audited.issues,
    };
  } catch (err) {
    return {
      label,
      path: resolved,
      exists: true,
      userOnly: false,
      summary: 'icacls audit failed',
      issues: [err instanceof Error ? err.message : 'Unable to inspect Windows ACLs.'],
    };
  }
}

/**
 * Audits all control-plane storage folders (`dataDir`, key directory, setup token directory)
 * to confirm user/service-only filesystem permissions.
 */
export function auditLocalStorageSecurity(paths: {
  dataDir: string;
  masterKeyPath: string;
  setupTokenPath: string;
}): LocalStorageSecurityStatus {
  const seen = new Set<string>();
  const targets: Array<{ label: string; dirPath: string }> = [
    { label: 'Control Plane Data Directory', dirPath: paths.dataDir },
    { label: 'Master Encryption Key Directory', dirPath: path.dirname(paths.masterKeyPath) },
    { label: 'Bootstrap Setup Token Directory', dirPath: path.dirname(paths.setupTokenPath) },
  ];

  const folders: LocalStorageFolderCheck[] = [];
  for (const target of targets) {
    const resolved = path.resolve(target.dirPath);
    if (seen.has(resolved)) continue;
    seen.add(resolved);
    folders.push(auditLocalFolderPermissions(target.label, resolved));
  }

  return {
    userOnlyOk: folders.every((f) => f.userOnly),
    checkedAt: new Date().toISOString(),
    folders,
  };
}

/**
 * Securely overwrites and deletes an optional regular file on disk when erasing local state.
 * Symlinks/reparse points are unlinked directly without zero-filling or touching their target.
 */
export function wipeLocalFileIfPresent(filePath: string): boolean {
  let st: ReturnType<typeof lstatSync>;
  try {
    st = lstatSync(filePath);
  } catch {
    return false;
  }

  try {
    if (st.isSymbolicLink()) {
      unlinkSync(filePath);
      return true;
    }
    if (st.isFile() && st.size > 0 && st.size <= 8 * 1024 * 1024) {
      writeFileSync(filePath, Buffer.alloc(st.size, 0));
    }
    unlinkSync(filePath);
    return true;
  } catch {
    return false;
  }
}

/**
 * Deletes the primary SQLite database and companion `-wal`, `-shm`, and `-journal` files
 * cleanly after the DB connection has been closed.
 */
export function deleteSqliteDatabaseFiles(dbPath: string): string[] {
  if (!dbPath || dbPath === ':memory:' || dbPath.startsWith('file:')) {
    return [];
  }
  const wiped: string[] = [];
  for (const suffix of ['', '-wal', '-shm', '-journal']) {
    const candidate = `${dbPath}${suffix}`;
    if (wipeLocalFileIfPresent(candidate)) {
      wiped.push(path.basename(candidate));
    }
  }
  return wiped;
}

export interface LoadOrCreateVaultOptions {
  masterKeyEnv?: string;
  masterKeyPath: string;
}

/**
 * AES-256-GCM secrets vault for encrypting OCI private keys, TOTP secrets,
 * HNMO host tokens, and sensitive rollback payloads at rest.
 */
export class CryptoVault {
  private readonly masterKey: Buffer;

  constructor(masterKey: Buffer) {
    if (!Buffer.isBuffer(masterKey) || masterKey.length !== KEY_BYTES) {
      throw new Error(`CryptoVault requires a ${KEY_BYTES}-byte Buffer key`);
    }
    this.masterKey = Buffer.from(masterKey);
  }

  /**
   * Loads the 32-byte master key from `masterKeyEnv` (or `process.env.DKTX_MASTER_KEY`
   * if `masterKeyEnv` is omitted), or reads/generates the key file at `masterKeyPath`
   * with owner-only permissions (`0o600` on POSIX, restricted NTFS ACLs on Windows).
   */
  static loadOrCreate(options: LoadOrCreateVaultOptions): CryptoVault {
    const rawEnv = Object.hasOwn(options, 'masterKeyEnv')
      ? options.masterKeyEnv
      : process.env.DKTX_MASTER_KEY;

    if (rawEnv && rawEnv.trim().length > 0) {
      return new CryptoVault(parseMasterKey(rawEnv));
    }

    const { masterKeyPath } = options;
    assertNotSymlink(masterKeyPath);
    if (existsSync(masterKeyPath)) {
      const fileContent = readFileSync(masterKeyPath, 'utf8');
      return new CryptoVault(parseMasterKey(fileContent));
    }

    const keyDir = dirname(masterKeyPath);
    assertNotSymlink(keyDir);
    mkdirSync(keyDir, { recursive: true });
    if (path.resolve(keyDir) !== path.resolve(tmpdir())) {
      restrictDirectoryPermissions(keyDir);
    }
    const generated = randomBytes(KEY_BYTES);
    const encoded = generated.toString('base64');

    try {
      writeFileSync(masterKeyPath, `${encoded}\n`, {
        encoding: 'utf8',
        mode: 0o600,
        flag: 'wx',
      });
      restrictSecretFilePermissions(masterKeyPath);
      return new CryptoVault(generated);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'EEXIST') {
        const existing = readFileSync(masterKeyPath, 'utf8');
        return new CryptoVault(parseMasterKey(existing));
      }
      throw err;
    }
  }

  /**
   * Encrypts UTF-8 plaintext into `v1:<iv_b64>:<tag_b64>:<ct_b64>`.
   */
  encrypt(plaintext: string): string {
    const iv = randomBytes(IV_BYTES);
    const cipher = createCipheriv('aes-256-gcm', this.masterKey, iv);
    const ciphertext = Buffer.concat([
      cipher.update(plaintext, 'utf8'),
      cipher.final(),
    ]);
    const tag = cipher.getAuthTag();
    return `${CIPHERTEXT_VERSION}:${iv.toString('base64')}:${tag.toString('base64')}:${ciphertext.toString('base64')}`;
  }

  /**
   * Decrypts a `v1:<iv_b64>:<tag_b64>:<ct_b64>` payload and verifies its GCM auth tag.
   */
  decrypt(payload: string): string {
    const parts = payload.split(':');
    if (parts.length !== 4 || parts[0] !== CIPHERTEXT_VERSION) {
      throw new Error('Unsupported or malformed encrypted payload');
    }

    const iv = Buffer.from(parts[1], 'base64');
    const tag = Buffer.from(parts[2], 'base64');
    const ciphertext = Buffer.from(parts[3], 'base64');

    if (iv.length !== IV_BYTES || tag.length !== AUTH_TAG_BYTES) {
      throw new Error('Invalid encrypted payload metadata lengths');
    }

    const decipher = createDecipheriv('aes-256-gcm', this.masterKey, iv);
    decipher.setAuthTag(tag);
    const plaintext = Buffer.concat([
      decipher.update(ciphertext),
      decipher.final(),
    ]);
    return plaintext.toString('utf8');
  }

  /**
   * Masks an OCID (or generic identifier) keeping its prefix and last 6 characters.
   */
  static maskOcid(ocid: string): string {
    if (!ocid) return '';
    const trimmed = ocid.trim();
    if (!trimmed) return '';

    const lastDot = trimmed.lastIndexOf('.');
    if (trimmed.startsWith('ocid1.') && lastDot > 0) {
      const prefix = trimmed.slice(0, lastDot + 1);
      const uniquePart = trimmed.slice(lastDot + 1);
      if (uniquePart.length <= 6) {
        return `${prefix}***`;
      }
      return `${prefix}***${uniquePart.slice(-6)}`;
    }

    if (trimmed.length <= 10) {
      return '***';
    }
    const prefixLen = Math.min(8, trimmed.length - 6);
    return `${trimmed.slice(0, prefixLen)}***${trimmed.slice(-6)}`;
  }

  /**
   * Deeply clones an arbitrary value while redacting any object keys matching sensitive
   * secret patterns and stripping PEM private key blocks from strings.
   */
  static redactObject<T>(val: T): T {
    return redactValue(val, new WeakSet<object>()) as T;
  }

  /**
   * Zeros the in-memory AES master key buffer when wiping local control-plane state.
   */
  destroy(): void {
    this.masterKey.fill(0);
  }
}
