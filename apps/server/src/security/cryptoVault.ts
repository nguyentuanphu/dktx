import { execFileSync } from 'node:child_process';
import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
} from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from 'node:fs';
import { userInfo } from 'node:os';
import { dirname } from 'node:path';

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

/**
 * Restricts secret file access to the current owner (POSIX `0o600` or best-effort
 * NTFS ACL inheritance removal on Windows Server).
 */
export function restrictSecretFilePermissions(filePath: string): void {
  if (process.platform !== 'win32') {
    chmodSync(filePath, 0o600);
    return;
  }

  try {
    const username = userInfo().username?.trim();
    const account =
      process.env.USERDOMAIN && username
        ? `${process.env.USERDOMAIN}\\${username}`
        : username;
    const grants = ['*S-1-5-18:(F)', '*S-1-5-32-544:(F)'];
    if (account) {
      grants.push(`${account}:(F)`);
    }
    execFileSync(
      'icacls',
      [filePath, '/inheritance:r', '/grant:r', ...grants],
      { stdio: 'ignore', windowsHide: true, timeout: 5_000 },
    );
  } catch {
    // Best-effort under restricted sandboxes; documented manual ACL steps still apply.
  }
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
    if (existsSync(masterKeyPath)) {
      const fileContent = readFileSync(masterKeyPath, 'utf8');
      return new CryptoVault(parseMasterKey(fileContent));
    }

    mkdirSync(dirname(masterKeyPath), { recursive: true });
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
}
