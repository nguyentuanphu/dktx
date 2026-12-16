import {
  createHash,
  createHmac,
  randomBytes,
  scryptSync,
  timingSafeEqual,
} from 'node:crypto';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorTransportFuture,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
  type VerifiedAuthenticationResponse,
  type VerifiedRegistrationResponse,
  type WebAuthnCredential,
} from '@simplewebauthn/server';

const SCRYPT_N = 16_384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 64;
const SCRYPT_MAXMEM = 64 * 1024 * 1024;

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const TOTP_STEP_SECONDS = 30;
const TOTP_DIGITS = 6;
const DEFAULT_CHALLENGE_TTL_MS = 5 * 60 * 1000;
const MAX_CHALLENGE_ENTRIES = 10_000;

export interface PasswordStrengthResult {
  valid: boolean;
  reason?: string;
}

/**
 * Enforces >= 12 characters and at least 3 character classes (lowercase, uppercase, digit, symbol).
 */
export function validatePasswordStrength(password: string): PasswordStrengthResult {
  if (typeof password !== 'string' || password.length < 12) {
    return {
      valid: false,
      reason: 'Password must be at least 12 characters long.',
    };
  }
  if (password.length > 256) {
    return {
      valid: false,
      reason: 'Password must not exceed 256 characters.',
    };
  }

  let classes = 0;
  if (/[a-z]/.test(password)) classes += 1;
  if (/[A-Z]/.test(password)) classes += 1;
  if (/[0-9]/.test(password)) classes += 1;
  if (/[^A-Za-z0-9]/.test(password)) classes += 1;

  if (classes < 3) {
    return {
      valid: false,
      reason:
        'Password must include characters from at least 3 of: lowercase, uppercase, digits, symbols.',
    };
  }

  return { valid: true };
}

/**
 * Hashes a password with random 16-byte salt and `scryptSync`.
 */
export function hashPassword(password: string): string {
  const salt = randomBytes(16);
  const derived = scryptSync(password, salt, SCRYPT_KEYLEN, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: SCRYPT_MAXMEM,
  });
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString('base64')}$${derived.toString('base64')}`;
}

/**
 * Verifies a plaintext password against a stored `scrypt$...` hash using `timingSafeEqual`.
 */
export function verifyPassword(password: string, stored: string): boolean {
  if (typeof password !== 'string' || typeof stored !== 'string') {
    return false;
  }
  const parts = stored.split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') {
    return false;
  }

  const n = Number(parts[1]);
  const r = Number(parts[2]);
  const p = Number(parts[3]);
  if (
    !Number.isInteger(n) ||
    !Number.isInteger(r) ||
    !Number.isInteger(p) ||
    n < 1024 ||
    n > 131_072 ||
    (n & (n - 1)) !== 0 ||
    r < 1 ||
    r > 32 ||
    p < 1 ||
    p > 8
  ) {
    return false;
  }

  const salt = Buffer.from(parts[4], 'base64');
  const expectedHash = Buffer.from(parts[5], 'base64');
  if (salt.length < 8 || expectedHash.length < 16) {
    return false;
  }

  const derived = scryptSync(password, salt, expectedHash.length, {
    N: n,
    r: r,
    p: p,
    maxmem: SCRYPT_MAXMEM,
  });

  if (derived.length !== expectedHash.length) {
    return false;
  }
  return timingSafeEqual(derived, expectedHash);
}

function base32Encode(data: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = '';

  for (const byte of data) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

function base32Decode(input: string): Buffer {
  const cleaned = input.replace(/[\s=-]+/g, '').toUpperCase();
  if (!cleaned) {
    throw new Error('Empty Base32 secret');
  }

  let bits = 0;
  let value = 0;
  const out: number[] = [];

  for (const ch of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new Error('Invalid Base32 character in TOTP secret');
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/**
 * Generates a 160-bit Base32 TOTP secret (RFC 6238 / RFC 4226).
 */
export function generateTotpSecret(bytes = 20): string {
  return base32Encode(randomBytes(bytes));
}

export interface TotpUriOptions {
  secretBase32: string;
  loginName: string;
  issuer?: string;
}

/**
 * Builds an `otpauth://totp/...` URI compatible with standard authenticator apps.
 */
export function buildTotpUri({
  secretBase32,
  loginName,
  issuer = 'dktx',
}: TotpUriOptions): string {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(loginName)}`;
  const params = new URLSearchParams({
    secret: secretBase32,
    issuer,
    algorithm: 'SHA1',
    digits: String(TOTP_DIGITS),
    period: String(TOTP_STEP_SECONDS),
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

/**
 * Computes the 6-digit RFC 6238 HMAC-SHA1 TOTP code for a given 30s time step.
 */
export function computeTotpCode(secretBase32: string, step: number): string {
  if (!Number.isInteger(step) || step < 0) {
    throw new Error('TOTP step must be a non-negative integer');
  }
  const key = base32Decode(secretBase32);
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step), 0);

  const hmac = createHmac('sha1', key).update(counter).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  return (binary % 1_000_000).toString().padStart(TOTP_DIGITS, '0');
}

export interface TotpVerifyResult {
  valid: boolean;
  matchedStep: number | null;
}

/**
 * Verifies a 6-digit TOTP code across a +/- 1 time-step window (30s steps, SHA-1).
 * Strictly enforces `matchedStep > lastAcceptedStep` to prevent TOTP replay within
 * the same or earlier 30-second window.
 */
export function verifyTotpCode(
  secretBase32: string,
  code: string,
  lastAcceptedStep: number,
  nowMs: number = Date.now(),
): TotpVerifyResult {
  if (typeof code !== 'string') {
    return { valid: false, matchedStep: null };
  }
  const normalized = code.replace(/\s+/g, '');
  if (!/^\d{6}$/.test(normalized)) {
    return { valid: false, matchedStep: null };
  }

  const candidateBuf = Buffer.from(normalized, 'utf8');
  const currentStep = Math.floor(nowMs / 1000 / TOTP_STEP_SECONDS);

  let matchedStep: number | null = null;
  for (const delta of [-1, 0, 1]) {
    const step = currentStep + delta;
    if (step < 0 || step <= lastAcceptedStep) {
      continue;
    }
    const expected = computeTotpCode(secretBase32, step);
    const expectedBuf = Buffer.from(expected, 'utf8');
    if (
      expectedBuf.length === candidateBuf.length &&
      timingSafeEqual(expectedBuf, candidateBuf) &&
      matchedStep === null
    ) {
      matchedStep = step;
    }
  }

  return matchedStep !== null
    ? { valid: true, matchedStep }
    : { valid: false, matchedStep: null };
}

/**
 * Generates single-use recovery codes formatted as `XXXXX-XXXXX`.
 */
export function generateRecoveryCodes(count = 8): string[] {
  const codes: string[] = [];
  for (let i = 0; i < count; i += 1) {
    const raw = randomBytes(5).toString('hex').toUpperCase();
    codes.push(`${raw.slice(0, 5)}-${raw.slice(5, 10)}`);
  }
  return codes;
}

/**
 * Normalizes and SHA-256 hashes a recovery code for storage.
 */
export function hashRecoveryCode(code: string): string {
  const normalized = code.replace(/[\s-]+/g, '').toUpperCase();
  return createHash('sha256').update(normalized, 'utf8').digest('hex');
}

export interface RecoveryConsumeResult {
  valid: boolean;
  remainingHashes: string[];
}

/**
 * Checks a recovery code against stored SHA-256 hashes using `timingSafeEqual`
 * and removes the consumed hash from `remainingHashes` when matched.
 */
export function verifyAndConsumeRecoveryCode(
  code: string,
  storedHashes: readonly string[],
): RecoveryConsumeResult {
  if (typeof code !== 'string' || code.trim().length === 0) {
    return { valid: false, remainingHashes: [...storedHashes] };
  }

  const candidateBuf = Buffer.from(hashRecoveryCode(code), 'hex');
  let matchedIndex = -1;

  for (let i = 0; i < storedHashes.length; i += 1) {
    const storedHex = storedHashes[i];
    if (typeof storedHex !== 'string' || storedHex.length !== 64) {
      continue;
    }
    const storedBuf = Buffer.from(storedHex, 'hex');
    if (
      storedBuf.length === candidateBuf.length &&
      timingSafeEqual(storedBuf, candidateBuf) &&
      matchedIndex === -1
    ) {
      matchedIndex = i;
    }
  }

  if (matchedIndex === -1) {
    return { valid: false, remainingHashes: [...storedHashes] };
  }

  const remainingHashes = storedHashes.filter((_, idx) => idx !== matchedIndex);
  return { valid: true, remainingHashes };
}

/**
 * Generates a cryptographically secure URL-safe random token.
 */
export function generateRandomToken(bytes = 32): string {
  return randomBytes(bytes).toString('base64url');
}

/**
 * Computes the SHA-256 hex digest of a session or pairing token.
 */
export function hashToken(token: string): string {
  return createHash('sha256').update(token, 'utf8').digest('hex');
}

export type ChallengePurpose = 'register' | 'authenticate' | 'stepup';

export interface StoredChallenge {
  challenge: string;
  userId?: string;
  purpose: ChallengePurpose;
  expiresAtMs: number;
}

/**
 * Short-lived single-use in-memory WebAuthn challenge map with TTL eviction.
 */
export class ChallengeStore {
  private readonly entries = new Map<string, StoredChallenge>();

  setChallenge(
    key: string,
    data: { challenge: string; userId?: string; purpose?: ChallengePurpose },
    ttlMs: number = DEFAULT_CHALLENGE_TTL_MS,
    nowMs: number = Date.now(),
  ): void {
    if (this.entries.size >= MAX_CHALLENGE_ENTRIES) {
      this.prune(nowMs);
    }
    this.entries.set(key, {
      challenge: data.challenge,
      userId: data.userId,
      purpose: data.purpose ?? 'authenticate',
      expiresAtMs: nowMs + ttlMs,
    });
  }

  consumeChallenge(
    key: string,
    expectedPurpose?: ChallengePurpose,
    nowMs: number = Date.now(),
  ): StoredChallenge | null {
    const entry = this.entries.get(key);
    this.entries.delete(key);
    if (!entry) {
      return null;
    }
    if (nowMs > entry.expiresAtMs) {
      return null;
    }
    if (expectedPurpose && entry.purpose !== expectedPurpose) {
      return null;
    }
    return entry;
  }

  prune(nowMs: number = Date.now()): number {
    let removed = 0;
    for (const [key, entry] of this.entries.entries()) {
      if (nowMs > entry.expiresAtMs) {
        this.entries.delete(key);
        removed += 1;
      }
    }
    return removed;
  }
}

const defaultChallengeStore = new ChallengeStore();

/**
 * Stores a short-lived WebAuthn challenge in the default in-memory challenge map.
 */
export function setChallenge(
  key: string,
  data: { challenge: string; userId?: string; purpose?: ChallengePurpose },
  ttlMs: number = DEFAULT_CHALLENGE_TTL_MS,
  nowMs: number = Date.now(),
): void {
  defaultChallengeStore.setChallenge(key, data, ttlMs, nowMs);
}

/**
 * Atomically consumes a stored WebAuthn challenge (single-use and TTL-checked).
 */
export function consumeChallenge(
  key: string,
  expectedPurpose?: ChallengePurpose,
  nowMs: number = Date.now(),
): StoredChallenge | null {
  return defaultChallengeStore.consumeChallenge(key, expectedPurpose, nowMs);
}

export interface CreatePasskeyRegistrationOptionsInput {
  rpName: string;
  rpID: string;
  userId: string;
  loginName: string;
  excludeCredentials?: Array<{
    id: string;
    transports?: AuthenticatorTransportFuture[];
  }>;
  timeout?: number;
}

export function createPasskeyRegistrationOptions(
  opts: CreatePasskeyRegistrationOptionsInput,
): Promise<PublicKeyCredentialCreationOptionsJSON> {
  return generateRegistrationOptions({
    rpName: opts.rpName,
    rpID: opts.rpID,
    userID: new TextEncoder().encode(opts.userId),
    userName: opts.loginName,
    userDisplayName: opts.loginName,
    timeout: opts.timeout ?? 60_000,
    attestationType: 'none',
    excludeCredentials: opts.excludeCredentials,
    authenticatorSelection: {
      residentKey: 'preferred',
      userVerification: 'required',
    },
  });
}

export interface VerifyPasskeyRegistrationInput {
  response: RegistrationResponseJSON;
  expectedChallenge: string;
  expectedOrigin: string | string[];
  expectedRPID: string | string[];
  requireUserVerification?: boolean;
}

export function verifyPasskeyRegistration(
  opts: VerifyPasskeyRegistrationInput,
): Promise<VerifiedRegistrationResponse> {
  return verifyRegistrationResponse({
    response: opts.response,
    expectedChallenge: opts.expectedChallenge,
    expectedOrigin: opts.expectedOrigin,
    expectedRPID: opts.expectedRPID,
    requireUserVerification: opts.requireUserVerification ?? true,
  });
}

export interface CreatePasskeyAuthenticationOptionsInput {
  rpID: string;
  allowCredentials?: Array<{
    id: string;
    transports?: AuthenticatorTransportFuture[];
  }>;
  userVerification?: 'required' | 'preferred' | 'discouraged';
  timeout?: number;
}

export function createPasskeyAuthenticationOptions(
  opts: CreatePasskeyAuthenticationOptionsInput,
): Promise<PublicKeyCredentialRequestOptionsJSON> {
  return generateAuthenticationOptions({
    rpID: opts.rpID,
    allowCredentials: opts.allowCredentials,
    userVerification: opts.userVerification ?? 'required',
    timeout: opts.timeout ?? 60_000,
  });
}

export interface VerifyPasskeyAuthenticationInput {
  response: AuthenticationResponseJSON;
  expectedChallenge: string;
  expectedOrigin: string | string[];
  expectedRPID: string | string[];
  credential: WebAuthnCredential;
  requireUserVerification?: boolean;
}

export function verifyPasskeyAuthentication(
  opts: VerifyPasskeyAuthenticationInput,
): Promise<VerifiedAuthenticationResponse> {
  return verifyAuthenticationResponse({
    response: opts.response,
    expectedChallenge: opts.expectedChallenge,
    expectedOrigin: opts.expectedOrigin,
    expectedRPID: opts.expectedRPID,
    credential: opts.credential,
    requireUserVerification: opts.requireUserVerification ?? true,
  });
}

export {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorTransportFuture,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
  type VerifiedAuthenticationResponse,
  type VerifiedRegistrationResponse,
  type WebAuthnCredential,
};
