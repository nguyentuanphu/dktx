import {
  createHash,
  createPublicKey,
  randomBytes,
  timingSafeEqual,
  verify as edVerify,
  type KeyObject,
} from 'node:crypto';
import type { Request } from 'express';
import {
  DEFAULT_HVR_HUB_ORIGIN,
  HVR_HUB_AUTH_PURPOSE,
  HVR_HUB_AUTH_SIGN_DOMAIN,
  isLoopbackHost,
  type GoogleAuthConfigSummary,
} from '@dktx/shared';
import type { ServerConfig } from '../config.js';
import type {
  KvConfigRepository,
  UserAuthRecord,
  UsersRepository,
} from '../db/repositories.js';

// Dedicated Hub 'hvr-auth' Ed25519 key pinned for verifying signed identity assertions
// from https://hnmo.au (separate from admin-auth, hub-link, and the HVR release manifest key).
// Override in tests or host env via DKTX_HUB_AUTH_KEY_ID + DKTX_HUB_AUTH_PUBLIC_KEY_PEM.
export const PINNED_HVR_AUTH_KEY_ID = 'ac1399b3b9595d3c';
export const PINNED_HVR_AUTH_PUBLIC_KEY_PEM = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAWBgI8rzrbv4iVlUrnVJ8niBXVzsVF4oHeVxnxnkd3hk=
-----END PUBLIC KEY-----`;
const PLACEHOLDER_MARKER = 'REPLACE_WITH_LIVE_HUB';

export const KV_GOOGLE_ENABLED = 'auth.google.enabled';
export const KV_GOOGLE_CLIENT_ID_LEGACY = 'auth.google.client_id';
export const KV_GOOGLE_CLIENT_SECRET_LEGACY = 'auth.google.client_secret';

const SAFE_TOKEN_RE = /^[A-Za-z0-9._~-]{16,256}$/;
const MAX_EXCHANGE_RESPONSE_BYTES = 8 * 1024;
const MAX_ASSERTION_LIFETIME_SEC = 600;
const MAX_CONSUMED_ASSERTION_ENTRIES = 5000;

// Bounded single-use assertion replay cache across active short-lived Hub assertions.
const consumedAssertionDigests = new Map<string, number>();

function recordSingleUseAssertion(
  rawDigestInput: string,
  expSec: number,
  jti: string,
  nonce: string,
): boolean {
  const assertionDigest = createHash('sha256').update(rawDigestInput).digest('hex');
  const jtiKey = `jti:${createHash('sha256').update(jti.trim()).digest('hex')}`;
  const nonceKey = `nonce:${createHash('sha256').update(nonce).digest('hex')}`;
  if (
    consumedAssertionDigests.has(assertionDigest) ||
    consumedAssertionDigests.has(jtiKey) ||
    consumedAssertionDigests.has(nonceKey)
  ) {
    return false;
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (consumedAssertionDigests.size > 1000) {
    for (const [k, exp] of consumedAssertionDigests) {
      if (exp <= nowSec) consumedAssertionDigests.delete(k);
    }
  }
  while (consumedAssertionDigests.size + 3 > MAX_CONSUMED_ASSERTION_ENTRIES) {
    const oldestKey = consumedAssertionDigests.keys().next().value;
    if (oldestKey === undefined) break;
    consumedAssertionDigests.delete(oldestKey);
  }

  const expiry = Math.max(expSec + 60, nowSec + 300);
  consumedAssertionDigests.set(assertionDigest, expiry);
  consumedAssertionDigests.set(jtiKey, expiry);
  consumedAssertionDigests.set(nonceKey, expiry);
  return true;
}

export class HubAuthExchangeError extends Error {
  public readonly code: string;
  public readonly statusCode: number | null;

  constructor(code: string, message: string, statusCode: number | null = null) {
    super(message);
    this.name = 'HubAuthExchangeError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface GoogleHubRuntimeConfig {
  enabled: boolean;
  ready: boolean;
  hubOrigin: string;
  hubIssuer: string;
  startUrl: string;
  exchangeUrl: string;
  publicKeyUrl: string;
  redirectUri: string;
  keyPinned: boolean;
  keyId: string | null;
  publicKeyPem: string | null;
  publicKeyObj: KeyObject | null;
}

export interface VerifiedGoogleClaims {
  sub: string;
  email: string;
  emailVerified: boolean;
  name?: string;
}

export interface HubAuthExchangeResponse {
  ok?: unknown;
  keyId?: unknown;
  payloadB64?: unknown;
  signatureB64?: unknown;
  servers?: unknown;
}

export function sanitizeHubLinkedServers(
  raw: unknown,
): Array<{
  machine: string;
  name: string;
  version: string;
  seasons: string[];
  lastReport: string | null;
}> {
  if (!Array.isArray(raw)) return [];
  const out: Array<{
    machine: string;
    name: string;
    version: string;
    seasons: string[];
    lastReport: string | null;
  }> = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const rec = item as Record<string, unknown>;
    const machine = typeof rec.machine === 'string' ? rec.machine.trim().slice(0, 128) : '';
    if (!machine) continue;
    const name = typeof rec.name === 'string' ? rec.name.trim().slice(0, 120) : '';
    const version = typeof rec.version === 'string' ? rec.version.trim().slice(0, 32) : '';
    const seasons = Array.isArray(rec.seasons)
      ? rec.seasons
          .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
          .map((s) => s.trim().slice(0, 32))
          .slice(0, 16)
      : [];
    const lastReport =
      typeof rec.lastReport === 'string' && rec.lastReport.trim().length > 0
        ? rec.lastReport.trim().slice(0, 64)
        : null;
    out.push({ machine, name, version, seasons, lastReport });
    if (out.length >= 50) break;
  }
  return out;
}

export type GoogleAllowlistLookupResult =
  | {
      status: 'matched';
      user: UserAuthRecord;
      newlyPinned: boolean;
      pendingPinSub?: string;
    }
  | {
      status: 'sub_mismatch';
      user: UserAuthRecord;
    }
  | {
      status: 'not_allowlisted';
    };

let loggedEnvKeyOverrideWarning = false;

function tryLoadPinnedEd25519Key(
  rawPem: string,
  explicitKeyId?: string,
): { keyId: string; publicKeyPem: string; publicKeyObj: KeyObject } | null {
  const trimmedPem = rawPem.trim();
  if (!trimmedPem || trimmedPem.includes(PLACEHOLDER_MARKER)) {
    return null;
  }

  const trimmedKeyId = (explicitKeyId ?? '').trim();
  if (trimmedKeyId.includes(PLACEHOLDER_MARKER)) {
    return null;
  }

  try {
    const publicKeyObj = createPublicKey(trimmedPem);
    if (publicKeyObj.asymmetricKeyType !== 'ed25519') {
      return null;
    }
    const spkiDer = publicKeyObj.export({ type: 'spki', format: 'der' });
    const computedKeyId = createHash('sha256')
      .update(spkiDer)
      .digest('hex')
      .slice(0, 16);
    if (trimmedKeyId && trimmedKeyId.toLowerCase() !== computedKeyId.toLowerCase()) {
      return null;
    }
    const effectiveKeyId = computedKeyId;
    return {
      keyId: effectiveKeyId,
      publicKeyPem: trimmedPem,
      publicKeyObj,
    };
  } catch {
    return null;
  }
}

function normalizeHubBaseOrigin(rawOrigin: string): string {
  const fallback = DEFAULT_HVR_HUB_ORIGIN;
  const trimmed = rawOrigin.trim().replace(/\/+$/, '');
  if (!trimmed) return fallback;
  try {
    const parsed = new URL(trimmed);
    const isHttps = parsed.protocol === 'https:';
    const isLocalHttp = parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname);
    if (!isHttps && !isLocalHttp) {
      return fallback;
    }
    return parsed.origin;
  } catch {
    return fallback;
  }
}

/**
 * Resolves effective Hub-relayed Google Sign-In settings.
 * Disabled by default on fresh installs and upgrades until an Administrator explicitly enables it
 * via Audit & Security (zero host Google OAuth Client ID/Secret required; still fails closed unless
 * a valid non-placeholder Hub Ed25519 key is pinned).
 */
export function resolveGoogleRuntimeConfig(
  config: ServerConfig,
  kvConfig: KvConfigRepository,
  callbackOriginOverride?: string,
): GoogleHubRuntimeConfig {
  const kvEnabled = kvConfig.get(KV_GOOGLE_ENABLED);
  const enabled = kvEnabled === 'true';

  const hubOrigin = normalizeHubBaseOrigin(config.hubOrigin || DEFAULT_HVR_HUB_ORIGIN);
  const hubIssuer = (config.hubIssuer ?? hubOrigin).trim().replace(/\/+$/, '') || hubOrigin;

  const envPub = (process.env.DKTX_HUB_AUTH_PUBLIC_KEY_PEM || '').trim();
  if (envPub && !loggedEnvKeyOverrideWarning) {
    loggedEnvKeyOverrideWarning = true;
    console.warn(
      '[hvr-auth] SECURITY WARNING: Admin-only DKTX_HUB_AUTH_PUBLIC_KEY_PEM override is active; overriding pinned Hub identity public key.',
    );
  }

  const explicitPem = (config.hubAuthPublicKeyPem ?? envPub).trim();
  const explicitKeyIdRaw = config.hubAuthKeyId ?? process.env.DKTX_HUB_AUTH_KEY_ID;
  const explicitKeyId = explicitKeyIdRaw?.trim() || undefined;
  const rawPem = (explicitPem || PINNED_HVR_AUTH_PUBLIC_KEY_PEM).trim();
  const rawKeyId = (explicitPem ? explicitKeyId : (explicitKeyId ?? PINNED_HVR_AUTH_KEY_ID)) ?? '';
  const key = tryLoadPinnedEd25519Key(rawPem, rawKeyId || undefined);

  const baseOrigin = (callbackOriginOverride ?? config.rpOrigin).replace(/\/+$/, '');
  const redirectUri = `${baseOrigin}/api/auth/google/callback`;

  return {
    enabled,
    ready: Boolean(enabled && key),
    hubOrigin,
    hubIssuer,
    startUrl: `${hubOrigin}/api/hvr-auth/start`,
    exchangeUrl: `${hubOrigin}/api/hvr-auth/exchange`,
    publicKeyUrl: `${hubOrigin}/api/hvr-auth/public-key`,
    redirectUri,
    keyPinned: Boolean(key),
    keyId: key?.keyId ?? null,
    publicKeyPem: key?.publicKeyPem ?? null,
    publicKeyObj: key?.publicKeyObj ?? null,
  };
}

/**
 * Resolves a request's callback origin strictly against pre-configured trusted origins
 * (plus localhost/127.0.0.1 loopback equivalence when rpOrigin itself is loopback HTTP)
 * so cookie origin always matches without trusting spoofed Host headers.
 */
export function resolveTrustedCallbackOrigin(
  config: ServerConfig,
  req: Pick<Request, 'headers' | 'socket'>,
): string {
  const defaultOrigin = config.rpOrigin.replace(/\/+$/, '');
  const trusted = new Set<string>([defaultOrigin]);

  const addLoopbackEquivalents = (originStr: string) => {
    try {
      const u = new URL(originStr);
      if (!isLoopbackHost(u.hostname)) return;
      const portPart = u.port ? `:${u.port}` : '';
      trusted.add(`${u.protocol}//localhost${portPart}`);
      trusted.add(`${u.protocol}//127.0.0.1${portPart}`);
    } catch {
      // Ignore malformed origin entry
    }
  };

  addLoopbackEquivalents(defaultOrigin);
  for (const rawAllowed of config.allowedOrigins) {
    try {
      const clean = new URL(rawAllowed.trim()).origin;
      trusted.add(clean);
      addLoopbackEquivalents(clean);
    } catch {
      // Ignore invalid origin entry
    }
  }

  const hostHeader = typeof req.headers.host === 'string' ? req.headers.host.trim() : '';
  if (hostHeader) {
    const isEncrypted = Boolean((req.socket as { encrypted?: boolean } | undefined)?.encrypted);
    const scheme = isEncrypted ? 'https' : 'http';
    const candidate = `${scheme}://${hostHeader}`;
    if (trusted.has(candidate)) {
      return candidate;
    }
    // Check configured scheme for that exact host in trusted set (e.g. TLS proxy)
    for (const allowedOrigin of trusted) {
      try {
        const u = new URL(allowedOrigin);
        if (u.host.toLowerCase() === hostHeader.toLowerCase()) {
          return u.origin;
        }
      } catch {
        // Ignore
      }
    }
  }

  const originHeader =
    typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
  if (originHeader && trusted.has(originHeader)) {
    return originHeader;
  }

  return defaultOrigin;
}

/**
 * Projects runtime Hub-relayed Google Sign-In settings to a safe public summary.
 */
export function toGoogleConfigSummary(
  runtime: GoogleHubRuntimeConfig,
): GoogleAuthConfigSummary {
  return {
    enabled: runtime.enabled,
    ready: runtime.ready,
    mode: 'hub_relay',
    hubOrigin: runtime.hubOrigin,
    keyPinned: runtime.keyPinned,
    keyId: runtime.keyId,
    redirectUri: runtime.redirectUri,
  };
}

/**
 * Generates PKCE S256 verifier/challenge (43 chars base64url) and Hub-compatible `state` and `nonce`.
 */
export function createPkceStateBundle(): {
  codeVerifier: string;
  codeChallenge: string;
  state: string;
  nonce: string;
} {
  const codeVerifier = randomBytes(32).toString('base64url');
  const codeChallenge = createHash('sha256')
    .update(codeVerifier)
    .digest('base64url');
  const state = randomBytes(24).toString('base64url');
  const nonce = randomBytes(24).toString('base64url');
  return { codeVerifier, codeChallenge, state, nonce };
}

/**
 * Builds the `hnmo.au` Hub Google Sign-In relay redirect URL (`GET /api/hvr-auth/start`).
 */
export function buildHubGoogleStartUrl(
  runtime: GoogleHubRuntimeConfig,
  params: {
    codeChallenge: string;
    state: string;
    nonce: string;
    callbackUri?: string;
  },
): string {
  if (
    !SAFE_TOKEN_RE.test(params.state) ||
    !SAFE_TOKEN_RE.test(params.nonce) ||
    !SAFE_TOKEN_RE.test(params.codeChallenge)
  ) {
    throw new Error('Invalid OAuth state, nonce, or PKCE code_challenge token.');
  }
  const url = new URL(runtime.startUrl);
  url.searchParams.set('callback', params.callbackUri ?? runtime.redirectUri);
  url.searchParams.set('state', params.state);
  url.searchParams.set('nonce', params.nonce);
  url.searchParams.set('code_challenge', params.codeChallenge);
  url.searchParams.set('code_challenge_method', 'S256');
  return url.toString();
}

/**
 * Constant-time string comparison for OAuth state and nonce tokens.
 */
export function constantTimeStringEquals(a: string, b: string): boolean {
  const ab = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  return ab.length > 0 && ab.length === bb.length && timingSafeEqual(ab, bb);
}

/**
 * Parses a named cookie value from an incoming HTTP `Cookie` header.
 */
export function readRequestCookie(
  cookieHeader: string | undefined,
  name: string,
): string | null {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const cookieName = part.slice(0, idx).trim();
    if (cookieName === name) {
      const rawValue = part.slice(idx + 1).trim();
      try {
        return decodeURIComponent(rawValue);
      } catch {
        return rawValue;
      }
    }
  }
  return null;
}

function mapHubExchangeFailureCode(
  status: number,
  rawCode: unknown,
  rawError: unknown,
): string {
  const codeText =
    typeof rawCode === 'string'
      ? rawCode.trim().toLowerCase()
      : typeof rawError === 'string'
        ? rawError.trim().toLowerCase()
        : '';

  if (codeText === 'signin_refused' || codeText === 'signin-refused') {
    return 'signin_refused';
  }
  if (codeText === 'account_disabled' || codeText === 'account-disabled') {
    return 'account_disabled';
  }
  if (
    codeText === 'bad_origin' ||
    codeText === 'bad-origin' ||
    codeText === 'invalid_callback' ||
    codeText === 'unregistered_origin' ||
    codeText === 'origin_not_registered' ||
    codeText === 'origin_unregistered'
  ) {
    return 'bad_origin';
  }
  if (
    codeText === 'auth_failed' ||
    codeText === 'sign_in_failed' ||
    codeText === 'sign-in-failed'
  ) {
    return 'auth_failed';
  }
  if (codeText === 'code_expired' || codeText === 'expired') {
    return 'state_expired';
  }
  if (status === 429) {
    return 'rate_limited';
  }
  if (status >= 500) {
    return 'hub_unreachable';
  }
  return 'token_invalid';
}

async function readBoundedExchangeText(res: globalThis.Response, maxBytes: number): Promise<string> {
  const clHeader = res.headers?.get?.('content-length');
  if (clHeader) {
    const parsedLen = Number(clHeader);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      await res.body?.cancel?.().catch(() => {});
      throw new HubAuthExchangeError(
        'token_invalid',
        'Hub exchange response exceeded maximum allowed size.',
        res.status,
      );
    }
  }

  const reader = res.body?.getReader?.();
  if (!reader) {
    const rawText = await res.text();
    if (Buffer.byteLength(rawText, 'utf8') > maxBytes) {
      throw new HubAuthExchangeError(
        'token_invalid',
        'Hub exchange response exceeded maximum allowed size.',
        res.status,
      );
    }
    return rawText;
  }

  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new HubAuthExchangeError(
            'token_invalid',
            'Hub exchange response exceeded maximum allowed size.',
            res.status,
          );
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, totalBytes).toString('utf8');
}

/**
 * Exchanges a single-use opaque Hub relay code (`POST /api/hvr-auth/exchange`) for a
 * domain-separated Ed25519-signed HVR identity assertion.
 */
export async function exchangeHubAuthCode(
  runtime: GoogleHubRuntimeConfig,
  params: {
    code: string;
    callback: string;
    nonce: string;
    codeVerifier: string;
  },
): Promise<HubAuthExchangeResponse> {
  if (!runtime.keyPinned || !runtime.keyId || !runtime.publicKeyObj) {
    throw new HubAuthExchangeError(
      'hub_key_not_pinned',
      'Hub identity public key is not pinned on this Control Plane.',
    );
  }
  if (!params.codeVerifier || !SAFE_TOKEN_RE.test(params.codeVerifier)) {
    throw new HubAuthExchangeError('token_invalid', 'Mandatory PKCE S256 verifier is missing.');
  }

  let res: Response;
  let rawText: string;
  try {
    res = await fetch(runtime.exchangeUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      redirect: 'error',
      body: JSON.stringify({
        code: params.code,
        callback: params.callback,
        nonce: params.nonce,
        verifier: params.codeVerifier,
      }),
      signal: AbortSignal.timeout(8_000),
    });
    rawText = await readBoundedExchangeText(res, MAX_EXCHANGE_RESPONSE_BYTES);
  } catch (err) {
    if (err instanceof HubAuthExchangeError) {
      throw err;
    }
    throw new HubAuthExchangeError(
      'hub_unreachable',
      err instanceof Error
        ? `Cannot reach ${runtime.hubOrigin}: ${err.message}`
        : `Cannot reach ${runtime.hubOrigin}.`,
    );
  }

  let parsed: Record<string, unknown> = {};
  if (rawText.trim().length > 0) {
    try {
      const dec = JSON.parse(rawText) as unknown;
      if (dec && typeof dec === 'object' && !Array.isArray(dec)) {
        parsed = dec as Record<string, unknown>;
      }
    } catch {
      parsed = {};
    }
  }

  if (!res.ok) {
    const mappedCode = mapHubExchangeFailureCode(
      res.status,
      parsed.code,
      parsed.error,
    );
    const msg =
      typeof parsed.message === 'string'
        ? parsed.message
        : typeof parsed.error === 'string'
          ? parsed.error
          : `Hub exchange rejected (${res.status}).`;
    throw new HubAuthExchangeError(mappedCode, msg, res.status);
  }

  return parsed as HubAuthExchangeResponse;
}

/**
 * Verifies an Ed25519-signed HVR identity assertion against the compiled/configured Hub pin,
 * strictly checking key ID, domain prefix (`HNMO-HVR-IDENTITY-V1\n`), purpose (`hvr-google-signin-v1`),
 * issuer, callback audience, constant-time nonce, validity window (`nbf`/`exp`), verified email, and replay.
 */
export function verifyHubIdentityAssertion(
  runtime: GoogleHubRuntimeConfig,
  envelope: HubAuthExchangeResponse,
  expected: {
    expectedCallback: string;
    expectedNonce: string;
  },
): VerifiedGoogleClaims {
  if (!runtime.keyPinned || !runtime.keyId || !runtime.publicKeyObj) {
    throw new HubAuthExchangeError(
      'hub_key_not_pinned',
      'Hub Google identity public key is not pinned.',
    );
  }
  if (!expected.expectedNonce || !expected.expectedNonce.trim()) {
    throw new HubAuthExchangeError('token_invalid', 'Single-use nonce is required.');
  }
  if (envelope.ok !== true) {
    throw new HubAuthExchangeError('token_invalid', 'Hub exchange response was not ok.');
  }

  const envKeyId = typeof envelope.keyId === 'string' ? envelope.keyId.trim() : '';
  if (!envKeyId || envKeyId.toLowerCase() !== runtime.keyId.toLowerCase()) {
    throw new HubAuthExchangeError(
      'token_invalid',
      'Hub identity assertion keyId does not match pinned HVR Hub key.',
    );
  }

  const payloadB64 = typeof envelope.payloadB64 === 'string' ? envelope.payloadB64.trim() : '';
  const signatureB64 =
    typeof envelope.signatureB64 === 'string' ? envelope.signatureB64.trim() : '';
  if (!payloadB64 || !signatureB64) {
    throw new HubAuthExchangeError(
      'token_invalid',
      'Hub identity assertion is missing payloadB64 or signatureB64.',
    );
  }

  const sigBytes = Buffer.from(signatureB64, 'base64url');
  if (sigBytes.length !== 64 || sigBytes.toString('base64url') !== signatureB64) {
    throw new HubAuthExchangeError(
      'token_invalid',
      'Hub identity assertion Ed25519 signature encoding is invalid.',
    );
  }

  const payloadBytes = Buffer.from(payloadB64, 'base64url');
  if (
    payloadBytes.length === 0 ||
    payloadBytes.length > MAX_EXCHANGE_RESPONSE_BYTES ||
    payloadBytes.toString('base64url') !== payloadB64
  ) {
    throw new HubAuthExchangeError(
      'token_invalid',
      'Hub identity assertion payload encoding is invalid.',
    );
  }

  const signedMessage = Buffer.concat([
    Buffer.from(HVR_HUB_AUTH_SIGN_DOMAIN, 'utf8'),
    payloadBytes,
  ]);
  if (!edVerify(null, signedMessage, runtime.publicKeyObj, sigBytes)) {
    throw new HubAuthExchangeError(
      'token_invalid',
      'Hub identity assertion Ed25519 signature verification failed.',
    );
  }

  let claims: Record<string, unknown>;
  try {
    const parsed = JSON.parse(payloadBytes.toString('utf8')) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('not object');
    }
    claims = parsed as Record<string, unknown>;
  } catch {
    throw new HubAuthExchangeError(
      'token_invalid',
      'Hub identity assertion payload is not valid JSON.',
    );
  }

  if (claims.schemaVersion !== 1) {
    throw new HubAuthExchangeError('token_invalid', 'Unsupported assertion schemaVersion.');
  }
  if (claims.purpose !== HVR_HUB_AUTH_PURPOSE) {
    throw new HubAuthExchangeError(
      'token_invalid',
      'Hub identity assertion purpose mismatch (cross-purpose token refused).',
    );
  }

  const claimKeyId = typeof claims.keyId === 'string' ? claims.keyId.trim() : '';
  if (!claimKeyId || claimKeyId.toLowerCase() !== runtime.keyId.toLowerCase()) {
    throw new HubAuthExchangeError(
      'token_invalid',
      'Signed claim keyId does not match pinned HVR Hub key.',
    );
  }

  const iss = typeof claims.iss === 'string' ? claims.iss.trim().replace(/\/+$/, '') : '';
  if (!iss || iss !== runtime.hubIssuer) {
    throw new HubAuthExchangeError(
      'token_invalid',
      'Hub identity assertion issuer mismatch.',
    );
  }

  const aud = typeof claims.aud === 'string' ? claims.aud.trim() : '';
  if (!aud || aud !== expected.expectedCallback) {
    throw new HubAuthExchangeError(
      'token_invalid',
      'Hub identity assertion callback audience mismatch.',
    );
  }

  const claimNonce = typeof claims.nonce === 'string' ? claims.nonce : '';
  if (!claimNonce || !constantTimeStringEquals(claimNonce, expected.expectedNonce)) {
    throw new HubAuthExchangeError(
      'token_invalid',
      'Hub identity assertion nonce mismatch.',
    );
  }

  if (claims.emailVerified !== true) {
    throw new HubAuthExchangeError(
      'token_invalid',
      'Hub Google email must be verified.',
    );
  }

  const sub = typeof claims.sub === 'string' ? claims.sub.trim() : '';
  const email = typeof claims.email === 'string' ? claims.email.trim().toLowerCase() : '';
  if (!sub || !email || !email.includes('@')) {
    throw new HubAuthExchangeError(
      'token_invalid',
      'Hub identity assertion is missing sub or verified email.',
    );
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof claims.iat !== 'number' || !Number.isFinite(claims.iat)) {
    throw new HubAuthExchangeError('token_invalid', 'Hub identity assertion missing iat.');
  }
  if (typeof claims.nbf !== 'number' || !Number.isFinite(claims.nbf)) {
    throw new HubAuthExchangeError('token_invalid', 'Hub identity assertion missing nbf.');
  }
  if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp)) {
    throw new HubAuthExchangeError('token_invalid', 'Hub identity assertion missing exp.');
  }

  if (claims.iat > nowSec + 30) {
    throw new HubAuthExchangeError('token_invalid', 'Hub identity assertion issued in the future (iat).');
  }
  if (nowSec + 30 < claims.nbf) {
    throw new HubAuthExchangeError('token_invalid', 'Hub identity assertion is not yet valid (nbf).');
  }
  if (claims.exp <= nowSec - 30) {
    throw new HubAuthExchangeError('token_invalid', 'Hub identity assertion has expired (exp).');
  }
  if (claims.exp < claims.nbf) {
    throw new HubAuthExchangeError('token_invalid', 'Hub identity assertion exp precedes nbf.');
  }
  if (claims.exp < claims.iat || claims.exp - claims.iat > MAX_ASSERTION_LIFETIME_SEC) {
    throw new HubAuthExchangeError(
      'token_invalid',
      'Hub identity assertion validity window is outside permitted bounds.',
    );
  }

  const jti = typeof claims.jti === 'string' ? claims.jti.trim() : '';
  if (!jti) {
    throw new HubAuthExchangeError('token_invalid', 'Hub identity assertion missing jti.');
  }

  if (!recordSingleUseAssertion(`${payloadB64}.${signatureB64}`, claims.exp, jti, claimNonce)) {
    throw new HubAuthExchangeError(
      'token_invalid',
      'Hub identity assertion replay detected; sign in again.',
    );
  }

  return {
    sub,
    email,
    emailVerified: true,
    name: typeof claims.name === 'string' ? claims.name : undefined,
  };
}

/**
 * Matches verified Google claims against explicitly allowlisted `dktx` users only.
 * Links strictly by pinned `google_sub` or admin-set `google_email` (never by local `loginName`).
 * Never auto-provisions arbitrary unknown Google accounts.
 */
export function matchAndPinAllowlistedGoogleUser(
  usersRepo: UsersRepository,
  claims: VerifiedGoogleClaims,
  options: { deferPin?: boolean } = {},
): GoogleAllowlistLookupResult {
  const bySub = usersRepo.findByGoogleSub(claims.sub);
  if (bySub) {
    return { status: 'matched', user: bySub, newlyPinned: false };
  }

  const byEmail = usersRepo.findByGoogleEmail(claims.email);
  if (byEmail) {
    if (byEmail.googleSub && byEmail.googleSub !== claims.sub) {
      return { status: 'sub_mismatch', user: byEmail };
    }
    if (options.deferPin) {
      return {
        status: 'matched',
        user: byEmail,
        newlyPinned: !byEmail.googleSub,
        ...(byEmail.googleSub ? {} : { pendingPinSub: claims.sub }),
      };
    }
    const pinned = usersRepo.pinGoogleSub(byEmail.id, claims.sub, claims.email);
    if (!pinned) {
      return { status: 'sub_mismatch', user: byEmail };
    }
    return { status: 'matched', user: pinned, newlyPinned: true };
  }

  return { status: 'not_allowlisted' };
}
