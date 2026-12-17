import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import type { GoogleAuthConfigSummary } from '@dktx/shared';
import type { ServerConfig } from '../config.js';
import type {
  KvConfigRepository,
  UserAuthRecord,
  UsersRepository,
} from '../db/repositories.js';

// Process-local single-use ID token replay cache (bounded by token expiration).
// Note: because this cache is in memory, consumed token digests reset on server restart;
// short Google `exp` windows, server-bound single-use OAuth `nonce`, and mandatory TOTP/Passkey MFA
// provide defense-in-depth across restarts on this single-node control plane.
const consumedGoogleTokenDigests = new Map<string, number>();

function recordSingleUseGoogleToken(idToken: string, expSec: number, jti?: unknown): boolean {
  const nowSec = Math.floor(Date.now() / 1000);
  if (consumedGoogleTokenDigests.size > 1000) {
    for (const [k, exp] of consumedGoogleTokenDigests) {
      if (exp <= nowSec) consumedGoogleTokenDigests.delete(k);
    }
  }

  const tokenDigest = createHash('sha256').update(idToken).digest('hex');
  if (consumedGoogleTokenDigests.has(tokenDigest)) {
    return false;
  }

  const jtiKey =
    typeof jti === 'string' && jti.trim().length > 0
      ? `jti:${createHash('sha256').update(jti.trim()).digest('hex')}`
      : null;
  if (jtiKey && consumedGoogleTokenDigests.has(jtiKey)) {
    return false;
  }

  const expiry = Math.max(expSec + 60, nowSec + 300);
  consumedGoogleTokenDigests.set(tokenDigest, expiry);
  if (jtiKey) {
    consumedGoogleTokenDigests.set(jtiKey, expiry);
  }
  return true;
}

export const KV_GOOGLE_ENABLED = 'auth.google.enabled';
export const KV_GOOGLE_CLIENT_ID = 'auth.google.client_id';
export const KV_GOOGLE_CLIENT_SECRET = 'auth.google.client_secret';

const VALID_GOOGLE_ISSUERS = new Set([
  'accounts.google.com',
  'https://accounts.google.com',
]);

export interface GoogleOAuthRuntimeConfig {
  enabled: boolean;
  clientId: string;
  clientSecret: string;
  hasClientSecret: boolean;
  redirectUri: string;
  authUrl: string;
  tokenUrl: string;
  tokenInfoUrl: string;
}

export interface VerifiedGoogleClaims {
  sub: string;
  email: string;
  emailVerified: boolean;
  name?: string;
}

export type GoogleAllowlistLookupResult =
  | {
      status: 'matched';
      user: UserAuthRecord;
      newlyPinned: boolean;
    }
  | {
      status: 'sub_mismatch';
      user: UserAuthRecord;
    }
  | {
      status: 'not_allowlisted';
    };

/**
 * Resolves effective Google Sign-In configuration from encrypted runtime `kv_config`
 * entries with environment variable fallback.
 */
export function resolveGoogleRuntimeConfig(
  config: ServerConfig,
  kvConfig: KvConfigRepository,
): GoogleOAuthRuntimeConfig {
  const kvEnabled = kvConfig.get(KV_GOOGLE_ENABLED);
  const kvClientId = kvConfig.get(KV_GOOGLE_CLIENT_ID);
  const kvClientSecret = kvConfig.get(KV_GOOGLE_CLIENT_SECRET);

  const clientId = (kvClientId ?? config.googleClientId ?? '').trim();
  const clientSecret = (kvClientSecret ?? config.googleClientSecret ?? '').trim();
  const enabledFlag =
    kvEnabled !== null ? kvEnabled === 'true' : Boolean(config.googleClientId);
  const enabled = Boolean(enabledFlag && clientId.length > 0);
  const redirectUri = `${config.rpOrigin.replace(/\/+$/, '')}/api/auth/google/callback`;

  return {
    enabled,
    clientId,
    clientSecret,
    hasClientSecret: clientSecret.length > 0,
    redirectUri,
    authUrl: config.googleAuthUrl,
    tokenUrl: config.googleTokenUrl,
    tokenInfoUrl: config.googleTokenInfoUrl,
  };
}

/**
 * Projects runtime Google OAuth settings to a safe public summary without exposing secrets.
 */
export function toGoogleConfigSummary(
  runtime: GoogleOAuthRuntimeConfig,
): GoogleAuthConfigSummary {
  return {
    enabled: runtime.enabled,
    clientId: runtime.clientId,
    hasClientSecret: runtime.hasClientSecret,
    redirectUri: runtime.redirectUri,
  };
}

/**
 * Generates PKCE verifier/challenge and anti-CSRF `state` and `nonce` values.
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
  const nonce = randomBytes(16).toString('base64url');
  return { codeVerifier, codeChallenge, state, nonce };
}

/**
 * Builds the Google OAuth 2.0 Authorization Code + PKCE redirect URL.
 */
export function buildGoogleAuthorizationUrl(
  runtime: GoogleOAuthRuntimeConfig,
  params: {
    codeChallenge: string;
    state: string;
    nonce: string;
  },
): string {
  const url = new URL(runtime.authUrl);
  url.searchParams.set('client_id', runtime.clientId);
  url.searchParams.set('redirect_uri', runtime.redirectUri);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('scope', 'openid email profile');
  url.searchParams.set('code_challenge', params.codeChallenge);
  url.searchParams.set('code_challenge_method', 'S256');
  url.searchParams.set('state', params.state);
  url.searchParams.set('nonce', params.nonce);
  url.searchParams.set('prompt', 'select_account');
  return url.toString();
}

/**
 * Constant-time string comparison for OAuth anti-CSRF state tokens.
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

/**
 * Exchanges an OAuth authorization code + PKCE verifier at Google's token endpoint
 * and returns the resulting OpenID Connect `id_token`.
 */
export async function exchangeGoogleAuthCode(
  runtime: GoogleOAuthRuntimeConfig,
  code: string,
  codeVerifier: string,
): Promise<{ idToken: string }> {
  const form = new URLSearchParams({
    code,
    client_id: runtime.clientId,
    redirect_uri: runtime.redirectUri,
    grant_type: 'authorization_code',
    code_verifier: codeVerifier,
  });
  if (runtime.clientSecret) {
    form.set('client_secret', runtime.clientSecret);
  }

  const res = await fetch(runtime.tokenUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    },
    body: form.toString(),
    signal: AbortSignal.timeout(8_000),
  });

  if (!res.ok) {
    throw new Error(`Google token exchange failed (${res.status}).`);
  }

  const payload = (await res.json()) as { id_token?: unknown };
  if (typeof payload.id_token !== 'string' || !payload.id_token.trim()) {
    throw new Error('Google token response did not include id_token.');
  }

  return { idToken: payload.id_token.trim() };
}

/**
 * Verifies a Google ID token via Google's `tokeninfo` endpoint (mirroring HNMO Portal.cs),
 * enforcing mandatory issuer (`iss`), mandatory expiration (`exp`), mandatory single-use `nonce`,
 * single-use token replay rejection, audience match, and verified email.
 */
export async function verifyGoogleIdToken(
  runtime: GoogleOAuthRuntimeConfig,
  idToken: string,
  expectedNonce: string,
): Promise<VerifiedGoogleClaims> {
  if (!runtime.clientId) {
    throw new Error('Google Client ID is not configured.');
  }
  if (!expectedNonce || !expectedNonce.trim()) {
    throw new Error('Single-use Google OAuth nonce is required.');
  }
  const verifyUrl = new URL(runtime.tokenInfoUrl);
  verifyUrl.searchParams.set('id_token', idToken);

  const res = await fetch(verifyUrl, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    redirect: 'error',
    signal: AbortSignal.timeout(8_000),
  });

  if (!res.ok) {
    throw new Error(`Google ID token rejected (${res.status}).`);
  }

  const claims = (await res.json()) as {
    sub?: unknown;
    aud?: unknown;
    email?: unknown;
    email_verified?: unknown;
    iss?: unknown;
    exp?: unknown;
    nonce?: unknown;
    jti?: unknown;
    name?: unknown;
  };

  const sub = typeof claims.sub === 'string' ? claims.sub.trim() : '';
  const aud = typeof claims.aud === 'string' ? claims.aud.trim() : '';
  const email = typeof claims.email === 'string' ? claims.email.trim().toLowerCase() : '';
  const emailVerified =
    claims.email_verified === true || claims.email_verified === 'true';

  if (!sub || !email || !email.includes('@')) {
    throw new Error('Google token is missing required subject or email claim.');
  }
  if (aud !== runtime.clientId) {
    throw new Error('Google token audience mismatch.');
  }
  if (!emailVerified) {
    throw new Error('Google email address must be verified.');
  }
  if (typeof claims.iss !== 'string' || !VALID_GOOGLE_ISSUERS.has(claims.iss)) {
    throw new Error('Google token is missing or has an invalid issuer.');
  }
  if (
    claims.exp === undefined ||
    claims.exp === null ||
    (typeof claims.exp !== 'number' &&
      (typeof claims.exp !== 'string' || claims.exp.trim().length === 0))
  ) {
    throw new Error('Google token is missing a required expiration claim.');
  }
  const expSec = Number(claims.exp);
  if (!Number.isFinite(expSec) || expSec <= Math.floor(Date.now() / 1000) - 30) {
    throw new Error('Google token has expired or has an invalid expiration.');
  }
  const tokenNonce = typeof claims.nonce === 'string' ? claims.nonce : '';
  if (!tokenNonce || !constantTimeStringEquals(tokenNonce, expectedNonce)) {
    throw new Error('Google token nonce mismatch.');
  }
  if (!recordSingleUseGoogleToken(idToken, expSec, claims.jti)) {
    throw new Error('Google token replay detected; sign in again.');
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
 * Never auto-provisions new users. Pins immutable `google_sub` on first pre-bound email match.
 */
export function matchAndPinAllowlistedGoogleUser(
  usersRepo: UsersRepository,
  claims: VerifiedGoogleClaims,
): GoogleAllowlistLookupResult {
  const bySub = usersRepo.findByGoogleSub(claims.sub);
  if (bySub) {
    return { status: 'matched', user: bySub, newlyPinned: false };
  }

  const byEmail = usersRepo.findByGoogleEmail(claims.email);
  if (!byEmail) {
    return { status: 'not_allowlisted' };
  }

  if (byEmail.googleSub && byEmail.googleSub !== claims.sub) {
    return { status: 'sub_mismatch', user: byEmail };
  }

  const pinned = usersRepo.pinGoogleSub(byEmail.id, claims.sub, claims.email);
  if (!pinned) {
    return { status: 'sub_mismatch', user: byEmail };
  }

  return { status: 'matched', user: pinned, newlyPinned: true };
}
