import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import type { GoogleAuthConfigSummary } from '@dktx/shared';
import type { ServerConfig } from '../config.js';
import type {
  KvConfigRepository,
  UserAuthRecord,
  UsersRepository,
} from '../db/repositories.js';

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
 * enforcing audience match, verified email, expiration, issuer, and optional nonce.
 */
export async function verifyGoogleIdToken(
  runtime: GoogleOAuthRuntimeConfig,
  idToken: string,
  expectedNonce?: string,
): Promise<VerifiedGoogleClaims> {
  if (!runtime.clientId) {
    throw new Error('Google Client ID is not configured.');
  }
  const verifyUrl = new URL(runtime.tokenInfoUrl);
  verifyUrl.searchParams.set('id_token', idToken);

  const res = await fetch(verifyUrl, {
    method: 'GET',
    headers: { Accept: 'application/json' },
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
  if (typeof claims.iss === 'string' && !VALID_GOOGLE_ISSUERS.has(claims.iss)) {
    throw new Error('Invalid Google token issuer.');
  }
  if (claims.exp !== undefined) {
    const expSec = Number(claims.exp);
    if (!Number.isFinite(expSec) || expSec <= Math.floor(Date.now() / 1000) - 30) {
      throw new Error('Google token has expired.');
    }
  }
  if (expectedNonce) {
    const tokenNonce = typeof claims.nonce === 'string' ? claims.nonce : '';
    if (!tokenNonce || !constantTimeStringEquals(tokenNonce, expectedNonce)) {
      throw new Error('Google token nonce mismatch.');
    }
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
