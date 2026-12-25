import { randomBytes } from 'node:crypto';
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import {
  canPerform,
  normalizeTargetMatch,
  requiresStepUp2FA,
  requiresTypedConfirmation,
  type OracleAccountSummary,
  type PermissionAction,
  type StepUpProof,
  type UserProfile,
  type VpsInstance,
} from '@dktx/shared';
import type { ServerConfig } from '../config.js';
import type {
  DktxRepositories,
  SessionRecord,
  UserAuthRecord,
} from '../db/repositories.js';
import {
  consumeChallenge,
  hashToken,
  verifyPasskeyAuthentication,
  verifyTotpCode,
  type AuthenticationResponseJSON,
} from '../security/auth.js';
import { CryptoVault } from '../security/cryptoVault.js';
import type { SlidingRateLimiter } from '../security/rateLimit.js';
import type { AlertEngine } from '../services/alertEngine.js';
import type { HnmoBridgeClient } from '../services/hnmoBridge.js';
import type { SafetyLockManager } from '../services/safetyLock.js';
import type { HelperSshTicketService } from '../services/helperTicket.js';
import type { SshTicketService } from '../services/sshTunnel.js';
import type { SyncWorker } from '../services/syncWorker.js';

export const SESSION_COOKIE_NAME = 'dktx_session';

export interface AppServices {
  config: ServerConfig;
  repos: DktxRepositories;
  vault: CryptoVault;
  alertEngine: AlertEngine;
  syncWorker: SyncWorker;
  safetyLocks: SafetyLockManager;
  hnmoBridge: HnmoBridgeClient;
  sshTickets: SshTicketService;
  helperSshTickets?: HelperSshTicketService;
  loginLimiter: SlidingRateLimiter;
  stepUpLimiter: SlidingRateLimiter;
}

export interface AuthContext {
  user: UserAuthRecord;
  profile: UserProfile;
  session: SessionRecord;
  sourceIp: string;
}

export type RequestWithAuth = Request & {
  auth?: AuthContext;
};

export function toUserProfile(user: UserAuthRecord): UserProfile {
  return {
    id: user.id,
    loginName: user.loginName,
    role: user.role,
    totpEnabled: user.totpEnabled,
    passkeyCount: user.passkeyCount,
    googleEmail: user.googleEmail ?? null,
    hasGoogleLinked: Boolean(user.googleSub ?? user.hasGoogleLinked),
    createdAt: user.createdAt,
    lastLoginAt: user.lastLoginAt,
    isDisabled: user.isDisabled,
  };
}

function maskTenancyOcidIfRoot(id: string): string {
  return id.startsWith('ocid1.tenancy.') ? CryptoVault.maskOcid(id) : id;
}

export function sanitizeAccountSummary(
  account: OracleAccountSummary,
): OracleAccountSummary {
  return {
    ...account,
    compartments: account.compartments.map((c) => ({
      ...c,
      id: maskTenancyOcidIfRoot(c.id),
    })),
  };
}

export function sanitizeInstance(instance: VpsInstance): VpsInstance {
  return {
    ...instance,
    compartmentId: maskTenancyOcidIfRoot(instance.compartmentId),
  };
}

export function getParam(req: Request, name: string): string {
  const raw = (req.params as Record<string, string | string[] | undefined>)[name];
  if (Array.isArray(raw)) {
    return raw[0] ?? '';
  }
  return typeof raw === 'string' ? raw : '';
}

export function extractSourceIp(req: Request): string {
  const raw = req.socket.remoteAddress ?? req.ip ?? '127.0.0.1';
  if (raw.startsWith('::ffff:')) {
    return raw.slice(7);
  }
  return raw || '127.0.0.1';
}

export function parseCookies(headerValue: string | undefined): Record<string, string> {
  const cookies: Record<string, string> = {};
  if (!headerValue) return cookies;
  for (const part of headerValue.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const name = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (!name) continue;
    try {
      cookies[name] = decodeURIComponent(val);
    } catch {
      cookies[name] = val;
    }
  }
  return cookies;
}

/**
 * Returns true ONLY when the HTTP request genuinely originated directly from the
 * local PC (loopback socket + loopback Host header matching bound port + no proxy/forwarding headers).
 * Requests arriving via `tailscale serve`, tunnels, or reverse proxies are NEVER treated as own PC.
 */
export function isOwnPcRequest(
  req: Request,
  config: ServerConfig,
  listeningPort?: number,
): boolean {
  const sourceIp = extractSourceIp(req).trim().toLowerCase();
  if (sourceIp !== '127.0.0.1' && sourceIp !== '::1') {
    return false;
  }

  for (const headerName of Object.keys(req.headers)) {
    const lower = headerName.toLowerCase();
    if (
      lower === 'forwarded' ||
      lower.startsWith('x-forwarded-') ||
      lower.startsWith('tailscale-') ||
      lower === 'via' ||
      lower === 'cf-connecting-ip' ||
      lower === 'cf-ray'
    ) {
      return false;
    }
  }

  const rawHost = typeof req.headers.host === 'string' ? req.headers.host.trim().toLowerCase() : '';
  if (!rawHost || /[\s/\\@]/.test(rawHost)) {
    return false;
  }

  const effectivePort =
    listeningPort && listeningPort > 0
      ? listeningPort
      : config.port > 0
        ? config.port
        : 0;
  const hostNoPort = rawHost.replace(/:\d+$/, '');
  if (hostNoPort !== 'localhost' && hostNoPort !== '127.0.0.1' && hostNoPort !== '[::1]') {
    return false;
  }

  if (effectivePort > 0 && rawHost.includes(':')) {
    const portStr = rawHost.split(':').pop();
    if (portStr !== String(effectivePort)) {
      return false;
    }
  }

  return true;
}

export function isHttpsRequest(req: Request, config: ServerConfig): boolean {
  if (config.cookieSecure || req.secure) {
    return true;
  }
  const forwardedProto = req.headers['x-forwarded-proto'];
  if (typeof forwardedProto === 'string') {
    const first = forwardedProto.split(',')[0]?.trim().toLowerCase();
    if (first === 'https') return true;
  }
  return false;
}

export function setSessionCookie(
  req: Request,
  res: Response,
  config: ServerConfig,
  rawToken: string,
): void {
  const maxAgeSeconds = Math.max(60, Math.floor(config.sessionAbsoluteMs / 1000));
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(rawToken)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Strict',
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (isHttpsRequest(req, config)) {
    parts.push('Secure');
  }
  res.append('Set-Cookie', parts.join('; '));
}

export function clearSessionCookie(
  req: Request,
  res: Response,
  config: ServerConfig,
): void {
  const parts = [
    `${SESSION_COOKIE_NAME}=`,
    'Path=/',
    'HttpOnly',
    'SameSite=Strict',
    'Max-Age=0',
  ];
  if (isHttpsRequest(req, config)) {
    parts.push('Secure');
  }
  res.append('Set-Cookie', parts.join('; '));
}

export function setTransientCookie(
  req: Request,
  res: Response,
  config: ServerConfig,
  name: string,
  value: string,
  maxAgeSeconds: number,
  path = '/',
): void {
  const parts = [
    `${name}=${encodeURIComponent(value)}`,
    `Path=${path}`,
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}`,
  ];
  if (isHttpsRequest(req, config)) {
    parts.push('Secure');
  }
  res.append('Set-Cookie', parts.join('; '));
}

export function clearTransientCookie(
  req: Request,
  res: Response,
  config: ServerConfig,
  name: string,
  path = '/',
): void {
  setTransientCookie(req, res, config, name, '', 0, path);
}

function userStampKey(userId: string): string {
  return `user_stamp:${userId}`;
}

function sessionStampKey(sessionId: string): string {
  return `session_stamp:${sessionId}`;
}

export function getUserSecurityStamp(
  repos: DktxRepositories,
  userId: string,
): string {
  const existing = repos.kvConfig.get(userStampKey(userId));
  if (existing) {
    return existing;
  }
  const created = randomBytes(16).toString('hex');
  repos.kvConfig.set(userStampKey(userId), created, false);
  return created;
}

export function bindSessionSecurityStamp(
  repos: DktxRepositories,
  sessionId: string,
  userId: string,
): void {
  const stamp = getUserSecurityStamp(repos, userId);
  repos.kvConfig.set(sessionStampKey(sessionId), stamp, false);
}

export function rotateUserSecurityStamp(
  repos: DktxRepositories,
  userId: string,
  exceptSessionId?: string,
): string {
  const nextStamp = randomBytes(16).toString('hex');
  repos.kvConfig.set(userStampKey(userId), nextStamp, false);
  repos.sessions.revokeAllForUser(userId, exceptSessionId);
  if (exceptSessionId) {
    repos.kvConfig.set(sessionStampKey(exceptSessionId), nextStamp, false);
  }
  return nextStamp;
}

function normalizeOrigin(raw: string | undefined): string | null {
  if (!raw) return null;
  try {
    return new URL(raw).origin;
  } catch {
    return null;
  }
}

function isLoopbackConfig(config: ServerConfig): boolean {
  const host = config.host.trim().toLowerCase();
  return host === '127.0.0.1' || host === 'localhost' || host === '::1';
}

function isLoopbackRpId(config: ServerConfig): boolean {
  const rpId = config.rpId.trim().toLowerCase();
  return rpId === '127.0.0.1' || rpId === 'localhost' || rpId === '::1';
}

/**
 * Computes strictly configured CORS/CSRF origins from `ServerConfig` and the bound listener port.
 * Never echoes arbitrary request `Host` headers (closes DNS rebinding & Host poisoning).
 */
export function getAllowedOrigins(
  config: ServerConfig,
  listeningPort?: number,
): string[] {
  const allowed = new Set<string>();
  const rp = normalizeOrigin(config.rpOrigin);
  if (rp) allowed.add(rp);

  for (const extra of config.allowedOrigins ?? []) {
    const normalized = normalizeOrigin(extra);
    if (normalized) allowed.add(normalized);
  }

  const effectivePort =
    listeningPort && listeningPort > 0
      ? listeningPort
      : config.port > 0
        ? config.port
        : 0;

  if (isLoopbackConfig(config) && isLoopbackRpId(config)) {
    if (effectivePort > 0) {
      allowed.add(`http://127.0.0.1:${effectivePort}`);
      allowed.add(`http://localhost:${effectivePort}`);
    }
    if (process.env.NODE_ENV !== 'production') {
      allowed.add('http://127.0.0.1:5173');
      allowed.add('http://localhost:5173');
    }
  }

  return Array.from(allowed);
}

/**
 * Computes the strict set of allowed HTTP `Host` header values (`hostname[:port]`)
 * derived strictly from configuration and the bound local socket port.
 */
export function getAllowedHosts(
  config: ServerConfig,
  listeningPort?: number,
): Set<string> {
  const hosts = new Set<string>();

  const addOriginHost = (raw: string | undefined) => {
    if (!raw) return;
    try {
      const parsed = new URL(raw);
      hosts.add(parsed.host.toLowerCase());
      hosts.add(parsed.hostname.toLowerCase());
    } catch {
      // Ignore malformed configured origin.
    }
  };

  addOriginHost(config.rpOrigin);
  for (const extra of config.allowedOrigins ?? []) {
    addOriginHost(extra);
  }

  const effectivePort =
    listeningPort && listeningPort > 0
      ? listeningPort
      : config.port > 0
        ? config.port
        : 0;

  if (isLoopbackConfig(config)) {
    if (effectivePort > 0) {
      hosts.add(`127.0.0.1:${effectivePort}`);
      hosts.add(`localhost:${effectivePort}`);
      hosts.add(`[::1]:${effectivePort}`);
    }
    if (isLoopbackRpId(config) && process.env.NODE_ENV !== 'production') {
      hosts.add('127.0.0.1:5173');
      hosts.add('localhost:5173');
    }
  }

  return hosts;
}

export function isHostHeaderAllowed(
  rawHost: string | undefined,
  config: ServerConfig,
  listeningPort?: number,
): boolean {
  if (!rawHost || typeof rawHost !== 'string') {
    return false;
  }
  const trimmed = rawHost.trim().toLowerCase();
  if (!trimmed || /[\s/\\@]/.test(trimmed)) {
    return false;
  }
  return getAllowedHosts(config, listeningPort).has(trimmed);
}

/**
 * Rejects requests carrying an unrecognized `Host` header (DNS rebinding defense).
 */
export function hostValidationMiddleware(
  config: ServerConfig,
  getBoundPort?: () => number | undefined,
): RequestHandler {
  return (req: Request, res: Response, next: NextFunction) => {
    const rawHost = typeof req.headers.host === 'string' ? req.headers.host : undefined;
    if (!isHostHeaderAllowed(rawHost, config, getBoundPort?.())) {
      res.status(403).json({ error: 'Host check failed: disallowed Host header.' });
      return;
    }
    next();
  };
}

/**
 * Sets hardened HTTP security headers including strict CSP and clickjacking protection.
 */
export function securityHeadersMiddleware(): RequestHandler {
  const csp = [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "connect-src 'self' ws: wss: http://127.0.0.1:* http://localhost:* ws://127.0.0.1:* ws://localhost:*",
    "font-src 'self' data:",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; ');

  return (req: Request, res: Response, next: NextFunction) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    res.setHeader('Content-Security-Policy', csp);
    if (req.path.startsWith('/api')) {
      res.setHeader('Cache-Control', 'no-store');
    }
    next();
  };
}

/**
 * Enforces CSRF protection on all state-changing API requests (`POST`, `PUT`, `PATCH`, `DELETE`)
 * by requiring either `X-DKTX-CSRF: 1` or a matching same-origin `Origin` (or `Referer`).
 */
export function csrfProtection(
  config: ServerConfig,
  getBoundPort?: () => number | undefined,
): RequestHandler {
  const safeMethods = new Set(['GET', 'HEAD', 'OPTIONS']);

  return (req: Request, res: Response, next: NextFunction) => {
    if (safeMethods.has(req.method.toUpperCase())) {
      next();
      return;
    }

    const allowedOrigins = getAllowedOrigins(config, getBoundPort?.());
    const rawOrigin = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
    if (rawOrigin) {
      const origin = normalizeOrigin(rawOrigin);
      if (!origin || !allowedOrigins.includes(origin)) {
        res.status(403).json({ error: 'CSRF check failed: disallowed Origin.' });
        return;
      }
      next();
      return;
    }

    if (req.headers['x-dktx-csrf'] === '1') {
      next();
      return;
    }

    const rawReferer = typeof req.headers.referer === 'string' ? req.headers.referer.trim() : '';
    const refererOrigin = normalizeOrigin(rawReferer);
    if (refererOrigin && allowedOrigins.includes(refererOrigin)) {
      next();
      return;
    }

    res.status(403).json({
      error: 'CSRF check failed: include X-DKTX-CSRF: 1 or a matching Origin header.',
    });
  };
}

/**
 * Resolves the authenticated session from the `dktx_session` cookie without rejecting
 * unauthenticated requests (used by `/api/auth/me` and `/api/auth/logout`).
 */
export function resolveSessionAuth(
  services: AppServices,
  req: Request,
): AuthContext | null {
  const cookies = parseCookies(req.headers.cookie);
  const rawToken = cookies[SESSION_COOKIE_NAME];
  if (!rawToken) {
    return null;
  }

  const tokenHash = hashToken(rawToken);
  const session = services.repos.sessions.findActiveByTokenHash(tokenHash);
  if (!session) {
    return null;
  }

  const user = services.repos.users.findById(session.userId);
  if (!user || user.isDisabled) {
    services.repos.sessions.revoke(session.id);
    return null;
  }

  const userStamp = getUserSecurityStamp(services.repos, user.id);
  const sessionStamp = services.repos.kvConfig.get(sessionStampKey(session.id));
  if (sessionStamp !== null && sessionStamp !== userStamp) {
    services.repos.sessions.revoke(session.id);
    return null;
  }

  services.repos.sessions.touch(session.id, services.config.sessionIdleMs);
  return {
    user,
    profile: toUserProfile(user),
    session,
    sourceIp: extractSourceIp(req),
  };
}

/**
 * Middleware requiring an active authenticated session (`dktx_session`).
 */
export function requireAuth(services: AppServices): RequestHandler {
  return (req: Request, res: Response, next: NextFunction) => {
    const auth = resolveSessionAuth(services, req);
    if (!auth) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    (req as RequestWithAuth).auth = auth;
    next();
  };
}

/**
 * Middleware enforcing role-based access control using `canPerform` from `@dktx/shared`.
 */
export function requireRole(
  services: AppServices,
  action: PermissionAction,
): RequestHandler {
  return (req: Request, res: Response, next: NextFunction) => {
    const auth = (req as RequestWithAuth).auth;
    if (!auth) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    if (!canPerform(auth.user.role, action)) {
      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: action,
        targetType: 'rbac',
        targetId: req.originalUrl,
        outcome: 'denied',
        details: { reason: 'insufficient_role', role: auth.user.role, action },
      });
      res.status(403).json({
        error: `Role "${auth.user.role}" is not permitted to perform "${action}".`,
      });
      return;
    }
    next();
  };
}

function extractWebAuthnChallenge(response: unknown): string | null {
  if (!response || typeof response !== 'object') return null;
  const respObj = (response as { response?: unknown }).response;
  if (!respObj || typeof respObj !== 'object') return null;
  const clientDataB64 = (respObj as { clientDataJSON?: unknown }).clientDataJSON;
  if (typeof clientDataB64 !== 'string' || !clientDataB64) return null;
  try {
    const jsonText = Buffer.from(clientDataB64, 'base64url').toString('utf8');
    const parsed = JSON.parse(jsonText) as { challenge?: unknown };
    return typeof parsed.challenge === 'string' && parsed.challenge ? parsed.challenge : null;
  } catch {
    return null;
  }
}

export interface VerifyStepUpOptions {
  action: PermissionAction;
  targetType: string;
  targetId: string;
  targetName?: string;
  stepUp?: StepUpProof;
}

/**
 * Verifies Step-Up 2FA (TOTP with strict anti-replay update OR WebAuthn Passkey assertion)
 * plus exact `normalizeTargetMatch` typed confirmation when required by `action`.
 * Sends an HTTP 428/403/429 response and returns `false` on failure.
 */
export async function verifyStepUp(
  services: AppServices,
  req: Request,
  res: Response,
  opts: VerifyStepUpOptions,
): Promise<boolean> {
  const auth = (req as RequestWithAuth).auth;
  if (!auth) {
    res.status(401).json({ error: 'Authentication required.' });
    return false;
  }

  const needs2fa = requiresStepUp2FA(opts.action);
  const needsTyped = Boolean(opts.targetName && requiresTypedConfirmation(opts.action));
  if (!needs2fa && !needsTyped) {
    return true;
  }

  const rawBody = (req.body && typeof req.body === 'object'
    ? (req.body as Record<string, unknown>)
    : {}) as Record<string, unknown>;
  const stepUp = (opts.stepUp ??
    (rawBody.stepUp && typeof rawBody.stepUp === 'object'
      ? (rawBody.stepUp as StepUpProof)
      : undefined)) as StepUpProof | undefined;

  // Destructive actions require explicit typed target confirmation (checked server-side),
  // without requiring an extra Passkey/TOTP prompt per action once signed in.
  if (!needs2fa && needsTyped && opts.targetName) {
    if (!stepUp || typeof stepUp !== 'object' || !normalizeTargetMatch(stepUp.typedConfirmation, opts.targetName)) {
      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: opts.action,
        targetType: opts.targetType,
        targetId: opts.targetId,
        outcome: 'denied',
        details: { reason: 'typed_confirmation_mismatch' },
      });
      res.status(428).json({
        error: `Type "${opts.targetName}" to confirm this action.`,
        code: 'TYPED_CONFIRMATION_REQUIRED',
        requiresStepUp: false,
        requiresTypedConfirmation: true,
        targetName: opts.targetName,
      });
      return false;
    }
    return true;
  }

  const rateResult = services.stepUpLimiter.check(
    `stepup:${auth.user.id}:${auth.sourceIp}`,
    12,
    5 * 60_000,
  );
  if (!rateResult.allowed) {
    res.setHeader('Retry-After', String(Math.ceil(rateResult.retryAfterMs / 1000)));
    res.status(429).json({
      error: 'Too many step-up verification attempts. Please try again shortly.',
    });
    return false;
  }

  const auditDenied = (reason: string): void => {
    services.repos.audit.log({
      actorUserId: auth.user.id,
      actorLoginName: auth.user.loginName,
      actorRole: auth.user.role,
      sourceIp: auth.sourceIp,
      operation: opts.action,
      targetType: opts.targetType,
      targetId: opts.targetId,
      outcome: 'denied',
      details: { reason },
    });
  };

  if (!auth.user.totpEnabled && auth.user.passkeyCount === 0) {
    auditDenied('no_2fa_enrolled');
    res.status(428).json({
      error: 'Enroll TOTP or a Passkey in Audit & Security before executing protected actions.',
      code: 'NO_2FA_ENROLLED',
      requiresStepUp: true,
      requiresTypedConfirmation: needsTyped,
    });
    return false;
  }

  if (!stepUp || typeof stepUp !== 'object') {
    auditDenied('step_up_missing');
    res.status(428).json({
      error: 'Step-up 2FA verification is required.',
      code: 'STEP_UP_REQUIRED',
      requiresStepUp: true,
      requiresTypedConfirmation: needsTyped,
      targetName: opts.targetName,
    });
    return false;
  }

  if (needsTyped && opts.targetName) {
    if (!normalizeTargetMatch(stepUp.typedConfirmation, opts.targetName)) {
      auditDenied('typed_confirmation_mismatch');
      res.status(428).json({
        error: `Typed target confirmation must exactly match "${opts.targetName}".`,
        code: 'TYPED_CONFIRMATION_REQUIRED',
        requiresStepUp: true,
        requiresTypedConfirmation: true,
        targetName: opts.targetName,
      });
      return false;
    }
  }

  if (typeof stepUp.totpCode === 'string' && stepUp.totpCode.trim().length > 0) {
    if (!auth.user.totpEnabled) {
      auditDenied('totp_not_enabled');
      res.status(403).json({
        error: 'TOTP is not enabled on this user account.',
        requiresStepUp: true,
      });
      return false;
    }

    const secret = services.repos.users.getDecryptedTotpSecret(auth.user.id);
    if (!secret) {
      auditDenied('totp_secret_missing');
      res.status(403).json({
        error: 'TOTP secret unavailable.',
        requiresStepUp: true,
      });
      return false;
    }

    const verified = verifyTotpCode(secret, stepUp.totpCode, auth.user.totpLastStep);
    if (!verified.valid || verified.matchedStep === null) {
      auditDenied('invalid_or_replayed_totp');
      res.status(403).json({
        error: 'Invalid or already-used 6-digit TOTP code.',
        requiresStepUp: true,
      });
      return false;
    }

    services.repos.users.updateTotpLastStep(auth.user.id, verified.matchedStep);
    auth.user.totpLastStep = Math.max(auth.user.totpLastStep, verified.matchedStep);
    return true;
  }

  if (stepUp.webauthnResponse !== undefined) {
    const challengeStr = extractWebAuthnChallenge(stepUp.webauthnResponse);
    if (!challengeStr) {
      auditDenied('invalid_webauthn_payload');
      res.status(403).json({
        error: 'Malformed WebAuthn step-up response.',
        requiresStepUp: true,
      });
      return false;
    }

    const stored = consumeChallenge(`stepup:${challengeStr}`, 'stepup');
    if (!stored || stored.userId !== auth.user.id) {
      auditDenied('expired_or_unknown_webauthn_challenge');
      res.status(403).json({
        error: 'Expired or invalid WebAuthn step-up challenge.',
        requiresStepUp: true,
      });
      return false;
    }

    const assertion = stepUp.webauthnResponse as AuthenticationResponseJSON;
    const passkey = services.repos.passkeys.findByCredentialId(assertion.id);
    if (!passkey || passkey.userId !== auth.user.id) {
      auditDenied('unknown_passkey');
      res.status(403).json({
        error: 'Passkey does not belong to the authenticated user.',
        requiresStepUp: true,
      });
      return false;
    }

    try {
      const verification = await verifyPasskeyAuthentication({
        response: assertion,
        expectedChallenge: stored.challenge,
        expectedOrigin: getAllowedOrigins(services.config, req.socket.localPort),
        expectedRPID: services.config.rpId,
        credential: {
          id: passkey.credentialId,
          publicKey: passkey.publicKey,
          counter: passkey.counter,
          transports: passkey.transports,
        },
      });

      if (!verification.verified) {
        auditDenied('webauthn_verification_false');
        res.status(403).json({
          error: 'Passkey verification failed.',
          requiresStepUp: true,
        });
        return false;
      }

      services.repos.passkeys.updateCounter(
        passkey.credentialId,
        verification.authenticationInfo.newCounter,
        verification.authenticationInfo.credentialBackedUp,
      );
      return true;
    } catch {
      auditDenied('webauthn_verification_error');
      res.status(403).json({
        error: 'Passkey verification failed.',
        requiresStepUp: true,
      });
      return false;
    }
  }

  auditDenied('missing_2fa_proof');
  res.status(428).json({
    error: 'Provide a valid 6-digit TOTP code or WebAuthn Passkey assertion.',
    code: 'STEP_UP_REQUIRED',
    requiresStepUp: true,
    requiresTypedConfirmation: needsTyped,
    targetName: opts.targetName,
  });
  return false;
}

/**
 * Convenience wrapper for Express async route handlers so rejected promises forward to the error middleware.
 */
export function asyncRoute(
  fn: (req: Request, res: Response, next: NextFunction) => Promise<unknown> | unknown,
): RequestHandler {
  return (req, res, next) => {
    Promise.resolve(fn(req, res, next)).catch(next);
  };
}
