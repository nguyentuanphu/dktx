import { createHash, randomBytes } from 'node:crypto';
import express, { Router, type Request, type Response } from 'express';
import type { Role } from '@dktx/shared';
import {
  buildTotpUri,
  consumeChallenge,
  createPasskeyAuthenticationOptions,
  createPasskeyRegistrationOptions,
  generateRandomToken,
  generateRecoveryCodes,
  generateTotpSecret,
  hashPassword,
  hashRecoveryCode,
  hashToken,
  setChallenge,
  validatePasswordStrength,
  verifyAndConsumeRecoveryCode,
  verifyPasskeyAuthentication,
  verifyPasskeyRegistration,
  verifyPassword,
  verifyTotpCode,
  type AuthenticationResponseJSON,
  type RegistrationResponseJSON,
} from '../security/auth.js';
import { computeLockoutEnd } from '../security/rateLimit.js';
import {
  invalidateBootstrapSetupToken,
  verifyBootstrapSetupToken,
} from '../security/setupToken.js';
import type { SessionRecord, UserAuthRecord } from '../db/repositories.js';
import {
  buildHubGoogleStartUrl,
  constantTimeStringEquals,
  createPkceStateBundle,
  exchangeHubAuthCode,
  HubAuthExchangeError,
  KV_GOOGLE_CLIENT_ID_LEGACY,
  KV_GOOGLE_CLIENT_SECRET_LEGACY,
  KV_GOOGLE_ENABLED,
  matchAndPinAllowlistedGoogleUser,
  readRequestCookie,
  resolveGoogleRuntimeConfig,
  resolveTrustedCallbackOrigin,
  sanitizeHubLinkedServers,
  toGoogleConfigSummary,
  verifyHubIdentityAssertion,
} from '../security/googleAuth.js';
import {
  asyncRoute,
  bindSessionSecurityStamp,
  clearSessionCookie,
  clearTransientCookie,
  extractSourceIp,
  getAllowedOrigins,
  getParam,
  getUserSecurityStamp,
  isHttpsRequest,
  isOwnPcRequest,
  requireAuth,
  requireRole,
  resolveSessionAuth,
  rotateUserSecurityStamp,
  setSessionCookie,
  setTransientCookie,
  toUserProfile,
  verifyStepUp,
  type AppServices,
  type RequestWithAuth,
} from './middleware.js';

const LOGIN_NAME_RE = /^[a-zA-Z0-9._-]{3,64}$/;
const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,253}\.[^\s@]{2,63}$/;
const VALID_ROLES = new Set<Role>(['Viewer', 'Operator', 'Administrator']);
const GOOGLE_STATE_COOKIE = 'dktx_gstate';
const GOOGLE_DESKTOP_APPROVE_COOKIE = 'dktx_gdesk_approve';
const GOOGLE_MFA_COOKIE = 'dktx_google_mfa';
const TRUSTED_REMOTE_DEVICE_COOKIE = 'dktx_trusted_device';
const TRUSTED_DEVICE_TTL_SECONDS = 30 * 24 * 60 * 60;
const KV_HUB_SERVERS_PREFIX = 'hub.linked_servers.';
const DEFAULT_DESKTOP_GOOGLE_TX_TTL_MS = 5 * 60_000;
const MAX_DESKTOP_GOOGLE_TX = 64;
const MAX_DESKTOP_GOOGLE_TX_PER_IP = 4;
const USER_CODE_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';

interface DesktopGoogleAuthTx {
  sourceIp: string;
  startedAtIso: string;
  deviceLabel: string;
  userCodeHash: string;
  pollHash: string;
  codeVerifier: string;
  nonce: string;
  callbackUri: string;
  launched: boolean;
  status: 'pending' | 'awaiting_approval' | 'ready' | 'error';
  userId?: string;
  googleSub?: string;
  pendingPinSub?: string;
  verifiedEmail?: string;
  userLoginName?: string;
  userRole?: Role;
  newlyPinned?: boolean;
  approveCookieHash?: string;
  approveCsrfHash?: string;
  approvalAttempts: number;
  errorCode?: string;
  expiresAtMs: number;
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function generateDesktopUserCode(): { formatted: string; normalized: string } {
  const bytes = randomBytes(6);
  let chars = '';
  for (let i = 0; i < 6; i++) {
    chars += USER_CODE_ALPHABET[bytes[i]! % USER_CODE_ALPHABET.length]!;
  }
  return {
    normalized: chars,
    formatted: `${chars.slice(0, 3)}-${chars.slice(3, 6)}`,
  };
}

function normalizeUserCodeInput(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  return raw.replace(/[\s-]+/g, '').trim().toUpperCase();
}

function sendDesktopGoogleResultHtml(res: Response, ok: boolean, detail: string, statusOverride?: number): void {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'none'; style-src 'unsafe-inline'; base-uri 'self'; frame-ancestors 'none'",
  );
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  const title = ok
    ? 'Google Sign-In Verified — Return to HNMO VPS Remote (HVR)'
    : 'Google Sign-In Did Not Complete';
  const safeDetail = escapeHtml(detail);
  res.status(statusOverride ?? (ok ? 200 : 400)).type('html').send(
    `<!doctype html><html><head><meta charset="utf-8"><title>${title}</title>` +
      `<style>body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px}` +
      `.card{max-width:460px;background:#1e293b;border:1px solid ${ok ? '#22c55e' : '#f87171'};border-radius:14px;padding:24px;box-shadow:0 12px 32px rgba(0,0,0,.35)}` +
      `h1{margin:0 0 10px;font-size:18px;color:#fff}p{margin:0;font-size:14px;line-height:1.5;color:#cbd5e1}</style></head>` +
      `<body><div class="card"><h1>${title}</h1><p>${safeDetail}</p></div></body></html>`,
  );
}

function sendDesktopGoogleApprovalHtml(
  res: Response,
  opts: {
    statusCode?: number;
    state: string;
    csrfToken: string;
    deviceLabel: string;
    requesterIp: string;
    startedAtIso: string;
    verifiedEmail: string;
    userLoginName: string;
    userRole: string;
    errorMessage?: string;
  },
): void {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'self'; frame-ancestors 'none'",
  );
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  const safeDevice = escapeHtml(opts.deviceLabel);
  const safeIp = escapeHtml(opts.requesterIp);
  const safeStarted = escapeHtml(opts.startedAtIso);
  const safeEmail = escapeHtml(opts.verifiedEmail);
  const safeLogin = escapeHtml(opts.userLoginName);
  const safeRole = escapeHtml(opts.userRole);
  const safeState = escapeHtml(opts.state);
  const safeCsrf = escapeHtml(opts.csrfToken);
  const errHtml = opts.errorMessage
    ? `<div class="err">${escapeHtml(opts.errorMessage)}</div>`
    : '';
  res
    .status(opts.statusCode ?? 200)
    .type('html')
    .send(
      `<!doctype html><html><head><meta charset="utf-8"><title>Confirm Desktop HVR Sign-In</title>` +
        `<style>body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px}` +
        `.card{max-width:480px;width:100%;background:#1e293b;border:1px solid #38bdf8;border-radius:14px;padding:24px;box-shadow:0 12px 32px rgba(0,0,0,.35)}` +
        `h1{margin:0 0 10px;font-size:18px;color:#fff}p{margin:0 0 12px;font-size:14px;line-height:1.5;color:#cbd5e1}` +
        `.meta{background:#0f172a;border:1px solid #334155;border-radius:10px;padding:12px;margin-bottom:14px;font-size:13px}` +
        `.meta div{margin:4px 0}strong{color:#f8fafc}` +
        `.warn{background:rgba(245,158,11,.14);border:1px solid rgba(245,158,11,.45);border-radius:10px;padding:10px 12px;margin-bottom:14px;font-size:12.5px;color:#fde68a}` +
        `.err{background:rgba(239,68,68,.16);border:1px solid rgba(239,68,68,.5);border-radius:10px;padding:10px 12px;margin-bottom:14px;font-size:13px;color:#fecaca}` +
        `label{display:block;font-size:13px;font-weight:600;margin-bottom:6px;color:#f1f5f9}` +
        `input[type=text]{width:100%;box-sizing:border-box;padding:10px 12px;border-radius:8px;border:1px solid #475569;background:#0f172a;color:#fff;font-size:16px;letter-spacing:2px;text-transform:uppercase;font-family:ui-monospace,Consolas,monospace;margin-bottom:14px}` +
        `.actions{display:flex;gap:10px;flex-wrap:wrap}` +
        `button{border:0;border-radius:8px;padding:10px 14px;font-size:14px;font-weight:600;cursor:pointer}` +
        `.approve{background:#0284c7;color:#fff;flex:1}.deny{background:#334155;color:#e2e8f0}</style></head>` +
        `<body><div class="card">` +
        `<h1>Confirm Desktop HVR Sign-In</h1>` +
        `<div class="meta">` +
        `<div><strong>Google account:</strong> ${safeEmail}</div>` +
        `<div><strong>Control Plane user:</strong> ${safeLogin} (${safeRole})</div>` +
        `<div><strong>Requesting device:</strong> ${safeDevice} <span style="color:#94a3b8">(reported by the device)</span></div>` +
        `<div><strong>Requester IP:</strong> ${safeIp}</div>` +
        `<div><strong>Started (UTC):</strong> ${safeStarted}</div>` +
        `</div>` +
        `<div class="warn">Only approve if YOU started sign-in on this HVR desktop device. Never approve a link sent to you from another computer or person.</div>` +
        errHtml +
        `<form method="POST" action="/api/auth/google/desktop-approve">` +
        `<input type="hidden" name="state" value="${safeState}"/>` +
        `<input type="hidden" name="csrfToken" value="${safeCsrf}"/>` +
        `<label for="userCode">Enter the 6-character code shown inside HVR on "${safeDevice}"</label>` +
        `<input id="userCode" name="userCode" type="text" maxlength="16" autocomplete="off" placeholder="XXX-XXX" required/>` +
        `<div class="actions">` +
        `<button class="approve" type="submit" name="decision" value="approve">Approve Sign-In for ${safeDevice}</button>` +
        `<button class="deny" type="submit" name="decision" value="deny" formnovalidate>Deny &amp; Cancel</button>` +
        `</div></form></div></body></html>`,
    );
}

function parseOptionalEmail(
  raw: unknown,
): { ok: true; value: string | null | undefined } | { ok: false; error: string } {
  if (raw === undefined) {
    return { ok: true, value: undefined };
  }
  if (raw === null) {
    return { ok: true, value: null };
  }
  if (typeof raw !== 'string') {
    return { ok: false, error: 'googleEmail must be a string or null.' };
  }
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) {
    return { ok: true, value: null };
  }
  if (trimmed.length > 254 || !EMAIL_RE.test(trimmed)) {
    return { ok: false, error: 'googleEmail must be a valid email address.' };
  }
  return { ok: true, value: trimmed };
}

function verifyUserSecondFactor(
  services: AppServices,
  user: UserAuthRecord,
  totpCode: string,
  recoveryCode: string,
): boolean {
  if (totpCode) {
    const secret = services.repos.users.getDecryptedTotpSecret(user.id);
    if (secret) {
      const result = verifyTotpCode(secret, totpCode, user.totpLastStep);
      if (result.valid && result.matchedStep !== null) {
        services.repos.users.updateTotpLastStep(user.id, result.matchedStep);
        return true;
      }
    }
  } else if (recoveryCode) {
    const consumed = verifyAndConsumeRecoveryCode(
      recoveryCode,
      user.recoveryCodeHashes,
    );
    if (consumed.valid) {
      services.repos.users.updateRecoveryCodeHashes(
        user.id,
        consumed.remainingHashes,
      );
      return true;
    }
  }
  return false;
}

// Precomputed dummy scrypt hash used for constant-time login timing when username does not exist.
const DUMMY_PASSWORD_HASH = hashPassword('DummyFallbackPassword!2026');

function sanitizeDeviceLabel(raw: unknown, userAgent: string): string {
  if (typeof raw === 'string') {
    const cleaned = raw
      .replace(/[\u0000-\u001F\u007F-\u009F\u061C\u200B-\u200F\u2028-\u202E\u2066-\u2069\uFEFF]/g, '')
      .trim()
      .slice(0, 80);
    if (cleaned.length > 0) {
      return cleaned;
    }
  }
  if (/Windows/i.test(userAgent)) return 'Windows Browser';
  if (/Mac/i.test(userAgent)) return 'macOS Browser';
  if (/Linux/i.test(userAgent)) return 'Linux Browser';
  return 'Web Client';
}

function isUserGoogleLinkValid(
  user: UserAuthRecord,
  expectedSub: string | undefined,
  expectedEmail: string | undefined,
): boolean {
  const cleanSub = (expectedSub ?? '').trim();
  const cleanEmail = (expectedEmail ?? '').trim().toLowerCase();
  if (!cleanSub || !cleanEmail) return false;
  if (user.googleSub) {
    return user.googleSub === cleanSub;
  }
  return Boolean(
    user.googleEmail && user.googleEmail.trim().toLowerCase() === cleanEmail,
  );
}

function extractClientChallenge(response: unknown): string | null {
  if (!response || typeof response !== 'object') return null;
  const respObj = (response as { response?: unknown }).response;
  if (!respObj || typeof respObj !== 'object') return null;
  const clientData = (respObj as { clientDataJSON?: unknown }).clientDataJSON;
  if (typeof clientData !== 'string' || !clientData) return null;
  try {
    const parsed = JSON.parse(
      Buffer.from(clientData, 'base64url').toString('utf8'),
    ) as { challenge?: unknown };
    return typeof parsed.challenge === 'string' && parsed.challenge
      ? parsed.challenge
      : null;
  } catch {
    return null;
  }
}

function createIssuedSession(
  services: AppServices,
  req: Request,
  res: Response,
  userId: string,
  deviceLabel: string,
  mfaVerified: boolean,
  trustedDeviceId?: string,
): SessionRecord {
  const rawToken = generateRandomToken(32);
  const tokenHash = hashToken(rawToken);
  const userAgent =
    typeof req.headers['user-agent'] === 'string'
      ? req.headers['user-agent'].slice(0, 250)
      : 'unknown';

  const session = services.repos.sessions.create({
    userId,
    tokenHash,
    ipAddress: extractSourceIp(req),
    userAgent,
    deviceLabel,
    mfaVerified,
    idleMs: services.config.sessionIdleMs,
    absoluteMs: services.config.sessionAbsoluteMs,
  });

  bindSessionSecurityStamp(services.repos, session.id, userId);
  if (trustedDeviceId) {
    services.repos.kvConfig.set(`session_trusted_device:${session.id}`, trustedDeviceId);
  }
  setSessionCookie(req, res, services.config, rawToken);
  return session;
}

function getBoundPortFromReq(req: Request): number | undefined {
  return typeof req.socket?.localPort === 'number' && req.socket.localPort > 0
    ? req.socket.localPort
    : undefined;
}

const MAX_TRUSTED_DEVICES_PER_USER = 10;

interface TrustedDeviceRecord {
  secretHash?: string;
  expiresAtMs?: number;
  securityStamp?: string;
  createdAtMs?: number;
}

function hasValidTrustedRemoteDevice(
  services: AppServices,
  req: Request,
  user: { id: string; isDisabled: boolean },
): boolean {
  if (user.isDisabled) return false;
  const raw = readRequestCookie(req.headers.cookie, TRUSTED_REMOTE_DEVICE_COOKIE);
  if (!raw || !raw.includes('.')) return false;
  const [deviceId, secret] = raw.split('.', 2);
  if (!deviceId || !secret) return false;
  const kvKey = `trusted_device:${user.id}:${deviceId}`;
  const stored = services.repos.kvConfig.get(kvKey);
  if (!stored) return false;
  try {
    const rec = JSON.parse(stored) as TrustedDeviceRecord;
    const currentStamp = getUserSecurityStamp(services.repos, user.id);
    if (
      typeof rec.expiresAtMs !== 'number' ||
      Date.now() > rec.expiresAtMs ||
      !rec.securityStamp ||
      rec.securityStamp !== currentStamp
    ) {
      services.repos.kvConfig.delete(kvKey);
      return false;
    }
    const providedHash = createHash('sha256').update(secret).digest('hex');
    return Boolean(rec.secretHash && constantTimeStringEquals(providedHash, rec.secretHash));
  } catch {
    services.repos.kvConfig.delete(kvKey);
    return false;
  }
}

function pruneAndCapTrustedDevices(services: AppServices, userId: string, currentStamp: string): void {
  const prefix = `trusted_device:${userId}:`;
  const rows = services.repos.kvConfig.listByPrefix(prefix);
  const now = Date.now();
  const active: Array<{ key: string; createdAtMs: number }> = [];
  for (const row of rows) {
    try {
      const rec = JSON.parse(row.value) as TrustedDeviceRecord;
      if (
        typeof rec.expiresAtMs !== 'number' ||
        now > rec.expiresAtMs ||
        !rec.securityStamp ||
        rec.securityStamp !== currentStamp
      ) {
        services.repos.kvConfig.delete(row.key);
      } else {
        active.push({
          key: row.key,
          createdAtMs: typeof rec.createdAtMs === 'number' ? rec.createdAtMs : 0,
        });
      }
    } catch {
      services.repos.kvConfig.delete(row.key);
    }
  }
  if (active.length >= MAX_TRUSTED_DEVICES_PER_USER) {
    active.sort((a, b) => a.createdAtMs - b.createdAtMs);
    const toRemove = active.length - MAX_TRUSTED_DEVICES_PER_USER + 1;
    for (let i = 0; i < toRemove; i += 1) {
      services.repos.kvConfig.delete(active[i]!.key);
    }
  }
}

function issueTrustedRemoteDeviceCookie(
  services: AppServices,
  req: Request,
  res: Response,
  userId: string,
): string {
  const securityStamp = getUserSecurityStamp(services.repos, userId);
  pruneAndCapTrustedDevices(services, userId, securityStamp);
  const deviceId = randomBytes(12).toString('base64url');
  const secret = randomBytes(24).toString('base64url');
  const secretHash = createHash('sha256').update(secret).digest('hex');
  const now = Date.now();
  const expiresAtMs = now + TRUSTED_DEVICE_TTL_SECONDS * 1000;
  services.repos.kvConfig.set(
    `trusted_device:${userId}:${deviceId}`,
    JSON.stringify({ secretHash, expiresAtMs, securityStamp, createdAtMs: now }),
  );
  const parts = [
    `${TRUSTED_REMOTE_DEVICE_COOKIE}=${encodeURIComponent(`${deviceId}.${secret}`)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${TRUSTED_DEVICE_TTL_SECONDS}`,
  ];
  if (isHttpsRequest(req, services.config)) {
    parts.push('Secure');
  }
  res.append('Set-Cookie', parts.join('; '));
  return deviceId;
}

type SignInSecondFactorDecision =
  | { allow: true; via: 'own_pc' | 'trusted_device' }
  | { allow: false; kind: 'deny_no_2fa_remote' }
  | { allow: false; kind: 'require_totp'; methods: Array<'totp' | 'passkey'> }
  | { allow: false; kind: 'require_passkey'; methods: ['passkey'] };

function decideSecondFactorForSignIn(
  services: AppServices,
  req: Request,
  user: { id: string; isDisabled: boolean; totpEnabled: boolean; passkeyCount: number },
): SignInSecondFactorDecision {
  if (isOwnPcRequest(req, services.config, getBoundPortFromReq(req))) {
    return { allow: true, via: 'own_pc' };
  }
  if (hasValidTrustedRemoteDevice(services, req, user)) {
    return { allow: true, via: 'trusted_device' };
  }
  if (!user.totpEnabled && user.passkeyCount === 0) {
    return { allow: false, kind: 'deny_no_2fa_remote' };
  }
  if (user.totpEnabled) {
    return {
      allow: false,
      kind: 'require_totp',
      methods: user.passkeyCount > 0 ? ['totp', 'passkey'] : ['totp'],
    };
  }
  return { allow: false, kind: 'require_passkey', methods: ['passkey'] };
}

export interface CreateAuthRouterOptions {
  desktopGoogleTxTtlMs?: number;
}

/**
 * Authentication, TOTP 2FA, WebAuthn Passkey, and Session management routes mounted at `/api/auth`.
 */
export function createAuthRouter(
  services: AppServices,
  options: CreateAuthRouterOptions = {},
): Router {
  const router = Router();
  const desktopTxTtlMs =
    typeof options.desktopGoogleTxTtlMs === 'number' && options.desktopGoogleTxTtlMs > 0
      ? options.desktopGoogleTxTtlMs
      : DEFAULT_DESKTOP_GOOGLE_TX_TTL_MS;
  const desktopGoogleTxMap = new Map<string, DesktopGoogleAuthTx>();

  const pruneDesktopGoogleTx = (nowMs: number = Date.now()): void => {
    for (const [k, tx] of desktopGoogleTxMap.entries()) {
      if (nowMs > tx.expiresAtMs) {
        desktopGoogleTxMap.delete(k);
      }
    }
  };

  router.get(
    '/me',
    asyncRoute((req, res) => {
      const bootstrapRequired = services.repos.users.countUsers() === 0;
      const auth = resolveSessionAuth(services, req);
      if (!auth) {
        res.status(401).json({
          authenticated: false,
          user: null,
          bootstrapRequired,
        });
        return;
      }
      const rawServers = services.repos.kvConfig.get(
        `${KV_HUB_SERVERS_PREFIX}${auth.user.id}`,
      );
      let hubLinkedServers: ReturnType<typeof sanitizeHubLinkedServers> = [];
      if (rawServers) {
        try {
          hubLinkedServers = sanitizeHubLinkedServers(JSON.parse(rawServers));
        } catch {
          hubLinkedServers = [];
        }
      }
      res.json({
        authenticated: true,
        user: auth.profile,
        bootstrapRequired: false,
        ownPc: isOwnPcRequest(req, services.config, getBoundPortFromReq(req)),
        hubLinkedServers,
      });
    }),
  );

  router.post(
    '/bootstrap',
    asyncRoute((req, res) => {
      const sourceIp = extractSourceIp(req);
      const ipLimit = services.loginLimiter.check(`bootstrap:ip:${sourceIp}`, 10, 60_000);
      if (!ipLimit.allowed) {
        res.setHeader('Retry-After', String(Math.ceil(ipLimit.retryAfterMs / 1000)));
        res.status(429).json({ error: 'Too many bootstrap attempts. Please wait and retry.' });
        return;
      }

      if (services.repos.users.countUsers() > 0) {
        res.status(409).json({
          error: 'Control plane is already initialized with an Administrator account.',
        });
        return;
      }

      const body = (req.body ?? {}) as {
        setupToken?: unknown;
        loginName?: unknown;
        password?: unknown;
        googleEmail?: unknown;
        deviceLabel?: unknown;
      };
      const setupToken = typeof body.setupToken === 'string' ? body.setupToken.trim() : '';
      if (!verifyBootstrapSetupToken(services.config.setupTokenPath, setupToken)) {
        services.repos.audit.log({
          actorUserId: null,
          actorLoginName: typeof body.loginName === 'string' ? body.loginName.trim() || 'bootstrap' : 'bootstrap',
          actorRole: 'Unknown',
          sourceIp,
          operation: 'auth.bootstrap',
          targetType: 'bootstrap',
          targetId: 'setup_token',
          outcome: 'denied',
          details: { reason: 'invalid_or_missing_setup_token' },
        });
        res.status(403).json({
          error:
            'Valid one-time setup token is required to initialize the Control Plane (check the startup console or 0600 bootstrap.token file).',
        });
        return;
      }

      const loginName = typeof body.loginName === 'string' ? body.loginName.trim() : '';
      const password = typeof body.password === 'string' ? body.password : '';
      const parsedGoogleEmail = parseOptionalEmail(body.googleEmail);

      if (!LOGIN_NAME_RE.test(loginName)) {
        res.status(400).json({
          error: 'loginName must be 3-64 characters using letters, numbers, ".", "_", or "-".',
        });
        return;
      }
      if (!parsedGoogleEmail.ok) {
        res.status(400).json({ error: parsedGoogleEmail.error });
        return;
      }

      const strength = validatePasswordStrength(password);
      if (!strength.valid) {
        res.status(400).json({ error: strength.reason ?? 'Weak password.' });
        return;
      }

      const passwordHash = hashPassword(password);
      const user = services.repos.users.create({
        loginName,
        passwordHash,
        role: 'Administrator',
        googleEmail: parsedGoogleEmail.value ?? null,
      });
      invalidateBootstrapSetupToken(services.config.setupTokenPath);
      services.loginLimiter.reset(`bootstrap:ip:${sourceIp}`);

      const secret = generateTotpSecret();
      services.repos.users.setTotpSecret(user.id, secret, false);
      const otpauthUrl = buildTotpUri({
        secretBase32: secret,
        loginName: user.loginName,
      });

      const ua = typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : '';
      createIssuedSession(
        services,
        req,
        res,
        user.id,
        sanitizeDeviceLabel(body.deviceLabel, ua),
        false,
      );

      services.repos.audit.log({
        actorUserId: user.id,
        actorLoginName: user.loginName,
        actorRole: user.role,
        sourceIp: extractSourceIp(req),
        operation: 'auth.bootstrap',
        targetType: 'user',
        targetId: user.id,
        outcome: 'success',
        details: { loginName: user.loginName, role: user.role },
      });

      res.status(201).json({
        user,
        totpSetup: {
          secret,
          otpauthUrl,
        },
      });
    }),
  );

  router.post(
    '/login',
    asyncRoute((req, res) => {
      const sourceIp = extractSourceIp(req);
      const ipLimit = services.loginLimiter.check(`login:ip:${sourceIp}`, 15, 60_000);
      if (!ipLimit.allowed) {
        res.setHeader('Retry-After', String(Math.ceil(ipLimit.retryAfterMs / 1000)));
        res.status(429).json({ error: 'Too many login attempts. Please wait and retry.' });
        return;
      }

      const body = (req.body ?? {}) as {
        loginName?: unknown;
        password?: unknown;
        totpCode?: unknown;
        recoveryCode?: unknown;
        deviceLabel?: unknown;
      };
      const loginName = typeof body.loginName === 'string' ? body.loginName.trim() : '';
      const password = typeof body.password === 'string' ? body.password : '';

      if (!loginName || !password) {
        res.status(400).json({ error: 'loginName and password are required.' });
        return;
      }

      const user = services.repos.users.findByLoginName(loginName);
      if (user?.lockedUntil && Date.parse(user.lockedUntil) > Date.now()) {
        services.repos.audit.log({
          actorUserId: user.id,
          actorLoginName: user.loginName,
          actorRole: user.role,
          sourceIp,
          operation: 'auth.login',
          targetType: 'user',
          targetId: user.id,
          outcome: 'denied',
          details: { reason: 'account_locked', lockedUntil: user.lockedUntil },
        });
        res.status(429).json({
          error: 'Account temporarily locked due to repeated failed attempts.',
          lockedUntil: user.lockedUntil,
        });
        return;
      }

      const passwordMatches = verifyPassword(
        password,
        user ? user.passwordHash : DUMMY_PASSWORD_HASH,
      );

      if (!user || !passwordMatches) {
        if (user) {
          const nextFailed = user.failedLoginCount + 1;
          const lockedUntil = computeLockoutEnd(nextFailed);
          services.repos.users.recordFailedLogin(user.id, nextFailed, lockedUntil);
        }
        services.repos.audit.log({
          actorUserId: user?.id ?? null,
          actorLoginName: loginName,
          actorRole: user?.role ?? 'Unknown',
          sourceIp,
          operation: 'auth.login',
          targetType: 'user',
          targetId: user?.id ?? loginName,
          outcome: 'failed',
          details: { reason: 'invalid_credentials' },
        });
        res.status(401).json({ error: 'Invalid login name or password.' });
        return;
      }

      if (user.isDisabled) {
        services.repos.audit.log({
          actorUserId: user.id,
          actorLoginName: user.loginName,
          actorRole: user.role,
          sourceIp,
          operation: 'auth.login',
          targetType: 'user',
          targetId: user.id,
          outcome: 'denied',
          details: { reason: 'user_disabled' },
        });
        res.status(403).json({ error: 'User account is disabled.' });
        return;
      }

      const sfDecision = decideSecondFactorForSignIn(services, req, user);
      let mfaVerified = false;
      let trustedDeviceId: string | undefined;
      let loginVia: string = 'password';

      if (!sfDecision.allow) {
        if (sfDecision.kind === 'deny_no_2fa_remote') {
          services.repos.audit.log({
            actorUserId: user.id,
            actorLoginName: user.loginName,
            actorRole: user.role,
            sourceIp,
            operation: 'auth.login',
            targetType: 'user',
            targetId: user.id,
            outcome: 'denied',
            details: { reason: 'remote_2fa_setup_required' },
          });
          res.status(403).json({
            error: 'Signing in from another device requires TOTP or a Passkey configured first.',
            code: 'remote_2fa_required',
          });
          return;
        }

        if (sfDecision.kind === 'require_passkey') {
          res.json({
            authenticated: false,
            user: null,
            requiresTwoFactor: true,
            methods: sfDecision.methods,
          });
          return;
        }

        const totpCode = typeof body.totpCode === 'string' ? body.totpCode.trim() : '';
        const recoveryCode =
          typeof body.recoveryCode === 'string' ? body.recoveryCode.trim() : '';

        if (!totpCode && !recoveryCode) {
          res.json({
            authenticated: false,
            user: null,
            requiresTwoFactor: true,
            methods: sfDecision.methods,
          });
          return;
        }

        const twoFactorOk = verifyUserSecondFactor(services, user, totpCode, recoveryCode);

        if (!twoFactorOk) {
          const nextFailed = user.failedLoginCount + 1;
          const lockedUntil = computeLockoutEnd(nextFailed);
          services.repos.users.recordFailedLogin(user.id, nextFailed, lockedUntil);
          services.repos.audit.log({
            actorUserId: user.id,
            actorLoginName: user.loginName,
            actorRole: user.role,
            sourceIp,
            operation: 'auth.login',
            targetType: 'user',
            targetId: user.id,
            outcome: 'failed',
            details: { reason: 'invalid_or_replayed_2fa' },
          });
          res.status(401).json({ error: 'Invalid or already-used 2FA code.' });
          return;
        }

        mfaVerified = true;
        loginVia = 'password+totp';
        trustedDeviceId = issueTrustedRemoteDeviceCookie(services, req, res, user.id);
      } else {
        loginVia = `password (${sfDecision.via})`;
      }

      services.repos.users.recordSuccessfulLogin(user.id);
      services.loginLimiter.reset(`login:ip:${sourceIp}`);

      const ua = typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : '';
      createIssuedSession(
        services,
        req,
        res,
        user.id,
        sanitizeDeviceLabel(body.deviceLabel, ua),
        mfaVerified,
        trustedDeviceId,
      );

      services.repos.audit.log({
        actorUserId: user.id,
        actorLoginName: user.loginName,
        actorRole: user.role,
        sourceIp,
        operation: 'auth.login',
        targetType: 'user',
        targetId: user.id,
        outcome: 'success',
        details: { method: loginVia, mfaVerified },
      });

      const refreshedProfile = services.repos.users.getProfileById(user.id) ?? toUserProfile(user);
      res.json({
        authenticated: true,
        user: refreshedProfile,
      });
    }),
  );

  router.post(
    '/logout',
    asyncRoute((req, res) => {
      const auth = resolveSessionAuth(services, req);
      if (auth) {
        services.repos.sessions.revoke(auth.session.id, auth.user.id);
        services.repos.audit.log({
          actorUserId: auth.user.id,
          actorLoginName: auth.user.loginName,
          actorRole: auth.user.role,
          sourceIp: auth.sourceIp,
          operation: 'auth.logout',
          targetType: 'session',
          targetId: auth.session.id,
          outcome: 'success',
        });
      }
      clearSessionCookie(req, res, services.config);
      res.json({ ok: true });
    }),
  );

  router.get(
    '/sessions',
    requireAuth(services),
    asyncRoute((req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const sessions = services.repos.sessions.listByUserId(
        auth.user.id,
        auth.session.id,
      );
      res.json({ sessions });
    }),
  );

  router.post(
    '/sessions/revoke-others',
    requireAuth(services),
    asyncRoute((req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const revokedCount = services.repos.sessions.revokeAllForUser(
        auth.user.id,
        auth.session.id,
      );
      rotateUserSecurityStamp(services.repos, auth.user.id, auth.session.id);
      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'auth.sessions.revoke_others',
        targetType: 'user',
        targetId: auth.user.id,
        outcome: 'success',
        details: { revokedCount },
      });
      res.json({ revokedCount });
    }),
  );

  router.delete(
    '/sessions/:id',
    requireAuth(services),
    asyncRoute((req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const sessionId = getParam(req, 'id');
      const revoked = services.repos.sessions.revoke(sessionId, auth.user.id);
      if (!revoked) {
        res.status(404).json({ error: 'Session not found.' });
        return;
      }
      const boundTrustedId = services.repos.kvConfig.get(`session_trusted_device:${sessionId}`);
      if (boundTrustedId) {
        services.repos.kvConfig.delete(`trusted_device:${auth.user.id}:${boundTrustedId}`);
        services.repos.kvConfig.delete(`session_trusted_device:${sessionId}`);
      }
      if (sessionId === auth.session.id) {
        clearSessionCookie(req, res, services.config);
        clearTransientCookie(req, res, services.config, TRUSTED_REMOTE_DEVICE_COOKIE, '/');
      }
      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'auth.sessions.revoke',
        targetType: 'session',
        targetId: sessionId,
        outcome: 'success',
      });
      res.json({ ok: true });
    }),
  );

  router.post(
    '/totp/setup',
    requireAuth(services),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      if (auth.user.totpEnabled) {
        const ok = await verifyStepUp(services, req, res, {
          action: 'users:manage',
          targetType: 'user',
          targetId: auth.user.id,
        });
        if (!ok) return;
      }

      const secret = generateTotpSecret();
      services.repos.users.setTotpSecret(auth.user.id, secret, false);
      const otpauthUrl = buildTotpUri({
        secretBase32: secret,
        loginName: auth.user.loginName,
      });

      res.json({ secret, otpauthUrl });
    }),
  );

  router.post(
    '/totp/verify',
    requireAuth(services),
    asyncRoute((req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const body = (req.body ?? {}) as { code?: unknown; totpCode?: unknown };
      const code =
        typeof body.code === 'string'
          ? body.code.trim()
          : typeof body.totpCode === 'string'
            ? body.totpCode.trim()
            : '';

      const secret = services.repos.users.getDecryptedTotpSecret(auth.user.id);
      if (!secret) {
        res.status(400).json({ error: 'Run TOTP setup before verifying.' });
        return;
      }

      const result = verifyTotpCode(secret, code, -1);
      if (!result.valid || result.matchedStep === null) {
        res.status(400).json({ error: 'Invalid 6-digit TOTP verification code.' });
        return;
      }

      const backupCodes = generateRecoveryCodes(8);
      const hashes = backupCodes.map((c) => hashRecoveryCode(c));
      services.repos.users.enableTotp(auth.user.id, result.matchedStep, hashes);
      services.repos.sessions.setMfaVerified(auth.session.id, true);
      rotateUserSecurityStamp(services.repos, auth.user.id, auth.session.id);

      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'auth.totp_enable',
        targetType: 'user',
        targetId: auth.user.id,
        outcome: 'success',
      });

      res.json({ enabled: true, backupCodes });
    }),
  );

  router.post(
    '/totp/disable',
    requireAuth(services),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const ok = await verifyStepUp(services, req, res, {
        action: 'users:manage',
        targetType: 'user',
        targetId: auth.user.id,
        targetName: auth.user.loginName,
      });
      if (!ok) return;

      services.repos.users.disableTotp(auth.user.id);
      rotateUserSecurityStamp(services.repos, auth.user.id, auth.session.id);

      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'auth.totp_disable',
        targetType: 'user',
        targetId: auth.user.id,
        outcome: 'success',
      });

      res.json({ enabled: false });
    }),
  );

  router.post(
    '/webauthn/register/options',
    requireAuth(services),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const existing = services.repos.passkeys.listByUserId(auth.user.id);
      const options = await createPasskeyRegistrationOptions({
        rpName: services.config.rpName,
        rpID: services.config.rpId,
        userId: auth.user.id,
        loginName: auth.user.loginName,
        excludeCredentials: existing.map((p) => ({
          id: p.credentialId,
          transports: p.transports,
        })),
      });

      setChallenge(
        `register:${options.challenge}`,
        {
          challenge: options.challenge,
          userId: auth.user.id,
          purpose: 'register',
        },
        5 * 60_000,
      );

      res.json({ options });
    }),
  );

  router.post(
    '/webauthn/register/verify',
    requireAuth(services),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const body = (req.body ?? {}) as {
        response?: unknown;
        label?: unknown;
      };
      const challengeStr = extractClientChallenge(body.response);
      if (!challengeStr) {
        res.status(400).json({ error: 'Malformed WebAuthn registration response.' });
        return;
      }

      const stored = consumeChallenge(`register:${challengeStr}`, 'register');
      if (!stored || stored.userId !== auth.user.id) {
        res.status(400).json({ error: 'Expired or invalid WebAuthn registration challenge.' });
        return;
      }

      try {
        const verification = await verifyPasskeyRegistration({
          response: body.response as RegistrationResponseJSON,
          expectedChallenge: stored.challenge,
          expectedOrigin: getAllowedOrigins(services.config, req.socket.localPort),
          expectedRPID: services.config.rpId,
        });

        if (!verification.verified || !verification.registrationInfo) {
          res.status(400).json({ error: 'WebAuthn passkey registration failed verification.' });
          return;
        }

        const { credential, credentialDeviceType, credentialBackedUp } =
          verification.registrationInfo;
        const regResponse = body.response as RegistrationResponseJSON;
        const label =
          typeof body.label === 'string' && body.label.trim()
            ? body.label.trim().slice(0, 64)
            : 'Passkey';

        services.repos.passkeys.create({
          userId: auth.user.id,
          credentialId: credential.id,
          publicKey: credential.publicKey,
          counter: credential.counter,
          deviceType: credentialDeviceType,
          backedUp: credentialBackedUp,
          transports: regResponse.response.transports,
          label,
        });

        const passkeyCount = services.repos.passkeys.listByUserId(auth.user.id).length;
        rotateUserSecurityStamp(services.repos, auth.user.id, auth.session.id);
        services.repos.audit.log({
          actorUserId: auth.user.id,
          actorLoginName: auth.user.loginName,
          actorRole: auth.user.role,
          sourceIp: auth.sourceIp,
          operation: 'auth.passkey_register',
          targetType: 'passkey',
          targetId: credential.id,
          outcome: 'success',
          details: { label },
        });

        res.json({ verified: true, passkeyCount });
      } catch (err) {
        res.status(400).json({
          error:
            err instanceof Error
              ? err.message
              : 'WebAuthn passkey registration failed.',
        });
      }
    }),
  );

  router.post(
    '/webauthn/login/options',
    asyncRoute(async (req, res) => {
      const sourceIp = extractSourceIp(req);
      const limit = services.loginLimiter.check(`webauthn-opt:${sourceIp}`, 30, 60_000);
      if (!limit.allowed) {
        res.status(429).json({ error: 'Too many passkey requests. Try again shortly.' });
        return;
      }

      const body = (req.body ?? {}) as { loginName?: unknown };
      const loginName = typeof body.loginName === 'string' ? body.loginName.trim() : '';
      const user = loginName ? services.repos.users.findByLoginName(loginName) : null;
      const allowCredentials = user
        ? services.repos.passkeys.listByUserId(user.id).map((p) => ({
            id: p.credentialId,
            transports: p.transports,
          }))
        : undefined;

      const options = await createPasskeyAuthenticationOptions({
        rpID: services.config.rpId,
        allowCredentials,
      });

      setChallenge(
        `login:${options.challenge}`,
        {
          challenge: options.challenge,
          userId: user?.id,
          purpose: 'authenticate',
        },
        5 * 60_000,
      );

      res.json({ options });
    }),
  );

  router.post(
    '/webauthn/login/verify',
    asyncRoute(async (req, res) => {
      const sourceIp = extractSourceIp(req);
      const limit = services.loginLimiter.check(`login:ip:${sourceIp}`, 15, 60_000);
      if (!limit.allowed) {
        res.setHeader('Retry-After', String(Math.ceil(limit.retryAfterMs / 1000)));
        res.status(429).json({ error: 'Too many login attempts. Please wait and retry.' });
        return;
      }

      const body = (req.body ?? {}) as {
        loginName?: unknown;
        response?: unknown;
        deviceLabel?: unknown;
      };
      const challengeStr = extractClientChallenge(body.response);
      if (!challengeStr) {
        res.status(400).json({ error: 'Malformed WebAuthn login assertion.' });
        return;
      }

      const stored = consumeChallenge(`login:${challengeStr}`, 'authenticate');
      if (!stored) {
        res.status(401).json({ error: 'Expired or invalid WebAuthn login challenge.' });
        return;
      }

      const assertion = body.response as AuthenticationResponseJSON;
      const passkey = services.repos.passkeys.findByCredentialId(assertion.id);
      if (!passkey) {
        res.status(401).json({ error: 'Unknown passkey credential.' });
        return;
      }

      if (stored.userId && stored.userId !== passkey.userId) {
        res.status(401).json({ error: 'Passkey does not match requested user.' });
        return;
      }

      const user = services.repos.users.findById(passkey.userId);
      if (!user || user.isDisabled) {
        res.status(403).json({ error: 'User account unavailable or disabled.' });
        return;
      }

      if (user.lockedUntil && Date.parse(user.lockedUntil) > Date.now()) {
        res.status(429).json({
          error: 'Account temporarily locked due to repeated failed attempts.',
          lockedUntil: user.lockedUntil,
        });
        return;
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
          res.status(401).json({ error: 'Passkey verification failed.' });
          return;
        }

        services.repos.passkeys.updateCounter(
          passkey.credentialId,
          verification.authenticationInfo.newCounter,
          verification.authenticationInfo.credentialBackedUp,
        );
        services.repos.users.recordSuccessfulLogin(user.id);
        services.loginLimiter.reset(`login:ip:${sourceIp}`);

        const ua = typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : '';
        createIssuedSession(
          services,
          req,
          res,
          user.id,
          sanitizeDeviceLabel(body.deviceLabel, ua),
          true,
        );

        services.repos.audit.log({
          actorUserId: user.id,
          actorLoginName: user.loginName,
          actorRole: user.role,
          sourceIp,
          operation: 'auth.login',
          targetType: 'user',
          targetId: user.id,
          outcome: 'success',
          details: { method: 'passkey', passkeyId: passkey.id },
        });

        const profile = services.repos.users.getProfileById(user.id) ?? toUserProfile(user);
        res.json({ authenticated: true, user: profile });
      } catch {
        services.repos.audit.log({
          actorUserId: user.id,
          actorLoginName: user.loginName,
          actorRole: user.role,
          sourceIp,
          operation: 'auth.login',
          targetType: 'user',
          targetId: user.id,
          outcome: 'failed',
          details: { method: 'passkey', reason: 'verification_error' },
        });
        res.status(401).json({ error: 'Passkey verification failed.' });
      }
    }),
  );

  router.post(
    '/webauthn/stepup/options',
    requireAuth(services),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const passkeys = services.repos.passkeys.listByUserId(auth.user.id);
      if (passkeys.length === 0) {
        res.status(400).json({ error: 'No passkeys registered for this user.' });
        return;
      }

      const options = await createPasskeyAuthenticationOptions({
        rpID: services.config.rpId,
        allowCredentials: passkeys.map((p) => ({
          id: p.credentialId,
          transports: p.transports,
        })),
      });

      setChallenge(
        `stepup:${options.challenge}`,
        {
          challenge: options.challenge,
          userId: auth.user.id,
          purpose: 'stepup',
        },
        5 * 60_000,
      );

      res.json({ options });
    }),
  );

  router.get(
    '/passkeys',
    requireAuth(services),
    asyncRoute((req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const passkeys = services.repos.passkeys
        .listByUserId(auth.user.id)
        .map((p) => ({
          id: p.id,
          label: p.label,
          createdAt: p.createdAt,
          lastUsedAt: p.lastUsedAt,
        }));
      res.json({ passkeys });
    }),
  );

  router.delete(
    '/passkeys/:id',
    requireAuth(services),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const id = getParam(req, 'id');
      const ok = await verifyStepUp(services, req, res, {
        action: 'users:manage',
        targetType: 'passkey',
        targetId: id,
      });
      if (!ok) return;

      const deleted = services.repos.passkeys.deleteForUser(id, auth.user.id);
      if (!deleted) {
        res.status(404).json({ error: 'Passkey not found.' });
        return;
      }
      rotateUserSecurityStamp(services.repos, auth.user.id, auth.session.id);
      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'auth.passkey_delete',
        targetType: 'passkey',
        targetId: id,
        outcome: 'success',
      });
      res.json({ ok: true });
    }),
  );

  // --- Google Sign-In via hnmo.au Hub Relay (Ed25519 Signed Assertion + Fail-Closed Allowlist) ---

  router.get(
    '/google/config',
    asyncRoute((req, res) => {
      const callbackOrigin = resolveTrustedCallbackOrigin(services.config, req);
      const runtime = resolveGoogleRuntimeConfig(
        services.config,
        services.repos.kvConfig,
        callbackOrigin,
      );
      res.json(toGoogleConfigSummary(runtime));
    }),
  );

  router.put(
    '/google/config',
    requireAuth(services),
    requireRole(services, 'users:manage'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const body = (req.body ?? {}) as {
        enabled?: unknown;
      };
      const enabled = Boolean(body.enabled);

      const ok = await verifyStepUp(services, req, res, {
        action: 'users:manage',
        targetType: 'auth_config',
        targetId: 'google_oauth',
      });
      if (!ok) return;

      services.repos.kvConfig.set(
        KV_GOOGLE_ENABLED,
        enabled ? 'true' : 'false',
        false,
      );
      services.repos.kvConfig.delete(KV_GOOGLE_CLIENT_ID_LEGACY);
      services.repos.kvConfig.delete(KV_GOOGLE_CLIENT_SECRET_LEGACY);

      const callbackOrigin = resolveTrustedCallbackOrigin(services.config, req);
      const updated = resolveGoogleRuntimeConfig(
        services.config,
        services.repos.kvConfig,
        callbackOrigin,
      );

      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'auth.google.config_update',
        targetType: 'auth_config',
        targetId: 'google_oauth',
        outcome: 'success',
        details: {
          enabled: updated.enabled,
          mode: 'hub_relay',
          keyPinned: updated.keyPinned,
          keyId: updated.keyId,
        },
      });

      res.json(toGoogleConfigSummary(updated));
    }),
  );

  router.get(
    '/google/start',
    asyncRoute((req, res) => {
      const callbackOrigin = resolveTrustedCallbackOrigin(services.config, req);
      const runtime = resolveGoogleRuntimeConfig(
        services.config,
        services.repos.kvConfig,
        callbackOrigin,
      );
      if (!runtime.enabled) {
        res.status(400).json({ error: 'Google Sign-In is disabled on this Control Plane.', code: 'not_configured' });
        return;
      }
      if (!runtime.keyPinned) {
        res.status(503).json({
          error: 'Hub Google Sign-In key is not pinned yet. Use Local Break-Glass Admin Login.',
          code: 'hub_key_not_pinned',
        });
        return;
      }

      const bundle = createPkceStateBundle();
      setChallenge(
        `oauth_google:${bundle.state}`,
        {
          challenge: JSON.stringify({
            codeVerifier: bundle.codeVerifier,
            nonce: bundle.nonce,
            callbackUri: runtime.redirectUri,
            desktopMode: false,
          }),
          purpose: 'authenticate',
        },
        5 * 60_000,
      );

      setTransientCookie(
        req,
        res,
        services.config,
        GOOGLE_STATE_COOKIE,
        bundle.state,
        300,
        '/api/auth/google',
      );

      const authUrl = buildHubGoogleStartUrl(runtime, {
        codeChallenge: bundle.codeChallenge,
        state: bundle.state,
        nonce: bundle.nonce,
        callbackUri: runtime.redirectUri,
      });

      res.redirect(302, authUrl);
    }),
  );

  router.post(
    '/google/desktop-start',
    asyncRoute((req, res) => {
      const sourceIp = extractSourceIp(req);
      const ipLimit = services.loginLimiter.check(`gdesk:start:${sourceIp}`, 15, 60_000);
      if (!ipLimit.allowed) {
        res.setHeader('Retry-After', String(Math.ceil(ipLimit.retryAfterMs / 1000)));
        res.status(429).json({ error: 'Too many Google Sign-In attempts. Please wait.' });
        return;
      }

      const callbackOrigin = resolveTrustedCallbackOrigin(services.config, req);
      const runtime = resolveGoogleRuntimeConfig(
        services.config,
        services.repos.kvConfig,
        callbackOrigin,
      );
      if (!runtime.enabled) {
        res.status(400).json({ error: 'Google Sign-In is disabled.', code: 'not_configured' });
        return;
      }
      if (!runtime.keyPinned) {
        res.status(503).json({
          error: 'Hub Google Sign-In key is not pinned yet. Use Local Break-Glass Admin Login.',
          code: 'hub_key_not_pinned',
        });
        return;
      }

      pruneDesktopGoogleTx();
      let perIpCount = 0;
      for (const existingTx of desktopGoogleTxMap.values()) {
        if (existingTx.sourceIp === sourceIp) {
          perIpCount++;
        }
      }
      if (perIpCount >= MAX_DESKTOP_GOOGLE_TX_PER_IP) {
        res.status(429).json({
          error: 'Too many pending desktop sign-in requests from this IP. Wait or finish existing sign-ins.',
        });
        return;
      }
      if (desktopGoogleTxMap.size >= MAX_DESKTOP_GOOGLE_TX) {
        res.status(429).json({ error: 'Too many pending desktop sign-in requests.' });
        return;
      }

      const body = (req.body ?? {}) as { deviceLabel?: unknown };
      const ua = typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : '';
      const deviceLabel = sanitizeDeviceLabel(body.deviceLabel, ua);
      const userCode = generateDesktopUserCode();
      const userCodeHash = createHash('sha256').update(userCode.normalized).digest('hex');

      const bundle = createPkceStateBundle();
      const pollToken = randomBytes(32).toString('base64url');
      const pollHash = createHash('sha256').update(pollToken).digest('hex');

      desktopGoogleTxMap.set(bundle.state, {
        sourceIp,
        startedAtIso: new Date().toISOString(),
        deviceLabel,
        userCodeHash,
        pollHash,
        codeVerifier: bundle.codeVerifier,
        nonce: bundle.nonce,
        callbackUri: runtime.redirectUri,
        launched: false,
        status: 'pending',
        approvalAttempts: 0,
        expiresAtMs: Date.now() + desktopTxTtlMs,
      });

      res.json({
        state: bundle.state,
        pollToken,
        userCode: userCode.formatted,
        deviceLabel,
        launchUrl: `${callbackOrigin}/api/auth/google/desktop-launch?state=${encodeURIComponent(bundle.state)}`,
      });
    }),
  );

  router.get(
    '/google/desktop-launch',
    asyncRoute((req, res) => {
      pruneDesktopGoogleTx();
      const state = typeof req.query.state === 'string' ? req.query.state.trim() : '';
      const tx = state ? desktopGoogleTxMap.get(state) : undefined;
      if (!tx || Date.now() > tx.expiresAtMs || tx.launched || tx.status !== 'pending') {
        sendDesktopGoogleResultHtml(
          res,
          false,
          'This Google sign-in launch link expired or was already used. Return to HVR and click Continue with Google again.',
        );
        return;
      }

      const runtime = resolveGoogleRuntimeConfig(
        services.config,
        services.repos.kvConfig,
        new URL(tx.callbackUri).origin,
      );
      if (!runtime.enabled || !runtime.keyPinned) {
        sendDesktopGoogleResultHtml(
          res,
          false,
          'Hub Google Sign-In is disabled or not yet pinned. Use Local Break-Glass Admin Login inside HVR.',
        );
        return;
      }

      tx.launched = true;
      const remainingMs = Math.max(1000, tx.expiresAtMs - Date.now());
      const remainingSec = Math.max(1, Math.floor(remainingMs / 1000));
      setChallenge(
        `oauth_google:${state}`,
        {
          challenge: JSON.stringify({
            codeVerifier: tx.codeVerifier,
            nonce: tx.nonce,
            callbackUri: tx.callbackUri,
            desktopMode: true,
          }),
          purpose: 'authenticate',
        },
        remainingMs,
      );

      setTransientCookie(
        req,
        res,
        services.config,
        GOOGLE_STATE_COOKIE,
        state,
        remainingSec,
        '/api/auth/google',
      );

      const codeChallenge = createHash('sha256')
        .update(tx.codeVerifier)
        .digest('base64url');
      const authUrl = buildHubGoogleStartUrl(runtime, {
        codeChallenge,
        state,
        nonce: tx.nonce,
        callbackUri: tx.callbackUri,
      });

      res.redirect(302, authUrl);
    }),
  );

  router.get(
    '/google/callback',
    asyncRoute(async (req, res) => {
      const sourceIp = extractSourceIp(req);
      const callbackOrigin = resolveTrustedCallbackOrigin(services.config, req);
      const defaultRuntime = resolveGoogleRuntimeConfig(
        services.config,
        services.repos.kvConfig,
        callbackOrigin,
      );
      const cookieState = readRequestCookie(
        req.headers.cookie,
        GOOGLE_STATE_COOKIE,
      );
      clearTransientCookie(
        req,
        res,
        services.config,
        GOOGLE_STATE_COOKIE,
        '/api/auth/google',
      );

      const redirectError = (code: string) => {
        res.redirect(302, `/?google_error=${encodeURIComponent(code)}`);
      };

      const state =
        typeof req.query.state === 'string' ? req.query.state.trim() : '';
      const code =
        typeof req.query.code === 'string' ? req.query.code.trim() : '';
      const oauthError =
        typeof req.query.error === 'string' ? req.query.error.trim().toLowerCase() : '';

      if (
        !state ||
        !cookieState ||
        !constantTimeStringEquals(state, cookieState)
      ) {
        redirectError('invalid_state');
        return;
      }

      const stored = consumeChallenge(`oauth_google:${state}`, 'authenticate');
      if (!stored) {
        redirectError('state_expired');
        return;
      }

      let codeVerifier = '';
      let nonce = '';
      let expectedCallback = defaultRuntime.redirectUri;
      let desktopMode = false;
      try {
        const parsed = JSON.parse(stored.challenge) as {
          codeVerifier?: string;
          nonce?: string;
          callbackUri?: string;
          desktopMode?: boolean;
        };
        codeVerifier = parsed.codeVerifier ?? '';
        nonce = parsed.nonce ?? '';
        expectedCallback = parsed.callbackUri || defaultRuntime.redirectUri;
        desktopMode = parsed.desktopMode === true;
      } catch {
        redirectError('invalid_state');
        return;
      }

      const finishFailure = (errorCode: string, humanDetail?: string) => {
        if (desktopMode) {
          const tx = desktopGoogleTxMap.get(state);
          if (tx && Date.now() <= tx.expiresAtMs) {
            tx.status = 'error';
            tx.errorCode = errorCode;
          }
          sendDesktopGoogleResultHtml(
            res,
            false,
            humanDetail ??
              `Google Sign-In failed (${errorCode}). Return to HNMO VPS Remote (HVR) to review details or use Local Break-Glass Login.`,
          );
          return;
        }
        redirectError(errorCode);
      };

      if (desktopMode) {
        const activeTx = desktopGoogleTxMap.get(state);
        if (!activeTx || Date.now() > activeTx.expiresAtMs || activeTx.status !== 'pending') {
          if (activeTx && Date.now() > activeTx.expiresAtMs) {
            desktopGoogleTxMap.delete(state);
          }
          sendDesktopGoogleResultHtml(
            res,
            false,
            'Desktop Google sign-in session expired or was cancelled before completion. Please retry inside HVR.',
          );
          return;
        }
      }

      const runtime = resolveGoogleRuntimeConfig(
        services.config,
        services.repos.kvConfig,
        new URL(expectedCallback).origin,
      );

      if (!runtime.enabled) {
        finishFailure('not_configured');
        return;
      }
      if (!runtime.keyPinned) {
        finishFailure('hub_key_not_pinned');
        return;
      }

      if (oauthError) {
        const mappedOauthError =
          oauthError === 'signin_refused' || oauthError === 'signin-refused'
            ? 'signin_refused'
            : oauthError === 'account_disabled' || oauthError === 'account-disabled'
              ? 'account_disabled'
              : oauthError === 'bad_origin' ||
                  oauthError === 'bad-origin' ||
                  oauthError === 'invalid_callback' ||
                  oauthError === 'unregistered_origin' ||
                  oauthError === 'origin_not_registered' ||
                  oauthError === 'origin_unregistered'
                ? 'bad_origin'
                : oauthError === 'rate_limited'
                  ? 'rate_limited'
                  : oauthError === 'auth_failed' ||
                      oauthError === 'sign_in_failed' ||
                      oauthError === 'sign-in-failed'
                    ? 'auth_failed'
                    : 'oauth_denied';
        services.repos.audit.log({
          actorUserId: null,
          actorLoginName: 'google-hub',
          actorRole: 'Unknown',
          sourceIp,
          operation: 'auth.login.google',
          targetType: 'google_hub_relay',
          targetId: 'callback',
          outcome: 'denied',
          details: { reason: mappedOauthError },
        });
        finishFailure(mappedOauthError);
        return;
      }

      if (!code || !codeVerifier || !nonce) {
        finishFailure('invalid_state');
        return;
      }

      let claims;
      let hubServers: ReturnType<typeof sanitizeHubLinkedServers> = [];
      try {
        const exchanged = await exchangeHubAuthCode(runtime, {
          code,
          callback: expectedCallback,
          nonce,
          codeVerifier,
        });
        claims = verifyHubIdentityAssertion(runtime, exchanged, {
          expectedCallback,
          expectedNonce: nonce,
        });
        hubServers = sanitizeHubLinkedServers(exchanged.servers);
      } catch (err) {
        const reasonCode =
          err instanceof HubAuthExchangeError ? err.code : 'token_invalid';
        services.repos.audit.log({
          actorUserId: null,
          actorLoginName: 'google-hub',
          actorRole: 'Unknown',
          sourceIp,
          operation: 'auth.login.google',
          targetType: 'google_hub_relay',
          targetId: 'callback',
          outcome: 'failed',
            details: {
              code: reasonCode,
              reason: (err instanceof Error ? err.message : 'assertion_verification_failed').slice(0, 200),
            },
        });
        finishFailure(reasonCode);
        return;
      }

      const lookup = matchAndPinAllowlistedGoogleUser(
        services.repos.users,
        claims,
        { deferPin: desktopMode },
      );
      if (lookup.status !== 'matched') {
        services.repos.audit.log({
          actorUserId: lookup.status === 'sub_mismatch' ? lookup.user.id : null,
          actorLoginName:
            lookup.status === 'sub_mismatch' ? lookup.user.loginName : claims.email,
          actorRole:
            lookup.status === 'sub_mismatch' ? lookup.user.role : 'Unknown',
          sourceIp,
          operation: 'auth.login.google',
          targetType: 'user',
          targetId: claims.email,
          outcome: 'denied',
          details: { reason: lookup.status },
        });
        finishFailure(lookup.status);
        return;
      }

      const user = lookup.user;
      if (user.lockedUntil && Date.parse(user.lockedUntil) > Date.now()) {
        finishFailure('account_locked');
        return;
      }
      if (user.isDisabled) {
        finishFailure('user_disabled');
        return;
      }

      if (hubServers.length > 0) {
        services.repos.kvConfig.set(
          `${KV_HUB_SERVERS_PREFIX}${user.id}`,
          JSON.stringify(hubServers),
        );
      }

      if (desktopMode) {
        const tx = desktopGoogleTxMap.get(state);
        if (!tx || Date.now() > tx.expiresAtMs || tx.status !== 'pending') {
          if (tx && Date.now() > tx.expiresAtMs) desktopGoogleTxMap.delete(state);
          sendDesktopGoogleResultHtml(
            res,
            false,
            'Desktop Google sign-in session expired before completion. Please retry inside HVR.',
          );
          return;
        }
        const approveCookieSecret = randomBytes(24).toString('base64url');
        const approveCsrfToken = randomBytes(24).toString('base64url');
        tx.status = 'awaiting_approval';
        tx.userId = user.id;
        tx.googleSub = claims.sub;
        tx.pendingPinSub = lookup.pendingPinSub;
        tx.verifiedEmail = claims.email;
        tx.userLoginName = user.loginName;
        tx.userRole = user.role;
        tx.newlyPinned = lookup.newlyPinned;
        tx.approveCookieHash = createHash('sha256').update(approveCookieSecret).digest('hex');
        tx.approveCsrfHash = createHash('sha256').update(approveCsrfToken).digest('hex');
        tx.approvalAttempts = 0;

        const remainingSec = Math.max(1, Math.floor((tx.expiresAtMs - Date.now()) / 1000));
        setTransientCookie(
          req,
          res,
          services.config,
          GOOGLE_DESKTOP_APPROVE_COOKIE,
          approveCookieSecret,
          remainingSec,
          '/api/auth/google',
        );

        sendDesktopGoogleApprovalHtml(res, {
          state,
          csrfToken: approveCsrfToken,
          deviceLabel: tx.deviceLabel,
          requesterIp: tx.sourceIp,
          startedAtIso: tx.startedAtIso,
          verifiedEmail: claims.email,
          userLoginName: user.loginName,
          userRole: user.role,
        });
        return;
      }

      const ua =
        typeof req.headers['user-agent'] === 'string'
          ? req.headers['user-agent']
          : '';
      const webDeviceLabel = sanitizeDeviceLabel(undefined, ua);
      const sfDecision = decideSecondFactorForSignIn(services, req, user);

      if (!sfDecision.allow) {
        if (sfDecision.kind === 'deny_no_2fa_remote') {
          services.repos.audit.log({
            actorUserId: user.id,
            actorLoginName: user.loginName,
            actorRole: user.role,
            sourceIp,
            operation: 'auth.login.google',
            targetType: 'user',
            targetId: user.id,
            outcome: 'denied',
            details: { reason: 'remote_2fa_setup_required' },
          });
          finishFailure('remote_2fa_required');
          return;
        }
        if (sfDecision.kind === 'require_passkey') {
          services.repos.audit.log({
            actorUserId: user.id,
            actorLoginName: user.loginName,
            actorRole: user.role,
            sourceIp,
            operation: 'auth.login.google',
            targetType: 'user',
            targetId: user.id,
            outcome: 'denied',
            details: { reason: 'remote_passkey_required' },
          });
          finishFailure('remote_passkey_required');
          return;
        }
        const mfaToken = generateRandomToken(24);
        const expiresAtMs = Date.now() + 5 * 60_000;
        setChallenge(
          `gmfa:${mfaToken}`,
          {
            challenge: JSON.stringify({
              newlyPinned: lookup.newlyPinned,
              flow: 'hub_relay',
              deviceLabel: webDeviceLabel,
              googleSub: claims.sub,
              verifiedEmail: claims.email,
              expiresAtMs,
            }),
            userId: user.id,
            purpose: 'authenticate',
          },
          5 * 60_000,
        );
        setTransientCookie(
          req,
          res,
          services.config,
          GOOGLE_MFA_COOKIE,
          mfaToken,
          300,
          '/',
        );
        res.redirect(302, '/?google_mfa=required');
        return;
      }

      services.repos.users.recordSuccessfulLogin(user.id);
      createIssuedSession(
        services,
        req,
        res,
        user.id,
        webDeviceLabel,
        false,
      );

      services.repos.audit.log({
        actorUserId: user.id,
        actorLoginName: user.loginName,
        actorRole: user.role,
        sourceIp,
        operation: 'auth.login.google',
        targetType: 'user',
        targetId: user.id,
        outcome: 'success',
        details: {
          method: 'hub_relay',
          via: sfDecision.via,
          mfaVerified: false,
          newlyPinned: lookup.newlyPinned,
        },
      });

      res.redirect(302, '/');
    }),
  );

  router.post(
    '/google/desktop-approve',
    express.urlencoded({ extended: false, limit: '32kb' }),
    asyncRoute((req, res) => {
      const sourceIp = extractSourceIp(req);
      const ipLimit = services.loginLimiter.check(`gdesk:approve:${sourceIp}`, 30, 60_000);
      if (!ipLimit.allowed) {
        sendDesktopGoogleResultHtml(
          res,
          false,
          'Too many desktop sign-in confirmation attempts. Please wait and retry inside HVR.',
          429,
        );
        return;
      }

      pruneDesktopGoogleTx();
      const body = (req.body ?? {}) as {
        state?: unknown;
        csrfToken?: unknown;
        userCode?: unknown;
        decision?: unknown;
      };
      const state = typeof body.state === 'string' ? body.state.trim() : '';
      const csrfToken = typeof body.csrfToken === 'string' ? body.csrfToken.trim() : '';
      const decision = typeof body.decision === 'string' ? body.decision.trim().toLowerCase() : '';
      const cookieSecret = readRequestCookie(req.headers.cookie, GOOGLE_DESKTOP_APPROVE_COOKIE) ?? '';

      const tx = state ? desktopGoogleTxMap.get(state) : undefined;
      if (!tx || Date.now() > tx.expiresAtMs || tx.status !== 'awaiting_approval') {
        if (state && (!tx || Date.now() > tx.expiresAtMs)) {
          desktopGoogleTxMap.delete(state);
        }
        clearTransientCookie(req, res, services.config, GOOGLE_DESKTOP_APPROVE_COOKIE, '/api/auth/google');
        sendDesktopGoogleResultHtml(
          res,
          false,
          'Desktop Google sign-in confirmation expired or is no longer active. Return to HVR and retry.',
          400,
        );
        return;
      }

      const providedCookieHash = cookieSecret
        ? createHash('sha256').update(cookieSecret).digest('hex')
        : '';
      const providedCsrfHash = csrfToken
        ? createHash('sha256').update(csrfToken).digest('hex')
        : '';
      if (
        !tx.approveCookieHash ||
        !tx.approveCsrfHash ||
        !providedCookieHash ||
        !providedCsrfHash ||
        !constantTimeStringEquals(providedCookieHash, tx.approveCookieHash) ||
        !constantTimeStringEquals(providedCsrfHash, tx.approveCsrfHash)
      ) {
        sendDesktopGoogleResultHtml(
          res,
          false,
          'Desktop confirmation must be completed in the same browser session that finished Google Sign-In.',
          403,
        );
        return;
      }

      if (decision === 'deny') {
        tx.status = 'error';
        tx.errorCode = 'oauth_denied';
        clearTransientCookie(req, res, services.config, GOOGLE_DESKTOP_APPROVE_COOKIE, '/api/auth/google');
        services.repos.audit.log({
          actorUserId: tx.userId ?? null,
          actorLoginName: tx.userLoginName ?? tx.verifiedEmail ?? 'google-hub',
          actorRole: tx.userRole ?? 'Unknown',
          sourceIp,
          operation: 'auth.login.google_desktop_deny',
          targetType: 'user',
          targetId: tx.userId ?? state,
          outcome: 'denied',
          details: { deviceLabel: tx.deviceLabel },
        });
        sendDesktopGoogleResultHtml(
          res,
          false,
          `Desktop sign-in denied and cancelled for "${tx.deviceLabel}". You can close this tab.`,
          200,
        );
        return;
      }

      if (decision !== 'approve') {
        sendDesktopGoogleResultHtml(
          res,
          false,
          'Unsupported desktop confirmation action. Choose Approve or Deny on the confirmation page.',
          400,
        );
        return;
      }

      const normalizedCode = normalizeUserCodeInput(body.userCode);
      const providedCodeHash = normalizedCode
        ? createHash('sha256').update(normalizedCode).digest('hex')
        : '';
      if (!providedCodeHash || !constantTimeStringEquals(providedCodeHash, tx.userCodeHash)) {
        tx.approvalAttempts += 1;
        if (tx.approvalAttempts >= 5) {
          tx.status = 'error';
          tx.errorCode = 'approval_failed';
          clearTransientCookie(req, res, services.config, GOOGLE_DESKTOP_APPROVE_COOKIE, '/api/auth/google');
          services.repos.audit.log({
            actorUserId: tx.userId ?? null,
            actorLoginName: tx.userLoginName ?? tx.verifiedEmail ?? 'google-hub',
            actorRole: tx.userRole ?? 'Unknown',
            sourceIp,
            operation: 'auth.login.google_desktop_approve',
            targetType: 'user',
            targetId: tx.userId ?? state,
            outcome: 'denied',
            details: { deviceLabel: tx.deviceLabel, reason: 'invalid_user_code_limit' },
          });
          sendDesktopGoogleResultHtml(
            res,
            false,
            `Too many incorrect confirmation codes for "${tx.deviceLabel}". Sign-in cancelled — start again inside HVR.`,
            400,
          );
          return;
        }

        const nextCsrfToken = randomBytes(24).toString('base64url');
        tx.approveCsrfHash = createHash('sha256').update(nextCsrfToken).digest('hex');
        sendDesktopGoogleApprovalHtml(res, {
          statusCode: 400,
          state,
          csrfToken: nextCsrfToken,
          deviceLabel: tx.deviceLabel,
          requesterIp: tx.sourceIp,
          startedAtIso: tx.startedAtIso,
          verifiedEmail: tx.verifiedEmail ?? '',
          userLoginName: tx.userLoginName ?? '',
          userRole: tx.userRole ?? 'Unknown',
          errorMessage: `Confirmation code did not match the code shown in HVR (attempt ${tx.approvalAttempts} of 5).`,
        });
        return;
      }

      const currentUser = tx.userId ? services.repos.users.findById(tx.userId) : null;
      if (!currentUser || currentUser.isDisabled) {
        tx.status = 'error';
        tx.errorCode = 'user_disabled';
        clearTransientCookie(req, res, services.config, GOOGLE_DESKTOP_APPROVE_COOKIE, '/api/auth/google');
        sendDesktopGoogleResultHtml(res, false, 'This Control Plane user account is unavailable.', 403);
        return;
      }
      if (currentUser.lockedUntil && Date.parse(currentUser.lockedUntil) > Date.now()) {
        tx.status = 'error';
        tx.errorCode = 'account_locked';
        clearTransientCookie(req, res, services.config, GOOGLE_DESKTOP_APPROVE_COOKIE, '/api/auth/google');
        sendDesktopGoogleResultHtml(res, false, 'This Control Plane user account is temporarily locked.', 429);
        return;
      }

      const linkValid = isUserGoogleLinkValid(currentUser, tx.googleSub, tx.verifiedEmail);
      if (!linkValid) {
        tx.status = 'error';
        tx.errorCode = 'not_allowlisted';
        clearTransientCookie(req, res, services.config, GOOGLE_DESKTOP_APPROVE_COOKIE, '/api/auth/google');
        sendDesktopGoogleResultHtml(
          res,
          false,
          'This account’s Google allowlist entry changed before approval.',
          403,
        );
        return;
      }

      const expectedEmail = (tx.verifiedEmail ?? '').trim().toLowerCase();
      if (tx.pendingPinSub && !currentUser.googleSub) {
        let pinned: UserAuthRecord | null = null;
        try {
          pinned = services.repos.users.pinGoogleSub(currentUser.id, tx.pendingPinSub, expectedEmail);
        } catch {
          pinned = null;
        }
        if (!pinned) {
          tx.status = 'error';
          tx.errorCode = 'sub_mismatch';
          clearTransientCookie(req, res, services.config, GOOGLE_DESKTOP_APPROVE_COOKIE, '/api/auth/google');
          sendDesktopGoogleResultHtml(
            res,
            false,
            'Google account subject mismatch while pinning allowlist.',
            409,
          );
          return;
        }
        tx.newlyPinned = true;
      }

      tx.status = 'ready';
      clearTransientCookie(req, res, services.config, GOOGLE_DESKTOP_APPROVE_COOKIE, '/api/auth/google');
      services.repos.audit.log({
        actorUserId: tx.userId ?? null,
        actorLoginName: tx.userLoginName ?? tx.verifiedEmail ?? 'google-hub',
        actorRole: tx.userRole ?? 'Unknown',
        sourceIp,
        operation: 'auth.login.google_desktop_approve',
        targetType: 'user',
        targetId: tx.userId ?? state,
        outcome: 'success',
        details: { deviceLabel: tx.deviceLabel },
      });
      sendDesktopGoogleResultHtml(
        res,
        true,
        `Google sign-in approved for "${tx.deviceLabel}". You can close this browser tab and return to HNMO VPS Remote (HVR).`,
      );
    }),
  );

  router.post(
    '/google/desktop-complete',
    asyncRoute((req, res) => {
      const sourceIp = extractSourceIp(req);
      const ipLimit = services.loginLimiter.check(`gdesk:poll:${sourceIp}`, 120, 60_000);
      if (!ipLimit.allowed) {
        res.setHeader('Retry-After', String(Math.ceil(ipLimit.retryAfterMs / 1000)));
        res.status(429).json({ error: 'Too many desktop sign-in checks.' });
        return;
      }

      pruneDesktopGoogleTx();
      const body = (req.body ?? {}) as {
        state?: unknown;
        pollToken?: unknown;
        deviceLabel?: unknown;
      };
      const state = typeof body.state === 'string' ? body.state.trim() : '';
      const pollToken = typeof body.pollToken === 'string' ? body.pollToken.trim() : '';

      const tx = state ? desktopGoogleTxMap.get(state) : undefined;
      if (!tx || Date.now() > tx.expiresAtMs) {
        if (state) desktopGoogleTxMap.delete(state);
        res.status(404).json({ status: 'expired', error: 'state_expired' });
        return;
      }

      const providedHash = pollToken
        ? createHash('sha256').update(pollToken).digest('hex')
        : '';
      if (!providedHash || !constantTimeStringEquals(providedHash, tx.pollHash)) {
        res.status(403).json({ error: 'Invalid desktop sign-in handoff token.' });
        return;
      }

      if (tx.status === 'pending' || tx.status === 'awaiting_approval') {
        res.json({ status: 'pending' });
        return;
      }

      desktopGoogleTxMap.delete(state);
      if (tx.status === 'error') {
        res.json({ status: 'error', error: tx.errorCode ?? 'token_invalid' });
        return;
      }

      const user = tx.userId ? services.repos.users.findById(tx.userId) : null;
      if (!user || user.isDisabled) {
        res.json({ status: 'error', error: 'user_disabled' });
        return;
      }
      if (user.lockedUntil && Date.parse(user.lockedUntil) > Date.now()) {
        res.json({ status: 'error', error: 'account_locked' });
        return;
      }
      if (!isUserGoogleLinkValid(user, tx.googleSub, tx.verifiedEmail)) {
        res.json({ status: 'error', error: 'not_allowlisted' });
        return;
      }

      const approvedDeviceLabel = tx.deviceLabel || sanitizeDeviceLabel(body.deviceLabel, '');

      const sfDecision = decideSecondFactorForSignIn(services, req, user);

      if (!sfDecision.allow) {
        if (sfDecision.kind === 'deny_no_2fa_remote') {
          res.json({ status: 'error', error: 'remote_2fa_required' });
          return;
        }
        if (sfDecision.kind === 'require_passkey') {
          res.json({ status: 'error', error: 'remote_passkey_required' });
          return;
        }
        const mfaToken = generateRandomToken(24);
        const expiresAtMs = Date.now() + 5 * 60_000;
        setChallenge(
          `gmfa:${mfaToken}`,
          {
            challenge: JSON.stringify({
              newlyPinned: Boolean(tx.newlyPinned),
              flow: 'hub_relay_desktop',
              deviceLabel: approvedDeviceLabel,
              googleSub: tx.googleSub,
              verifiedEmail: tx.verifiedEmail,
              expiresAtMs,
            }),
            userId: user.id,
            purpose: 'authenticate',
          },
          5 * 60_000,
        );
        setTransientCookie(
          req,
          res,
          services.config,
          GOOGLE_MFA_COOKIE,
          mfaToken,
          300,
          '/',
        );
        res.json({ status: 'mfa_required' });
        return;
      }

      services.repos.users.recordSuccessfulLogin(user.id);
      createIssuedSession(
        services,
        req,
        res,
        user.id,
        approvedDeviceLabel,
        false,
      );

      services.repos.audit.log({
        actorUserId: user.id,
        actorLoginName: user.loginName,
        actorRole: user.role,
        sourceIp,
        operation: 'auth.login.google',
        targetType: 'user',
        targetId: user.id,
        outcome: 'success',
        details: {
          method: 'hub_relay_desktop',
          deviceLabel: approvedDeviceLabel,
          via: sfDecision.via,
          mfaVerified: false,
          newlyPinned: Boolean(tx.newlyPinned),
        },
      });

      const refreshed = services.repos.users.getProfileById(user.id) ?? toUserProfile(user);
      res.json({ status: 'authenticated', user: refreshed });
    }),
  );

  router.post(
    '/google/desktop-cancel',
    asyncRoute((req, res) => {
      const sourceIp = extractSourceIp(req);
      const ipLimit = services.loginLimiter.check(`gdesk:cancel:${sourceIp}`, 60, 60_000);
      if (!ipLimit.allowed) {
        res.setHeader('Retry-After', String(Math.ceil(ipLimit.retryAfterMs / 1000)));
        res.status(429).json({ error: 'Too many cancellation requests. Please wait.' });
        return;
      }
      pruneDesktopGoogleTx();
      const body = (req.body ?? {}) as { state?: unknown; pollToken?: unknown };
      const state = typeof body.state === 'string' ? body.state.trim() : '';
      const pollToken = typeof body.pollToken === 'string' ? body.pollToken.trim() : '';
      const tx = state ? desktopGoogleTxMap.get(state) : undefined;
      if (!tx) {
        res.json({ ok: true });
        return;
      }
      const providedHash = pollToken
        ? createHash('sha256').update(pollToken).digest('hex')
        : '';
      if (!providedHash || !constantTimeStringEquals(providedHash, tx.pollHash)) {
        res.status(403).json({ error: 'Invalid desktop sign-in handoff token.' });
        return;
      }
      desktopGoogleTxMap.delete(state);
      res.json({ ok: true });
    }),
  );

  router.post(
    '/google/mfa',
    asyncRoute((req, res) => {
      const sourceIp = extractSourceIp(req);
      const ipLimit = services.loginLimiter.check(`login:ip:${sourceIp}`, 15, 60_000);
      if (!ipLimit.allowed) {
        res.setHeader('Retry-After', String(Math.ceil(ipLimit.retryAfterMs / 1000)));
        res.status(429).json({ error: 'Too many authentication attempts. Please wait.' });
        return;
      }

      const body = (req.body ?? {}) as {
        pendingToken?: unknown;
        totpCode?: unknown;
        recoveryCode?: unknown;
        deviceLabel?: unknown;
      };
      const cookieToken = readRequestCookie(req.headers.cookie, GOOGLE_MFA_COOKIE);
      const bodyToken =
        typeof body.pendingToken === 'string' ? body.pendingToken.trim() : '';
      const rawToken = bodyToken || cookieToken || '';

      if (!rawToken) {
        res.status(401).json({ error: 'Google MFA session missing or expired.' });
        return;
      }

      const stored = consumeChallenge(`gmfa:${rawToken}`, 'authenticate');
      clearTransientCookie(req, res, services.config, GOOGLE_MFA_COOKIE, '/');
      if (!stored || !stored.userId) {
        res.status(401).json({ error: 'Google MFA session expired. Sign in with Google again.' });
        return;
      }

      const user = services.repos.users.findById(stored.userId);
      if (!user || user.isDisabled) {
        res.status(403).json({ error: 'User account unavailable.' });
        return;
      }
      if (user.lockedUntil && Date.parse(user.lockedUntil) > Date.now()) {
        res.status(429).json({
          error: 'Account temporarily locked due to repeated failed attempts.',
          lockedUntil: user.lockedUntil,
        });
        return;
      }

      const totpCode = typeof body.totpCode === 'string' ? body.totpCode.trim() : '';
      const recoveryCode =
        typeof body.recoveryCode === 'string' ? body.recoveryCode.trim() : '';

      const parsedChallenge = (() => {
        try {
          return JSON.parse(stored.challenge) as {
            newlyPinned?: boolean;
            flow?: string;
            deviceLabel?: string;
            googleSub?: string;
            verifiedEmail?: string;
            expiresAtMs?: number;
            attempts?: number;
          };
        } catch {
          return {};
        }
      })();
      const remainingMfaMs =
        typeof parsedChallenge.expiresAtMs === 'number'
          ? parsedChallenge.expiresAtMs - Date.now()
          : 5 * 60_000;
      if (remainingMfaMs <= 0) {
        res.status(401).json({ error: 'Google MFA session expired. Sign in with Google again.' });
        return;
      }

      const runtime = resolveGoogleRuntimeConfig(services.config, services.repos.kvConfig);
      if (!runtime.enabled || !isUserGoogleLinkValid(user, parsedChallenge.googleSub, parsedChallenge.verifiedEmail)) {
        res.status(403).json({ error: 'Google sign-in is disabled or this account link is no longer valid.' });
        return;
      }

      const currentAttempts = typeof parsedChallenge.attempts === 'number' ? parsedChallenge.attempts : 0;

      const reStoreMfaChallenge = (nextAttempts: number) => {
        const ttlMs = Math.max(1000, remainingMfaMs);
        setChallenge(
          `gmfa:${rawToken}`,
          {
            challenge: JSON.stringify({
              newlyPinned: Boolean(parsedChallenge.newlyPinned),
              flow: parsedChallenge.flow ?? 'hub_relay',
              ...(parsedChallenge.deviceLabel ? { deviceLabel: parsedChallenge.deviceLabel } : {}),
              ...(parsedChallenge.googleSub ? { googleSub: parsedChallenge.googleSub } : {}),
              ...(parsedChallenge.verifiedEmail ? { verifiedEmail: parsedChallenge.verifiedEmail } : {}),
              ...(typeof parsedChallenge.expiresAtMs === 'number'
                ? { expiresAtMs: parsedChallenge.expiresAtMs }
                : {}),
              attempts: nextAttempts,
            }),
            userId: user.id,
            purpose: 'authenticate',
          },
          ttlMs,
        );
        setTransientCookie(
          req,
          res,
          services.config,
          GOOGLE_MFA_COOKIE,
          rawToken,
          Math.max(1, Math.floor(ttlMs / 1000)),
          '/',
        );
      };

      if (!totpCode && !recoveryCode) {
        // Re-store challenge for user retry if no code was submitted yet
        reStoreMfaChallenge(currentAttempts);
        res.status(400).json({ error: 'totpCode or recoveryCode is required.' });
        return;
      }

      const ok = verifyUserSecondFactor(services, user, totpCode, recoveryCode);
      if (!ok) {
        const nextFailed = user.failedLoginCount + 1;
        const lockedUntil = computeLockoutEnd(nextFailed);
        services.repos.users.recordFailedLogin(user.id, nextFailed, lockedUntil);
        services.repos.audit.log({
          actorUserId: user.id,
          actorLoginName: user.loginName,
          actorRole: user.role,
          sourceIp,
          operation: 'auth.login.google_mfa',
          targetType: 'user',
          targetId: user.id,
          outcome: 'failed',
          details: { reason: 'invalid_or_replayed_2fa' },
        });
        const nextAttempts = currentAttempts + 1;
        if (!lockedUntil && nextAttempts < 5) {
          reStoreMfaChallenge(nextAttempts);
        }
        res.status(401).json({ error: 'Invalid or already-used 2FA code.' });
        return;
      }

      services.repos.users.recordSuccessfulLogin(user.id);
      services.loginLimiter.reset(`login:ip:${sourceIp}`);
      const ua = typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : '';
      const trustedId = !isOwnPcRequest(req, services.config, getBoundPortFromReq(req))
        ? issueTrustedRemoteDeviceCookie(services, req, res, user.id)
        : undefined;
      createIssuedSession(
        services,
        req,
        res,
        user.id,
        parsedChallenge.deviceLabel || sanitizeDeviceLabel(body.deviceLabel, ua),
        true,
        trustedId,
      );

      services.repos.audit.log({
        actorUserId: user.id,
        actorLoginName: user.loginName,
        actorRole: user.role,
        sourceIp,
        operation: 'auth.login.google_mfa',
        targetType: 'user',
        targetId: user.id,
        outcome: 'success',
        details: { method: 'google+totp' },
      });

      const refreshedProfile = services.repos.users.getProfileById(user.id) ?? toUserProfile(user);
      res.json({ authenticated: true, user: refreshedProfile });
    }),
  );

  router.delete(
    '/google/link',
    requireAuth(services),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const ok = await verifyStepUp(services, req, res, {
        action: 'users:manage',
        targetType: 'user',
        targetId: auth.user.id,
        targetName: auth.user.loginName,
      });
      if (!ok) return;

      services.repos.users.setGoogleBinding(auth.user.id, {
        googleSub: null,
        googleEmail: null,
      });
      rotateUserSecurityStamp(services.repos, auth.user.id, auth.session.id);
      const updated = services.repos.users.getProfileById(auth.user.id);
      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'auth.google.unlink',
        targetType: 'user',
        targetId: auth.user.id,
        outcome: 'success',
      });
      res.json({ user: updated });
    }),
  );

  return router;
}

/**
 * Administrator-only User Management (`/api/users`) and Windows Helper Device Pairing (`/api/devices`) routes.
 */
export function createUsersDevicesRouter(services: AppServices): Router {
  const router = Router();

  router.get(
    '/users',
    requireAuth(services),
    requireRole(services, 'users:manage'),
    asyncRoute((_req, res) => {
      res.json({ users: services.repos.users.listProfiles() });
    }),
  );

  router.post(
    '/users',
    requireAuth(services),
    requireRole(services, 'users:manage'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const body = (req.body ?? {}) as {
        loginName?: unknown;
        password?: unknown;
        role?: unknown;
        googleEmail?: unknown;
      };
      const loginName = typeof body.loginName === 'string' ? body.loginName.trim() : '';
      const password = typeof body.password === 'string' ? body.password : '';
      const role = typeof body.role === 'string' ? (body.role as Role) : null;
      const parsedEmail = parseOptionalEmail(body.googleEmail);

      if (!LOGIN_NAME_RE.test(loginName)) {
        res.status(400).json({
          error: 'loginName must be 3-64 characters using letters, numbers, ".", "_", or "-".',
        });
        return;
      }
      if (!role || !VALID_ROLES.has(role)) {
        res.status(400).json({ error: 'role must be Viewer, Operator, or Administrator.' });
        return;
      }
      if (!parsedEmail.ok) {
        res.status(400).json({ error: parsedEmail.error });
        return;
      }
      const strength = validatePasswordStrength(password);
      if (!strength.valid) {
        res.status(400).json({ error: strength.reason ?? 'Weak password.' });
        return;
      }
      if (services.repos.users.findByLoginName(loginName)) {
        res.status(409).json({ error: `User "${loginName}" already exists.` });
        return;
      }
      if (parsedEmail.value && services.repos.users.findByGoogleEmail(parsedEmail.value)) {
        res.status(409).json({ error: 'Google email is already bound to another user.' });
        return;
      }

      const ok = await verifyStepUp(services, req, res, {
        action: 'users:manage',
        targetType: 'user',
        targetId: loginName,
      });
      if (!ok) return;

      const created = services.repos.users.create({
        loginName,
        passwordHash: hashPassword(password),
        role,
        googleEmail: parsedEmail.value ?? null,
      });

      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'users.create',
        targetType: 'user',
        targetId: created.id,
        outcome: 'success',
        details: {
          loginName: created.loginName,
          role: created.role,
          hasGoogleEmail: Boolean(created.googleEmail),
        },
      });

      res.status(201).json({ user: created });
    }),
  );

  router.patch(
    '/users/:id',
    requireAuth(services),
    requireRole(services, 'users:manage'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const targetId = getParam(req, 'id');
      const existing = services.repos.users.findById(targetId);
      if (!existing) {
        res.status(404).json({ error: 'User not found.' });
        return;
      }

      const body = (req.body ?? {}) as {
        role?: unknown;
        isDisabled?: unknown;
        password?: unknown;
        googleEmail?: unknown;
        googleSub?: unknown;
        clearGoogle?: unknown;
      };

      const parsedEmail = parseOptionalEmail(body.googleEmail);
      if (!parsedEmail.ok) {
        res.status(400).json({ error: parsedEmail.error });
        return;
      }
      const explicitSub =
        body.googleSub === undefined
          ? undefined
          : typeof body.googleSub === 'string'
            ? body.googleSub.trim() || null
            : null;
      if (body.googleSub !== undefined && body.googleSub !== null && typeof body.googleSub !== 'string') {
        res.status(400).json({ error: 'googleSub must be a string or null.' });
        return;
      }

      if (body.role !== undefined && !VALID_ROLES.has(body.role as Role)) {
        res.status(400).json({ error: 'Invalid role.' });
        return;
      }
      if (body.password !== undefined) {
        if (typeof body.password !== 'string') {
          res.status(400).json({ error: 'password must be a string.' });
          return;
        }
        const strength = validatePasswordStrength(body.password);
        if (!strength.valid) {
          res.status(400).json({ error: strength.reason ?? 'Weak password.' });
          return;
        }
      }

      if (targetId === auth.user.id && body.isDisabled === true) {
        res.status(400).json({ error: 'You cannot disable your own active account.' });
        return;
      }

      if (
        existing.role === 'Administrator' &&
        (body.isDisabled === true || (body.role !== undefined && body.role !== 'Administrator'))
      ) {
        const activeAdmins = services.repos.users
          .listProfiles()
          .filter((u) => u.role === 'Administrator' && !u.isDisabled);
        if (activeAdmins.length <= 1) {
          res.status(400).json({
            error: 'Cannot disable or demote the last active Administrator.',
          });
          return;
        }
      }

      const ok = await verifyStepUp(services, req, res, {
        action: 'users:manage',
        targetType: 'user',
        targetId,
      });
      if (!ok) return;

      let stampShouldRotate = false;
      if (body.role !== undefined && body.role !== existing.role) {
        services.repos.users.updateRole(targetId, body.role as Role);
        stampShouldRotate = true;
      }
      if (body.isDisabled !== undefined && Boolean(body.isDisabled) !== existing.isDisabled) {
        services.repos.users.setDisabled(targetId, Boolean(body.isDisabled));
        stampShouldRotate = true;
      }
      if (typeof body.password === 'string') {
        services.repos.users.updatePasswordHash(targetId, hashPassword(body.password));
        stampShouldRotate = true;
      }

      let googleChanged = false;
      if (body.clearGoogle === true || parsedEmail.value === null) {
        services.repos.users.setGoogleBinding(targetId, {
          googleSub: null,
          googleEmail: null,
        });
        googleChanged = true;
        stampShouldRotate = true;
      } else if (parsedEmail.value !== undefined || explicitSub !== undefined) {
        if (parsedEmail.value) {
          const conflict = services.repos.users.findByGoogleEmail(parsedEmail.value);
          if (conflict && conflict.id !== targetId) {
            res.status(409).json({ error: 'Google email is already bound to another user.' });
            return;
          }
        }
        if (explicitSub) {
          const conflictSub = services.repos.users.findByGoogleSub(explicitSub);
          if (conflictSub && conflictSub.id !== targetId) {
            res.status(409).json({ error: 'Google subject ID is already bound to another user.' });
            return;
          }
        }

        const nextEmail = parsedEmail.value !== undefined ? parsedEmail.value : existing.googleEmail;
        const emailChanged =
          parsedEmail.value !== undefined && parsedEmail.value !== existing.googleEmail;
        const nextSub =
          explicitSub !== undefined
            ? explicitSub
            : emailChanged
              ? null
              : existing.googleSub;

        services.repos.users.setGoogleBinding(targetId, {
          googleSub: nextSub,
          googleEmail: nextEmail,
        });
        googleChanged = true;
        if (emailChanged || explicitSub !== undefined) {
          stampShouldRotate = true;
        }
      }

      if (stampShouldRotate) {
        rotateUserSecurityStamp(
          services.repos,
          targetId,
          body.isDisabled ? undefined : targetId === auth.user.id ? auth.session.id : undefined,
        );
      }

      const updated = services.repos.users.getProfileById(targetId)!;
      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'users.update',
        targetType: 'user',
        targetId,
        outcome: 'success',
        details: {
          role: updated.role,
          isDisabled: updated.isDisabled,
          passwordRotated: typeof body.password === 'string',
          googleUpdated: googleChanged,
        },
      });

      res.json({ user: updated });
    }),
  );

  router.get(
    '/devices',
    requireAuth(services),
    requireRole(services, 'devices:manage'),
    asyncRoute((_req, res) => {
      res.json({ devices: services.repos.pairedDevices.list() });
    }),
  );

  router.post(
    '/devices/pair',
    requireAuth(services),
    requireRole(services, 'devices:manage'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const body = (req.body ?? {}) as {
        deviceName?: unknown;
        publicKeyPem?: unknown;
        publicKeyFingerprint?: unknown;
        roleCap?: unknown;
      };

      const deviceName = typeof body.deviceName === 'string' ? body.deviceName.trim() : '';
      const roleCap = typeof body.roleCap === 'string' ? (body.roleCap as Role) : 'Operator';

      if (!deviceName || deviceName.length > 80) {
        res.status(400).json({ error: 'deviceName (1-80 chars) is required.' });
        return;
      }
      if (!VALID_ROLES.has(roleCap)) {
        res.status(400).json({ error: 'roleCap must be Viewer, Operator, or Administrator.' });
        return;
      }

      const ok = await verifyStepUp(services, req, res, {
        action: 'devices:manage',
        targetType: 'device',
        targetId: deviceName,
      });
      if (!ok) return;

      const publicKeyPem =
        typeof body.publicKeyPem === 'string' && body.publicKeyPem.trim()
          ? body.publicKeyPem.trim()
          : 'PENDING_HELPER_ENROLLMENT';

      const publicKeyFingerprint =
        typeof body.publicKeyFingerprint === 'string' && body.publicKeyFingerprint.trim()
          ? body.publicKeyFingerprint.trim()
          : publicKeyPem !== 'PENDING_HELPER_ENROLLMENT'
            ? `sha256:${createHash('sha256').update(publicKeyPem).digest('hex')}`
            : `pair:${randomBytes(16).toString('hex')}`;

      const device = services.repos.pairedDevices.create({
        userId: auth.user.id,
        deviceName,
        publicKeyPem,
        publicKeyFingerprint,
        roleCap,
      });

      const pairingCode = randomBytes(6).toString('hex').toUpperCase();
      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'devices.pair',
        targetType: 'paired_device',
        targetId: device.id,
        outcome: 'success',
        details: { deviceName: device.deviceName, roleCap: device.roleCap },
      });

      res.status(201).json({ device, pairingCode });
    }),
  );

  router.post(
    '/devices/:id/revoke',
    requireAuth(services),
    requireRole(services, 'devices:manage'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const id = getParam(req, 'id');

      const ok = await verifyStepUp(services, req, res, {
        action: 'devices:manage',
        targetType: 'paired_device',
        targetId: id,
      });
      if (!ok) return;

      const revoked = services.repos.pairedDevices.revoke(id);
      if (!revoked) {
        res.status(404).json({ error: 'Device not found or already revoked.' });
        return;
      }

      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'devices.revoke',
        targetType: 'paired_device',
        targetId: id,
        outcome: 'success',
      });

      res.json({ ok: true });
    }),
  );

  return router;
}
