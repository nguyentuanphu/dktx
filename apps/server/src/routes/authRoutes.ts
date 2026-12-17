import { createHash, randomBytes } from 'node:crypto';
import { Router, type Request, type Response } from 'express';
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
import type { UserAuthRecord } from '../db/repositories.js';
import {
  buildGoogleAuthorizationUrl,
  constantTimeStringEquals,
  createPkceStateBundle,
  exchangeGoogleAuthCode,
  KV_GOOGLE_CLIENT_ID,
  KV_GOOGLE_CLIENT_SECRET,
  KV_GOOGLE_ENABLED,
  matchAndPinAllowlistedGoogleUser,
  readRequestCookie,
  resolveGoogleRuntimeConfig,
  toGoogleConfigSummary,
  verifyGoogleIdToken,
} from '../security/googleAuth.js';
import {
  asyncRoute,
  bindSessionSecurityStamp,
  clearSessionCookie,
  clearTransientCookie,
  extractSourceIp,
  getAllowedOrigins,
  getParam,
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
const GOOGLE_MFA_COOKIE = 'dktx_google_mfa';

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
  if (typeof raw === 'string' && raw.trim().length > 0) {
    return raw.trim().slice(0, 80);
  }
  if (/Windows/i.test(userAgent)) return 'Windows Browser';
  if (/Mac/i.test(userAgent)) return 'macOS Browser';
  if (/Linux/i.test(userAgent)) return 'Linux Browser';
  return 'Web Client';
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
): void {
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
  setSessionCookie(req, res, services.config, rawToken);
}

/**
 * Authentication, TOTP 2FA, WebAuthn Passkey, and Session management routes mounted at `/api/auth`.
 */
export function createAuthRouter(services: AppServices): Router {
  const router = Router();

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
      res.json({
        authenticated: true,
        user: auth.profile,
        bootstrapRequired: false,
      });
    }),
  );

  router.post(
    '/bootstrap',
    asyncRoute((req, res) => {
      if (services.repos.users.countUsers() > 0) {
        res.status(409).json({
          error: 'Control plane is already initialized with an Administrator account.',
        });
        return;
      }

      const body = (req.body ?? {}) as {
        loginName?: unknown;
        password?: unknown;
        deviceLabel?: unknown;
      };
      const loginName = typeof body.loginName === 'string' ? body.loginName.trim() : '';
      const password = typeof body.password === 'string' ? body.password : '';

      if (!LOGIN_NAME_RE.test(loginName)) {
        res.status(400).json({
          error: 'loginName must be 3-64 characters using letters, numbers, ".", "_", or "-".',
        });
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
      });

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

      if (user.totpEnabled) {
        const totpCode = typeof body.totpCode === 'string' ? body.totpCode.trim() : '';
        const recoveryCode =
          typeof body.recoveryCode === 'string' ? body.recoveryCode.trim() : '';

        if (!totpCode && !recoveryCode) {
          res.json({
            authenticated: false,
            user: null,
            requiresTwoFactor: true,
            methods: user.passkeyCount > 0 ? ['totp', 'passkey'] : ['totp'],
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
        user.totpEnabled,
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
        details: { method: user.totpEnabled ? 'password+totp' : 'password' },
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
      if (sessionId === auth.session.id) {
        clearSessionCookie(req, res, services.config);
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
          expectedOrigin: getAllowedOrigins(req, services.config),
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
          expectedOrigin: getAllowedOrigins(req, services.config),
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

  // --- Google Sign-In (PKCE OAuth2 + ID Token + Fail-Closed Sub Allowlist) ---

  router.get(
    '/google/config',
    asyncRoute((_req, res) => {
      const runtime = resolveGoogleRuntimeConfig(
        services.config,
        services.repos.kvConfig,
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
        clientId?: unknown;
        clientSecret?: unknown;
      };

      const enabled = Boolean(body.enabled);
      const clientId =
        typeof body.clientId === 'string' ? body.clientId.trim() : '';

      if (enabled && !clientId) {
        res.status(400).json({
          error: 'Google OAuth Client ID is required when enabling Google Sign-In.',
        });
        return;
      }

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
      if (clientId) {
        services.repos.kvConfig.set(KV_GOOGLE_CLIENT_ID, clientId, false);
      } else {
        services.repos.kvConfig.delete(KV_GOOGLE_CLIENT_ID);
      }

      if (body.clientSecret === null) {
        services.repos.kvConfig.delete(KV_GOOGLE_CLIENT_SECRET);
      } else if (
        typeof body.clientSecret === 'string' &&
        body.clientSecret.trim().length > 0
      ) {
        services.repos.kvConfig.set(
          KV_GOOGLE_CLIENT_SECRET,
          body.clientSecret.trim(),
          true,
        );
      }

      const updated = resolveGoogleRuntimeConfig(
        services.config,
        services.repos.kvConfig,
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
          hasClientId: updated.clientId.length > 0,
          hasClientSecret: updated.hasClientSecret,
        },
      });

      res.json(toGoogleConfigSummary(updated));
    }),
  );

  router.get(
    '/google/start',
    asyncRoute((req, res) => {
      const runtime = resolveGoogleRuntimeConfig(
        services.config,
        services.repos.kvConfig,
      );
      if (!runtime.enabled || !runtime.clientId) {
        res.status(400).json({ error: 'Google Sign-In is not enabled.' });
        return;
      }

      const bundle = createPkceStateBundle();
      setChallenge(
        `oauth_google:${bundle.state}`,
        {
          challenge: JSON.stringify({
            codeVerifier: bundle.codeVerifier,
            nonce: bundle.nonce,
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

      const authUrl = buildGoogleAuthorizationUrl(runtime, {
        codeChallenge: bundle.codeChallenge,
        state: bundle.state,
        nonce: bundle.nonce,
      });

      res.redirect(302, authUrl);
    }),
  );

  router.get(
    '/google/callback',
    asyncRoute(async (req, res) => {
      const sourceIp = extractSourceIp(req);
      const runtime = resolveGoogleRuntimeConfig(
        services.config,
        services.repos.kvConfig,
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

      const oauthError =
        typeof req.query.error === 'string' ? req.query.error.trim() : '';
      if (oauthError) {
        redirectError('oauth_denied');
        return;
      }

      const state =
        typeof req.query.state === 'string' ? req.query.state.trim() : '';
      const code =
        typeof req.query.code === 'string' ? req.query.code.trim() : '';

      if (!runtime.enabled || !runtime.clientId) {
        redirectError('not_configured');
        return;
      }
      if (
        !state ||
        !code ||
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
      try {
        const parsed = JSON.parse(stored.challenge) as {
          codeVerifier?: string;
          nonce?: string;
        };
        codeVerifier = parsed.codeVerifier ?? '';
        nonce = parsed.nonce ?? '';
      } catch {
        redirectError('invalid_state');
        return;
      }

      let claims;
      try {
        const exchanged = await exchangeGoogleAuthCode(
          runtime,
          code,
          codeVerifier,
        );
        claims = await verifyGoogleIdToken(runtime, exchanged.idToken, nonce);
      } catch (err) {
        services.repos.audit.log({
          actorUserId: null,
          actorLoginName: 'google-oauth',
          actorRole: 'Unknown',
          sourceIp,
          operation: 'auth.login.google',
          targetType: 'google_oauth',
          targetId: 'callback',
          outcome: 'failed',
          details: {
            reason: err instanceof Error ? err.message : 'token_verification_failed',
          },
        });
        redirectError('token_invalid');
        return;
      }

      const lookup = matchAndPinAllowlistedGoogleUser(
        services.repos.users,
        claims,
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
        redirectError(lookup.status);
        return;
      }

      const user = lookup.user;
      if (user.lockedUntil && Date.parse(user.lockedUntil) > Date.now()) {
        redirectError('account_locked');
        return;
      }
      if (user.isDisabled) {
        redirectError('user_disabled');
        return;
      }

      if (user.totpEnabled) {
        const mfaToken = generateRandomToken(24);
        setChallenge(
          `gmfa:${mfaToken}`,
          {
            challenge: JSON.stringify({
              newlyPinned: lookup.newlyPinned,
              flow: 'oauth_callback',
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
      const ua =
        typeof req.headers['user-agent'] === 'string'
          ? req.headers['user-agent']
          : '';
      createIssuedSession(
        services,
        req,
        res,
        user.id,
        sanitizeDeviceLabel(undefined, ua),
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
        details: { method: 'google_oauth', newlyPinned: lookup.newlyPinned },
      });

      res.redirect(302, '/');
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

      if (!totpCode && !recoveryCode) {
        // Re-store challenge for user retry if no code was submitted yet
        setChallenge(
          `gmfa:${rawToken}`,
          {
            challenge: stored.challenge,
            userId: user.id,
            purpose: 'authenticate',
          },
          5 * 60_000,
        );
        setTransientCookie(req, res, services.config, GOOGLE_MFA_COOKIE, rawToken, 300, '/');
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
        res.status(401).json({ error: 'Invalid or already-used 2FA code.' });
        return;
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
        true,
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

  router.post(
    '/google/token',
    asyncRoute(async (req, res) => {
      const sourceIp = extractSourceIp(req);
      const ipLimit = services.loginLimiter.check(`login:ip:${sourceIp}`, 15, 60_000);
      if (!ipLimit.allowed) {
        res.setHeader('Retry-After', String(Math.ceil(ipLimit.retryAfterMs / 1000)));
        res.status(429).json({ error: 'Too many login attempts. Please wait and retry.' });
        return;
      }

      const runtime = resolveGoogleRuntimeConfig(
        services.config,
        services.repos.kvConfig,
      );
      if (!runtime.enabled || !runtime.clientId) {
        res.status(400).json({ error: 'Google Sign-In is not enabled.' });
        return;
      }

      const body = (req.body ?? {}) as {
        idToken?: unknown;
        totpCode?: unknown;
        recoveryCode?: unknown;
        deviceLabel?: unknown;
      };
      const idToken = typeof body.idToken === 'string' ? body.idToken.trim() : '';
      if (!idToken) {
        res.status(400).json({ error: 'idToken is required.' });
        return;
      }

      let claims;
      try {
        claims = await verifyGoogleIdToken(runtime, idToken);
      } catch (err) {
        services.repos.audit.log({
          actorUserId: null,
          actorLoginName: 'google-token',
          actorRole: 'Unknown',
          sourceIp,
          operation: 'auth.login.google_token',
          targetType: 'google_oauth',
          targetId: 'tokeninfo',
          outcome: 'failed',
          details: {
            reason: err instanceof Error ? err.message : 'invalid_id_token',
          },
        });
        res.status(401).json({
          error: err instanceof Error ? err.message : 'Invalid Google ID token.',
        });
        return;
      }

      const lookup = matchAndPinAllowlistedGoogleUser(
        services.repos.users,
        claims,
      );
      if (lookup.status !== 'matched') {
        services.repos.audit.log({
          actorUserId: lookup.status === 'sub_mismatch' ? lookup.user.id : null,
          actorLoginName:
            lookup.status === 'sub_mismatch' ? lookup.user.loginName : claims.email,
          actorRole:
            lookup.status === 'sub_mismatch' ? lookup.user.role : 'Unknown',
          sourceIp,
          operation: 'auth.login.google_token',
          targetType: 'user',
          targetId: claims.email,
          outcome: 'denied',
          details: { reason: lookup.status },
        });
        res.status(403).json({
          error:
            lookup.status === 'sub_mismatch'
              ? 'Google account identity does not match the pinned Google subject for this user.'
              : 'Google account is not on the dktx allowlist. Ask an Administrator to link your email.',
        });
        return;
      }

      const user = lookup.user;
      if (user.lockedUntil && Date.parse(user.lockedUntil) > Date.now()) {
        res.status(429).json({
          error: 'Account temporarily locked due to repeated failed attempts.',
          lockedUntil: user.lockedUntil,
        });
        return;
      }
      if (user.isDisabled) {
        res.status(403).json({ error: 'User account is disabled.' });
        return;
      }

      if (user.totpEnabled) {
        const totpCode = typeof body.totpCode === 'string' ? body.totpCode.trim() : '';
        const recoveryCode =
          typeof body.recoveryCode === 'string' ? body.recoveryCode.trim() : '';

        if (!totpCode && !recoveryCode) {
          const pendingToken = generateRandomToken(24);
          setChallenge(
            `gmfa:${pendingToken}`,
            {
              challenge: JSON.stringify({
                newlyPinned: lookup.newlyPinned,
                flow: 'token',
              }),
              userId: user.id,
              purpose: 'authenticate',
            },
            5 * 60_000,
          );
          res.json({
            authenticated: false,
            user: null,
            requiresTwoFactor: true,
            methods: user.passkeyCount > 0 ? ['totp', 'passkey'] : ['totp'],
            pendingToken,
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
            operation: 'auth.login.google_token',
            targetType: 'user',
            targetId: user.id,
            outcome: 'failed',
            details: { reason: 'invalid_or_replayed_2fa' },
          });
          res.status(401).json({ error: 'Invalid or already-used 2FA code.' });
          return;
        }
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
        user.totpEnabled,
      );

      services.repos.audit.log({
        actorUserId: user.id,
        actorLoginName: user.loginName,
        actorRole: user.role,
        sourceIp,
        operation: 'auth.login.google_token',
        targetType: 'user',
        targetId: user.id,
        outcome: 'success',
        details: {
          method: user.totpEnabled ? 'google_token+totp' : 'google_token',
          newlyPinned: lookup.newlyPinned,
        },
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
      });
      if (!ok) return;

      const updated = services.repos.users.setGoogleBinding(auth.user.id, {
        googleSub: null,
        googleEmail: null,
      });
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
