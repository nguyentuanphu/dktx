import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync, sign as edSign } from 'node:crypto';
import { createServer, request as httpRequest } from 'node:http';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, before, describe, it } from 'node:test';
import express from 'express';
import WebSocket from 'ws';
import { HVR_HUB_AUTH_PURPOSE, HVR_HUB_AUTH_SIGN_DOMAIN } from '@dktx/shared';
import type {
  AuditLogEntry,
  AutoDiscoveryReport,
  DashboardSummary,
  GeneratedOciKeySummary,
  HnmoLinkSummary,
  HvrUpdateStatus,
  LocalStorageSecurityStatus,
  OracleAccountSummary,
  SafetyLockRecord,
  SetupChecklistStatus,
  TailscaleAclAuditResult,
  TailscaleAclConfigSummary,
  UserProfile,
  VolumeBackupSummary,
  VpsInstance,
} from '@dktx/shared';
import { createApp, type DktxAppContext } from '../src/app.js';
import { HnmoBridgeError } from '../src/services/hnmoBridge.js';
import { createSetupRouter } from '../src/routes/setupRoutes.js';
import type { AppServices } from '../src/routes/middleware.js';
import { computeTotpCode, hashPassword } from '../src/security/auth.js';
import {
  exchangeHubAuthCode,
  PINNED_HVR_AUTH_KEY_ID,
  resolveGoogleRuntimeConfig,
  resolveTrustedCallbackOrigin,
  verifyHubIdentityAssertion,
} from '../src/security/googleAuth.js';
import {
  applyLinuxServerUpdate,
  computeKeyId,
  HVR_MANIFEST_SIGN_DOMAIN,
  PINNED_HVR_KEY_ID,
  PINNED_HVR_PUBLIC_KEY_PEM,
  verifyHvrRemoteRelease,
} from '../src/services/hvrUpdater.js';
import { SlidingRateLimiter } from '../src/security/rateLimit.js';
import { HnmoBridgeClient } from '../src/services/hnmoBridge.js';

interface HttpResponse<T = unknown> {
  status: number;
  headers: Headers;
  setCookies: string[];
  data: T;
  rawText: string;
}

class CookieJar {
  private readonly cookies = new Map<string, string>();

  capture(setCookies: string[]): void {
    for (const raw of setCookies) {
      const firstPart = raw.split(';')[0] ?? '';
      const eq = firstPart.indexOf('=');
      if (eq <= 0) continue;
      const name = firstPart.slice(0, eq).trim();
      const value = firstPart.slice(eq + 1).trim();
      if (!value) {
        this.cookies.delete(name);
      } else {
        this.cookies.set(name, value);
      }
    }
  }

  header(): string {
    return Array.from(this.cookies.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');
  }

  get(name: string): string | undefined {
    return this.cookies.get(name);
  }
}

class TotpWallet {
  readonly secret: string;
  private nextOffset = -1;

  constructor(secret: string) {
    this.secret = secret;
  }

  nextCode(): string {
    if (this.nextOffset > 1) {
      throw new Error('Exhausted 3-step TOTP window for this test wallet');
    }
    const step = Math.floor(Date.now() / 1000 / 30) + this.nextOffset;
    this.nextOffset += 1;
    return computeTotpCode(this.secret, step);
  }

  currentStepCode(): string {
    const step = Math.floor(Date.now() / 1000 / 30);
    return computeTotpCode(this.secret, step);
  }
}

async function apiRequest<T = unknown>(
  baseUrl: string,
  path: string,
  opts: {
    method?: string;
    jar?: CookieJar;
    body?: unknown;
    headers?: Record<string, string>;
    includeCsrf?: boolean;
  } = {},
): Promise<HttpResponse<T>> {
  const method = opts.method ?? 'GET';
  const headers: Record<string, string> = {
    Accept: 'application/json',
    ...(opts.headers ?? {}),
  };

  if (opts.includeCsrf !== false && method !== 'GET' && method !== 'HEAD') {
    headers['X-DKTX-CSRF'] = '1';
  }
  if (opts.jar) {
    const cookieHeader = opts.jar.header();
    if (cookieHeader) {
      headers.Cookie = cookieHeader;
    }
  }
  let body: string | undefined;
  if (opts.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(opts.body);
  }

  const res = await globalThis.fetch(`${baseUrl}${path}`, {
    method,
    headers,
    body,
  });

  const setCookies =
    typeof res.headers.getSetCookie === 'function'
      ? res.headers.getSetCookie()
      : res.headers.get('set-cookie')
        ? [res.headers.get('set-cookie')!]
        : [];
  if (opts.jar && setCookies.length > 0) {
    opts.jar.capture(setCookies);
  }

  const rawText = await res.text();
  let data: unknown = null;
  if (rawText) {
    try {
      data = JSON.parse(rawText) as unknown;
    } catch {
      data = rawText;
    }
  }

  return {
    status: res.status,
    headers: res.headers,
    setCookies,
    data: data as T,
    rawText,
  };
}

describe('Control Plane HTTP API & WebSocket Integration', () => {
  let tmpDir: string;
  let ctx: DktxAppContext;
  let baseUrl: string;
  let wsBaseUrl: string;

  let admin1Jar: CookieJar;
  let admin1Totp: TotpWallet;
  let adminBackupCodes: string[] = [];

  let viewerJar: CookieJar;
  let operatorJar: CookieJar;
  let operatorTotp: TotpWallet;
  let sshAdminJar: CookieJar;
  let sshAdminTotp: TotpWallet;
  let opsAdminJar: CookieJar;
  let opsAdminTotp: TotpWallet;

  let readOnlyAccountId = '';
  let operatorAccountId = '';
  let allInstances: VpsInstance[] = [];
  let syntheticPem = '';
  const syntheticTenancy1 = 'ocid1.tenancy.oc1..testsandboxalpha123456';
  const syntheticUser1 = 'ocid1.user.oc1..testusersandboxalpha654321';

  before(async () => {
    tmpDir = mkdtempSync(join(tmpdir(), 'dktx-api-test-'));
    ctx = createApp({
      host: '127.0.0.1',
      port: 0,
      dataDir: tmpDir,
      dbPath: join(tmpDir, 'dktx.sqlite'),
      masterKeyPath: join(tmpDir, 'master.key'),
      rpId: '127.0.0.1',
      rpOrigin: 'http://127.0.0.1',
      cookieSecure: false,
      safetyLockDefaultSeconds: 120,
    });

    await new Promise<void>((resolve) => {
      ctx.server.listen(0, '127.0.0.1', resolve);
    });
    const addr = ctx.server.address();
    assert.ok(addr && typeof addr === 'object');
    baseUrl = `http://127.0.0.1:${addr.port}`;
    wsBaseUrl = `ws://127.0.0.1:${addr.port}`;

    const keyPair = generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    syntheticPem = keyPair.privateKey;
  });

  after(async () => {
    await ctx.close();
    rmSync(tmpDir, { recursive: true, force: true });
  });

  async function enrollUserWithTotp(
    creatorJar: CookieJar,
    creatorWallet: TotpWallet,
    loginName: string,
    password: string,
    role: 'Viewer' | 'Operator' | 'Administrator',
  ): Promise<{ user: UserProfile; jar: CookieJar; wallet: TotpWallet }> {
    const createRes = await apiRequest<{ user: UserProfile }>(
      baseUrl,
      '/api/users',
      {
        method: 'POST',
        jar: creatorJar,
        body: {
          loginName,
          password,
          role,
          stepUp: { totpCode: creatorWallet.nextCode(), typedConfirmation: loginName },
        },
      },
    );
    assert.equal(createRes.status, 201, createRes.rawText);

    const userJar = new CookieJar();
    const loginRes = await apiRequest<{ authenticated: boolean; user: UserProfile }>(
      baseUrl,
      '/api/auth/login',
      {
        method: 'POST',
        jar: userJar,
        body: { loginName, password, deviceLabel: `${loginName}-agent` },
      },
    );
    assert.equal(loginRes.status, 200);
    assert.equal(loginRes.data.authenticated, true);

    const setupRes = await apiRequest<{ secret: string; otpauthUrl: string }>(
      baseUrl,
      '/api/auth/totp/setup',
      { method: 'POST', jar: userJar },
    );
    assert.equal(setupRes.status, 200);
    const wallet = new TotpWallet(setupRes.data.secret);

    const verifyRes = await apiRequest<{ enabled: boolean; backupCodes: string[] }>(
      baseUrl,
      '/api/auth/totp/verify',
      {
        method: 'POST',
        jar: userJar,
        body: { code: wallet.nextCode() },
      },
    );
    assert.equal(verifyRes.status, 200);
    assert.equal(verifyRes.data.enabled, true);

    return { user: createRes.data.user, jar: userJar, wallet };
  }

  it('sets hardened security headers, enforces CSRF guard, and bootstraps initial admin with TOTP', async () => {
    const meBefore = await apiRequest<{
      authenticated: boolean;
      bootstrapRequired: boolean;
    }>(baseUrl, '/api/auth/me');
    assert.equal(meBefore.status, 401);
    assert.equal(meBefore.data.bootstrapRequired, true);
    assert.equal(meBefore.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(meBefore.headers.get('x-frame-options'), 'DENY');
    assert.equal(meBefore.headers.get('referrer-policy'), 'no-referrer');
    assert.match(
      meBefore.headers.get('content-security-policy') ?? '',
      /frame-ancestors 'none'/,
    );

    // Missing CSRF header & Origin on POST must fail 403
    const noCsrf = await apiRequest(baseUrl, '/api/auth/bootstrap', {
      method: 'POST',
      includeCsrf: false,
      body: { loginName: 'admin', password: 'TestAdminPass!2026' },
    });
    assert.equal(noCsrf.status, 403);

    const apiHealthRes = await apiRequest<{ ok: boolean; service: string }>(baseUrl, '/api/health');
    assert.equal(apiHealthRes.status, 200);
    assert.equal(apiHealthRes.data.ok, true);
    assert.equal(apiHealthRes.data.service, 'dktx-control-plane');

    const rootHealthRes = await apiRequest<{ ok: boolean; service: string }>(baseUrl, '/health');
    assert.equal(rootHealthRes.status, 200);
    assert.equal(rootHealthRes.data.ok, true);
    assert.equal(rootHealthRes.data.service, 'dktx-control-plane');

    // Mismatched Origin on POST must fail 403
    const badOrigin = await apiRequest(baseUrl, '/api/auth/bootstrap', {
      method: 'POST',
      includeCsrf: false,
      headers: { Origin: 'https://evil.invalid' },
      body: { loginName: 'admin', password: 'TestAdminPass!2026' },
    });
    assert.equal(badOrigin.status, 403);

    // Item 4 failing-first: foreign Host (via raw node:http so Host is not stripped) & DNS-rebinding Origin must fail 403
    const boundPort = Number(new URL(baseUrl).port);
    const foreignHostRes = await new Promise<{ statusCode: number }>((resolve, reject) => {
      const req = httpRequest(
        {
          host: '127.0.0.1',
          port: boundPort,
          path: '/api/auth/me',
          method: 'GET',
          headers: { Host: 'attacker.rebind.invalid:3410' },
        },
        (res) => {
          res.resume();
          resolve({ statusCode: res.statusCode ?? 0 });
        },
      );
      req.on('error', reject);
      req.end();
    });
    assert.equal(foreignHostRes.statusCode, 403);

    const rebindHostOrigin = await apiRequest(baseUrl, '/api/auth/bootstrap', {
      method: 'POST',
      includeCsrf: false,
      headers: {
        Origin: 'http://attacker.rebind.invalid:3410',
      },
      body: { loginName: 'admin', password: 'TestAdminPass!2026' },
    });
    assert.equal(rebindHostOrigin.status, 403);

    // Item 4 failing-first: bootstrap without or with wrong one-time setup token must be refused
    const noTokenBoot = await apiRequest(baseUrl, '/api/auth/bootstrap', {
      method: 'POST',
      body: { loginName: 'rootadmin', password: 'TestAdminPass!2026' },
    });
    assert.equal(noTokenBoot.status, 403);

    const wrongTokenBoot = await apiRequest(baseUrl, '/api/auth/bootstrap', {
      method: 'POST',
      body: {
        loginName: 'rootadmin',
        password: 'TestAdminPass!2026',
        setupToken: 'wrong-one-time-token',
      },
    });
    assert.equal(wrongTokenBoot.status, 403);

    assert.equal(existsSync(ctx.config.setupTokenPath), true);
    const setupToken = readFileSync(ctx.config.setupTokenPath, 'utf8').trim();
    assert.ok(setupToken.length >= 24);

    admin1Jar = new CookieJar();
    const bootstrapRes = await apiRequest<{
      user: UserProfile;
      totpSetup: { secret: string; otpauthUrl: string };
    }>(baseUrl, '/api/auth/bootstrap', {
      method: 'POST',
      jar: admin1Jar,
      headers: { 'X-Forwarded-Proto': 'https' },
      body: {
        loginName: 'rootadmin',
        password: 'TestAdminPass!2026',
        deviceLabel: 'Bootstrap Browser',
        setupToken,
      },
    });
    assert.equal(bootstrapRes.status, 201, bootstrapRes.rawText);
    assert.equal(existsSync(ctx.config.setupTokenPath), false);
    assert.equal(bootstrapRes.data.user.role, 'Administrator');
    assert.ok(bootstrapRes.data.totpSetup.secret.length >= 16);

    const cookieHeader = bootstrapRes.setCookies[0] ?? '';
    assert.match(cookieHeader, /dktx_session=/);
    assert.match(cookieHeader, /HttpOnly/i);
    assert.match(cookieHeader, /SameSite=Strict/i);
    assert.match(cookieHeader, /Secure/i);

    // Second bootstrap must be rejected with 409
    const dupBoot = await apiRequest(baseUrl, '/api/auth/bootstrap', {
      method: 'POST',
      body: { loginName: 'secondadmin', password: 'TestAdminPass!2026' },
    });
    assert.equal(dupBoot.status, 409);

    admin1Totp = new TotpWallet(bootstrapRes.data.totpSetup.secret);
    const verifyRes = await apiRequest<{ enabled: boolean; backupCodes: string[] }>(
      baseUrl,
      '/api/auth/totp/verify',
      {
        method: 'POST',
        jar: admin1Jar,
        body: { code: admin1Totp.nextCode() },
      },
    );
    assert.equal(verifyRes.status, 200);
    assert.equal(verifyRes.data.enabled, true);
    assert.equal(verifyRes.data.backupCodes.length, 8);
    adminBackupCodes = verifyRes.data.backupCodes;
  });

  it('enforces 2FA + TOTP anti-replay on login and supports session management', async () => {
    const logoutRes = await apiRequest(baseUrl, '/api/auth/logout', {
      method: 'POST',
      jar: admin1Jar,
    });
    assert.equal(logoutRes.status, 200);

    // Old session cookie must now be rejected
    const afterLogoutMe = await apiRequest(baseUrl, '/api/auth/me', {
      jar: admin1Jar,
    });
    assert.equal(afterLogoutMe.status, 401);

    // Remote/proxied password-only login prompts for 2FA without issuing a cookie
    const pwOnlyJar = new CookieJar();
    const pwOnly = await apiRequest<{
      authenticated: boolean;
      requiresTwoFactor: boolean;
    }>(baseUrl, '/api/auth/login', {
      method: 'POST',
      jar: pwOnlyJar,
      headers: { 'X-Forwarded-For': '100.64.0.50' },
      body: { loginName: 'rootadmin', password: 'TestAdminPass!2026' },
    });
    assert.equal(pwOnly.status, 200);
    assert.equal(pwOnly.data.authenticated, false);
    assert.equal(pwOnly.data.requiresTwoFactor, true);
    assert.equal(pwOnlyJar.get('dktx_session'), undefined);

    // Wrong TOTP fails 401
    const badTotp = await apiRequest(baseUrl, '/api/auth/login', {
      method: 'POST',
      headers: { 'X-Forwarded-For': '100.64.0.50' },
      body: {
        loginName: 'rootadmin',
        password: 'TestAdminPass!2026',
        totpCode: '000000',
      },
    });
    assert.equal(badTotp.status, 401);

    // Valid TOTP succeeds
    const validCode = admin1Totp.nextCode();
    const loginOk = await apiRequest<{ authenticated: boolean; user: UserProfile }>(
      baseUrl,
      '/api/auth/login',
      {
        method: 'POST',
        jar: admin1Jar,
        headers: { 'X-Forwarded-For': '100.64.0.50' },
        body: {
          loginName: 'rootadmin',
          password: 'TestAdminPass!2026',
          totpCode: validCode,
        },
      },
    );
    assert.equal(loginOk.status, 200);
    assert.equal(loginOk.data.authenticated, true);
    assert.equal(loginOk.data.user.totpEnabled, true);

    // Replaying exact same TOTP code must be blocked by totp_last_step anti-replay!
    const replayLogin = await apiRequest(baseUrl, '/api/auth/login', {
      method: 'POST',
      headers: { 'X-Forwarded-For': '100.64.0.50' },
      body: {
        loginName: 'rootadmin',
        password: 'TestAdminPass!2026',
        totpCode: validCode,
      },
    });
    assert.equal(replayLogin.status, 401);

    // Recovery code login works once and is single-use
    const recJar = new CookieJar();
    const recLogin = await apiRequest<{ authenticated: boolean }>(
      baseUrl,
      '/api/auth/login',
      {
        method: 'POST',
        jar: recJar,
        headers: { 'X-Forwarded-For': '100.64.0.50' },
        body: {
          loginName: 'rootadmin',
          password: 'TestAdminPass!2026',
          recoveryCode: adminBackupCodes[0],
        },
      },
    );
    assert.equal(recLogin.status, 200);
    assert.equal(recLogin.data.authenticated, true);

    const recReplay = await apiRequest(baseUrl, '/api/auth/login', {
      method: 'POST',
      headers: { 'X-Forwarded-For': '100.64.0.50' },
      body: {
        loginName: 'rootadmin',
        password: 'TestAdminPass!2026',
        recoveryCode: adminBackupCodes[0],
      },
    });
    assert.equal(recReplay.status, 401);

    const sessionsRes = await apiRequest<{ sessions: Array<{ id: string; current: boolean }> }>(
      baseUrl,
      '/api/auth/sessions',
      { jar: admin1Jar },
    );
    assert.equal(sessionsRes.status, 200);
    assert.ok(sessionsRes.data.sessions.length >= 2);
  });

  it('creates Viewer, Operator, and Admin accounts and enforces strict RBAC', async () => {
    const admin2 = await enrollUserWithTotp(
      admin1Jar,
      admin1Totp,
      'secadmin',
      'TestSecAdmin!2026',
      'Administrator',
    );

    const viewer = await enrollUserWithTotp(
      admin2.jar,
      admin2.wallet,
      'viewer1',
      'TestViewerPass!2026',
      'Viewer',
    );
    viewerJar = viewer.jar;

    const admin3 = await enrollUserWithTotp(
      admin2.jar,
      admin2.wallet,
      'opsadmin',
      'TestOpsAdmin!2026',
      'Administrator',
    );
    opsAdminJar = admin3.jar;
    opsAdminTotp = admin3.wallet;

    const operator = await enrollUserWithTotp(
      opsAdminJar,
      opsAdminTotp,
      'operator1',
      'TestOperatorPass!2026',
      'Operator',
    );
    operatorJar = operator.jar;
    operatorTotp = operator.wallet;

    const opsAdmin2 = await enrollUserWithTotp(
      opsAdminJar,
      opsAdminTotp,
      'opsadmin2',
      'TestOpsAdmin2!2026',
      'Administrator',
    );
    opsAdminJar = opsAdmin2.jar;
    opsAdminTotp = opsAdmin2.wallet;

    // Viewer cannot create accounts, view audit log, or manage safety locks
    assert.equal(
      (
        await apiRequest(baseUrl, '/api/accounts', {
          method: 'POST',
          jar: viewerJar,
          body: { label: 'Blocked', homeRegion: 'ap-singapore-1', providerMode: 'sandbox_mock' },
        })
      ).status,
      403,
    );
    assert.equal(
      (await apiRequest(baseUrl, '/api/audit', { jar: viewerJar })).status,
      403,
    );
    assert.equal(
      (
        await apiRequest(baseUrl, '/api/safety-locks', {
          method: 'POST',
          jar: viewerJar,
          body: { kind: 'firewall', description: 'test', rollbackSummary: 'undo' },
        })
      ).status,
      403,
    );

    // Operator cannot perform Admin-only account writes, safety lock writes, or read audit logs
    assert.equal(
      (
        await apiRequest(baseUrl, '/api/accounts', {
          method: 'POST',
          jar: operatorJar,
          body: { label: 'BlockedOp', homeRegion: 'ap-singapore-1', providerMode: 'sandbox_mock' },
        })
      ).status,
      403,
    );
    assert.equal(
      (await apiRequest(baseUrl, '/api/audit', { jar: operatorJar })).status,
      403,
    );
    assert.equal(
      (await apiRequest(baseUrl, '/api/users', { jar: operatorJar })).status,
      403,
    );
  });

  it('adds 2 sandbox_mock Oracle accounts, syncs them, aggregates unified dashboard, and never leaks secrets', async () => {
    const acctAdmin = await enrollUserWithTotp(
      opsAdminJar,
      opsAdminTotp,
      'acctadmin',
      'TestAcctAdmin!2026',
      'Administrator',
    );

    // Missing typedConfirmation must return 428
    const missingTyped = await apiRequest<{ requiresTypedConfirmation: boolean }>(
      baseUrl,
      '/api/accounts',
      {
        method: 'POST',
        jar: acctAdmin.jar,
        body: {
          label: 'Personal Linux',
          homeRegion: 'ap-singapore-1',
          providerMode: 'sandbox_mock',
          privilegeMode: 'read_only',
          stepUp: { totpCode: acctAdmin.wallet.currentStepCode() },
        },
      },
    );
    assert.equal(missingTyped.status, 428);
    assert.equal(missingTyped.data.requiresTypedConfirmation, true);

    const acc1Res = await apiRequest<{ account: OracleAccountSummary }>(
      baseUrl,
      '/api/accounts',
      {
        method: 'POST',
        jar: acctAdmin.jar,
        body: {
          label: 'Personal Linux',
          tenancyOcid: syntheticTenancy1,
          userOcid: syntheticUser1,
          homeRegion: 'ap-singapore-1',
          regions: ['ap-singapore-1'],
          keyFingerprint: 'aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99',
          privateKeyPem: syntheticPem,
          providerMode: 'sandbox_mock',
          privilegeMode: 'read_only',
          stepUp: {
            totpCode: acctAdmin.wallet.nextCode(),
            typedConfirmation: 'Personal Linux',
          },
        },
      },
    );
    assert.equal(acc1Res.status, 201, acc1Res.rawText);
    readOnlyAccountId = acc1Res.data.account.id;
    assert.equal(acc1Res.data.account.hasPrivateKey, true);
    assert.equal(acc1Res.data.account.privilegeMode, 'read_only');

    const acc2Res = await apiRequest<{ account: OracleAccountSummary }>(
      baseUrl,
      '/api/accounts',
      {
        method: 'POST',
        jar: acctAdmin.jar,
        body: {
          label: 'Work Ops',
          homeRegion: 'us-ashburn-1',
          regions: ['us-ashburn-1'],
          providerMode: 'sandbox_mock',
          privilegeMode: 'operator',
          stepUp: {
            totpCode: acctAdmin.wallet.nextCode(),
            typedConfirmation: 'Work Ops',
          },
        },
      },
    );
    assert.equal(acc2Res.status, 201, acc2Res.rawText);
    operatorAccountId = acc2Res.data.account.id;

    // Test connection + Sync both accounts
    const testConn = await apiRequest<{ ok: boolean; compartmentCount: number }>(
      baseUrl,
      `/api/accounts/${readOnlyAccountId}/test`,
      { method: 'POST', jar: operatorJar },
    );
    assert.equal(testConn.status, 200);
    assert.equal(testConn.data.ok, true);

    const sync1 = await apiRequest<{ account: OracleAccountSummary }>(
      baseUrl,
      `/api/accounts/${readOnlyAccountId}/sync`,
      { method: 'POST', jar: operatorJar },
    );
    assert.equal(sync1.status, 200);
    assert.equal(sync1.data.account.instanceCount, 2);

    const sync2 = await apiRequest<{ account: OracleAccountSummary }>(
      baseUrl,
      `/api/accounts/${operatorAccountId}/sync`,
      { method: 'POST', jar: operatorJar },
    );
    assert.equal(sync2.status, 200);
    assert.equal(sync2.data.account.instanceCount, 2);

    // Unified dashboard aggregates across both Oracle accounts
    const dashRes = await apiRequest<DashboardSummary>(baseUrl, '/api/dashboard', {
      jar: viewerJar,
    });
    assert.equal(dashRes.status, 200);
    assert.equal(dashRes.data.totalAccounts, 2);
    assert.equal(dashRes.data.enabledAccounts, 2);
    assert.equal(dashRes.data.totalInstances, 4);
    assert.equal(dashRes.data.accountUsages.length, 2);
    assert.ok(dashRes.data.combinedMonthlyCostUsd > 0);
    allInstances = dashRes.data.instances;

    // Per-account usage endpoint returns Free Tier evaluation
    const usageRes = await apiRequest<{ accountId: string; freeTier: { a1OcpuPct: number } }>(
      baseUrl,
      `/api/accounts/${readOnlyAccountId}/usage`,
      { jar: viewerJar },
    );
    assert.equal(usageRes.status, 200);
    assert.equal(usageRes.data.accountId, readOnlyAccountId);
    assert.equal(typeof usageRes.data.freeTier.a1OcpuPct, 'number');

    // Secret non-leakage verification across accounts, dashboard, and audit endpoints
    const accountsRes = await apiRequest<{ accounts: OracleAccountSummary[] }>(
      baseUrl,
      '/api/accounts',
      { jar: viewerJar },
    );
    const auditRes = await apiRequest<{ entries: AuditLogEntry[] }>(
      baseUrl,
      '/api/audit?limit=100',
      { jar: admin1Jar },
    );
    const combinedPayloads =
      accountsRes.rawText + dashRes.rawText + auditRes.rawText;
    assert.equal(combinedPayloads.includes(syntheticPem), false);
    assert.equal(combinedPayloads.includes(syntheticTenancy1), false);
    assert.equal(combinedPayloads.includes(syntheticUser1), false);
    assert.equal(combinedPayloads.includes('BEGIN PRIVATE KEY'), false);
  });

  it('enforces Tailscale mesh validation, read_only blocks, typed power/backup confirmation, SSH WS tunnel, and RDP intent', async () => {
    const readOnlyLinux = allInstances.find(
      (i) => i.oracleAccountId === readOnlyAccountId && i.osType === 'linux',
    )!;
    const opsLinux = allInstances.find(
      (i) => i.oracleAccountId === operatorAccountId && i.osType === 'linux',
    )!;
    const opsWin = allInstances.find(
      (i) => i.oracleAccountId === operatorAccountId && i.osType === 'windows',
    )!;
    assert.ok(readOnlyLinux && opsLinux && opsWin);

    // Viewer cannot mutate network config
    assert.equal(
      (
        await apiRequest(baseUrl, `/api/instances/${opsLinux.id}/network`, {
          method: 'PATCH',
          jar: viewerJar,
          body: { tailscaleIp: '100.64.99.99' },
        })
      ).status,
      403,
    );

    // Public IP rejected by isPrivateMeshHost
    const publicIpRejected = await apiRequest(
      baseUrl,
      `/api/instances/${opsLinux.id}/network`,
      {
        method: 'PATCH',
        jar: operatorJar,
        body: { tailscaleIp: '198.51.100.55' },
      },
    );
    assert.equal(publicIpRejected.status, 400);

    // Valid Tailscale CGNAT + MagicDNS accepted
    const meshOk = await apiRequest<{ instance: VpsInstance }>(
      baseUrl,
      `/api/instances/${opsLinux.id}/network`,
      {
        method: 'PATCH',
        jar: operatorJar,
        body: {
          tailscaleIp: '100.64.55.20',
          tailscaleHostname: 'ops-arm.tailnet.ts.net',
        },
      },
    );
    assert.equal(meshOk.status, 200);
    assert.equal(meshOk.data.instance.tailscaleIp, '100.64.55.20');

    // read_only account blocks power & snapshot even for Operator
    const readOnlyPower = await apiRequest(
      baseUrl,
      `/api/instances/${readOnlyLinux.id}/power`,
      {
        method: 'POST',
        jar: operatorJar,
        body: {
          action: 'STOP',
          stepUp: {
            totpCode: operatorTotp.currentStepCode(),
            typedConfirmation: readOnlyLinux.displayName,
          },
        },
      },
    );
    assert.equal(readOnlyPower.status, 403);

    const readOnlyBackup = await apiRequest(
      baseUrl,
      `/api/instances/${readOnlyLinux.id}/backups`,
      {
        method: 'POST',
        jar: operatorJar,
        body: {
          displayName: 'blocked-snap',
          stepUp: {
            totpCode: operatorTotp.currentStepCode(),
            typedConfirmation: readOnlyLinux.displayName,
          },
        },
      },
    );
    assert.equal(readOnlyBackup.status, 403);

    // Wrong typed name must fail 428 on operator account
    const wrongTypedPower = await apiRequest(
      baseUrl,
      `/api/instances/${opsLinux.id}/power`,
      {
        method: 'POST',
        jar: operatorJar,
        body: {
          action: 'STOP',
          stepUp: {
            totpCode: operatorTotp.currentStepCode(),
            typedConfirmation: 'wrong-machine-name',
          },
        },
      },
    );
    assert.equal(wrongTypedPower.status, 428);

    // Valid typed name + TOTP stops instance
    const powerStop = await apiRequest<{ ok: boolean; lifecycleState: string }>(
      baseUrl,
      `/api/instances/${opsLinux.id}/power`,
      {
        method: 'POST',
        jar: operatorJar,
        body: {
          action: 'STOP',
          stepUp: {
            totpCode: operatorTotp.nextCode(),
            typedConfirmation: opsLinux.displayName,
          },
        },
      },
    );
    assert.equal(powerStop.status, 200);
    assert.equal(powerStop.data.lifecycleState, 'STOPPED');

    // Snapshot / backup creation succeeds with typed name + TOTP
    const backupCreate = await apiRequest<{ backup: VolumeBackupSummary }>(
      baseUrl,
      `/api/instances/${opsLinux.id}/backups`,
      {
        method: 'POST',
        jar: operatorJar,
        body: {
          displayName: 'api-test-snapshot',
          stepUp: {
            totpCode: operatorTotp.nextCode(),
            typedConfirmation: opsLinux.displayName,
          },
        },
      },
    );
    assert.equal(backupCreate.status, 201, backupCreate.rawText);
    assert.equal(backupCreate.data.backup.displayName, 'api-test-snapshot');

    const backupList = await apiRequest<{ backups: VolumeBackupSummary[] }>(
      baseUrl,
      `/api/instances/${opsLinux.id}/backups`,
      { jar: viewerJar },
    );
    assert.equal(backupList.status, 200);
    assert.ok(
      backupList.data.backups.some((b) => b.displayName === 'api-test-snapshot'),
    );

    // Enroll a second Operator to execute START & SSH ticket cleanly in same 30s window
    const sshAdmin = await enrollUserWithTotp(
      opsAdminJar,
      opsAdminTotp,
      'sshadmin',
      'TestSshAdmin!2026',
      'Administrator',
    );
    sshAdminJar = sshAdmin.jar;
    sshAdminTotp = sshAdmin.wallet;
    const op2 = await enrollUserWithTotp(
      sshAdminJar,
      sshAdminTotp,
      'operator2',
      'TestOperator2!2026',
      'Operator',
    );

    const powerStart = await apiRequest<{ ok: boolean; lifecycleState: string }>(
      baseUrl,
      `/api/instances/${opsLinux.id}/power`,
      {
        method: 'POST',
        jar: op2.jar,
        body: {
          action: 'START',
          stepUp: {
            totpCode: op2.wallet.nextCode(),
            typedConfirmation: opsLinux.displayName,
          },
        },
      },
    );
    assert.equal(powerStart.status, 200);
    assert.equal(powerStart.data.lifecycleState, 'RUNNING');

    // SSH ticket + WebSocket sandbox shell + single-use check
    const ticketRes = await apiRequest<{
      ticket: string;
      wsPath: string;
      expiresAt: string;
      connectInfo: { host: string; port: number };
    }>(baseUrl, `/api/instances/${opsLinux.id}/ssh-ticket`, {
      method: 'POST',
      jar: op2.jar,
      body: { stepUp: { totpCode: op2.wallet.nextCode() } },
    });
    assert.equal(ticketRes.status, 200, ticketRes.rawText);
    assert.ok(ticketRes.data.ticket);
    assert.ok(ticketRes.data.wsPath.startsWith('/ws/ssh-tunnel?ticket='));

    const wsOutput = await new Promise<string>((resolve, reject) => {
      const ws = new WebSocket(`${wsBaseUrl}${ticketRes.data.wsPath}`);
      let buf = '';
      const timer = setTimeout(() => {
        ws.terminate();
        reject(new Error(`WebSocket timeout; received: ${buf}`));
      }, 4000);
      ws.on('open', () => {
        ws.send('whoami\r');
      });
      ws.on('message', (chunk) => {
        buf += chunk.toString();
        if (buf.includes('ubuntu')) {
          clearTimeout(timer);
          ws.close();
          resolve(buf);
        }
      });
      ws.on('error', (err) => {
        clearTimeout(timer);
        reject(err);
      });
    });
    assert.match(wsOutput, /ubuntu/);

    // Reusing same single-use SSH ticket must close with 4401
    const replayCode = await new Promise<number>((resolve, reject) => {
      const ws = new WebSocket(`${wsBaseUrl}${ticketRes.data.wsPath}`);
      ws.on('close', (code) => resolve(code));
      ws.on('error', reject);
    });
    assert.equal(replayCode, 4401);

    // Free-form host or port overrides on SSH ticket must be refused (400)
    const sshOverrideRejected = await apiRequest(baseUrl, `/api/instances/${opsLinux.id}/ssh-ticket`, {
      method: 'POST',
      jar: op2.jar,
      body: {
        host: '198.51.100.1',
        port: 2222,
      },
    });
    assert.equal(sshOverrideRejected.status, 400);

    // Chain rdpAdmin from sshAdmin so sshAdminTotp/rdpAdmin keep fresh TOTP budget for safetyadmin
    const rdpAdmin = await enrollUserWithTotp(
      sshAdminJar,
      sshAdminTotp,
      'rdpadmin',
      'TestRdpAdmin!2026',
      'Administrator',
    );
    sshAdminJar = rdpAdmin.jar;
    sshAdminTotp = rdpAdmin.wallet;
    const op3 = await enrollUserWithTotp(
      sshAdminJar,
      sshAdminTotp,
      'operator3',
      'TestOperator3!2026',
      'Operator',
    );

    // RDP launch intent succeeds directly without per-action 2FA under relaxed non-destructive rule
    const rdpOk = await apiRequest<{
      intent: { host: string; port: number; username: string };
      dktxUri: string;
      rdpUri: string;
      rdpFileContent: string;
    }>(baseUrl, `/api/instances/${opsWin.id}/rdp-launch-intent`, {
      method: 'POST',
      jar: op3.jar,
      body: { fullScreen: true },
    });
    assert.equal(rdpOk.status, 200);
    assert.equal(rdpOk.data.intent.host, '100.64.10.12');
    assert.match(rdpOk.data.dktxUri, /^dktx:\/\/rdp\?/);
    assert.match(rdpOk.data.rdpUri, /^rdp:\/\/full%20address=s:100\.64\.10\.12/);
    assert.match(rdpOk.data.rdpFileContent, /full address:s:100\.64\.10\.12/);
    assert.match(rdpOk.data.rdpFileContent, /prompt for credentials:i:1/);
    assert.ok(!rdpOk.data.rdpFileContent.toLowerCase().includes('password'));

    // Instance with NO private-mesh IP must reject RDP launch intent even with valid 2FA step-up
    const publicOnlyInst = ctx.repos.instances.upsertInstance({
      oracleAccountId: operatorAccountId,
      compartmentId: opsWin.compartmentId,
      region: opsWin.region,
      ociInstanceId: 'ocid1.instance.oc1.mock.publiconly01',
      displayName: 'public-only-win',
      shape: 'VM.Standard.E4.Flex',
      ocpus: 1,
      memoryGb: 8,
      osType: 'windows',
      lifecycleState: 'RUNNING',
      tailscaleIp: null,
      tailscaleHostname: null,
      privateIp: null,
      publicIp: '198.51.100.99',
    });
    const rdpRejected = await apiRequest(
      baseUrl,
      `/api/instances/${publicOnlyInst.id}/rdp-launch-intent`,
      {
        method: 'POST',
        jar: op3.jar,
        body: { stepUp: { totpCode: op3.wallet.nextCode() } },
      },
    );
    assert.equal(rdpRejected.status, 422);
  });

  it('supports 120s safety lock confirmation, auto-revert on deadline expiry, HNMO links, alerts, security stamp invalidation, and audit chain integrity', async () => {
    const opsLinux = allInstances.find(
      (i) => i.oracleAccountId === operatorAccountId && i.osType === 'linux',
    )!;
    const opsWin = allInstances.find(
      (i) => i.oracleAccountId === operatorAccountId && i.osType === 'windows',
    )!;

    const superAdmin1 = await enrollUserWithTotp(
      sshAdminJar,
      sshAdminTotp,
      'safetyadmin',
      'TestSafetyAdmin!2026',
      'Administrator',
    );
    const lockAdmin = await enrollUserWithTotp(
      superAdmin1.jar,
      superAdmin1.wallet,
      'lockadmin',
      'TestLockAdmin!2026',
      'Administrator',
    );
    const superAdmin2 = await enrollUserWithTotp(
      superAdmin1.jar,
      superAdmin1.wallet,
      'superadmin2',
      'TestSuperAdmin2!2026',
      'Administrator',
    );

    // 1. Propose + Confirm safety lock
    const propose1 = await apiRequest<{ lock: SafetyLockRecord }>(
      baseUrl,
      '/api/safety-locks',
      {
        method: 'POST',
        jar: lockAdmin.jar,
        body: {
          instanceId: opsLinux.id,
          kind: 'tailscale',
          description: 'Switch Tailscale IP',
          rollbackSummary: 'Restore previous Tailscale IP 100.64.55.20',
          rollbackPayload: { previousTailscaleIp: '100.64.55.20' },
          ttlSeconds: 120,
          stepUp: {
            totpCode: lockAdmin.wallet.nextCode(),
            typedConfirmation: opsLinux.displayName,
          },
        },
      },
    );
    assert.equal(propose1.status, 201, propose1.rawText);
    assert.equal(propose1.data.lock.status, 'pending');

    const confirm1 = await apiRequest<{ lock: SafetyLockRecord }>(
      baseUrl,
      `/api/safety-locks/${propose1.data.lock.id}/confirm`,
      {
        method: 'POST',
        jar: lockAdmin.jar,
        body: {
          stepUp: {
            totpCode: lockAdmin.wallet.nextCode(),
            typedConfirmation: opsLinux.displayName,
          },
        },
      },
    );
    assert.equal(confirm1.status, 200);
    assert.equal(confirm1.data.lock.status, 'confirmed');

    // 2. Propose short-TTL lock -> auto-revert restores previous Tailscale IP
    const hnmoAdmin = await enrollUserWithTotp(
      superAdmin2.jar,
      superAdmin2.wallet,
      'hnmoadmin',
      'TestHnmoAdmin!2026',
      'Administrator',
    );

    // Change Tailscale IP temporarily, then let safety lock auto-revert it back!
    await apiRequest(baseUrl, `/api/instances/${opsLinux.id}/network`, {
      method: 'PATCH',
      jar: operatorJar,
      body: { tailscaleIp: '100.64.55.99' },
    });

    const proposeAuto = await apiRequest<{ lock: SafetyLockRecord }>(
      baseUrl,
      '/api/safety-locks',
      {
        method: 'POST',
        jar: hnmoAdmin.jar,
        body: {
          instanceId: opsLinux.id,
          kind: 'tailscale',
          description: 'Test temporary Tailscale move',
          rollbackSummary: 'Auto-revert to 100.64.55.20',
          rollbackPayload: { previousTailscaleIp: '100.64.55.20' },
          ttlSeconds: 0.2,
          stepUp: {
            totpCode: hnmoAdmin.wallet.nextCode(),
            typedConfirmation: opsLinux.displayName,
          },
        },
      },
    );
    assert.equal(proposeAuto.status, 201);

    await new Promise((r) => setTimeout(r, 450));

    const locksAfter = await apiRequest<{ locks: SafetyLockRecord[] }>(
      baseUrl,
      '/api/safety-locks',
      { jar: viewerJar },
    );
    const revertedLock = locksAfter.data.locks.find(
      (l) => l.id === proposeAuto.data.lock.id,
    );
    assert.equal(revertedLock?.status, 'reverted');

    const instAfterRevert = await apiRequest<{ instance: VpsInstance }>(
      baseUrl,
      `/api/instances/${opsLinux.id}`,
      { jar: viewerJar },
    );
    assert.equal(instAfterRevert.data.instance.tailscaleIp, '100.64.55.20');

    // 3. HNMO Bridge v2 pairing rejects legacy hostToken & public URL, accepts Tailscale URL via /pair, hides bearer token
    const legacyHostTokenAttempt = await apiRequest(baseUrl, '/api/hnmo/links', {
      method: 'POST',
      jar: hnmoAdmin.jar,
      body: {
        instanceId: opsWin.id,
        bridgeBaseUrl: 'http://100.64.10.12:8080',
        hostToken: 'legacy-host-token',
      },
    });
    assert.equal(legacyHostTokenAttempt.status, 400);

    const hnmoPairAdmin = await enrollUserWithTotp(
      hnmoAdmin.jar,
      hnmoAdmin.wallet,
      'hnmopairadmin',
      'TestHnmoPairAdmin!2026',
      'Administrator',
    );

    const badHnmo = await apiRequest(baseUrl, '/api/hnmo/pair', {
      method: 'POST',
      jar: hnmoPairAdmin.jar,
      body: {
        instanceId: opsWin.id,
        bridgeBaseUrl: 'https://public-host.example.com:8080',
        pairingCode: 'HVR-8812-AB',
      },
    });
    assert.equal(badHnmo.status, 400);

    const goodHnmo = await apiRequest<{ link: HnmoLinkSummary; device?: { deviceId: string; role: string } }>(
      baseUrl,
      `/api/hnmo/${opsWin.id}/pair`,
      {
        method: 'POST',
        jar: hnmoPairAdmin.jar,
        body: {
          bridgeBaseUrl: 'http://100.64.10.12:8080',
          pairingCode: 'hnmo-pair://TEST-9910-ZX',
          deviceName: 'HVR API Test Device',
          stepUp: {
            totpCode: hnmoPairAdmin.wallet.nextCode(),
            typedConfirmation: opsWin.displayName,
          },
        },
      },
    );
    assert.equal(goodHnmo.status, 200, goodHnmo.rawText);
    assert.equal(goodHnmo.data.link.hasPairedDevice, true);
    assert.equal(goodHnmo.data.link.pairedRole, 'Administrator');
    assert.equal(goodHnmo.rawText.includes('mock-bearer-'), false);

    const pollHnmo = await apiRequest<{ link: HnmoLinkSummary }>(
      baseUrl,
      `/api/hnmo/${opsWin.id}/poll`,
      { method: 'POST', jar: operatorJar },
    );
    assert.equal(pollHnmo.status, 200);
    assert.equal(pollHnmo.data.link.lastStatus?.apiVersion, 'v2');
    assert.equal(pollHnmo.data.link.lastStatus?.realms?.length, 4);
    assert.ok(pollHnmo.data.link.lastStatus?.realms?.some((r) => r.realm === 'classic'));

    const playersRes = await apiRequest<{ apiVersion: string; players: Array<{ realm: string }> }>(
      baseUrl,
      `/api/hnmo/${opsWin.id}/players?realm=classic`,
      { jar: viewerJar },
    );
    assert.equal(playersRes.status, 200, playersRes.rawText);
    assert.equal(playersRes.data.apiVersion, 'v2');
    assert.ok(playersRes.data.players.every((p) => p.realm === 'classic'));

    const backupsRes = await apiRequest<{ apiVersion: string; backups: Array<{ fileName: string }> }>(
      baseUrl,
      `/api/hnmo/${opsWin.id}/backups`,
      { jar: viewerJar },
    );
    assert.equal(backupsRes.status, 200, backupsRes.rawText);
    assert.ok(backupsRes.data.backups.length > 0);

    const hnmoDlAdmin = await enrollUserWithTotp(
      hnmoPairAdmin.jar,
      hnmoPairAdmin.wallet,
      'hnmodladmin',
      'TestHnmoDlAdmin!2026',
      'Administrator',
    );

    const dlRes = await fetch(
      `${baseUrl}/api/hnmo/${opsWin.id}/backups/${encodeURIComponent('hnmo-backup-run.zip')}/download`,
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-dktx-csrf': '1',
          cookie: hnmoDlAdmin.jar.header(),
        },
        body: JSON.stringify({
          stepUp: {
            totpCode: hnmoDlAdmin.wallet.nextCode(),
            typedConfirmation: opsWin.displayName,
          },
        }),
      },
    );
    assert.equal(dlRes.status, 200);
    // Regression check: letters 'r' and 'n' must NEVER be stripped from Content-Disposition filename
    assert.equal(
      dlRes.headers.get('content-disposition'),
      'attachment; filename="hnmo-backup-run.zip"',
    );
    assert.ok((await dlRes.arrayBuffer()).byteLength > 0);

    const safeAction = await apiRequest<{ ok: boolean }>(
      baseUrl,
      `/api/hnmo/${opsWin.id}/action`,
      {
        method: 'POST',
        jar: operatorJar,
        body: { action: 'weekend-boost', payload: { enabled: true } },
      },
    );
    assert.equal(safeAction.status, 200);
    assert.equal(safeAction.data.ok, true);

    const hnmoV2Admin = await enrollUserWithTotp(
      hnmoDlAdmin.jar,
      hnmoDlAdmin.wallet,
      'hnmov2admin',
      'TestHnmoV2Admin!2026',
      'Administrator',
    );

    const hostRestartAction = await apiRequest<{ ok: boolean; operationId?: string }>(
      baseUrl,
      `/api/hnmo/${opsWin.id}/action`,
      {
        method: 'POST',
        jar: hnmoV2Admin.jar,
        body: {
          action: 'host:restart',
          stepUp: {
            totpCode: hnmoV2Admin.wallet.nextCode(),
            typedConfirmation: opsWin.displayName,
          },
        },
      },
    );
    assert.equal(hostRestartAction.status, 200, hostRestartAction.rawText);
    assert.equal(hostRestartAction.data.ok, true);
    assert.ok(hostRestartAction.data.operationId);

    const emergencyLockAction = await apiRequest<{ ok: boolean; locked?: boolean }>(
      baseUrl,
      `/api/hnmo/${opsWin.id}/action`,
      {
        method: 'POST',
        jar: hnmoV2Admin.jar,
        body: {
          action: 'emergency-lock',
          stepUp: {
            totpCode: hnmoV2Admin.wallet.nextCode(),
            typedConfirmation: opsWin.displayName,
          },
        },
      },
    );
    assert.equal(emergencyLockAction.status, 200, emergencyLockAction.rawText);
    assert.equal(emergencyLockAction.data.locked, true);

    const hnmoUrlChangeAdmin = await enrollUserWithTotp(
      superAdmin2.jar,
      superAdmin2.wallet,
      'hnmourladmin',
      'TestHnmoUrlAdmin!2026',
      'Administrator',
    );

    // Changing Bridge URL must clear the paired token & require re-pairing (never send old token to new URL)
    const changeUrlRes = await apiRequest<{ link: HnmoLinkSummary; rePairRequired?: boolean }>(
      baseUrl,
      `/api/hnmo/${opsWin.id}/link`,
      {
        method: 'POST',
        jar: hnmoUrlChangeAdmin.jar,
        body: {
          bridgeBaseUrl: 'http://100.64.10.99:8080',
          enabled: true,
          stepUp: {
            totpCode: hnmoUrlChangeAdmin.wallet.nextCode(),
            typedConfirmation: opsWin.displayName,
          },
        },
      },
    );
    assert.equal(changeUrlRes.status, 200, changeUrlRes.rawText);
    assert.equal(changeUrlRes.data.rePairRequired, true);
    assert.equal(changeUrlRes.data.link.hasHostToken, false);
    assert.equal(changeUrlRes.data.link.hasPairedDevice, false);
    assert.equal(changeUrlRes.data.link.rePairRequired, true);
    assert.equal(ctx.repos.hnmoLinks.getDecryptedCredentials(opsWin.id), null);

    const pollAfterUrlChange = await apiRequest<{ code?: string; rePairRequired?: boolean }>(
      baseUrl,
      `/api/hnmo/${opsWin.id}/poll`,
      { method: 'POST', jar: operatorJar },
    );
    assert.equal(pollAfterUrlChange.status, 409, pollAfterUrlChange.rawText);
    assert.equal(pollAfterUrlChange.data.code, 'REPAIR_REQUIRED');
    assert.equal(pollAfterUrlChange.data.rePairRequired, true);

    // Legacy link without a paired device shows clear re-pair needed state instead of silent 403
    ctx.repos.hnmoLinks.upsertLink({
      instanceId: opsLinux.id,
      bridgeBaseUrl: 'http://100.64.10.11:8080',
      hostToken: 'legacy-shared-host-token',
      enabled: true,
    });

    const legacyListRes = await apiRequest<{ links: HnmoLinkSummary[] }>(
      baseUrl,
      '/api/hnmo',
      { jar: viewerJar },
    );
    assert.equal(legacyListRes.status, 200);
    const legacyRow = legacyListRes.data.links.find((l) => l.instanceId === opsLinux.id);
    assert.ok(legacyRow);
    assert.equal(legacyRow.hasPairedDevice, false);
    assert.equal(legacyRow.rePairRequired, true);
    assert.match(legacyRow.rePairReason ?? '', /re-pair/i);

    const legacyPollRes = await apiRequest<{ code?: string; rePairRequired?: boolean }>(
      baseUrl,
      `/api/hnmo/${opsLinux.id}/poll`,
      { method: 'POST', jar: operatorJar },
    );
    assert.equal(legacyPollRes.status, 409, legacyPollRes.rawText);
    assert.equal(legacyPollRes.data.code, 'REPAIR_REQUIRED');
    assert.equal(legacyPollRes.data.rePairRequired, true);

    // 4. Alerts RBAC + Ack
    const createdAlert = ctx.repos.alerts.createAlert({
      category: 'high_cpu',
      severity: 'warning',
      oracleAccountId: operatorAccountId,
      instanceId: opsLinux.id,
      instanceName: opsLinux.displayName,
      title: 'Test High CPU',
      message: 'CPU above threshold',
      metricValue: 94,
      thresholdValue: 90,
      dedupeKey: `test-cpu:${opsLinux.id}`,
    });
    assert.equal(
      (
        await apiRequest(baseUrl, `/api/alerts/${createdAlert.id}/ack`, {
          method: 'POST',
          jar: viewerJar,
        })
      ).status,
      403,
    );
    const ackAlertRes = await apiRequest<{ alert: { acknowledgedBy: string | null } }>(
      baseUrl,
      `/api/alerts/${createdAlert.id}/ack`,
      { method: 'POST', jar: operatorJar },
    );
    assert.equal(ackAlertRes.status, 200);
    assert.equal(ackAlertRes.data.alert.acknowledgedBy, 'operator1');

    // 5. Disabling Viewer user invalidates existing session via securityStamp
    const userAdmin = await enrollUserWithTotp(
      hnmoUrlChangeAdmin.jar,
      hnmoUrlChangeAdmin.wallet,
      'useradmin',
      'TestUserAdmin!2026',
      'Administrator',
    );
    const viewerMeBefore = await apiRequest(baseUrl, '/api/auth/me', {
      jar: viewerJar,
    });
    assert.equal(viewerMeBefore.status, 200);

    const usersList = await apiRequest<{ users: UserProfile[] }>(
      baseUrl,
      '/api/users',
      { jar: userAdmin.jar },
    );
    const viewerProfile = usersList.data.users.find((u) => u.loginName === 'viewer1')!;

    const disableRes = await apiRequest(
      baseUrl,
      `/api/users/${viewerProfile.id}`,
      {
        method: 'PATCH',
        jar: userAdmin.jar,
        body: {
          isDisabled: true,
          stepUp: { totpCode: userAdmin.wallet.nextCode() },
        },
      },
    );
    assert.equal(disableRes.status, 200);

    const viewerMeAfter = await apiRequest(baseUrl, '/api/auth/me', {
      jar: viewerJar,
    });
    assert.equal(viewerMeAfter.status, 401);

    // 5. Verify full SHA-256 tamper-evident audit chain
    const auditVerify = await apiRequest<{
      valid: boolean;
      checkedEntries: number;
    }>(baseUrl, '/api/audit/verify', { jar: admin1Jar });
    assert.equal(auditVerify.status, 200);
    assert.equal(auditVerify.data.valid, true);
    assert.ok(auditVerify.data.checkedEntries >= 10);
  });
});

describe('Google Sign-In via hnmo.au Hub Relay (Ed25519 Assertion + PKCE + Fail-Closed Allowlist)', () => {
  let tmpDir: string;
  let ctx: DktxAppContext;
  let baseUrl: string;
  let mockHubUrl: string;
  let mockHubServer: ReturnType<typeof createServer>;
  let adminJar: CookieJar;
  let adminWallet: TotpWallet;
  let lastAuthNonce = '';
  let lastAuthCallback = '';

  const { publicKey: hubPubKeyObj, privateKey: hubPrivKeyObj } = generateKeyPairSync('ed25519');
  const hubPublicKeyPem = hubPubKeyObj.export({ type: 'spki', format: 'pem' }).toString();
  const hubKeyId = createHash('sha256')
    .update(hubPubKeyObj.export({ type: 'spki', format: 'der' }))
    .digest('hex')
    .slice(0, 16);

  const { publicKey: otherPubKeyObj, privateKey: otherPrivKeyObj } = generateKeyPairSync('ed25519');
  const otherKeyId = createHash('sha256')
    .update(otherPubKeyObj.export({ type: 'spki', format: 'der' }))
    .digest('hex')
    .slice(0, 16);

  function buildSignedHubEnvelope(
    claimsOverride: Record<string, unknown>,
    opts: {
      envelopeKeyId?: string;
      signKey?: typeof hubPrivKeyObj;
      domainPrefix?: string;
    } = {},
  ) {
    const nowSec = Math.floor(Date.now() / 1000);
    const fullClaims = {
      schemaVersion: 1,
      purpose: 'hvr-google-signin-v1',
      keyId: opts.envelopeKeyId ?? hubKeyId,
      iss: mockHubUrl,
      aud: lastAuthCallback,
      nonce: lastAuthNonce,
      jti: `jti-${Math.random().toString(36).slice(2)}-${nowSec}`,
      iat: nowSec,
      nbf: nowSec - 5,
      exp: nowSec + 120,
      sub: 'google-sub-admin-1',
      email: 'owner-admin@example.com',
      emailVerified: true,
      ...claimsOverride,
    };
    const payloadBytes = Buffer.from(JSON.stringify(fullClaims), 'utf8');
    const domain = Buffer.from(opts.domainPrefix ?? 'HNMO-HVR-IDENTITY-V1\n', 'utf8');
    const sig = edSign(null, Buffer.concat([domain, payloadBytes]), opts.signKey ?? hubPrivKeyObj);
    return {
      ok: true,
      keyId: opts.envelopeKeyId ?? hubKeyId,
      payloadB64: payloadBytes.toString('base64url'),
      signatureB64: sig.toString('base64url'),
    };
  }

  let fixedReplayEnvelope: ReturnType<typeof buildSignedHubEnvelope> | null = null;
  let simulateHubUnreachable = false;

  before(async () => {
    const pendingChallenges = new Map<string, string>();

    mockHubServer = createServer(async (req, res) => {
      const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');

      if (req.method === 'GET' && reqUrl.pathname === '/api/hvr-auth/public-key') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            keyId: hubKeyId,
            algorithm: 'Ed25519',
            purpose: 'hvr-google-signin-v1',
            domainPrefix: 'HNMO-HVR-IDENTITY-V1\n',
            publicKeyPem: hubPublicKeyPem,
          }),
        );
        return;
      }

      if (req.method === 'POST' && reqUrl.pathname === '/api/hvr-auth/exchange') {
        if (simulateHubUnreachable) {
          req.socket.destroy();
          return;
        }
        const chunks: Buffer[] = [];
        for await (const chunk of req) {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        }
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
          code?: string;
          callback?: string;
          nonce?: string;
          verifier?: string;
        };
        const code = body.code ?? '';
        const verifier = body.verifier ?? '';
        if (!verifier) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'missing_verifier' }));
          return;
        }
        const expectedChallenge = pendingChallenges.get(lastAuthNonce);
        if (expectedChallenge) {
          const gotChallenge = createHash('sha256').update(verifier).digest('base64url');
          if (gotChallenge !== expectedChallenge) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: 'pkce_mismatch' }));
            return;
          }
        }

        if (code === 'code-signin-refused') {
          res.writeHead(403, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, code: 'signin_refused', error: 'Sign-in refused on Hub' }));
          return;
        }
        if (code === 'code-account-disabled') {
          res.writeHead(403, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, code: 'account_disabled', error: 'Account disabled on Hub' }));
          return;
        }
        if (code === 'code-bad-origin') {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, code: 'bad_origin', error: 'Callback origin rejected' }));
          return;
        }
        if (code === 'code-unregistered-origin') {
          res.writeHead(403, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, code: 'unregistered_origin', error: 'Origin not registered on Hub' }));
          return;
        }

        let envelope;
        if (code === 'code-admin-pkce') {
          envelope = buildSignedHubEnvelope({
            sub: 'google-sub-admin-1',
            email: 'owner-admin@example.com',
          });
        } else if (code === 'code-replay-tok') {
          fixedReplayEnvelope = buildSignedHubEnvelope({
            sub: 'google-sub-admin-1',
            email: 'owner-admin@example.com',
            jti: 'fixed-replay-jti-001',
          });
          envelope = fixedReplayEnvelope;
        } else if (code === 'code-stranger') {
          envelope = buildSignedHubEnvelope({
            sub: 'google-sub-stranger-999',
            email: 'stranger@example.com',
          });
        } else if (code === 'code-op-first') {
          envelope = buildSignedHubEnvelope({
            sub: 'google-sub-op-1',
            email: 'operator-google@example.com',
          });
        } else if (code === 'code-op-impersonator') {
          envelope = buildSignedHubEnvelope({
            sub: 'google-sub-attacker-2',
            email: 'operator-google@example.com',
          });
        } else if (code === 'code-admin-auth-purpose') {
          envelope = buildSignedHubEnvelope({ purpose: 'admin-auth-v1' });
        } else if (code === 'code-wrong-key') {
          envelope = buildSignedHubEnvelope({}, { envelopeKeyId: otherKeyId, signKey: otherPrivKeyObj });
        } else if (code === 'code-wrong-domain') {
          envelope = buildSignedHubEnvelope({}, { domainPrefix: 'HNMO-ADMIN-AUTH-V1\n' });
        } else if (code === 'code-bad-iss') {
          envelope = buildSignedHubEnvelope({ iss: 'https://evil-hub.example.org' });
        } else if (code === 'code-bad-aud') {
          envelope = buildSignedHubEnvelope({ aud: 'https://other-host.ts.net/api/auth/google/callback' });
        } else if (code === 'code-bad-nonce') {
          envelope = buildSignedHubEnvelope({ nonce: 'stale-or-foreign-nonce-12345' });
        } else if (code === 'code-unverified-email') {
          envelope = buildSignedHubEnvelope({ emailVerified: false });
        } else if (code === 'code-expired') {
          const past = Math.floor(Date.now() / 1000) - 600;
          envelope = buildSignedHubEnvelope({ iat: past - 120, nbf: past - 120, exp: past });
        } else if (code === 'code-future-nbf') {
          const future = Math.floor(Date.now() / 1000) + 600;
          envelope = buildSignedHubEnvelope({ iat: future, nbf: future, exp: future + 120 });
        } else if (code === 'code-future-iat') {
          const now = Math.floor(Date.now() / 1000);
          envelope = buildSignedHubEnvelope({ iat: now + 300, nbf: now, exp: now + 360 });
        } else if (code === 'code-bylogin') {
          envelope = buildSignedHubEnvelope({
            sub: 'google-sub-bylogin-1',
            email: 'fallback-login@example.com',
          });
        } else if (code === 'code-nontotp-viewer') {
          envelope = buildSignedHubEnvelope({
            sub: 'google-sub-viewer-nontotp',
            email: 'viewer-nontotp@example.com',
          });
        } else if (code === 'code-tampered-payload') {
          const valid = buildSignedHubEnvelope({
            sub: 'google-sub-admin-1',
            email: 'owner-admin@example.com',
          });
          const tamperedPayload = Buffer.from(
            JSON.stringify({
              ...JSON.parse(Buffer.from(valid.payloadB64, 'base64url').toString('utf8')),
              email: 'tampered-evil@example.com',
            }),
            'utf8',
          ).toString('base64url');
          envelope = {
            ok: true,
            keyId: valid.keyId,
            payloadB64: tamperedPayload,
            signatureB64: valid.signatureB64,
          };
        } else if (code === 'code-missing-jti') {
          envelope = buildSignedHubEnvelope({ jti: '' });
        } else {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'invalid_code' }));
          return;
        }

        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(envelope));
        return;
      }

      res.writeHead(404);
      res.end();
    });

    (mockHubServer as unknown as { setChallenge?: (n: string, c: string) => void }).setChallenge = (
      nonceVal: string,
      challengeVal: string,
    ) => {
      pendingChallenges.set(nonceVal, challengeVal);
    };

    await new Promise<void>((resolve) => {
      mockHubServer.listen(0, '127.0.0.1', resolve);
    });
    const mockAddr = mockHubServer.address();
    assert.ok(mockAddr && typeof mockAddr === 'object');
    mockHubUrl = `http://127.0.0.1:${mockAddr.port}`;

    tmpDir = mkdtempSync(join(tmpdir(), 'dktx-google-hub-test-'));
    ctx = createApp({
      host: '127.0.0.1',
      port: 0,
      dataDir: tmpDir,
      dbPath: join(tmpDir, 'dktx.sqlite'),
      masterKeyPath: join(tmpDir, 'master.key'),
      rpId: 'dktx.example.ts.net',
      rpOrigin: 'https://dktx.example.ts.net',
      cookieSecure: false,
      hubOrigin: mockHubUrl,
      hubIssuer: mockHubUrl,
      hubAuthKeyId: hubKeyId,
      hubAuthPublicKeyPem: hubPublicKeyPem,
    });

    await new Promise<void>((resolve) => {
      ctx.server.listen(0, '127.0.0.1', resolve);
    });
    const addr = ctx.server.address();
    assert.ok(addr && typeof addr === 'object');
    baseUrl = `http://127.0.0.1:${addr.port}`;

    // Bootstrap first Administrator with TOTP enabled and optional googleEmail pre-bound
    adminJar = new CookieJar();
    const googleSetupToken = readFileSync(ctx.config.setupTokenPath, 'utf8').trim();
    const bootRes = await apiRequest<{
      user: UserProfile;
      totpSetup: { secret: string };
    }>(baseUrl, '/api/auth/bootstrap', {
      method: 'POST',
      jar: adminJar,
      body: {
        loginName: 'owneradmin',
        password: 'StrongOwnerPass!2026',
        googleEmail: 'owner-admin@example.com',
        setupToken: googleSetupToken,
      },
    });
    assert.equal(bootRes.status, 201, bootRes.rawText);
    assert.equal(bootRes.data.user.googleEmail, 'owner-admin@example.com');
    adminWallet = new TotpWallet(bootRes.data.totpSetup.secret);
    const verifyRes = await apiRequest(baseUrl, '/api/auth/totp/verify', {
      method: 'POST',
      jar: adminJar,
      body: { code: adminWallet.nextCode() },
    });
    assert.equal(verifyRes.status, 200);
  });

  async function makeAdminWithTotp(
    creatorJar: CookieJar,
    creatorWallet: TotpWallet,
    loginName: string,
  ): Promise<{ jar: CookieJar; wallet: TotpWallet }> {
    const createRes = await apiRequest<{ user: UserProfile }>(
      baseUrl,
      '/api/users',
      {
        method: 'POST',
        jar: creatorJar,
        body: {
          loginName,
          password: 'StrongAdminPass!2026',
          role: 'Administrator',
          stepUp: { totpCode: creatorWallet.nextCode(), typedConfirmation: loginName },
        },
      },
    );
    assert.equal(createRes.status, 201, createRes.rawText);

    const jar = new CookieJar();
    const loginRes = await apiRequest(baseUrl, '/api/auth/login', {
      method: 'POST',
      jar,
      body: { loginName, password: 'StrongAdminPass!2026' },
    });
    assert.equal(loginRes.status, 200);

    const setupRes = await apiRequest<{ secret: string }>(
      baseUrl,
      '/api/auth/totp/setup',
      { method: 'POST', jar },
    );
    assert.equal(setupRes.status, 200);
    const wallet = new TotpWallet(setupRes.data.secret);

    const verifyRes = await apiRequest(baseUrl, '/api/auth/totp/verify', {
      method: 'POST',
      jar,
      body: { code: wallet.nextCode() },
    });
    assert.equal(verifyRes.status, 200);
    return { jar, wallet };
  }

  after(async () => {
    await ctx.close();
    await new Promise<void>((resolve) => mockHubServer.close(() => resolve()));
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it('enforces off-by-default upgrade safety, Hub Ed25519 key pinning, fail-closed negative controls, PKCE relay, desktop confirmation binding, and mandatory TOTP MFA', async () => {
    // 0. Compiled key ID strictly matches config/hvr-auth-key-id.txt, defaults to disabled until Admin enables, and placeholder pins fail closed
    const repoKeyIdPath = resolve(
      dirname(fileURLToPath(import.meta.url)),
      '../../../../config/hvr-auth-key-id.txt',
    );
    const diskKeyId = readFileSync(repoKeyIdPath, 'utf8').trim();
    assert.equal(PINNED_HVR_AUTH_KEY_ID, diskKeyId);
    assert.equal(PINNED_HVR_AUTH_KEY_ID, 'ac1399b3b9595d3c');

    const defaultPinDir = mkdtempSync(join(tmpdir(), 'dktx-defaultpin-test-'));
    const pemOnlyDir = mkdtempSync(join(tmpdir(), 'dktx-pemonly-test-'));
    const mismatchDir = mkdtempSync(join(tmpdir(), 'dktx-mismatch-test-'));
    const unpinnedDir = mkdtempSync(join(tmpdir(), 'dktx-unpinned-test-'));
    const prevKeyId = process.env.DKTX_HUB_AUTH_KEY_ID;
    const prevPub = process.env.DKTX_HUB_AUTH_PUBLIC_KEY_PEM;
    delete process.env.DKTX_HUB_AUTH_KEY_ID;
    delete process.env.DKTX_HUB_AUTH_PUBLIC_KEY_PEM;
    const defaultPinCtx = createApp({
      host: '127.0.0.1',
      port: 0,
      dataDir: defaultPinDir,
      dbPath: join(defaultPinDir, 'dktx.sqlite'),
      masterKeyPath: join(defaultPinDir, 'master.key'),
      rpId: 'localhost',
      rpOrigin: 'http://localhost:3410',
      cookieSecure: false,
    });
    const pemOnlyCtx = createApp({
      host: '127.0.0.1',
      port: 0,
      dataDir: pemOnlyDir,
      dbPath: join(pemOnlyDir, 'dktx.sqlite'),
      masterKeyPath: join(pemOnlyDir, 'master.key'),
      rpId: 'localhost',
      rpOrigin: 'http://localhost:3410',
      cookieSecure: false,
      hubAuthPublicKeyPem: hubPublicKeyPem,
    });
    const mismatchCtx = createApp({
      host: '127.0.0.1',
      port: 0,
      dataDir: mismatchDir,
      dbPath: join(mismatchDir, 'dktx.sqlite'),
      masterKeyPath: join(mismatchDir, 'master.key'),
      rpId: 'localhost',
      rpOrigin: 'http://localhost:3410',
      cookieSecure: false,
      hubAuthPublicKeyPem: hubPublicKeyPem,
      hubAuthKeyId: '0000000000000000',
    });
    const unpinnedCtx = createApp({
      host: '127.0.0.1',
      port: 0,
      dataDir: unpinnedDir,
      dbPath: join(unpinnedDir, 'dktx.sqlite'),
      masterKeyPath: join(unpinnedDir, 'master.key'),
      rpId: 'localhost',
      rpOrigin: 'http://localhost:3410',
      cookieSecure: false,
      hubAuthKeyId: 'REPLACE_WITH_LIVE_HUB_HVR_AUTH_KEY_ID',
      hubAuthPublicKeyPem: 'REPLACE_WITH_LIVE_HUB_HVR_AUTH_PUBLIC_KEY_PEM',
    });
    try {
      // Off by default when auth.google.enabled is unset (fresh install or upgrade)
      await new Promise<void>((resolve) => defaultPinCtx.server.listen(0, '127.0.0.1', resolve));
      const dPort = (defaultPinCtx.server.address() as { port: number }).port;
      const dUrl = `http://127.0.0.1:${dPort}`;
      const dCfgUnset = await apiRequest<{
        enabled: boolean;
        ready: boolean;
        keyPinned: boolean;
        keyId: string | null;
      }>(dUrl, '/api/auth/google/config');
      assert.equal(dCfgUnset.status, 200);
      assert.equal(dCfgUnset.data.enabled, false);
      assert.equal(dCfgUnset.data.keyPinned, true);
      assert.equal(dCfgUnset.data.ready, false);
      assert.equal(dCfgUnset.data.keyId, 'ac1399b3b9595d3c');
      const dStartUnset = await apiRequest<{ code?: string }>(dUrl, '/api/auth/google/start');
      assert.equal(dStartUnset.status, 400);
      assert.equal(dStartUnset.data.code, 'not_configured');

      defaultPinCtx.repos.kvConfig.set('auth.google.enabled', 'true', false);
      const dCfgOn = await apiRequest<{ enabled: boolean; ready: boolean; keyPinned: boolean }>(
        dUrl,
        '/api/auth/google/config',
      );
      assert.equal(dCfgOn.data.enabled, true);
      assert.equal(dCfgOn.data.keyPinned, true);
      assert.equal(dCfgOn.data.ready, true);

      pemOnlyCtx.repos.kvConfig.set('auth.google.enabled', 'true', false);
      await new Promise<void>((resolve) => pemOnlyCtx.server.listen(0, '127.0.0.1', resolve));
      const pPort = (pemOnlyCtx.server.address() as { port: number }).port;
      const pCfg = await apiRequest<{ keyPinned: boolean; ready: boolean; keyId: string | null }>(
        `http://127.0.0.1:${pPort}`,
        '/api/auth/google/config',
      );
      assert.equal(pCfg.status, 200);
      assert.equal(pCfg.data.keyPinned, true);
      assert.equal(pCfg.data.ready, true);
      assert.equal(pCfg.data.keyId, hubKeyId);

      mismatchCtx.repos.kvConfig.set('auth.google.enabled', 'true', false);
      await new Promise<void>((resolve) => mismatchCtx.server.listen(0, '127.0.0.1', resolve));
      const mPort = (mismatchCtx.server.address() as { port: number }).port;
      const mCfg = await apiRequest<{ keyPinned: boolean; ready: boolean }>(
        `http://127.0.0.1:${mPort}`,
        '/api/auth/google/config',
      );
      assert.equal(mCfg.status, 200);
      assert.equal(mCfg.data.keyPinned, false);
      assert.equal(mCfg.data.ready, false);

      unpinnedCtx.repos.kvConfig.set('auth.google.enabled', 'true', false);
      await new Promise<void>((resolve) => unpinnedCtx.server.listen(0, '127.0.0.1', resolve));
      const uPort = (unpinnedCtx.server.address() as { port: number }).port;
      const uUrl = `http://127.0.0.1:${uPort}`;
      const uCfg = await apiRequest<{ enabled: boolean; ready: boolean; keyPinned: boolean }>(
        uUrl,
        '/api/auth/google/config',
      );
      assert.equal(uCfg.status, 200);
      assert.equal(uCfg.data.enabled, true);
      assert.equal(uCfg.data.keyPinned, false);
      assert.equal(uCfg.data.ready, false);

      const uStart = await apiRequest<{ code?: string }>(uUrl, '/api/auth/google/start');
      assert.equal(uStart.status, 503);
      assert.equal(uStart.data.code, 'hub_key_not_pinned');
    } finally {
      if (prevKeyId !== undefined) process.env.DKTX_HUB_AUTH_KEY_ID = prevKeyId;
      if (prevPub !== undefined) process.env.DKTX_HUB_AUTH_PUBLIC_KEY_PEM = prevPub;
      await defaultPinCtx.close();
      await pemOnlyCtx.close();
      await mismatchCtx.close();
      await unpinnedCtx.close();
      rmSync(defaultPinDir, { recursive: true, force: true });
      rmSync(pemOnlyDir, { recursive: true, force: true });
      rmSync(mismatchDir, { recursive: true, force: true });
      rmSync(unpinnedDir, { recursive: true, force: true });
    }

    // 1. Main ctx starts OFF by default when unset -> Admin enables via Step-Up 2FA (no clientId/clientSecret)
    const cfgBefore = await apiRequest<{
      enabled: boolean;
      ready: boolean;
      mode: string;
      hubOrigin: string;
      keyPinned: boolean;
      keyId: string | null;
      redirectUri: string;
    }>(baseUrl, '/api/auth/google/config');
    assert.equal(cfgBefore.status, 200);
    assert.equal(cfgBefore.data.enabled, false);
    assert.equal(cfgBefore.data.ready, false);
    assert.equal(cfgBefore.data.mode, 'hub_relay');
    assert.equal(cfgBefore.data.hubOrigin, mockHubUrl);
    assert.equal(cfgBefore.data.keyPinned, true);
    assert.equal(cfgBefore.data.keyId, hubKeyId);
    assert.equal(
      cfgBefore.data.redirectUri,
      'https://dktx.example.ts.net/api/auth/google/callback',
    );
    const initialOffStart = await fetch(`${baseUrl}/api/auth/google/start`, { redirect: 'manual' });
    assert.equal(initialOffStart.status, 400);

    const cfgAdmin = await makeAdminWithTotp(adminJar, adminWallet, 'cfgadmin');
    const secAdmin = await makeAdminWithTotp(cfgAdmin.jar, cfgAdmin.wallet, 'secadmin');
    const extraAdmin = await makeAdminWithTotp(cfgAdmin.jar, cfgAdmin.wallet, 'extraadmin');
    const relayAdmin = await makeAdminWithTotp(extraAdmin.jar, extraAdmin.wallet, 'relayadmin');
    const toggleAdmin = await makeAdminWithTotp(relayAdmin.jar, relayAdmin.wallet, 'toggleadmin');
    const lateAdmin = await makeAdminWithTotp(relayAdmin.jar, relayAdmin.wallet, 'lateadmin');

    const initEnableCfg = await apiRequest<{ enabled: boolean; ready: boolean }>(
      baseUrl,
      '/api/auth/google/config',
      {
        method: 'PUT',
        jar: secAdmin.jar,
        body: { enabled: true, stepUp: { totpCode: secAdmin.wallet.nextCode() } },
      },
    );
    assert.equal(initEnableCfg.status, 200);
    assert.equal(initEnableCfg.data.enabled, true);
    assert.equal(initEnableCfg.data.ready, true);

    const disableCfg = await apiRequest<{ enabled: boolean; ready: boolean }>(
      baseUrl,
      '/api/auth/google/config',
      {
        method: 'PUT',
        jar: secAdmin.jar,
        body: { enabled: false, stepUp: { totpCode: secAdmin.wallet.nextCode() } },
      },
    );
    assert.equal(disableCfg.status, 200);
    assert.equal(disableCfg.data.enabled, false);
    assert.equal(disableCfg.data.ready, false);
    const disabledStart = await fetch(`${baseUrl}/api/auth/google/start`, { redirect: 'manual' });
    assert.equal(disabledStart.status, 400);

    const enableCfg = await apiRequest<{ enabled: boolean; ready: boolean }>(
      baseUrl,
      '/api/auth/google/config',
      {
        method: 'PUT',
        jar: toggleAdmin.jar,
        body: { enabled: true, stepUp: { totpCode: toggleAdmin.wallet.nextCode() } },
      },
    );
    assert.equal(enableCfg.status, 200);
    assert.equal(enableCfg.data.enabled, true);
    assert.equal(enableCfg.data.ready, true);

    // Direct ID-token endpoint (/api/auth/google/token) stays removed (404)
    const directTokenRes = await apiRequest(baseUrl, '/api/auth/google/token', {
      method: 'POST',
      body: { idToken: 'tok-stranger' },
    });
    assert.equal(directTokenRes.status, 404);

    async function runHubRelayCallback(
      querySuffixBuilder: (state: string) => string,
      extraHeaders?: Record<string, string>,
      existingJar?: CookieJar,
    ): Promise<{ location: string; jar: CookieJar }> {
      const jar = existingJar ?? new CookieJar();
      const sRes = await fetch(`${baseUrl}/api/auth/google/start`, {
        method: 'GET',
        headers: extraHeaders,
        redirect: 'manual',
      });
      assert.equal(sRes.status, 302);
      const sCookies =
        typeof (sRes.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie === 'function'
          ? (sRes.headers as Headers & { getSetCookie: () => string[] }).getSetCookie()
          : [];
      jar.capture(sCookies);
      const sLoc = new URL(sRes.headers.get('location')!);
      assert.equal(`${sLoc.origin}${sLoc.pathname}`, `${mockHubUrl}/api/hvr-auth/start`);
      assert.equal(sLoc.searchParams.get('code_challenge_method'), 'S256');
      assert.equal((sLoc.searchParams.get('code_challenge') ?? '').length, 43);
      const sState = sLoc.searchParams.get('state')!;
      lastAuthNonce = sLoc.searchParams.get('nonce')!;
      lastAuthCallback = sLoc.searchParams.get('callback')!;
      assert.equal(lastAuthCallback, 'https://dktx.example.ts.net/api/auth/google/callback');
      (mockHubServer as unknown as { setChallenge: (n: string, c: string) => void }).setChallenge(
        lastAuthNonce,
        sLoc.searchParams.get('code_challenge')!,
      );

      const cbRes = await fetch(
        `${baseUrl}/api/auth/google/callback?${querySuffixBuilder(sState)}`,
        {
          method: 'GET',
          headers: { ...(extraHeaders ?? {}), Cookie: jar.header() },
          redirect: 'manual',
        },
      );
      assert.equal(cbRes.status, 302);
      const cCookies =
        typeof (cbRes.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie === 'function'
          ? (cbRes.headers as Headers & { getSetCookie: () => string[] }).getSetCookie()
          : [];
      jar.capture(cCookies);
      return { location: cbRes.headers.get('location')!, jar };
    }

    // 2. Reject unknown Google account (fail-closed allowlist) + Hub redirect error (account_disabled)
    const strangerFlow = await runHubRelayCallback(
      (s) => `code=code-stranger&state=${encodeURIComponent(s)}`,
    );
    assert.equal(strangerFlow.location, '/?google_error=not_allowlisted');

    const disabledRedirectFlow = await runHubRelayCallback(
      (s) => `error=account_disabled&state=${encodeURIComponent(s)}`,
    );
    assert.equal(disabledRedirectFlow.location, '/?google_error=account_disabled');

    const genericRefusedRedirect = await runHubRelayCallback(
      (s) => `error=signin_refused&state=${encodeURIComponent(s)}`,
    );
    assert.equal(genericRefusedRedirect.location, '/?google_error=signin_refused');

    const genericAuthFailRedirect = await runHubRelayCallback(
      (s) => `error=auth_failed&state=${encodeURIComponent(s)}`,
    );
    assert.equal(genericAuthFailRedirect.location, '/?google_error=auth_failed');

    const unregisteredOriginRedirect = await runHubRelayCallback(
      (s) => `error=unregistered_origin&state=${encodeURIComponent(s)}`,
    );
    assert.equal(unregisteredOriginRedirect.location, '/?google_error=bad_origin');

    // 3. Create pre-bound Operator user -> pin googleSub on first verified Hub assertion -> require TOTP MFA
    const createOp = await apiRequest<{ user: UserProfile }>(baseUrl, '/api/users', {
      method: 'POST',
      jar: extraAdmin.jar,
      body: {
        loginName: 'googleop',
        password: 'OperatorPass!2026',
        role: 'Operator',
        googleEmail: 'operator-google@example.com',
        stepUp: { totpCode: extraAdmin.wallet.nextCode() },
      },
    });
    assert.equal(createOp.status, 201);
    assert.equal(createOp.data.user.hasGoogleLinked, false);

    const opLoginRes = await apiRequest(baseUrl, '/api/auth/login', {
      method: 'POST',
      body: { loginName: 'googleop', password: 'OperatorPass!2026' },
    });
    const opCookieJar = new CookieJar();
    opCookieJar.capture(opLoginRes.setCookies);
    const opTotpSetup = await apiRequest<{ secret: string }>(baseUrl, '/api/auth/totp/setup', {
      method: 'POST',
      jar: opCookieJar,
    });
    const opWallet = new TotpWallet(opTotpSetup.data.secret);
    await apiRequest(baseUrl, '/api/auth/totp/verify', {
      method: 'POST',
      jar: opCookieJar,
      body: { code: opWallet.nextCode() },
    });

    const opFlow = await runHubRelayCallback(
      (s) => `code=code-op-first&state=${encodeURIComponent(s)}`,
      { 'X-Forwarded-For': '100.64.0.50' },
    );
    assert.equal(opFlow.location, '/?google_mfa=required');
    // Typo 2FA code must fail closed (401) while keeping gmfa challenge valid for immediate retry
    const opMfaTypo = await apiRequest(baseUrl, '/api/auth/google/mfa', {
      method: 'POST',
      jar: opFlow.jar,
      headers: { 'X-Forwarded-For': '100.64.0.50' },
      body: { totpCode: '000000' },
    });
    assert.equal(opMfaTypo.status, 401);
    const opMfaRes = await apiRequest<{ authenticated: boolean; user: UserProfile }>(
      baseUrl,
      '/api/auth/google/mfa',
      {
        method: 'POST',
        jar: opFlow.jar,
        headers: { 'X-Forwarded-For': '100.64.0.50' },
        body: { totpCode: opWallet.nextCode() },
      },
    );
    assert.equal(opMfaRes.status, 200);
    assert.equal(opMfaRes.data.user.loginName, 'googleop');
    assert.equal(opMfaRes.data.user.hasGoogleLinked, true);
    assert.ok(opFlow.jar.get('dktx_trusted_device'), 'Expected 30-day trusted device cookie on remote MFA');

    // 4. Reject sub_mismatch on different sub claiming operator's email
    const spoofFlow = await runHubRelayCallback(
      (s) => `code=code-op-impersonator&state=${encodeURIComponent(s)}`,
    );
    assert.equal(spoofFlow.location, '/?google_error=sub_mismatch');

    // 5. Negative controls: admin-auth cross-purpose assertion, wrong keyId, wrong domain, bad iss/aud/nonce, unverified email, expired/future-nbf, replay
    const negativeCases: Array<[string, string]> = [
      ['code-admin-auth-purpose', '/?google_error=token_invalid'],
      ['code-wrong-key', '/?google_error=token_invalid'],
      ['code-wrong-domain', '/?google_error=token_invalid'],
      ['code-bad-iss', '/?google_error=token_invalid'],
      ['code-bad-aud', '/?google_error=token_invalid'],
      ['code-bad-nonce', '/?google_error=token_invalid'],
      ['code-unverified-email', '/?google_error=token_invalid'],
      ['code-expired', '/?google_error=token_invalid'],
      ['code-future-nbf', '/?google_error=token_invalid'],
      ['code-future-iat', '/?google_error=token_invalid'],
      ['code-tampered-payload', '/?google_error=token_invalid'],
      ['code-signin-refused', '/?google_error=signin_refused'],
      ['code-account-disabled', '/?google_error=account_disabled'],
      ['code-bad-origin', '/?google_error=bad_origin'],
      ['code-unregistered-origin', '/?google_error=bad_origin'],
      ['code-missing-jti', '/?google_error=token_invalid'],
    ];
    for (const [code, expectedLoc] of negativeCases) {
      const neg = await runHubRelayCallback(
        (s) => `code=${code}&state=${encodeURIComponent(s)}`,
      );
      assert.equal(neg.location, expectedLoc, `Expected rejection ${expectedLoc} for ${code}`);
    }

    // Assertion jti replay rejection (1st succeeds -> MFA pending on remote; 2nd with same jti fails closed)
    const firstReplay = await runHubRelayCallback(
      (s) => `code=code-replay-tok&state=${encodeURIComponent(s)}`,
      { 'X-Forwarded-For': '100.64.0.50' },
    );
    assert.equal(firstReplay.location, '/?google_mfa=required');
    const secondReplay = await runHubRelayCallback(
      (s) => `code=code-replay-tok&state=${encodeURIComponent(s)}`,
      { 'X-Forwarded-For': '100.64.0.50' },
    );
    assert.equal(secondReplay.location, '/?google_error=token_invalid');

    // State mismatch, missing state cookie, and reused state
    const badStateStart = await fetch(`${baseUrl}/api/auth/google/start`, { redirect: 'manual' });
    assert.equal(badStateStart.status, 302);
    const bsCookies =
      typeof (badStateStart.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie === 'function'
        ? (badStateStart.headers as Headers & { getSetCookie: () => string[] }).getSetCookie()
        : [];
    const bsJar = new CookieJar();
    bsJar.capture(bsCookies);
    const bsLoc = new URL(badStateStart.headers.get('location')!);
    const bsState = bsLoc.searchParams.get('state')!;
    lastAuthNonce = bsLoc.searchParams.get('nonce')!;
    lastAuthCallback = bsLoc.searchParams.get('callback')!;
    (mockHubServer as unknown as { setChallenge: (n: string, c: string) => void }).setChallenge(
      lastAuthNonce,
      bsLoc.searchParams.get('code_challenge')!,
    );

    const missingCookieCb = await fetch(
      `${baseUrl}/api/auth/google/callback?code=code-admin-pkce&state=${encodeURIComponent(bsState)}`,
      { redirect: 'manual' },
    );
    assert.equal(missingCookieCb.headers.get('location'), '/?google_error=invalid_state');

    const mismatchStateCb = await fetch(
      `${baseUrl}/api/auth/google/callback?code=code-admin-pkce&state=wrong-state-999`,
      { headers: { Cookie: bsJar.header() }, redirect: 'manual' },
    );
    assert.equal(mismatchStateCb.headers.get('location'), '/?google_error=invalid_state');

    const firstUseCb = await fetch(
      `${baseUrl}/api/auth/google/callback?code=code-admin-pkce&state=${encodeURIComponent(bsState)}`,
      { headers: { 'X-Forwarded-For': '100.64.0.50', Cookie: bsJar.header() }, redirect: 'manual' },
    );
    assert.equal(firstUseCb.headers.get('location'), '/?google_mfa=required');

    // Reusing the exact same state + cookie after single-use consumption fails closed
    const reusedStateCb = await fetch(
      `${baseUrl}/api/auth/google/callback?code=code-admin-pkce&state=${encodeURIComponent(bsState)}`,
      { headers: { Cookie: `dktx_gstate=${bsState}` }, redirect: 'manual' },
    );
    assert.equal(reusedStateCb.headers.get('location'), '/?google_error=state_expired');

    // Hub unreachable graceful fallback code
    simulateHubUnreachable = true;
    try {
      const offlineFlow = await runHubRelayCallback(
        (s) => `code=code-admin-pkce&state=${encodeURIComponent(s)}`,
      );
      assert.equal(offlineFlow.location, '/?google_error=hub_unreachable');
    } finally {
      simulateHubUnreachable = false;
    }

    // Helper to extract form CSRF token and approve/deny desktop Google sign-in
    function extractApproveCsrf(html: string): string {
      const m = html.match(/name="csrfToken"\s+value="([^"]+)"/);
      assert.ok(m?.[1], 'Expected hidden csrfToken in desktop approval form');
      return m[1];
    }

    // 6. WebView2 desktop browser-handoff flow with mandatory device-name + short confirmation code binding
    const webviewJar = new CookieJar();
    const deskStart = await apiRequest<{
      state: string;
      pollToken: string;
      userCode: string;
      deviceLabel: string;
      launchUrl: string;
    }>(baseUrl, '/api/auth/google/desktop-start', {
      method: 'POST',
      jar: webviewJar,
      body: { deviceLabel: 'Owner-Workstation-HVR' },
    });
    assert.equal(deskStart.status, 200);
    assert.ok(deskStart.data.state && deskStart.data.pollToken && deskStart.data.launchUrl);
    assert.match(deskStart.data.userCode, /^[2-9A-HJ-NP-Z]{3}-[2-9A-HJ-NP-Z]{3}$/);
    assert.equal(deskStart.data.deviceLabel, 'Owner-Workstation-HVR');

    // Wrong pollToken is rejected (403)
    const badPoll = await apiRequest(baseUrl, '/api/auth/google/desktop-complete', {
      method: 'POST',
      jar: webviewJar,
      body: { state: deskStart.data.state, pollToken: 'wrong-poll-token' },
    });
    assert.equal(badPoll.status, 403);

    // Still pending before browser launch completes
    const pendingPoll = await apiRequest<{ status: string }>(
      baseUrl,
      '/api/auth/google/desktop-complete',
      {
        method: 'POST',
        jar: webviewJar,
        body: { state: deskStart.data.state, pollToken: deskStart.data.pollToken },
      },
    );
    assert.equal(pendingPoll.data.status, 'pending');

    // System browser opens launchUrl -> sets dktx_gstate in system browser -> hits callback -> renders confirmation page naming device (without revealing userCode)
    const sysBrowserJar = new CookieJar();
    const launchRes = await fetch(
      `${baseUrl}/api/auth/google/desktop-launch?state=${encodeURIComponent(deskStart.data.state)}`,
      { redirect: 'manual' },
    );
    assert.equal(launchRes.status, 302);
    const launchCookies =
      typeof (launchRes.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie === 'function'
        ? (launchRes.headers as Headers & { getSetCookie: () => string[] }).getSetCookie()
        : [];
    sysBrowserJar.capture(launchCookies);
    const hubLoc = new URL(launchRes.headers.get('location')!);
    lastAuthNonce = hubLoc.searchParams.get('nonce')!;
    lastAuthCallback = hubLoc.searchParams.get('callback')!;
    (mockHubServer as unknown as { setChallenge: (n: string, c: string) => void }).setChallenge(
      lastAuthNonce,
      hubLoc.searchParams.get('code_challenge')!,
    );

    // Single-use launch link refuses replay
    const secondLaunch = await fetch(
      `${baseUrl}/api/auth/google/desktop-launch?state=${encodeURIComponent(deskStart.data.state)}`,
      { redirect: 'manual' },
    );
    assert.equal(secondLaunch.status, 400);

    const deskCb = await fetch(
      `${baseUrl}/api/auth/google/callback?code=code-admin-pkce&state=${encodeURIComponent(deskStart.data.state)}`,
      { headers: { Cookie: sysBrowserJar.header() }, redirect: 'manual' },
    );
    assert.equal(deskCb.status, 200);
    const deskCsp = deskCb.headers.get('content-security-policy') ?? '';
    assert.match(deskCsp, /default-src 'none'/);
    assert.match(deskCsp, /frame-ancestors 'none'/);
    assert.match(deskCsp, /base-uri 'self'/);
    const deskCbCookies =
      typeof (deskCb.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie === 'function'
        ? (deskCb.headers as Headers & { getSetCookie: () => string[] }).getSetCookie()
        : [];
    sysBrowserJar.capture(deskCbCookies);
    const deskApproveHtml = await deskCb.text();
    assert.match(deskApproveHtml, /Owner-Workstation-HVR/);
    assert.match(deskApproveHtml, /\(reported by the device\)/);
    assert.match(deskApproveHtml, /Requester IP:/);
    assert.match(deskApproveHtml, /Started \(UTC\):/);
    assert.equal(deskApproveHtml.includes(deskStart.data.userCode), false);
    const approveCsrf1 = extractApproveCsrf(deskApproveHtml);

    // express.urlencoded must NOT parse form bodies on non-desktop-approve routes
    const formLoginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: 'https://dktx.example.ts.net',
      },
      body: new URLSearchParams({ loginName: 'owneradmin', password: 'ignored' }).toString(),
    });
    assert.equal(formLoginRes.status, 400);

    // Starter must still see status=pending before explicit device+code approval!
    const awaitingPoll = await apiRequest<{ status: string }>(
      baseUrl,
      '/api/auth/google/desktop-complete',
      {
        method: 'POST',
        jar: webviewJar,
        body: { state: deskStart.data.state, pollToken: deskStart.data.pollToken },
      },
    );
    assert.equal(awaitingPoll.data.status, 'pending');

    // Remote browser without dktx_gdesk_approve cookie is rejected (403)
    const unauthApprove = await fetch(`${baseUrl}/api/auth/google/desktop-approve`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: 'https://dktx.example.ts.net',
      },
      body: new URLSearchParams({
        state: deskStart.data.state,
        csrfToken: approveCsrf1,
        userCode: deskStart.data.userCode,
        decision: 'approve',
      }).toString(),
    });
    assert.equal(unauthApprove.status, 403);

    // Wrong confirmation code is rejected (400) and issues fresh CSRF token for retry
    const badCodeApprove = await fetch(`${baseUrl}/api/auth/google/desktop-approve`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: sysBrowserJar.header(),
        Origin: 'https://dktx.example.ts.net',
      },
      body: new URLSearchParams({
        state: deskStart.data.state,
        csrfToken: approveCsrf1,
        userCode: 'BAD-000',
        decision: 'approve',
      }).toString(),
    });
    assert.equal(badCodeApprove.status, 400);
    const approveCsrf2 = extractApproveCsrf(await badCodeApprove.text());

    // Valid userCode (normalized case/hyphen insensitive) unlocks desktop transaction
    const okApprove = await fetch(`${baseUrl}/api/auth/google/desktop-approve`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: sysBrowserJar.header(),
        Origin: 'https://dktx.example.ts.net',
      },
      body: new URLSearchParams({
        state: deskStart.data.state,
        csrfToken: approveCsrf2,
        userCode: deskStart.data.userCode.replace('-', '').toLowerCase(),
        decision: 'approve',
      }).toString(),
    });
    assert.equal(okApprove.status, 200);

    // Proxied/remote WebView2 polls desktop-complete -> gets mfa_required + dktx_google_mfa cookie -> finishes TOTP -> logged in!
    const readyPoll = await apiRequest<{ status: string }>(
      baseUrl,
      '/api/auth/google/desktop-complete',
      {
        method: 'POST',
        jar: webviewJar,
        headers: { 'X-Forwarded-For': '100.64.0.50' },
        body: { state: deskStart.data.state, pollToken: deskStart.data.pollToken },
      },
    );
    assert.equal(readyPoll.status, 200);
    assert.equal(readyPoll.data.status, 'mfa_required');
    assert.ok(webviewJar.get('dktx_google_mfa'));

    // Typo TOTP retry must preserve approved tx.deviceLabel rather than accepting unverified body.deviceLabel
    const mfaBadTry = await apiRequest(
      baseUrl,
      '/api/auth/google/mfa',
      {
        method: 'POST',
        jar: webviewJar,
        body: { totpCode: '000000', deviceLabel: 'Spoofed-Override' },
      },
    );
    assert.equal(mfaBadTry.status, 401);

    const mfaRes = await apiRequest<{ authenticated: boolean; user: UserProfile }>(
      baseUrl,
      '/api/auth/google/mfa',
      {
        method: 'POST',
        jar: webviewJar,
        headers: { 'X-Forwarded-For': '100.64.0.50' },
        body: { totpCode: adminWallet.nextCode(), deviceLabel: 'Spoofed-Override' },
      },
    );
    assert.equal(mfaRes.status, 200);
    assert.equal(mfaRes.data.authenticated, true);
    assert.equal(mfaRes.data.user.loginName, 'owneradmin');
    assert.equal(mfaRes.data.user.hasGoogleLinked, true);
    const deskSessionList = ctx.repos.sessions.listByUserId(mfaRes.data.user.id);
    assert.ok(deskSessionList.some((s) => s.deviceLabel === 'Owner-Workstation-HVR'));
    assert.equal(deskSessionList.some((s) => s.deviceLabel === 'Spoofed-Override'), false);

    const meAfterMfa = await apiRequest<{ authenticated: boolean }>(
      baseUrl,
      '/api/auth/me',
      { jar: webviewJar },
    );
    assert.equal(meAfterMfa.status, 200);
    assert.equal(meAfterMfa.data.authenticated, true);

    // 7. Reject linking via loginName alone (no byLogin fallback) + non-TOTP desktop completion + deny + error propagation
    const createdEmailLoginOnly = ctx.repos.users.create({
      loginName: 'fallback-login@example.com',
      passwordHash: hashPassword('FallbackPass!2026'),
      role: 'Viewer',
    });
    const emailLoginOnlyId = createdEmailLoginOnly.id;

    const noByLoginFlow = await runHubRelayCallback(
      (s) => `code=code-bylogin&state=${encodeURIComponent(s)}`,
    );
    assert.equal(noByLoginFlow.location, '/?google_error=not_allowlisted');
    assert.equal(ctx.repos.users.findById(emailLoginOnlyId)?.googleSub ?? null, null);

    // Non-TOTP Viewer desktop handoff with explicit userCode approval -> authenticated + session
    const finalAdmin = await makeAdminWithTotp(toggleAdmin.jar, toggleAdmin.wallet, 'finaladmin');
    const createNonTotp = await apiRequest<{ user: UserProfile }>(baseUrl, '/api/users', {
      method: 'POST',
      jar: finalAdmin.jar,
      body: {
        loginName: 'nontotpviewer',
        password: 'ViewerPass!2026',
        role: 'Viewer',
        googleEmail: 'viewer-nontotp@example.com',
        stepUp: { totpCode: finalAdmin.wallet.nextCode() },
      },
    });
    assert.equal(createNonTotp.status, 201);
    const nonTotpUserId = createNonTotp.data.user.id;

    const nonTotpJar = new CookieJar();
    const nonTotpStart = await apiRequest<{ state: string; pollToken: string; userCode: string }>(
      baseUrl,
      '/api/auth/google/desktop-start',
      { method: 'POST', jar: nonTotpJar, body: { deviceLabel: 'Viewer-Desktop' } },
    );
    assert.equal(nonTotpStart.status, 200);
    const nonTotpSysJar = new CookieJar();
    const nonTotpLaunch = await fetch(
      `${baseUrl}/api/auth/google/desktop-launch?state=${encodeURIComponent(nonTotpStart.data.state)}`,
      { redirect: 'manual' },
    );
    assert.equal(nonTotpLaunch.status, 302);
    const nonTotpLaunchCookies =
      typeof (nonTotpLaunch.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie === 'function'
        ? (nonTotpLaunch.headers as Headers & { getSetCookie: () => string[] }).getSetCookie()
        : [];
    nonTotpSysJar.capture(nonTotpLaunchCookies);
    const nonTotpHubLoc = new URL(nonTotpLaunch.headers.get('location')!);
    lastAuthNonce = nonTotpHubLoc.searchParams.get('nonce')!;
    lastAuthCallback = nonTotpHubLoc.searchParams.get('callback')!;
    (mockHubServer as unknown as { setChallenge: (n: string, c: string) => void }).setChallenge(
      lastAuthNonce,
      nonTotpHubLoc.searchParams.get('code_challenge')!,
    );
    const nonTotpCb = await fetch(
      `${baseUrl}/api/auth/google/callback?code=code-nontotp-viewer&state=${encodeURIComponent(nonTotpStart.data.state)}`,
      { headers: { Cookie: nonTotpSysJar.header() }, redirect: 'manual' },
    );
    assert.equal(nonTotpCb.status, 200);
    // Main follow-up #3: googleSub must remain null while awaiting browser approval!
    assert.equal(ctx.repos.users.findById(nonTotpUserId)?.googleSub ?? null, null);
    const nonTotpCbCookies =
      typeof (nonTotpCb.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie === 'function'
        ? (nonTotpCb.headers as Headers & { getSetCookie: () => string[] }).getSetCookie()
        : [];
    nonTotpSysJar.capture(nonTotpCbCookies);
    const nonTotpCsrf = extractApproveCsrf(await nonTotpCb.text());

    // Unsupported/missing decision must be rejected (400) rather than defaulting to approve
    const bogusDecisionRes = await fetch(`${baseUrl}/api/auth/google/desktop-approve`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: nonTotpSysJar.header(),
        Origin: 'https://dktx.example.ts.net',
      },
      body: new URLSearchParams({
        state: nonTotpStart.data.state,
        csrfToken: nonTotpCsrf,
        userCode: nonTotpStart.data.userCode,
        decision: 'something-else',
      }).toString(),
    });
    assert.equal(bogusDecisionRes.status, 400);
    assert.equal(ctx.repos.users.findById(nonTotpUserId)?.googleSub ?? null, null);

    const nonTotpApprove = await fetch(`${baseUrl}/api/auth/google/desktop-approve`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: nonTotpSysJar.header(),
        Origin: 'https://dktx.example.ts.net',
      },
      body: new URLSearchParams({
        state: nonTotpStart.data.state,
        csrfToken: nonTotpCsrf,
        userCode: nonTotpStart.data.userCode,
        decision: 'approve',
      }).toString(),
    });
    assert.equal(nonTotpApprove.status, 200);
    // Only AFTER valid browser approval is googleSub pinned in DB!
    assert.ok(ctx.repos.users.findById(nonTotpUserId)?.googleSub);

    const nonTotpPoll = await apiRequest<{ status: string; user?: UserProfile }>(
      baseUrl,
      '/api/auth/google/desktop-complete',
      {
        method: 'POST',
        jar: nonTotpJar,
        body: { state: nonTotpStart.data.state, pollToken: nonTotpStart.data.pollToken },
      },
    );
    assert.equal(nonTotpPoll.status, 200);
    assert.equal(nonTotpPoll.data.status, 'authenticated');
    assert.equal(nonTotpPoll.data.user?.loginName, 'nontotpviewer');
    const nonTotpMe = await apiRequest<{ authenticated: boolean }>(baseUrl, '/api/auth/me', {
      jar: nonTotpJar,
    });
    assert.equal(nonTotpMe.data.authenticated, true);

    // Remote Google web + desktop for nothing-set-up -> remote_2fa_required; passkey-only -> remote_passkey_required (no session)
    const remoteNo2faWeb = await runHubRelayCallback(
      (s) => `code=code-nontotp-viewer&state=${encodeURIComponent(s)}`,
      { 'X-Forwarded-For': '100.64.0.50' },
    );
    assert.equal(remoteNo2faWeb.location, '/?google_error=remote_2fa_required');
    assert.equal(remoteNo2faWeb.jar.get('dktx_session'), undefined);

    const runRemoteDesktopComplete = async (): Promise<{ status: string; error?: string; jar: CookieJar }> => {
      const dJar = new CookieJar();
      const dStart = await apiRequest<{ state: string; pollToken: string; userCode: string }>(
        baseUrl,
        '/api/auth/google/desktop-start',
        { method: 'POST', jar: dJar, body: { deviceLabel: 'Remote-Desktop' } },
      );
      assert.equal(dStart.status, 200);
      const dSysJar = new CookieJar();
      const dLaunch = await fetch(
        `${baseUrl}/api/auth/google/desktop-launch?state=${encodeURIComponent(dStart.data.state)}`,
        { redirect: 'manual' },
      );
      assert.equal(dLaunch.status, 302);
      const dLaunchCookies =
        typeof (dLaunch.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie === 'function'
          ? (dLaunch.headers as Headers & { getSetCookie: () => string[] }).getSetCookie()
          : [];
      dSysJar.capture(dLaunchCookies);
      const dHubLoc = new URL(dLaunch.headers.get('location')!);
      lastAuthNonce = dHubLoc.searchParams.get('nonce')!;
      lastAuthCallback = dHubLoc.searchParams.get('callback')!;
      (mockHubServer as unknown as { setChallenge: (n: string, c: string) => void }).setChallenge(
        lastAuthNonce,
        dHubLoc.searchParams.get('code_challenge')!,
      );
      const dCb = await fetch(
        `${baseUrl}/api/auth/google/callback?code=code-nontotp-viewer&state=${encodeURIComponent(dStart.data.state)}`,
        { headers: { Cookie: dSysJar.header() }, redirect: 'manual' },
      );
      assert.equal(dCb.status, 200);
      const dCbCookies =
        typeof (dCb.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie === 'function'
          ? (dCb.headers as Headers & { getSetCookie: () => string[] }).getSetCookie()
          : [];
      dSysJar.capture(dCbCookies);
      const dCsrf = extractApproveCsrf(await dCb.text());
      const dApprove = await fetch(`${baseUrl}/api/auth/google/desktop-approve`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: dSysJar.header(),
          Origin: 'https://dktx.example.ts.net',
        },
        body: new URLSearchParams({
          state: dStart.data.state,
          csrfToken: dCsrf,
          userCode: dStart.data.userCode,
          decision: 'approve',
        }).toString(),
      });
      assert.equal(dApprove.status, 200);
      const dPoll = await apiRequest<{ status: string; error?: string }>(
        baseUrl,
        '/api/auth/google/desktop-complete',
        {
          method: 'POST',
          jar: dJar,
          headers: { 'X-Forwarded-For': '100.64.0.50' },
          body: { state: dStart.data.state, pollToken: dStart.data.pollToken },
        },
      );
      assert.equal(dPoll.status, 200);
      return { ...dPoll.data, jar: dJar };
    };

    const remoteNo2faDesk = await runRemoteDesktopComplete();
    assert.equal(remoteNo2faDesk.status, 'error');
    assert.equal(remoteNo2faDesk.error, 'remote_2fa_required');
    assert.equal(remoteNo2faDesk.jar.get('dktx_session'), undefined);

    ctx.repos.passkeys.create({
      userId: nonTotpUserId,
      credentialId: 'pk-cred-google-remote',
      publicKey: new Uint8Array([5, 6, 7, 8]),
      counter: 0,
      deviceType: 'singleDevice',
      backedUp: false,
      label: 'GooglePasskeyOnly',
    });

    const remotePkWeb = await runHubRelayCallback(
      (s) => `code=code-nontotp-viewer&state=${encodeURIComponent(s)}`,
      { 'X-Forwarded-For': '100.64.0.50' },
    );
    assert.equal(remotePkWeb.location, '/?google_error=remote_passkey_required');
    assert.equal(remotePkWeb.jar.get('dktx_session'), undefined);

    const remotePkDesk = await runRemoteDesktopComplete();
    assert.equal(remotePkDesk.status, 'error');
    assert.equal(remotePkDesk.error, 'remote_passkey_required');
    assert.equal(remotePkDesk.jar.get('dktx_session'), undefined);

    // Explicit Deny on desktop-approve cancels transaction
    const denyStart = await apiRequest<{ state: string; pollToken: string; userCode: string }>(
      baseUrl,
      '/api/auth/google/desktop-start',
      { method: 'POST', body: { deviceLabel: 'Suspicious-Device' } },
    );
    assert.equal(denyStart.status, 200);
    const denySysJar = new CookieJar();
    const denyLaunch = await fetch(
      `${baseUrl}/api/auth/google/desktop-launch?state=${encodeURIComponent(denyStart.data.state)}`,
      { redirect: 'manual' },
    );
    assert.equal(denyLaunch.status, 302);
    const denyLaunchCookies =
      typeof (denyLaunch.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie === 'function'
        ? (denyLaunch.headers as Headers & { getSetCookie: () => string[] }).getSetCookie()
        : [];
    denySysJar.capture(denyLaunchCookies);
    const denyHubLoc = new URL(denyLaunch.headers.get('location')!);
    lastAuthNonce = denyHubLoc.searchParams.get('nonce')!;
    lastAuthCallback = denyHubLoc.searchParams.get('callback')!;
    (mockHubServer as unknown as { setChallenge: (n: string, c: string) => void }).setChallenge(
      lastAuthNonce,
      denyHubLoc.searchParams.get('code_challenge')!,
    );
    const denyCb = await fetch(
      `${baseUrl}/api/auth/google/callback?code=code-nontotp-viewer&state=${encodeURIComponent(denyStart.data.state)}`,
      { headers: { Cookie: denySysJar.header() }, redirect: 'manual' },
    );
    assert.equal(denyCb.status, 200);
    const denyCbCookies =
      typeof (denyCb.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie === 'function'
        ? (denyCb.headers as Headers & { getSetCookie: () => string[] }).getSetCookie()
        : [];
    denySysJar.capture(denyCbCookies);
    const denyCsrf = extractApproveCsrf(await denyCb.text());
    const denyApprove = await fetch(`${baseUrl}/api/auth/google/desktop-approve`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: denySysJar.header(),
        Origin: 'https://dktx.example.ts.net',
      },
      body: new URLSearchParams({
        state: denyStart.data.state,
        csrfToken: denyCsrf,
        decision: 'deny',
      }).toString(),
    });
    assert.equal(denyApprove.status, 200);
    const denyPoll = await apiRequest<{ status: string; error?: string }>(
      baseUrl,
      '/api/auth/google/desktop-complete',
      {
        method: 'POST',
        body: { state: denyStart.data.state, pollToken: denyStart.data.pollToken },
      },
    );
    assert.equal(denyPoll.data.status, 'error');
    assert.equal(denyPoll.data.error, 'oauth_denied');

    // Desktop callback error propagation
    const errDeskJar = new CookieJar();
    const errDeskStart = await apiRequest<{ state: string; pollToken: string }>(
      baseUrl,
      '/api/auth/google/desktop-start',
      { method: 'POST', jar: errDeskJar, body: {} },
    );
    assert.equal(errDeskStart.status, 200);
    const errSysJar = new CookieJar();
    const errLaunch = await fetch(
      `${baseUrl}/api/auth/google/desktop-launch?state=${encodeURIComponent(errDeskStart.data.state)}`,
      { redirect: 'manual' },
    );
    assert.equal(errLaunch.status, 302);
    const errLaunchCookies =
      typeof (errLaunch.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie === 'function'
        ? (errLaunch.headers as Headers & { getSetCookie: () => string[] }).getSetCookie()
        : [];
    errSysJar.capture(errLaunchCookies);
    const errHubLoc = new URL(errLaunch.headers.get('location')!);
    lastAuthNonce = errHubLoc.searchParams.get('nonce')!;
    lastAuthCallback = errHubLoc.searchParams.get('callback')!;
    (mockHubServer as unknown as { setChallenge: (n: string, c: string) => void }).setChallenge(
      lastAuthNonce,
      errHubLoc.searchParams.get('code_challenge')!,
    );
    const errCb = await fetch(
      `${baseUrl}/api/auth/google/callback?code=code-signin-refused&state=${encodeURIComponent(errDeskStart.data.state)}`,
      { headers: { Cookie: errSysJar.header() }, redirect: 'manual' },
    );
    assert.equal(errCb.status, 400);
    const errPoll = await apiRequest<{ status: string; error?: string }>(
      baseUrl,
      '/api/auth/google/desktop-complete',
      {
        method: 'POST',
        jar: errDeskJar,
        body: { state: errDeskStart.data.state, pollToken: errDeskStart.data.pollToken },
      },
    );
    assert.equal(errPoll.status, 200);
    assert.equal(errPoll.data.status, 'error');
    assert.equal(errPoll.data.error, 'signin_refused');

    // 8. pinGoogleSub mismatch changes === 0 guard, DELETE /api/auth/google/link, PATCH /api/users/:id clearGoogle, per-IP pending cap & desktop tx expiry
    const conflictPin = ctx.repos.users.pinGoogleSub(
      nonTotpUserId,
      'google-sub-mismatched-attacker',
      'viewer-nontotp@example.com',
    );
    assert.equal(conflictPin, null);

    const opSecondaryJar = opFlow.jar;
    const secondaryBeforeUnlink = await apiRequest<{ authenticated: boolean }>(baseUrl, '/api/auth/me', {
      jar: opSecondaryJar,
    });
    assert.equal(secondaryBeforeUnlink.status, 200);
    assert.equal(secondaryBeforeUnlink.data.authenticated, true);

    const unlinkBadStepUp = await apiRequest(baseUrl, '/api/auth/google/link', {
      method: 'DELETE',
      jar: opCookieJar,
      body: { stepUp: { typedConfirmation: 'wrong-user' } },
    });
    assert.equal(unlinkBadStepUp.status, 428);

    const unlinkOk = await apiRequest<{ user: UserProfile }>(baseUrl, '/api/auth/google/link', {
      method: 'DELETE',
      jar: opCookieJar,
      body: { stepUp: { typedConfirmation: 'googleop' } },
    });
    assert.equal(unlinkOk.status, 200);
    assert.equal(unlinkOk.data.user.hasGoogleLinked, false);
    assert.equal(unlinkOk.data.user.googleEmail, null);

    // Self-unlink rotated security stamp: current session survives while other sessions are invalidated
    const primaryAfterUnlink = await apiRequest<{ authenticated: boolean }>(baseUrl, '/api/auth/me', {
      jar: opCookieJar,
    });
    assert.equal(primaryAfterUnlink.status, 200);
    assert.equal(primaryAfterUnlink.data.authenticated, true);
    const secondaryAfterUnlink = await apiRequest<{ authenticated: boolean }>(baseUrl, '/api/auth/me', {
      jar: opSecondaryJar,
    });
    assert.equal(secondaryAfterUnlink.status, 401);

    const clearAdminRes = await apiRequest<{ user: UserProfile }>(
      baseUrl,
      `/api/users/${encodeURIComponent(nonTotpUserId)}`,
      {
        method: 'PATCH',
        jar: finalAdmin.jar,
        body: {
          clearGoogle: true,
          stepUp: { totpCode: finalAdmin.wallet.nextCode() },
        },
      },
    );
    assert.equal(clearAdminRes.status, 200);
    assert.equal(clearAdminRes.data.user.hasGoogleLinked, false);
    assert.equal(clearAdminRes.data.user.googleEmail, null);

    // Per-IP pending desktop transaction cap (MAX_DESKTOP_GOOGLE_TX_PER_IP = 4) + short-TTL expiry check
    const expDir = mkdtempSync(join(tmpdir(), 'dktx-desktx-exp-'));
    const expCtx = createApp(
      {
        host: '127.0.0.1',
        port: 0,
        dataDir: expDir,
        dbPath: join(expDir, 'dktx.sqlite'),
        masterKeyPath: join(expDir, 'master.key'),
        rpId: 'localhost',
        rpOrigin: 'http://localhost:3410',
        cookieSecure: false,
        hubOrigin: mockHubUrl,
        hubAuthKeyId: hubKeyId,
        hubAuthPublicKeyPem: hubPublicKeyPem,
      },
      { desktopGoogleTxTtlMs: 120 },
    );
    try {
      expCtx.repos.kvConfig.set('auth.google.enabled', 'true', false);
      await new Promise<void>((resolve) => expCtx.server.listen(0, '127.0.0.1', resolve));
      const ePort = (expCtx.server.address() as { port: number }).port;
      const eUrl = `http://127.0.0.1:${ePort}`;

      const started: Array<{ state: string; pollToken: string }> = [];
      for (let i = 0; i < 4; i++) {
        const s = await apiRequest<{ state: string; pollToken: string }>(
          eUrl,
          '/api/auth/google/desktop-start',
          { method: 'POST', body: { deviceLabel: `PC-${i}` } },
        );
        assert.equal(s.status, 200);
        started.push(s.data);
      }
      const fifth = await apiRequest(eUrl, '/api/auth/google/desktop-start', {
        method: 'POST',
        body: { deviceLabel: 'PC-5' },
      });
      assert.equal(fifth.status, 429);

      // Explicit desktop-cancel frees the per-IP pending transaction slot immediately
      const badCancel = await apiRequest(eUrl, '/api/auth/google/desktop-cancel', {
        method: 'POST',
        body: { state: started[0]!.state, pollToken: 'wrong-poll-token' },
      });
      assert.equal(badCancel.status, 403);
      const okCancel = await apiRequest<{ ok: boolean }>(eUrl, '/api/auth/google/desktop-cancel', {
        method: 'POST',
        body: { state: started[0]!.state, pollToken: started[0]!.pollToken },
      });
      assert.equal(okCancel.status, 200);
      assert.equal(okCancel.data.ok, true);
      const freedStart = await apiRequest<{ state: string; pollToken: string }>(
        eUrl,
        '/api/auth/google/desktop-start',
        { method: 'POST', body: { deviceLabel: 'PC-freed' } },
      );
      assert.equal(freedStart.status, 200);
      started[0] = freedStart.data;

      // Wait beyond 120ms TTL -> desktop-complete returns 404 expired and desktop-launch returns 400
      await new Promise((r) => setTimeout(r, 180));
      const expPoll = await apiRequest<{ status: string; error?: string }>(
        eUrl,
        '/api/auth/google/desktop-complete',
        {
          method: 'POST',
          body: { state: started[0]!.state, pollToken: started[0]!.pollToken },
        },
      );
      assert.equal(expPoll.status, 404);
      assert.equal(expPoll.data.status, 'expired');
      assert.equal(expPoll.data.error, 'state_expired');

      const expLaunch = await fetch(
        `${eUrl}/api/auth/google/desktop-launch?state=${encodeURIComponent(started[1]!.state)}`,
        { redirect: 'manual' },
      );
      assert.equal(expLaunch.status, 400);
    } finally {
      await expCtx.close();
      rmSync(expDir, { recursive: true, force: true });
    }

    // verifyHubIdentityAssertion rejects exp < nbf even when nbf - now <= 30s
    const badWindowPayload = Buffer.from(
      JSON.stringify({
        schemaVersion: 1,
        purpose: HVR_HUB_AUTH_PURPOSE,
        keyId: hubKeyId,
        iss: mockHubUrl,
        aud: 'https://dktx.example.ts.net/api/auth/google/callback',
        nonce: 'window-nonce-123456',
        sub: 'google-sub-window',
        email: 'admin@example.com',
        emailVerified: true,
        iat: Math.floor(Date.now() / 1000) - 5,
        nbf: Math.floor(Date.now() / 1000) + 10,
        exp: Math.floor(Date.now() / 1000) + 5,
        jti: 'jti-window-1',
      }),
      'utf8',
    );
    const badWindowRuntime = resolveGoogleRuntimeConfig(ctx.config, ctx.repos.kvConfig, 'https://dktx.example.ts.net');
    const badWindowSig = edSign(
      null,
      Buffer.concat([Buffer.from(HVR_HUB_AUTH_SIGN_DOMAIN, 'utf8'), badWindowPayload]),
      hubPrivKeyObj,
    ).toString('base64url');
    assert.throws(
      () =>
        verifyHubIdentityAssertion(
          badWindowRuntime,
          {
            ok: true,
            keyId: hubKeyId,
            payloadB64: badWindowPayload.toString('base64url'),
            signatureB64: badWindowSig,
          },
          {
            expectedCallback: 'https://dktx.example.ts.net/api/auth/google/callback',
            expectedNonce: 'window-nonce-123456',
          },
        ),
      /exp precedes nbf/i,
    );

    // resolveTrustedCallbackOrigin prefers matching trusted Host over another trusted Origin
    const multiOriginConfig = {
      ...ctx.config,
      rpOrigin: 'https://primary.example.ts.net',
      allowedOrigins: ['https://primary.example.ts.net', 'https://alt.example.ts.net'],
    };
    const fakeReq = {
      headers: {
        host: 'alt.example.ts.net',
        origin: 'https://primary.example.ts.net',
      },
      socket: { encrypted: true },
    } as unknown as import('express').Request;
    assert.equal(resolveTrustedCallbackOrigin(multiOriginConfig, fakeReq), 'https://alt.example.ts.net');

    // Early cancelled desktop transaction rejects callback BEFORE calling Hub /exchange
    const preCancelStart = await apiRequest<{ state: string; pollToken: string }>(
      baseUrl,
      '/api/auth/google/desktop-start',
      { method: 'POST', body: { deviceLabel: 'PreCancel-HVR' } },
    );
    assert.equal(preCancelStart.status, 200);
    const preCancelLaunch = await fetch(
      `${baseUrl}/api/auth/google/desktop-launch?state=${encodeURIComponent(preCancelStart.data.state)}`,
      { redirect: 'manual' },
    );
    assert.equal(preCancelLaunch.status, 302);
    const preCancelJar = new CookieJar();
    preCancelJar.capture(
      typeof (preCancelLaunch.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie === 'function'
        ? (preCancelLaunch.headers as Headers & { getSetCookie: () => string[] }).getSetCookie()
        : [],
    );
    await apiRequest(baseUrl, '/api/auth/google/desktop-cancel', {
      method: 'POST',
      body: { state: preCancelStart.data.state, pollToken: preCancelStart.data.pollToken },
    });
    const preCancelCb = await fetch(
      `${baseUrl}/api/auth/google/callback?code=code-should-not-exchange&state=${encodeURIComponent(preCancelStart.data.state)}`,
      { headers: { Cookie: preCancelJar.header() }, redirect: 'manual' },
    );
    assert.equal(preCancelCb.status, 400);
    const preCancelHtml = await preCancelCb.text();
    assert.match(preCancelHtml, /expired or was cancelled/i);

    // sanitizeDeviceLabel strips Unicode control, zero-width, and bidi override characters
    const bidiStart = await apiRequest<{ state: string; pollToken: string; deviceLabel: string }>(
      baseUrl,
      '/api/auth/google/desktop-start',
      { method: 'POST', body: { deviceLabel: 'PC\u061C\u202E\u200B\u2028\x07-Safe' } },
    );
    assert.equal(bidiStart.status, 200);
    assert.equal(bidiStart.data.deviceLabel, 'PC-Safe');
    await apiRequest(baseUrl, '/api/auth/google/desktop-cancel', {
      method: 'POST',
      body: { state: bidiStart.data.state, pollToken: bidiStart.data.pollToken },
    });

    // POST /api/auth/google/mfa refuses completion if admin unlinks Google mid-flight after desktop-complete
    const ownerUser = ctx.repos.users.findByLoginName('owneradmin')!;
    const revokeStart = await apiRequest<{ state: string; pollToken: string; userCode: string }>(
      baseUrl,
      '/api/auth/google/desktop-start',
      { method: 'POST', body: { deviceLabel: 'Revoke-Check-PC' } },
    );
    assert.equal(revokeStart.status, 200);
    const revokeLaunch = await fetch(
      `${baseUrl}/api/auth/google/desktop-launch?state=${encodeURIComponent(revokeStart.data.state)}`,
      { redirect: 'manual' },
    );
    const revokeSysJar = new CookieJar();
    revokeSysJar.capture(
      typeof (revokeLaunch.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie === 'function'
        ? (revokeLaunch.headers as Headers & { getSetCookie: () => string[] }).getSetCookie()
        : [],
    );
    const revokeHubLoc = new URL(revokeLaunch.headers.get('location')!);
    lastAuthNonce = revokeHubLoc.searchParams.get('nonce')!;
    lastAuthCallback = revokeHubLoc.searchParams.get('callback')!;
    (mockHubServer as unknown as { setChallenge: (n: string, c: string) => void }).setChallenge(
      lastAuthNonce,
      revokeHubLoc.searchParams.get('code_challenge')!,
    );
    const revokeCb = await fetch(
      `${baseUrl}/api/auth/google/callback?code=code-admin-pkce&state=${encodeURIComponent(revokeStart.data.state)}`,
      { headers: { Cookie: revokeSysJar.header() }, redirect: 'manual' },
    );
    revokeSysJar.capture(
      typeof (revokeCb.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie === 'function'
        ? (revokeCb.headers as Headers & { getSetCookie: () => string[] }).getSetCookie()
        : [],
    );
    const revokeCsrf = extractApproveCsrf(await revokeCb.text());
    await fetch(`${baseUrl}/api/auth/google/desktop-approve`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: revokeSysJar.header(),
        Origin: 'https://dktx.example.ts.net',
      },
      body: new URLSearchParams({
        state: revokeStart.data.state,
        csrfToken: revokeCsrf,
        userCode: revokeStart.data.userCode,
        decision: 'approve',
      }).toString(),
    });
    const revokePollJar = new CookieJar();
    const revokePoll = await apiRequest<{ status: string }>(
      baseUrl,
      '/api/auth/google/desktop-complete',
      {
        method: 'POST',
        jar: revokePollJar,
        headers: { 'X-Forwarded-For': '100.64.0.50' },
        body: { state: revokeStart.data.state, pollToken: revokeStart.data.pollToken },
      },
    );
    assert.equal(revokePoll.data.status, 'mfa_required');
    // Unlink Google mid-flight before TOTP submit
    const revokePatch = await apiRequest(baseUrl, `/api/users/${encodeURIComponent(ownerUser.id)}`, {
      method: 'PATCH',
      jar: lateAdmin.jar,
      body: {
        clearGoogle: true,
        stepUp: { totpCode: lateAdmin.wallet.nextCode(), typedConfirmation: ownerUser.loginName },
      },
    });
    assert.equal(revokePatch.status, 200);
    const mfaAfterRevoke = await apiRequest(baseUrl, '/api/auth/google/mfa', {
      method: 'POST',
      jar: revokePollJar,
      headers: { 'X-Forwarded-For': '100.64.0.50' },
      body: { totpCode: '123456' },
    });
    assert.equal(mfaAfterRevoke.status, 403);

    // PUT /api/auth/google/config resolves redirectUri from trusted request origin cleanly
    const trustedCfgRes = await fetch(`${baseUrl}/api/auth/google/config`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Cookie: lateAdmin.jar.header(),
        Origin: 'https://dktx.example.ts.net',
      },
      body: JSON.stringify({ enabled: true, stepUp: { totpCode: lateAdmin.wallet.nextCode() } }),
    });
    assert.equal(trustedCfgRes.status, 200);
    const trustedCfgJson = (await trustedCfgRes.json()) as { redirectUri?: string; enabled?: boolean };
    assert.equal(trustedCfgJson.enabled, true);
    assert.equal(trustedCfgJson.redirectUri, 'https://dktx.example.ts.net/api/auth/google/callback');

    // exchangeHubAuthCode bounds oversized Content-Length, streaming chunks (>8KB), and maps body TimeoutError to hub_unreachable
    const origFetch = globalThis.fetch;
    try {
      globalThis.fetch = (async () =>
        new Response('ok', { status: 200, headers: { 'content-length': '99999' } })) as typeof fetch;
      await assert.rejects(
        () =>
          exchangeHubAuthCode(badWindowRuntime, {
            code: 'code-1',
            callback: 'https://dktx.example.ts.net/api/auth/google/callback',
            nonce: 'nonce-1234567890abcdef',
            codeVerifier: 'verifier-1234567890abcdef',
          }),
        (err: unknown) => err instanceof Error && 'code' in err && (err as { code: string }).code === 'token_invalid',
      );

      globalThis.fetch = (async () =>
        new Response(
          new ReadableStream({
            start(controller) {
              controller.enqueue(new Uint8Array(5000));
              controller.enqueue(new Uint8Array(5000));
              controller.close();
            },
          }),
          { status: 200 },
        )) as typeof fetch;
      await assert.rejects(
        () =>
          exchangeHubAuthCode(badWindowRuntime, {
            code: 'code-2',
            callback: 'https://dktx.example.ts.net/api/auth/google/callback',
            nonce: 'nonce-1234567890abcdef',
            codeVerifier: 'verifier-1234567890abcdef',
          }),
        (err: unknown) => err instanceof Error && 'code' in err && (err as { code: string }).code === 'token_invalid',
      );

      globalThis.fetch = (async () =>
        new Response(
          new ReadableStream({
            pull() {
              throw new DOMException('The operation timed out.', 'TimeoutError');
            },
          }),
          { status: 200 },
        )) as typeof fetch;
      await assert.rejects(
        () =>
          exchangeHubAuthCode(badWindowRuntime, {
            code: 'code-3',
            callback: 'https://dktx.example.ts.net/api/auth/google/callback',
            nonce: 'nonce-1234567890abcdef',
            codeVerifier: 'verifier-1234567890abcdef',
          }),
        (err: unknown) => err instanceof Error && 'code' in err && (err as { code: string }).code === 'hub_unreachable',
      );
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});

describe('Built-in Setup Diagnostics & Sandbox Seed', () => {
  let tmpDir: string;
  let ctx: DktxAppContext;
  let baseUrl: string;
  let adminJar: CookieJar;
  let adminWallet: TotpWallet;

  before(async () => {
    tmpDir = mkdtempSync(join(tmpdir(), 'dktx-setup-test-'));
    ctx = createApp({
      host: '127.0.0.1',
      port: 0,
      dataDir: tmpDir,
      dbPath: join(tmpDir, 'dktx.sqlite'),
      masterKeyPath: join(tmpDir, 'master.key'),
      rpId: 'localhost',
      rpOrigin: 'http://localhost:3410',
      cookieSecure: false,
    });
    await new Promise<void>((resolve) => ctx.server.listen(0, '127.0.0.1', resolve));
    const addr = ctx.server.address();
    assert.ok(addr && typeof addr === 'object');
    baseUrl = `http://127.0.0.1:${addr.port}`;

    adminJar = new CookieJar();
    const setupSeedToken = readFileSync(ctx.config.setupTokenPath, 'utf8').trim();
    const bootRes = await apiRequest<{ totpSetup: { secret: string } }>(
      baseUrl,
      '/api/auth/bootstrap',
      {
        method: 'POST',
        jar: adminJar,
        body: {
          loginName: 'setupadmin',
          password: 'StrongSetupPass!2026',
          setupToken: setupSeedToken,
        },
      },
    );
    assert.equal(bootRes.status, 201, bootRes.rawText);
    adminWallet = new TotpWallet(bootRes.data.totpSetup.secret);
    const verifyRes = await apiRequest(baseUrl, '/api/auth/totp/verify', {
      method: 'POST',
      jar: adminJar,
      body: { code: adminWallet.nextCode() },
    });
    assert.equal(verifyRes.status, 200);
  });

  after(async () => {
    await ctx.close();
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it('reports live setup readiness and populates 1-click sandbox demo fleet strictly after Step-Up 2FA', async () => {
    const unauth = await apiRequest(baseUrl, '/api/setup/status');
    assert.equal(unauth.status, 401);

    const beforeRes = await apiRequest<{
      platform: string;
      isLocalhost: boolean;
      googleCallbackUri: string;
      readiness: {
        twoFactorEnabled: boolean;
        oracleAccountsCount: number;
        sandboxAccountsCount: number;
      };
    }>(baseUrl, '/api/setup/status', { jar: adminJar });
    assert.equal(beforeRes.status, 200);
    assert.equal(beforeRes.data.platform, process.platform);
    assert.equal(beforeRes.data.isLocalhost, true);
    assert.equal(beforeRes.data.googleCallbackUri, 'http://localhost:3410/api/auth/google/callback');
    assert.equal(beforeRes.data.readiness.twoFactorEnabled, true);
    assert.equal(beforeRes.data.readiness.oracleAccountsCount, 0);

    const seedRes = await apiRequest<{ accounts: OracleAccountSummary[] }>(
      baseUrl,
      '/api/accounts/seed-sandbox',
      {
        method: 'POST',
        jar: adminJar,
        body: {
          stepUp: {
            typedConfirmation: 'sandbox',
            totpCode: adminWallet.nextCode(),
          },
        },
      },
    );
    assert.equal(seedRes.status, 201);
    assert.equal(seedRes.data.accounts.length, 2);

    const afterRes = await apiRequest<{
      readiness: { oracleAccountsCount: number; sandboxAccountsCount: number };
    }>(baseUrl, '/api/setup/status', { jar: adminJar });
    assert.equal(afterRes.status, 200);
    assert.equal(afterRes.data.readiness.oracleAccountsCount, 2);
    assert.equal(afterRes.data.readiness.sandboxAccountsCount, 2);
  });

  it('auto-discovers Tailscale peers + HNMO endpoints and applies private-mesh IPs safely', async () => {
    const unauthDiscover = await apiRequest(baseUrl, '/api/setup/auto-discover', {
      method: 'POST',
    });
    assert.equal(unauthDiscover.status, 401);

    const liveDiscover = await apiRequest<AutoDiscoveryReport>(
      baseUrl,
      '/api/setup/auto-discover',
      { method: 'POST', jar: adminJar },
    );
    assert.equal(liveDiscover.status, 200);
    assert.ok(Array.isArray(liveDiscover.data.peers));
    assert.ok(Array.isArray(liveDiscover.data.hnmoEndpoints));
    assert.ok(Array.isArray(liveDiscover.data.suggestedInstanceMatches));

    const seededInstances = ctx.repos.instances.listInstances();
    const targetInst = seededInstances.find((i) => i.osType === 'windows') ?? seededInstances[0];
    assert.ok(targetInst);

    const makeSetupAdmin = async (
      creatorJar: CookieJar,
      creatorWallet: TotpWallet,
      loginName: string,
    ): Promise<{ jar: CookieJar; wallet: TotpWallet }> => {
      const cRes = await apiRequest(baseUrl, '/api/users', {
        method: 'POST',
        jar: creatorJar,
        body: {
          loginName,
          password: 'SetupAdminPass!2026',
          role: 'Administrator',
          stepUp: { totpCode: creatorWallet.nextCode(), typedConfirmation: loginName },
        },
      });
      assert.equal(cRes.status, 201, cRes.rawText);
      const j = new CookieJar();
      const lRes = await apiRequest(baseUrl, '/api/auth/login', {
        method: 'POST',
        jar: j,
        body: { loginName, password: 'SetupAdminPass!2026' },
      });
      assert.equal(lRes.status, 200);
      const sRes = await apiRequest<{ secret: string }>(baseUrl, '/api/auth/totp/setup', {
        method: 'POST',
        jar: j,
      });
      assert.equal(sRes.status, 200);
      const w = new TotpWallet(sRes.data.secret);
      const vRes = await apiRequest(baseUrl, '/api/auth/totp/verify', {
        method: 'POST',
        jar: j,
        body: { code: w.nextCode() },
      });
      assert.equal(vRes.status, 200);
      return { jar: j, wallet: w };
    };

    const sa1 = await makeSetupAdmin(adminJar, adminWallet, 'setupadm1');
    const sa2 = await makeSetupAdmin(sa1.jar, sa1.wallet, 'setupadm2');
    const sa3 = await makeSetupAdmin(sa2.jar, sa2.wallet, 'setupadm3');

    const badMatchRes = await apiRequest<{ error: string }>(
      baseUrl,
      '/api/setup/apply-discovery',
      {
        method: 'POST',
        jar: sa1.jar,
        body: {
          matches: [{ instanceId: targetInst.id, tailscaleIp: '198.51.100.44' }],
          stepUp: { totpCode: sa1.wallet.nextCode(), typedConfirmation: 'apply-discovery' },
        },
      },
    );
    assert.equal(badMatchRes.status, 400);

    // Operator role must be refused on apply-discovery (requires oci:account_write + Step-Up 2FA)
    const createSetupOp = await apiRequest(baseUrl, '/api/users', {
      method: 'POST',
      jar: sa2.jar,
      body: {
        loginName: 'setupop',
        password: 'SetupOpPass!2026',
        role: 'Operator',
        stepUp: { totpCode: sa2.wallet.nextCode() },
      },
    });
    assert.equal(createSetupOp.status, 201);
    const opJar = new CookieJar();
    const opAuth = await apiRequest(baseUrl, '/api/auth/login', {
      method: 'POST',
      jar: opJar,
      body: { loginName: 'setupop', password: 'SetupOpPass!2026' },
    });
    assert.equal(opAuth.status, 200);
    const opApplyRes = await apiRequest(baseUrl, '/api/setup/apply-discovery', {
      method: 'POST',
      jar: opJar,
      body: { matches: [{ instanceId: targetInst.id, tailscaleIp: '100.77.88.99' }] },
    });
    assert.equal(opApplyRes.status, 403);

    const noStepUpDiscovery = await apiRequest(baseUrl, '/api/setup/apply-discovery', {
      method: 'POST',
      jar: sa3.jar,
      body: { matches: [{ instanceId: targetInst.id, tailscaleIp: '100.77.88.99' }] },
    });
    assert.equal(noStepUpDiscovery.status, 428);

    const applyRes = await apiRequest<{ updatedCount: number; instances: VpsInstance[] }>(
      baseUrl,
      '/api/setup/apply-discovery',
      {
        method: 'POST',
        jar: sa3.jar,
        body: {
          matches: [
            {
              instanceId: targetInst.id,
              tailscaleIp: '100.77.88.99',
              tailscaleNodeId: 'node-win-hnmo-1',
            },
          ],
          stepUp: {
            totpCode: sa3.wallet.nextCode(),
            typedConfirmation: 'apply-discovery',
          },
        },
      },
    );
    assert.equal(applyRes.status, 200, applyRes.rawText);
    assert.equal(applyRes.data.updatedCount, 1);
    assert.equal(applyRes.data.instances[0]?.tailscaleIp, '100.77.88.99');
    assert.equal(applyRes.data.instances[0]?.tailscaleNodeId, 'node-win-hnmo-1');

    // Verify auto-discovery peer matching & loopback-only HNMO AdminPanel tunnel detection with mocked probes.
    const mockServices: AppServices = {
      config: { ...ctx.config, tailnetSuffix: 'example-tailnet.ts.net' },
      repos: ctx.repos,
      vault: ctx.vault,
      alertEngine: ctx.alertEngine,
      syncWorker: ctx.syncWorker,
      safetyLocks: ctx.safetyLocks,
      hnmoBridge: new HnmoBridgeClient({ allowedTailnetSuffix: 'example-tailnet.ts.net' }),
      sshTickets: ctx.sshTickets,
      loginLimiter: new SlidingRateLimiter(),
      stepUpLimiter: new SlidingRateLimiter(),
    };
    const mockApp = express();
    mockApp.use(express.json());
    mockApp.use(
      '/api/setup',
      createSetupRouter(mockServices, {
        detectTailscale: async () => ({
          installed: true,
          running: true,
          dnsName: 'controller.example-tailnet.ts.net',
          tailscaleIp: '100.64.0.1',
          peers: [
            {
              nodeId: 'node-win-hnmo-1',
              hostName: 'win-hnmo-box',
              dnsName: 'win-hnmo-box.example-tailnet.ts.net',
              tailscaleIp: '100.77.88.99',
              os: 'windows',
              online: true,
            },
          ],
        }),
        probeHttp: async (url: string) => {
          if (url === 'http://127.0.0.1:8095') {
            return { reachable: true, statusCode: 200 };
          }
          if (url === 'http://100.77.88.99:8080/api/control/status') {
            return { reachable: true, statusCode: 401 };
          }
          return { reachable: false, statusCode: null };
        },
      }),
    );

    const mockServer = createServer(mockApp);
    await new Promise<void>((resolve) => mockServer.listen(0, '127.0.0.1', resolve));
    try {
      const mockAddr = mockServer.address();
      assert.ok(mockAddr && typeof mockAddr === 'object');
      const mockUrl = `http://127.0.0.1:${mockAddr.port}`;
      const mockDiscover = await apiRequest<AutoDiscoveryReport>(
        mockUrl,
        '/api/setup/auto-discover',
        { method: 'POST', jar: adminJar },
      );
      assert.equal(mockDiscover.status, 200);
      assert.equal(mockDiscover.data.peers.length, 1);
      assert.ok(
        mockDiscover.data.hnmoEndpoints.some(
          (e) => e.source === 'localhost' && e.kind === 'admin_panel' && e.port === 8095,
        ),
      );
      assert.ok(
        mockDiscover.data.hnmoEndpoints.some(
          (e) => e.source === 'tailscale_peer' && e.kind === 'bridge' && e.host === '100.77.88.99',
        ),
      );
      assert.ok(
        mockDiscover.data.hnmoEndpoints.some(
          (e) =>
            e.source === 'tailscale_peer' &&
            e.kind === 'admin_panel' &&
            e.requiresTunnel === true &&
            e.host === '100.77.88.99',
        ),
      );
      assert.ok(
        mockDiscover.data.suggestedInstanceMatches.some(
          (m) =>
            m.instanceId === targetInst.id &&
            m.tailscaleIp === '100.77.88.99' &&
            m.matchBasis === 'tailscale_node_id',
        ),
      );

      // Item 6: look-alike peer name ("win-hnmo-box") must NOT match instance when node ID, FQDN & IP are cleared
      ctx.repos.instances.updateConnectionInfo(targetInst.id, {
        tailscaleIp: null,
        tailscaleHostname: null,
        tailscaleNodeId: null,
      });
      const lookAlikeCheck = await apiRequest<AutoDiscoveryReport>(
        mockUrl,
        '/api/setup/auto-discover',
        { method: 'POST', jar: adminJar },
      );
      assert.equal(lookAlikeCheck.status, 200);
      assert.equal(
        lookAlikeCheck.data.suggestedInstanceMatches.some(
          (m) => m.instanceId === targetInst.id && m.peerHostName === 'win-hnmo-box',
        ),
        false,
      );

      // Foreign *.ts.net tailnet hostname is rejected on apply-discovery, whereas configured tailnet FQDN is accepted
      const sa4 = await makeSetupAdmin(sa3.jar, sa3.wallet, 'setupadm4');
      const foreignApply = await apiRequest(mockUrl, '/api/setup/apply-discovery', {
        method: 'POST',
        jar: sa4.jar,
        body: {
          matches: [
            {
              instanceId: targetInst.id,
              tailscaleHostname: 'win-hnmo-box.foreign-tailnet.ts.net',
            },
          ],
          stepUp: { totpCode: sa4.wallet.nextCode(), typedConfirmation: 'apply-discovery' },
        },
      });
      assert.equal(foreignApply.status, 400);

      const fqdnApply = await apiRequest<{ updatedCount: number; instances: VpsInstance[] }>(
        mockUrl,
        '/api/setup/apply-discovery',
        {
          method: 'POST',
          jar: sa4.jar,
          body: {
            matches: [
              {
                instanceId: targetInst.id,
                tailscaleHostname: 'win-hnmo-box.example-tailnet.ts.net',
              },
            ],
            stepUp: { totpCode: sa4.wallet.nextCode(), typedConfirmation: 'apply-discovery' },
          },
        },
      );
      assert.equal(fqdnApply.status, 200);
      assert.equal(
        fqdnApply.data.instances[0]?.tailscaleHostname,
        'win-hnmo-box.example-tailnet.ts.net',
      );
    } finally {
      await new Promise<void>((resolve) => mockServer.close(() => resolve()));
    }

    // Verify GET /api/setup/update-check verifies Ed25519 signatures and rejects forged manifests.
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const keyId = computeKeyId(pubPem);
    const manDoc = {
      schemaVersion: 1,
      artifactType: 'hnmo-vps-remote',
      channel: 'official',
      version: '99.1.0',
      releaseDate: '2026-12-17',
      commit: 'deadbeef',
      keyId,
      notes: { en: 'Verified bug fix release', vi: 'Ban sua loi' },
      assets: {
        windowsExe: { file: 'HVR.exe', sha256: 'a'.repeat(64), size: 1234 },
        windowsZip: { file: 'HVR-Windows-x64.zip', sha256: 'b'.repeat(64), size: 5678 },
        linuxTar: { file: 'HVR-linux-control-plane.tar.gz', sha256: 'c'.repeat(64), size: 910 },
      },
    };
    const manBytes = Buffer.from(JSON.stringify(manDoc), 'utf8');
    const signedPayload = Buffer.concat([Buffer.from(HVR_MANIFEST_SIGN_DOMAIN, 'utf8'), manBytes]);
    const validSig = edSign(null, signedPayload, privateKey).toString('base64');
    let serveTamperedSig = false;

    const updaterRouterApp = express();
    updaterRouterApp.use(express.json());
    updaterRouterApp.use(
      '/api/setup',
      createSetupRouter(mockServices, {
        updaterOptions: {
          updateUrl: 'https://hub.example/api/hvr/latest',
          trustedPublicKeyPem: pubPem,
          fetchImpl: (async (url: string) => {
            if (url === 'https://hub.example/api/hvr/latest') {
              return new Response(
                JSON.stringify({
                  tag_name: '99.1.0',
                  published_at: '2026-12-17T10:00:00Z',
                  manifest_url: 'https://cdn.example/hvr/hvr-manifest.json',
                  signature_url: 'https://cdn.example/hvr/hvr-manifest.json.sig',
                  downloads: {
                    windows_exe: 'https://cdn.example/hvr/HVR.exe',
                    windows_zip: 'https://cdn.example/hvr/HVR-Windows-x64.zip',
                    linux_tar: 'https://cdn.example/hvr/HVR-linux-control-plane.tar.gz',
                  },
                }),
                { status: 200 },
              );
            }
            if (url === 'https://cdn.example/hvr/hvr-manifest.json') {
              return new Response(manBytes, { status: 200 });
            }
            if (url === 'https://cdn.example/hvr/hvr-manifest.json.sig') {
              return new Response(
                JSON.stringify({
                  schemaVersion: 1,
                  algorithm: 'ed25519',
                  keyId,
                  signature: serveTamperedSig ? Buffer.alloc(64, 1).toString('base64') : validSig,
                }),
                { status: 200 },
              );
            }
            return new Response(null, { status: 404 });
          }) as typeof fetch,
        },
      }),
    );

    const updaterServer = createServer(updaterRouterApp);
    await new Promise<void>((resolve) => updaterServer.listen(0, '127.0.0.1', resolve));
    try {
      const addr = updaterServer.address();
      assert.ok(addr && typeof addr === 'object');
      const uUrl = `http://127.0.0.1:${addr.port}`;

      const okRes = await apiRequest<HvrUpdateStatus>(uUrl, '/api/setup/update-check', {
        jar: adminJar,
      });
      assert.equal(okRes.status, 200);
      assert.equal(okRes.data.ok, true);
      assert.equal(okRes.data.manifestVerified, true);
      assert.equal(okRes.data.updateAvailable, true);
      assert.equal(okRes.data.latestVersion, '99.1.0');

      serveTamperedSig = true;
      const badRes = await apiRequest<HvrUpdateStatus>(uUrl, '/api/setup/update-check', {
        jar: adminJar,
      });
      assert.equal(badRes.status, 200);
      assert.equal(badRes.data.ok, false);
      assert.equal(badRes.data.manifestVerified, false);
      assert.equal(badRes.data.updateAvailable, false);
    } finally {
      await new Promise<void>((resolve) => updaterServer.close(() => resolve()));
    }

    // Pin matches dedicated Hub HVR key ID and fail-closed placeholder behavior remains intact
    assert.equal(PINNED_HVR_KEY_ID, '62602187510a3e9c');
    assert.notEqual(PINNED_HVR_KEY_ID, 'c98d42ed2e1127d3');
    assert.equal(computeKeyId(PINNED_HVR_PUBLIC_KEY_PEM), PINNED_HVR_KEY_ID);

    const placeholderCheck = await verifyHvrRemoteRelease({
      updateUrl: 'https://hub.example/api/hvr/latest',
      trustedPublicKeyPem: '-----BEGIN PUBLIC KEY-----\nPLACEHOLDER_TEST\n-----END PUBLIC KEY-----',
      fetchImpl: (async () => new Response(null, { status: 404 })) as typeof fetch,
    });
    assert.equal(placeholderCheck.status.ok, false);
    assert.match(placeholderCheck.status.statusMessage, /placeholder/i);

    // Compiled production pin accepts 404 feed cleanly with pinned keyId and rejects signatures from any other key
    const pinned404 = await verifyHvrRemoteRelease({
      updateUrl: 'https://hub.example/api/hvr/latest',
      fetchImpl: (async () => new Response(null, { status: 404 })) as typeof fetch,
    });
    assert.equal(pinned404.status.ok, true);
    assert.equal(pinned404.status.keyId, '62602187510a3e9c');

    const nonPinnedManifestCheck = await verifyHvrRemoteRelease({
      updateUrl: 'https://hub.example/api/hvr/latest',
      fetchImpl: (async (url: string) => {
        if (url === 'https://hub.example/api/hvr/latest') {
          return new Response(
            JSON.stringify({
              tag_name: '99.1.0',
              key_id: keyId,
              manifest_url: 'https://cdn.example/hvr/hvr-manifest.json',
              signature_url: 'https://cdn.example/hvr/hvr-manifest.json.sig',
            }),
            { status: 200 },
          );
        }
        return new Response(null, { status: 404 });
      }) as typeof fetch,
    });
    assert.equal(nonPinnedManifestCheck.status.ok, false);
    assert.equal(nonPinnedManifestCheck.status.manifestVerified, false);
    assert.match(nonPinnedManifestCheck.status.statusMessage, /key ID does not match/i);

    // Different key spoofing the pinned keyId in feed/manifest/sig must still fail cryptographic signature check
    const spoofedManBytes = Buffer.from(JSON.stringify({ ...manDoc, keyId: PINNED_HVR_KEY_ID }), 'utf8');
    const spoofedSig = edSign(
      null,
      Buffer.concat([Buffer.from(HVR_MANIFEST_SIGN_DOMAIN, 'utf8'), spoofedManBytes]),
      privateKey,
    ).toString('base64');
    const spoofedKeyIdCheck = await verifyHvrRemoteRelease({
      updateUrl: 'https://hub.example/api/hvr/latest',
      fetchImpl: (async (url: string) => {
        if (url === 'https://hub.example/api/hvr/latest') {
          return new Response(
            JSON.stringify({
              tag_name: '99.1.0',
              key_id: PINNED_HVR_KEY_ID,
              manifest_url: 'https://cdn.example/hvr/hvr-manifest.json',
              signature_url: 'https://cdn.example/hvr/hvr-manifest.json.sig',
            }),
            { status: 200 },
          );
        }
        if (url === 'https://cdn.example/hvr/hvr-manifest.json') {
          return new Response(spoofedManBytes, { status: 200 });
        }
        if (url === 'https://cdn.example/hvr/hvr-manifest.json.sig') {
          return new Response(
            JSON.stringify({
              schemaVersion: 1,
              algorithm: 'ed25519',
              keyId: PINNED_HVR_KEY_ID,
              signature: spoofedSig,
            }),
            { status: 200 },
          );
        }
        return new Response(null, { status: 404 });
      }) as typeof fetch,
    });
    assert.equal(spoofedKeyIdCheck.status.ok, false);
    assert.equal(spoofedKeyIdCheck.status.manifestVerified, false);
    assert.match(spoofedKeyIdCheck.status.statusMessage, /signature verification failed/i);

    // Missing manifest.keyId returns clean validation failure instead of throwing
    const { keyId: _omittedKeyId, ...manWithoutKeyId } = manDoc;
    const missingKeyIdManBytes = Buffer.from(JSON.stringify(manWithoutKeyId), 'utf8');
    const missingKeyIdSig = edSign(
      null,
      Buffer.concat([Buffer.from(HVR_MANIFEST_SIGN_DOMAIN, 'utf8'), missingKeyIdManBytes]),
      privateKey,
    ).toString('base64');
    const missingKeyIdCheck = await verifyHvrRemoteRelease({
      updateUrl: 'https://hub.example/api/hvr/latest',
      trustedPublicKeyPem: pubPem,
      fetchImpl: (async (url: string) => {
        if (url === 'https://hub.example/api/hvr/latest') {
          return new Response(
            JSON.stringify({
              tag_name: '99.1.0',
              key_id: keyId,
              manifest_url: 'https://cdn.example/hvr/hvr-manifest.json',
              signature_url: 'https://cdn.example/hvr/hvr-manifest.json.sig',
            }),
            { status: 200 },
          );
        }
        if (url === 'https://cdn.example/hvr/hvr-manifest.json') {
          return new Response(missingKeyIdManBytes, { status: 200 });
        }
        if (url === 'https://cdn.example/hvr/hvr-manifest.json.sig') {
          return new Response(
            JSON.stringify({
              schemaVersion: 1,
              algorithm: 'ed25519',
              keyId,
              signature: missingKeyIdSig,
            }),
            { status: 200 },
          );
        }
        return new Response(null, { status: 404 });
      }) as typeof fetch,
    });
    assert.equal(missingKeyIdCheck.status.ok, false);
    assert.equal(missingKeyIdCheck.status.manifestVerified, false);
    assert.match(missingKeyIdCheck.status.statusMessage, /failed validation/i);

    // Item 10: HVR_RELEASE_PUBLIC_KEY override logs explicit security warning when used
    const prevOverride = process.env.HVR_RELEASE_PUBLIC_KEY;
    const origWarn = console.warn;
    const warnings: string[] = [];
    console.warn = (...args: unknown[]) => {
      warnings.push(args.map((a) => String(a)).join(' '));
    };
    process.env.HVR_RELEASE_PUBLIC_KEY = pubPem;
    try {
      const overrideCheck = await verifyHvrRemoteRelease({
        updateUrl: 'https://hub.example/api/hvr/latest',
        fetchImpl: (async () => new Response(null, { status: 404 })) as typeof fetch,
      });
      assert.equal(overrideCheck.status.ok, true);
      assert.ok(warnings.some((w) => w.includes('HVR_RELEASE_PUBLIC_KEY') && w.includes('WARNING')));
    } finally {
      console.warn = origWarn;
      if (prevOverride === undefined) {
        delete process.env.HVR_RELEASE_PUBLIC_KEY;
      } else {
        process.env.HVR_RELEASE_PUBLIC_KEY = prevOverride;
      }
    }

    const noStepUpApply = await apiRequest(baseUrl, '/api/setup/update-apply', {
      method: 'POST',
      jar: adminJar,
      body: {},
    });
    assert.equal(noStepUpApply.status, 428);

    if (process.platform === 'win32') {
      const winGuard = await applyLinuxServerUpdate({ workspaceRoot: tmpDir });
      assert.equal(winGuard.ok, false);
      assert.match(winGuard.message, /HVR\.exe/i);
    } else {
      const wsDir = mkdtempSync(join(tmpdir(), 'dktx-upd-ws-'));
      const srcDir = mkdtempSync(join(tmpdir(), 'dktx-upd-src-'));
      try {
        mkdirSync(join(wsDir, 'apps', 'server', 'dist', 'src'), { recursive: true });
        mkdirSync(join(wsDir, 'apps', 'web', 'dist'), { recursive: true });
        mkdirSync(join(wsDir, 'node_modules'), { recursive: true });
        writeFileSync(join(wsDir, 'package.json'), '{"name":"hvr-test","version":"0.2.0"}\n');
        writeFileSync(join(wsDir, 'package-lock.json'), '{"lockfileVersion":3}\n');
        writeFileSync(join(wsDir, 'version.json'), JSON.stringify({ version: '0.2.0', commit: 'old000' }));
        writeFileSync(join(wsDir, 'apps', 'server', 'package.json'), '{"name":"@dktx/server"}\n');

        mkdirSync(join(srcDir, 'apps', 'server', 'dist', 'src'), { recursive: true });
        mkdirSync(join(srcDir, 'apps', 'web', 'dist'), { recursive: true });
        mkdirSync(join(srcDir, 'node_modules', '@dktx', 'shared'), { recursive: true });
        writeFileSync(join(srcDir, 'package.json'), '{"name":"hvr-test","version":"99.2.0"}\n');
        const srcLockContent = '{"lockfileVersion":3}\n';
        writeFileSync(join(srcDir, 'package-lock.json'), srcLockContent);
        const lockfileSha256 = createHash('sha256').update(srcLockContent).digest('hex');
        writeFileSync(join(srcDir, 'version.json'), JSON.stringify({ version: '99.2.0', commit: 'new999' }));
        writeFileSync(join(srcDir, 'apps', 'server', 'package.json'), '{"name":"@dktx/server"}\n');
        writeFileSync(join(srcDir, 'apps', 'server', 'dist', 'src', 'index.js'), '// updated\n');
        writeFileSync(join(srcDir, 'apps', 'web', 'dist', 'index.html'), '<html>99.2.0</html>\n');

        const tarPath = join(tmpDir, 'HVR-linux-control-plane.tar.gz');
        execFileSync('tar', ['-czf', tarPath, '-C', srcDir, '.']);
        const tarBytes = readFileSync(tarPath);
        const tarHash = createHash('sha256').update(tarBytes).digest('hex');

        const linuxManBytes = Buffer.from(
          JSON.stringify({
            schemaVersion: 1,
            artifactType: 'hnmo-vps-remote',
            channel: 'official',
            version: '99.2.0',
            releaseDate: '2026-12-17',
            commit: 'new999',
            keyId,
            lockfileSha256,
            notes: { en: 'Linux updater test' },
            assets: {
              windowsExe: { file: 'HVR.exe', sha256: 'a'.repeat(64), size: 10 },
              windowsZip: { file: 'HVR-Windows-x64.zip', sha256: 'b'.repeat(64), size: 10 },
              linuxTar: { file: 'HVR-linux-control-plane.tar.gz', sha256: tarHash, size: tarBytes.length },
            },
          }),
          'utf8',
        );
        const linuxSig = edSign(
          null,
          Buffer.concat([Buffer.from(HVR_MANIFEST_SIGN_DOMAIN, 'utf8'), linuxManBytes]),
          privateKey,
        ).toString('base64');

        let serveCorruptTar = true;
        const makeFetch = (): typeof fetch =>
          (async (url: string) => {
            if (url === 'https://hub.example/api/hvr/latest') {
              return new Response(
                JSON.stringify({
                  tag_name: '99.2.0',
                  manifest_url: 'https://cdn.example/hvr/hvr-manifest.json',
                  signature_url: 'https://cdn.example/hvr/hvr-manifest.json.sig',
                  downloads: { linux_tar: 'https://cdn.example/hvr/HVR-linux-control-plane.tar.gz' },
                }),
                { status: 200 },
              );
            }
            if (url === 'https://cdn.example/hvr/hvr-manifest.json') {
              return new Response(linuxManBytes, { status: 200 });
            }
            if (url === 'https://cdn.example/hvr/hvr-manifest.json.sig') {
              return new Response(
                JSON.stringify({ schemaVersion: 1, algorithm: 'ed25519', keyId, signature: linuxSig }),
                { status: 200 },
              );
            }
            if (url === 'https://cdn.example/hvr/HVR-linux-control-plane.tar.gz') {
              const payload = serveCorruptTar ? Buffer.alloc(tarBytes.length, 0x55) : tarBytes;
              return new Response(payload, { status: 200 });
            }
            return new Response(null, { status: 404 });
          }) as typeof fetch;

        const badTar = await applyLinuxServerUpdate({
          workspaceRoot: wsDir,
          updateUrl: 'https://hub.example/api/hvr/latest',
          trustedPublicKeyPem: pubPem,
          fetchImpl: makeFetch(),
        });
        assert.equal(badTar.ok, false);
        assert.match(badTar.message, /SHA-256/i);

        serveCorruptTar = false;
        const okTar = await applyLinuxServerUpdate({
          workspaceRoot: wsDir,
          updateUrl: 'https://hub.example/api/hvr/latest',
          trustedPublicKeyPem: pubPem,
          fetchImpl: makeFetch(),
        });
        assert.equal(okTar.ok, true);
        assert.equal(okTar.updatedTo, '99.2.0');
        assert.equal(JSON.parse(readFileSync(join(wsDir, 'version.json'), 'utf8')).version, '99.2.0');
      } finally {
        rmSync(wsDir, { recursive: true, force: true });
        rmSync(srcDir, { recursive: true, force: true });
      }
    }
  });

  it('supports Code PR A Mode T ACL audit, in-app OCI key generation, folder security check, and erase-local-data', async () => {
    const isoDir = mkdtempSync(join(tmpdir(), 'dktx-pra-api-'));
    let eraseCallbackFired = false;
    const isoCtx = createApp(
      {
        host: '127.0.0.1',
        port: 0,
        dataDir: isoDir,
        dbPath: join(isoDir, 'dktx.sqlite'),
        masterKeyPath: join(isoDir, 'master.key'),
        rpId: '127.0.0.1',
        rpOrigin: 'http://127.0.0.1',
        cookieSecure: false,
        safetyLockDefaultSeconds: 120,
      },
      {
        onLocalDataErased: () => {
          eraseCallbackFired = true;
        },
      },
    );

    await new Promise<void>((resolve) => {
      isoCtx.server.listen(0, '127.0.0.1', resolve);
    });
    const addr = isoCtx.server.address();
    assert.ok(addr && typeof addr === 'object');
    const isoUrl = `http://127.0.0.1:${addr.port}`;

    let stubAclServer: ReturnType<typeof createServer> | null = null;
    let setupProxyServer: ReturnType<typeof createServer> | null = null;

    try {
      const setupToken = readFileSync(isoCtx.config.setupTokenPath, 'utf8').trim();
      const adm1Jar = new CookieJar();
      const bootRes = await apiRequest<{
        totpSetup: { secret: string };
      }>(isoUrl, '/api/auth/bootstrap', {
        method: 'POST',
        jar: adm1Jar,
        body: {
          loginName: 'praowner1',
          password: 'OwnerStrongPassword!2026',
          setupToken,
        },
      });
      assert.equal(bootRes.status, 201, bootRes.rawText);
      const adm1Wallet = new TotpWallet(bootRes.data.totpSetup.secret);

      const adm1Verify = await apiRequest<{ enabled: boolean }>(isoUrl, '/api/auth/totp/verify', {
        method: 'POST',
        jar: adm1Jar,
        body: { code: adm1Wallet.nextCode() },
      });
      assert.equal(adm1Verify.status, 200);
      assert.equal(adm1Verify.data.enabled, true);

      // Enroll a second admin wallet for step-up budgets without repeating single-use TOTP slots
      const makeExtraAdmin = async (
        creatorJar: CookieJar,
        creatorWallet: TotpWallet,
        name: string,
      ): Promise<{ jar: CookieJar; wallet: TotpWallet }> => {
        const cr = await apiRequest(isoUrl, '/api/users', {
          method: 'POST',
          jar: creatorJar,
          body: {
            loginName: name,
            password: 'OwnerStrongPassword!2026',
            role: 'Administrator',
            stepUp: { totpCode: creatorWallet.nextCode() },
          },
        });
        assert.equal(cr.status, 201, cr.rawText);
        const jar = new CookieJar();
        const lg = await apiRequest(isoUrl, '/api/auth/login', {
          method: 'POST',
          jar,
          body: { loginName: name, password: 'OwnerStrongPassword!2026' },
        });
        assert.equal(lg.status, 200);
        const ts = await apiRequest<{ secret: string }>(isoUrl, '/api/auth/totp/setup', {
          method: 'POST',
          jar,
        });
        assert.equal(ts.status, 200);
        const wallet = new TotpWallet(ts.data.secret);
        const vr = await apiRequest(isoUrl, '/api/auth/totp/verify', {
          method: 'POST',
          jar,
          body: { code: wallet.nextCode() },
        });
        assert.equal(vr.status, 200);
        return { jar, wallet };
      };

      const adm2 = await makeExtraAdmin(adm1Jar, adm1Wallet, 'praowner2');
      const admRate = await makeExtraAdmin(adm1Jar, adm1Wallet, 'prarate1');
      const adm3 = await makeExtraAdmin(adm2.jar, adm2.wallet, 'praowner3');
      const adm4 = await makeExtraAdmin(adm3.jar, adm3.wallet, 'praowner4');
      const admErase = await makeExtraAdmin(adm3.jar, adm3.wallet, 'praerase1');

      // CSRF refusal on all new Code PR A mutating routes
      for (const routePath of [
        '/api/accounts/oci-keys/generate',
        '/api/setup/tailscale/acl-audit',
        '/api/security/erase-local-data',
      ]) {
        const csrfDenied = await apiRequest(isoUrl, routePath, {
          method: 'POST',
          jar: adm2.jar,
          includeCsrf: false,
          body: {},
        });
        assert.equal(csrfDenied.status, 403, `Expected CSRF 403 on ${routePath}`);
      }
      const aclPutCsrfDenied = await apiRequest(isoUrl, '/api/setup/tailscale/acl-config', {
        method: 'PUT',
        jar: adm2.jar,
        includeCsrf: false,
        body: {},
      });
      assert.equal(aclPutCsrfDenied.status, 403);

      // Rate-limited on OCI key generation (non-destructive action succeeds without 2FA, 11th call is 429)
      for (let attempt = 1; attempt <= 10; attempt += 1) {
        const probe = await apiRequest(isoUrl, '/api/accounts/oci-keys/generate', {
          method: 'POST',
          jar: admRate.jar,
          body: {},
        });
        assert.equal(probe.status, 201);
      }
      const rateLimitedKeygen = await apiRequest(isoUrl, '/api/accounts/oci-keys/generate', {
        method: 'POST',
        jar: admRate.jar,
        body: {},
      });
      assert.equal(rateLimitedKeygen.status, 429);

      // 1. In-dktx OCI RSA key generation: step-up required, private key stays encrypted inside server DB, never returned
      const genRes = await apiRequest<{ key: GeneratedOciKeySummary }>(
        isoUrl,
        '/api/accounts/oci-keys/generate',
        {
          method: 'POST',
          jar: adm2.jar,
          body: { stepUp: { totpCode: adm2.wallet.nextCode() } },
        },
      );
      assert.equal(genRes.status, 201, genRes.rawText);
      assert.equal(genRes.rawText.includes('PRIVATE KEY'), false);
      assert.match(genRes.data.key.publicKeyPem, /BEGIN PUBLIC KEY/);
      assert.match(genRes.data.key.fingerprint, /^([0-9a-f]{2}:){15}[0-9a-f]{2}$/);

      const createdAccRes = await apiRequest<{ account: OracleAccountSummary }>(
        isoUrl,
        '/api/accounts',
        {
          method: 'POST',
          jar: adm4.jar,
          body: {
            label: 'OCI InAppKey Tenancy',
            providerMode: 'oci',
            privilegeMode: 'read_only',
            tenancyOcid: 'ocid1.tenancy.oc1..inappkey123',
            userOcid: 'ocid1.user.oc1..inappkey456',
            homeRegion: 'ap-singapore-1',
            keyFingerprint: genRes.data.key.fingerprint,
            generatedKeyId: genRes.data.key.keyId,
            stepUp: {
              totpCode: adm4.wallet.nextCode(),
              typedConfirmation: 'OCI InAppKey Tenancy',
            },
          },
        },
      );
      assert.equal(createdAccRes.status, 201, createdAccRes.rawText);
      assert.equal(createdAccRes.data.account.hasPrivateKey, true);
      assert.equal(createdAccRes.data.account.keyFingerprint, genRes.data.key.fingerprint);

      const storedCreds = isoCtx.repos.oracleAccounts.getDecryptedAccountCredentials(
        createdAccRes.data.account.id,
      );
      assert.ok(storedCreds?.privateKeyPem?.includes('BEGIN PRIVATE KEY'));

      // Replay of consumed generatedKeyId must fail cleanly
      const replayAccRes = await apiRequest(isoUrl, '/api/accounts', {
        method: 'POST',
        jar: adm4.jar,
        body: {
          label: 'Replay Key Tenancy',
          providerMode: 'oci',
          privilegeMode: 'read_only',
          tenancyOcid: 'ocid1.tenancy.oc1..replay123',
          userOcid: 'ocid1.user.oc1..replay456',
          homeRegion: 'ap-singapore-1',
          keyFingerprint: genRes.data.key.fingerprint,
          generatedKeyId: genRes.data.key.keyId,
        },
      });
      assert.equal(replayAccRes.status, 400);

      // 2. Mode T Tailscale ACL config + live audit via local HTTP stub
      const cfgGetRes = await apiRequest<TailscaleAclConfigSummary>(
        isoUrl,
        '/api/setup/tailscale/acl-config?gamePorts=80,44405',
        { jar: adm4.jar },
      );
      assert.equal(cfgGetRes.status, 200, cfgGetRes.rawText);
      assert.match(cfgGetRes.data.generatedAclJson, /"tag:mgmt"/);
      assert.match(cfgGetRes.data.generatedAclJson, /"tag:game"/);
      assert.match(cfgGetRes.data.generatedAclJson, /"autogroup:shared"/);

      const aclToken = 'stub-acl-audit-token-pra-999';
      const cfgPutRes = await apiRequest<TailscaleAclConfigSummary>(
        isoUrl,
        '/api/setup/tailscale/acl-config',
        {
          method: 'PUT',
          jar: adm4.jar,
          body: {
            ownerIdentity: 'owner@example.com',
            tailnet: 'example.ts.net',
            apiToken: aclToken,
            gamePorts: ['80', '443', '44405'],
            stepUp: {
              totpCode: adm4.wallet.nextCode(),
              typedConfirmation: 'tailscale-acl',
            },
          },
        },
      );
      assert.equal(cfgPutRes.status, 200, cfgPutRes.rawText);
      assert.equal(cfgPutRes.data.hasApiToken, true);
      assert.equal(cfgPutRes.rawText.includes(aclToken), false);

      // Owner identity validation runs BEFORE outbound fetch on acl-audit
      const badOwnerAudit = await apiRequest(isoUrl, '/api/setup/tailscale/acl-audit', {
        method: 'POST',
        jar: adm4.jar,
        body: { ownerIdentity: '*', apiToken: aclToken },
      });
      assert.equal(badOwnerAudit.status, 400);

      let serveSafeAcl = false;
      stubAclServer = createServer((req, res) => {
        assert.equal(req.url, '/api/v2/tailnet/example.ts.net/acl');
        assert.equal(req.headers.authorization, `Bearer ${aclToken}`);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        if (!serveSafeAcl) {
          res.end(
            JSON.stringify({
              tagOwners: { 'tag:mgmt': ['autogroup:owner'] },
              acls: [{ action: 'accept', src: ['autogroup:member'], dst: ['*:22'] }],
            }),
          );
          return;
        }
        res.end(cfgPutRes.data.generatedAclJson);
      });
      await new Promise<void>((resolve) => stubAclServer!.listen(0, '127.0.0.1', resolve));
      const stubAclAddr = stubAclServer.address();
      assert.ok(stubAclAddr && typeof stubAclAddr === 'object');

      const setupServices: AppServices = {
        config: { ...isoCtx.config, tailnetSuffix: 'example.ts.net' },
        repos: isoCtx.repos,
        vault: isoCtx.vault,
        alertEngine: isoCtx.alertEngine,
        syncWorker: isoCtx.syncWorker,
        safetyLocks: isoCtx.safetyLocks,
        hnmoBridge: new HnmoBridgeClient({ allowedTailnetSuffix: 'example.ts.net' }),
        sshTickets: isoCtx.sshTickets,
        loginLimiter: new SlidingRateLimiter(),
        stepUpLimiter: new SlidingRateLimiter(),
      };
      const setupApp = express();
      setupApp.use(express.json());
      setupApp.use(
        '/api/setup',
        createSetupRouter(setupServices, {
          tailscaleApiBaseUrl: `http://127.0.0.1:${stubAclAddr.port}`,
        }),
      );
      setupProxyServer = createServer(setupApp);
      await new Promise<void>((resolve) => setupProxyServer!.listen(0, '127.0.0.1', resolve));
      const setupProxyAddr = setupProxyServer.address();
      assert.ok(setupProxyAddr && typeof setupProxyAddr === 'object');
      const setupProxyUrl = `http://127.0.0.1:${setupProxyAddr.port}`;

      const warnAuditRes = await apiRequest<TailscaleAclAuditResult>(
        setupProxyUrl,
        '/api/setup/tailscale/acl-audit',
        { method: 'POST', jar: adm3.jar, body: {} },
      );
      assert.equal(warnAuditRes.status, 200, warnAuditRes.rawText);
      assert.equal(warnAuditRes.data.safe, false);
      assert.ok(warnAuditRes.data.findings.some((f) => f.severity === 'critical'));

      serveSafeAcl = true;
      const passAuditRes = await apiRequest<TailscaleAclAuditResult>(
        setupProxyUrl,
        '/api/setup/tailscale/acl-audit',
        { method: 'POST', jar: adm3.jar, body: {} },
      );
      assert.equal(passAuditRes.status, 200, passAuditRes.rawText);
      assert.equal(passAuditRes.data.safe, true);

      const statusRes = await apiRequest<SetupChecklistStatus>(
        isoUrl,
        '/api/setup/status',
        { jar: adm3.jar },
      );
      assert.equal(statusRes.status, 200);
      assert.equal(statusRes.data.tailscale.aclTokenConfigured, true);
      assert.equal(statusRes.data.tailscale.aclAuditSafe, true);
      assert.ok(Array.isArray(statusRes.data.localSecurity?.folders));

      // 3. Folder status + Erase Local Data (typed confirmation + 2FA)
      const folderStatusRes = await apiRequest<LocalStorageSecurityStatus>(
        isoUrl,
        '/api/security/folder-status',
        { jar: adm3.jar },
      );
      assert.equal(folderStatusRes.status, 200);
      assert.ok(folderStatusRes.data.folders.length >= 1);

      const noConfirmErase = await apiRequest<{ requiresTypedConfirmation?: boolean }>(
        isoUrl,
        '/api/security/erase-local-data',
        {
          method: 'POST',
          jar: admErase.jar,
          body: { stepUp: { totpCode: admErase.wallet.currentStepCode() } },
        },
      );
      assert.equal(noConfirmErase.status, 400);
      assert.equal(noConfirmErase.data.requiresTypedConfirmation, true);

      assert.equal(existsSync(isoCtx.config.dbPath), true);

      const prevEnvMasterKey = process.env.DKTX_MASTER_KEY;
      process.env.DKTX_MASTER_KEY = Buffer.alloc(32, 7).toString('base64');
      let eraseRes: HttpResponse<{
        ok: boolean;
        wipedFiles: string[];
        masterKeyFromEnv: boolean;
        warnings: string[];
      }>;
      try {
        eraseRes = await apiRequest(
          isoUrl,
          '/api/security/erase-local-data',
          {
            method: 'POST',
            jar: admErase.jar,
            body: {
              stepUp: {
                totpCode: admErase.wallet.nextCode(),
                typedConfirmation: 'erase-local-data',
              },
            },
          },
        );
      } finally {
        if (prevEnvMasterKey === undefined) delete process.env.DKTX_MASTER_KEY;
        else process.env.DKTX_MASTER_KEY = prevEnvMasterKey;
      }

      assert.equal(eraseRes.status, 200, eraseRes.rawText);
      assert.equal(eraseRes.data.ok, true);
      assert.equal(eraseRes.data.masterKeyFromEnv, true);
      assert.ok(eraseRes.data.warnings.some((w) => /DKTX_MASTER_KEY/i.test(w)));
      assert.ok(eraseRes.data.wipedFiles.includes('dktx.sqlite'));
      assert.ok(eraseRes.data.wipedFiles.includes('master.key'));
      assert.equal(existsSync(isoCtx.config.dbPath), false);
      assert.equal(existsSync(`${isoCtx.config.dbPath}-wal`), false);
      assert.equal(existsSync(`${isoCtx.config.dbPath}-shm`), false);
      assert.equal(existsSync(isoCtx.config.masterKeyPath), false);
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(eraseCallbackFired, true);
    } finally {
      if (setupProxyServer) {
        await new Promise<void>((resolve) => setupProxyServer!.close(() => resolve()));
      }
      if (stubAclServer) {
        await new Promise<void>((resolve) => stubAclServer!.close(() => resolve()));
      }
      await isoCtx.close();
      rmSync(isoDir, { recursive: true, force: true });
    }
  });
});

describe('Simple Mode Security Integration (Helper SSH Ticket & Audited Region Apply)', () => {
  let tmpDir: string;
  let ctx: DktxAppContext;
  let baseUrl: string;

  before(async () => {
    tmpDir = mkdtempSync(join(tmpdir(), 'dktx-simple-sec-test-'));
    ctx = createApp({
      host: '127.0.0.1',
      port: 0,
      dataDir: tmpDir,
      dbPath: join(tmpDir, 'dktx.sqlite'),
      masterKeyPath: join(tmpDir, 'master.key'),
      rpId: '127.0.0.1',
      rpOrigin: 'http://127.0.0.1',
      cookieSecure: false,
    });
    await new Promise<void>((resolve) => ctx.server.listen(0, '127.0.0.1', resolve));
    const addr = ctx.server.address();
    assert.ok(addr && typeof addr === 'object');
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    await ctx.close();
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it('issues helper-ssh-ticket without extra 2FA, ignores browser-supplied target, and audits applied region suggestions', async () => {
    const setupToken = readFileSync(ctx.config.setupTokenPath, 'utf8').trim();
    const jar = new CookieJar();
    const bootRes = await apiRequest(baseUrl, '/api/auth/bootstrap', {
      method: 'POST',
      jar,
      body: {
        loginName: 'secadmin',
        password: 'TestSecAdmin!2026',
        setupToken,
      },
    });
    assert.equal(bootRes.status, 201, bootRes.rawText);

    const setupTotp = await apiRequest<{ secret: string }>(baseUrl, '/api/auth/totp/setup', {
      method: 'POST',
      jar,
    });
    assert.equal(setupTotp.status, 200);
    const wallet = new TotpWallet(setupTotp.data.secret);
    const verifyTotp = await apiRequest(baseUrl, '/api/auth/totp/verify', {
      method: 'POST',
      jar,
      body: { code: wallet.nextCode() },
    });
    assert.equal(verifyTotp.status, 200);

    const seedRes = await apiRequest(baseUrl, '/api/accounts/seed-sandbox', {
      method: 'POST',
      jar,
      body: { stepUp: { totpCode: wallet.nextCode(), typedConfirmation: 'sandbox' } },
    });
    assert.equal(seedRes.status, 201, seedRes.rawText);

    const dashRes = await apiRequest<DashboardSummary>(baseUrl, '/api/dashboard', { jar });
    assert.equal(dashRes.status, 200);
    const linuxInst = dashRes.data.instances.find((i) => i.osType === 'linux')!;
    const acc = dashRes.data.accounts[0]!;

    // 1. Public key endpoint exposes non-secret Ed25519 SPKI PEM + keyId
    const pubKeyRes = await apiRequest<{ ok: boolean; keyId: string; publicKeyPem: string }>(
      baseUrl,
      '/api/helper-ticket-public-key',
    );
    assert.equal(pubKeyRes.status, 200);
    assert.match(pubKeyRes.data.keyId, /^[0-9a-f]{16}$/);
    assert.match(pubKeyRes.data.publicKeyPem, /BEGIN PUBLIC KEY/);

    // 2. Helper SSH ticket succeeds without 2FA step-up and ignores browser-supplied target
    const noStepUp = await apiRequest<{ ticket: { targetHost?: string; port?: number } }>(
      baseUrl,
      `/api/instances/${linuxInst.id}/helper-ssh-ticket`,
      {
        method: 'POST',
        jar,
        body: { host: '198.51.100.99', port: 9999, username: 'attacker' },
      },
    );
    assert.equal(noStepUp.status, 200);
    assert.ok(noStepUp.data.ticket);
    assert.notEqual(noStepUp.data.ticket.targetHost, '198.51.100.99');

    const createRegRes = await apiRequest(baseUrl, '/api/users', {
      method: 'POST',
      jar,
      body: {
        loginName: 'regionadmin',
        password: 'TestRegionAdmin!2026',
        role: 'Administrator',
        stepUp: { totpCode: wallet.nextCode(), typedConfirmation: 'regionadmin' },
      },
    });
    assert.equal(createRegRes.status, 201, createRegRes.rawText);
    const regJar = new CookieJar();
    const loginRegRes = await apiRequest(baseUrl, '/api/auth/login', {
      method: 'POST',
      jar: regJar,
      body: {
        loginName: 'regionadmin',
        password: 'TestRegionAdmin!2026',
        deviceLabel: 'regionadmin-agent',
      },
    });
    assert.equal(loginRegRes.status, 200);
    const setupRegTotp = await apiRequest<{ secret: string }>(baseUrl, '/api/auth/totp/setup', {
      method: 'POST',
      jar: regJar,
    });
    assert.equal(setupRegTotp.status, 200);
    const regWallet = new TotpWallet(setupRegTotp.data.secret);
    const verifyRegTotp = await apiRequest(baseUrl, '/api/auth/totp/verify', {
      method: 'POST',
      jar: regJar,
      body: { code: regWallet.nextCode() },
    });
    assert.equal(verifyRegTotp.status, 200);
    const regAdmin = { jar: regJar, wallet: regWallet };

    const createTunnelRes = await apiRequest(baseUrl, '/api/users', {
      method: 'POST',
      jar: regAdmin.jar,
      body: {
        loginName: 'tunneladmin',
        password: 'TestTunnelAdmin!2026',
        role: 'Administrator',
        stepUp: { totpCode: regAdmin.wallet.nextCode(), typedConfirmation: 'tunneladmin' },
      },
    });
    assert.equal(createTunnelRes.status, 201, createTunnelRes.rawText);
    const tunJar = new CookieJar();
    assert.equal(
      (
        await apiRequest(baseUrl, '/api/auth/login', {
          method: 'POST',
          jar: tunJar,
          body: {
            loginName: 'tunneladmin',
            password: 'TestTunnelAdmin!2026',
            deviceLabel: 'tunneladmin-agent',
          },
        })
      ).status,
      200,
    );
    const setupTunTotp = await apiRequest<{ secret: string }>(baseUrl, '/api/auth/totp/setup', {
      method: 'POST',
      jar: tunJar,
    });
    const tunWallet = new TotpWallet(setupTunTotp.data.secret);
    assert.equal(
      (
        await apiRequest(baseUrl, '/api/auth/totp/verify', {
          method: 'POST',
          jar: tunJar,
          body: { code: tunWallet.nextCode() },
        })
      ).status,
      200,
    );
    const tunnelAdmin = { jar: tunJar, wallet: tunWallet };

    // 3. Valid 2FA issues signed ticket with SERVER-CHOSEN host/port/username, ignoring spoofed body target
    const ticketRes = await apiRequest<{
      ticket: string;
      keyId: string;
      connectInfo: { instanceId: string; host: string; port: number; username: string };
    }>(baseUrl, `/api/instances/${linuxInst.id}/helper-ssh-ticket`, {
      method: 'POST',
      jar: tunnelAdmin.jar,
      body: {
        host: '198.51.100.99',
        port: 9999,
        username: 'attacker',
        instanceId: 'other-id',
        stepUp: { totpCode: tunnelAdmin.wallet.nextCode() },
      },
    });
    assert.equal(ticketRes.status, 200, ticketRes.rawText);
    assert.equal(ticketRes.data.keyId, pubKeyRes.data.keyId);
    assert.equal(ticketRes.data.connectInfo.instanceId, linuxInst.id);
    assert.notEqual(ticketRes.data.connectInfo.host, '198.51.100.99');
    assert.equal(ticketRes.data.connectInfo.username, linuxInst.sshUsername);

    // 3b. Admin-tunnel ticket ALSO requires server 2FA step-up, binds server-chosen host & port, and audits
    const tunnelTicketRes = await apiRequest<{
      ticket: string;
      keyId: string;
      connectInfo: { instanceId: string; host: string; port: number; username: string; remoteAdminPort: number };
    }>(baseUrl, `/api/instances/${linuxInst.id}/helper-admin-tunnel-ticket`, {
      method: 'POST',
      jar: tunnelAdmin.jar,
      body: {
        host: '198.51.100.99',
        sshPort: 9999,
        username: 'attacker',
        remoteAdminPort: 8098,
        stepUp: { totpCode: tunnelAdmin.wallet.nextCode() },
      },
    });
    assert.equal(tunnelTicketRes.status, 200, tunnelTicketRes.rawText);
    assert.equal(tunnelTicketRes.data.connectInfo.remoteAdminPort, 8098);
    assert.notEqual(tunnelTicketRes.data.connectInfo.host, '198.51.100.99');
    assert.ok(ctx.helperSshTickets?.verify(tunnelTicketRes.data.ticket, 'admin_tunnel'));
    assert.equal(ctx.helperSshTickets?.verify(tunnelTicketRes.data.ticket, 'ssh'), null);

    const auditEntries = ctx.repos.audit.list(50).entries;
    assert.ok(
      auditEntries.some(
        (e) => e.operation === 'instance:helper_ssh_ticket' && e.targetId === linuxInst.id,
      ),
    );
    assert.ok(
      auditEntries.some(
        (e) => e.operation === 'instance:helper_admin_tunnel_ticket' && e.targetId === linuxInst.id,
      ),
    );

    // 4. Region suggestion stays intact on plain GET reads and apply merges with user-added regions
    const suggestionJson = JSON.stringify({
      suggestedRegions: [acc.homeRegion, 'ap-tokyo-1'],
      suggestedHomeRegion: null,
      missingRegions: ['ap-tokyo-1'],
      detectedAt: new Date().toISOString(),
    });
    ctx.repos.kvConfig.set(`region_suggestion:${acc.id}`, suggestionJson, false);

    // Also add an already-monitored stale suggestion case to prove GET /api/accounts NEVER deletes kvConfig
    const userAddedRegion = 'us-phoenix-1';
    ctx.repos.oracleAccounts.updateAccount(acc.id, {
      regions: Array.from(new Set([...acc.regions, userAddedRegion])),
    });
    const listBefore = await apiRequest<{ accounts: OracleAccountSummary[] }>(baseUrl, '/api/accounts', { jar });
    const accView = listBefore.data.accounts.find((a) => a.id === acc.id)!;
    assert.deepEqual(accView.regionSuggestion?.missingRegions, ['ap-tokyo-1']);
    assert.equal(ctx.repos.kvConfig.get(`region_suggestion:${acc.id}`), suggestionJson);

    // Even when a suggestion has zero missing regions left, plain GET read must NOT delete kvConfig
    const emptyMissingJson = JSON.stringify({
      suggestedRegions: acc.regions,
      suggestedHomeRegion: null,
      missingRegions: [],
      detectedAt: new Date().toISOString(),
    });
    ctx.repos.kvConfig.set(`region_suggestion:${acc.id}`, emptyMissingJson, false);
    await apiRequest<{ accounts: OracleAccountSummary[] }>(baseUrl, '/api/accounts', { jar });
    assert.equal(ctx.repos.kvConfig.get(`region_suggestion:${acc.id}`), emptyMissingJson);

    const applyRes = await apiRequest<{ account: OracleAccountSummary; removedRegions?: string[] }>(
      baseUrl,
      `/api/accounts/${acc.id}/discover-regions`,
      {
        method: 'POST',
        jar: regAdmin.jar,
        body: {
          apply: true,
          stepUp: {
            totpCode: regAdmin.wallet.nextCode(),
            typedConfirmation: acc.label,
          },
        },
      },
    );
    assert.equal(applyRes.status, 200, applyRes.rawText);
    assert.ok(applyRes.data.account.regions.includes(userAddedRegion), 'user-added region must be preserved on apply');
    assert.deepEqual(applyRes.data.removedRegions, []);
    assert.equal(ctx.repos.kvConfig.get(`region_suggestion:${acc.id}`), null);
    assert.ok(
      ctx.repos.audit
        .list(50)
        .entries.some((e) => e.operation === 'oci.account.regions_apply' && e.targetId === acc.id),
    );
  });
});

describe('Region Apply Concurrency & Replace Mode', () => {
  let tmpDir: string;
  let ctx: DktxAppContext;
  let baseUrl: string;

  before(async () => {
    tmpDir = mkdtempSync(join(tmpdir(), 'dktx-region-apply-test-'));
    ctx = createApp({
      host: '127.0.0.1',
      port: 0,
      dataDir: tmpDir,
      dbPath: join(tmpDir, 'dktx.sqlite'),
      masterKeyPath: join(tmpDir, 'master.key'),
      rpId: '127.0.0.1',
      rpOrigin: 'http://127.0.0.1',
      cookieSecure: false,
    });
    await new Promise<void>((resolve) => ctx.server.listen(0, '127.0.0.1', resolve));
    const addr = ctx.server.address();
    assert.ok(addr && typeof addr === 'object');
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    await ctx.close();
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it('re-reads concurrent region additions before applying and drops extra regions when replace: true', async () => {
    const setupToken = readFileSync(ctx.config.setupTokenPath, 'utf8').trim();
    const jar = new CookieJar();
    const bootRes = await apiRequest(baseUrl, '/api/auth/bootstrap', {
      method: 'POST',
      jar,
      body: {
        loginName: 'regionreplaceadmin',
        password: 'TestRegionReplace!2026',
        setupToken,
      },
    });
    assert.equal(bootRes.status, 201, bootRes.rawText);

    const setupTotp = await apiRequest<{ secret: string }>(baseUrl, '/api/auth/totp/setup', {
      method: 'POST',
      jar,
    });
    assert.equal(setupTotp.status, 200);
    const wallet = new TotpWallet(setupTotp.data.secret);
    const verifyTotp = await apiRequest(baseUrl, '/api/auth/totp/verify', {
      method: 'POST',
      jar,
      body: { code: wallet.nextCode() },
    });
    assert.equal(verifyTotp.status, 200);

    const userAddedRegion = 'us-phoenix-1';
    const concurrentRegion = 'eu-milan-1';
    const acc = ctx.repos.oracleAccounts.createAccount({
      label: 'Concurrency Test Account',
      tenancyOcid: 'ocid1.tenancy.oc1..mockconcurrent1',
      userOcid: 'ocid1.user.oc1..mockconcurrent1',
      homeRegion: 'ap-singapore-1',
      regions: ['ap-singapore-1', userAddedRegion],
      keyFingerprint: '00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff',
      privilegeMode: 'operator',
      providerMode: 'sandbox_mock',
    });

    const origGetDecrypted = ctx.repos.oracleAccounts.getDecryptedAccountCredentials.bind(
      ctx.repos.oracleAccounts,
    );
    let injectedConcurrent = false;
    ctx.repos.oracleAccounts.getDecryptedAccountCredentials = (accountId: string) => {
      const result = origGetDecrypted(accountId);
      if (accountId === acc.id && !injectedConcurrent) {
        injectedConcurrent = true;
        const current = ctx.repos.oracleAccounts.getAccountById(acc.id)!;
        ctx.repos.oracleAccounts.updateAccount(acc.id, {
          regions: Array.from(new Set([...current.regions, concurrentRegion])),
        });
      }
      return result;
    };

    try {
      const mergeRaceRes = await apiRequest<{
        account: OracleAccountSummary;
        addedRegions?: string[];
        removedRegions?: string[];
      }>(baseUrl, `/api/accounts/${acc.id}/discover-regions`, {
        method: 'POST',
        jar,
        body: {
          apply: true,
          stepUp: {
            totpCode: wallet.nextCode(),
            typedConfirmation: acc.label,
          },
        },
      });
      assert.equal(mergeRaceRes.status, 200, mergeRaceRes.rawText);
      assert.equal(injectedConcurrent, true);
      assert.ok(
        mergeRaceRes.data.account.regions.includes(concurrentRegion),
        'region added concurrently between initial read and write must survive merge apply',
      );
      assert.ok(mergeRaceRes.data.account.regions.includes(userAddedRegion));
      assert.ok(mergeRaceRes.data.account.regions.includes('ap-sydney-1'));
      assert.deepEqual(mergeRaceRes.data.removedRegions, []);
    } finally {
      ctx.repos.oracleAccounts.getDecryptedAccountCredentials = origGetDecrypted;
    }

    const replaceRes = await apiRequest<{
      account: OracleAccountSummary;
      addedRegions?: string[];
      removedRegions?: string[];
    }>(baseUrl, `/api/accounts/${acc.id}/discover-regions`, {
      method: 'POST',
      jar,
      body: {
        apply: true,
        replace: true,
        stepUp: {
          totpCode: wallet.nextCode(),
          typedConfirmation: acc.label,
        },
      },
    });
    assert.equal(replaceRes.status, 200, replaceRes.rawText);
    assert.equal(replaceRes.data.account.regions.includes(userAddedRegion), false);
    assert.equal(replaceRes.data.account.regions.includes(concurrentRegion), false);
    assert.ok(replaceRes.data.removedRegions?.includes(userAddedRegion));
    assert.ok(replaceRes.data.removedRegions?.includes(concurrentRegion));
    assert.ok(replaceRes.data.account.regions.includes('ap-singapore-1'));
    assert.ok(replaceRes.data.account.regions.includes('ap-sydney-1'));
    const replaceAudit = ctx.repos.audit
      .list(50)
      .entries.find(
        (e) =>
          e.operation === 'oci.account.regions_apply' &&
          e.targetId === acc.id &&
          (JSON.parse(e.detailsJson || '{}') as Record<string, unknown>)?.replaceMode === true,
      );
    assert.ok(replaceAudit, 'replaceMode: true must be recorded in audit log');
  });
});

describe('Own-PC Proxy Spoofing Guard & Confirm-Only Destructive Policy', () => {
  it('treats loopback requests with forwarding headers or foreign Host as remote devices, and enforces server-side typed confirmation without per-action 2FA', async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), 'dktx-ownpc-'));
    const dataDir = join(tmpDir, 'data');
    mkdirSync(dataDir, { recursive: true });
    const ctx = createApp({
      host: '127.0.0.1',
      port: 0,
      dataDir,
      dbPath: join(dataDir, 'dktx.sqlite'),
      masterKeyPath: join(dataDir, 'master.key'),
      setupTokenPath: join(dataDir, 'bootstrap.token'),
      rpId: 'localhost',
      rpOrigin: 'http://localhost',
      localHelperPort: 47390,
      localHelperToken: 'helper-bridge-token-abcdef0123456789',
      syncIntervalMs: 600_000,
    });

    await new Promise<void>((resolve) => ctx.server.listen(0, '127.0.0.1', resolve));
    const addr = ctx.server.address();
    assert.ok(addr && typeof addr === 'object');
    const boundPort = addr.port;
    const baseUrl = `http://127.0.0.1:${boundPort}`;

    try {
      const unauth = await apiRequest(baseUrl, '/api/setup/local-helper-bridge');
      assert.equal(unauth.status, 401);

      const setupToken = readFileSync(ctx.config.setupTokenPath, 'utf8').trim();
      const jar = new CookieJar();
      const boot = await apiRequest(baseUrl, '/api/auth/bootstrap', {
        method: 'POST',
        jar,
        body: { setupToken, loginName: 'ownpcadmin', password: 'StrongOwnPcPass!2026' },
      });
      assert.equal(boot.status, 201);

      // Direct loopback -> ownPc=true & local helper bridge available
      const directMe = await apiRequest<{ ownPc?: boolean }>(baseUrl, '/api/auth/me', { jar });
      assert.equal(directMe.status, 200);
      assert.equal(directMe.data.ownPc, true);

      const directBridge = await apiRequest<{ available: boolean; port?: number; pairingToken?: string }>(
        baseUrl,
        '/api/setup/local-helper-bridge',
        { jar },
      );
      assert.equal(directBridge.status, 200);
      assert.equal(directBridge.data.available, true);
      assert.equal(directBridge.data.port, 47390);
      assert.equal(directBridge.data.pairingToken, 'helper-bridge-token-abcdef0123456789');
      assert.equal(directBridge.headers.get('cache-control'), 'no-store');

      // Loopback with forwarding header (e.g. tailscale serve / reverse proxy) -> ownPc=false
      const forwardHeaders: Array<Record<string, string>> = [
        { 'X-Forwarded-For': '100.64.0.99' },
        { Forwarded: 'for=100.64.0.99' },
        { 'Tailscale-User-Login': 'remote@example.com' },
      ];
      for (const hdr of forwardHeaders) {
        const proxiedMe = await apiRequest<{ ownPc?: boolean }>(baseUrl, '/api/auth/me', {
          jar,
          headers: hdr,
        });
        assert.equal(proxiedMe.status, 200);
        assert.equal(proxiedMe.data.ownPc, false);

        const proxiedBridge = await apiRequest<{ available: boolean }>(
          baseUrl,
          '/api/setup/local-helper-bridge',
          { jar, headers: hdr },
        );
        assert.equal(proxiedBridge.status, 200);
        assert.equal(proxiedBridge.data.available, false);
      }

      // Loopback with foreign Host header -> 403 Host check
      const foreignHostRes = await new Promise<{ statusCode: number }>((resolve, reject) => {
        const req = httpRequest(
          {
            host: '127.0.0.1',
            port: boundPort,
            path: '/api/auth/me',
            method: 'GET',
            headers: { Host: 'evil.example.ts.net', Cookie: jar.header() },
          },
          (res) => {
            res.resume();
            resolve({ statusCode: res.statusCode ?? 0 });
          },
        );
        req.on('error', reject);
        req.end();
      });
      assert.equal(foreignHostRes.statusCode, 403);

      // Destructive action checks typed confirmation on server without requiring per-action 2FA
      const seedRes = await apiRequest<{ accounts: OracleAccountSummary[] }>(
        baseUrl,
        '/api/accounts/seed-sandbox',
        { method: 'POST', jar, body: { stepUp: { typedConfirmation: 'sandbox' } } },
      );
      assert.equal(seedRes.status, 201, seedRes.rawText);
      const opAcc = seedRes.data.accounts.find((a) => a.privilegeMode === 'operator');
      assert.ok(opAcc);
      const inst = ctx.repos.instances
        .listInstances()
        .find((i) => i.oracleAccountId === opAcc.id);
      assert.ok(inst);

      const wrongConfirm = await apiRequest(baseUrl, `/api/instances/${inst.id}/power`, {
        method: 'POST',
        jar,
        body: { action: 'SOFTSTOP', stepUp: { typedConfirmation: 'WrongName' } },
      });
      assert.equal(wrongConfirm.status, 428);

      const okConfirm = await apiRequest(baseUrl, `/api/instances/${inst.id}/power`, {
        method: 'POST',
        jar,
        body: { action: 'SOFTSTOP', stepUp: { typedConfirmation: inst.displayName } },
      });
      assert.equal(okConfirm.status, 200, okConfirm.rawText);

      // 1. Own-PC login without TOTP records mfa_verified = 0 accurately
      const ownPcAdmin = ctx.repos.users.findByLoginName('ownpcadmin')!;
      assert.ok(ownPcAdmin);
      const adminSessionRow = ctx.repos.db
        .prepare('SELECT mfa_verified FROM sessions WHERE user_id = ? ORDER BY created_at DESC LIMIT 1')
        .get(ownPcAdmin.id) as { mfa_verified: number } | undefined;
      assert.ok(adminSessionRow);
      assert.equal(adminSessionRow.mfa_verified, 0);

      // 2. /api/setup/local-helper-bridge: Viewer gets 403; Admin gets 200 + audit log (without token)
      const createViewer = await apiRequest<{ user: UserProfile }>(baseUrl, '/api/users', {
        method: 'POST',
        jar,
        body: {
          loginName: 'helperviewer',
          password: 'TestViewerPass!2026',
          role: 'Viewer',
          stepUp: { typedConfirmation: 'helperviewer' },
        },
      });
      assert.equal(createViewer.status, 201, createViewer.rawText);
      const vJar = new CookieJar();
      assert.equal(
        (
          await apiRequest(baseUrl, '/api/auth/login', {
            method: 'POST',
            jar: vJar,
            body: { loginName: 'helperviewer', password: 'TestViewerPass!2026' },
          })
        ).status,
        200,
      );
      const viewerBridge = await apiRequest(baseUrl, '/api/setup/local-helper-bridge', {
        jar: vJar,
      });
      assert.equal(viewerBridge.status, 403);

      const adminBridge = await apiRequest<{ available: boolean; pairingToken?: string }>(
        baseUrl,
        '/api/setup/local-helper-bridge',
        { jar },
      );
      assert.equal(adminBridge.status, 200);
      assert.equal(adminBridge.data.available, true);
      assert.equal(adminBridge.data.pairingToken, 'helper-bridge-token-abcdef0123456789');
      const bridgeAuditRows = ctx.repos.db
        .prepare("SELECT details_json FROM audit_log WHERE operation = 'setup.local_helper_bridge.read'")
        .all() as Array<{ details_json: string }>;
      assert.ok(bridgeAuditRows.length >= 1);
      assert.equal(
        JSON.stringify(bridgeAuditRows).includes('helper-bridge-token-abcdef0123456789'),
        false,
      );

      // 3. Remote password login: nothing set up -> 403 remote_2fa_required; passkey-only -> requiresTwoFactor ['passkey'] (no session)
      const remoteNo2faLogin = await apiRequest<{ code?: string }>(baseUrl, '/api/auth/login', {
        method: 'POST',
        headers: { 'X-Forwarded-For': '100.64.0.50' },
        body: { loginName: 'helperviewer', password: 'TestViewerPass!2026' },
      });
      assert.equal(remoteNo2faLogin.status, 403);
      assert.equal(remoteNo2faLogin.data.code, 'remote_2fa_required');

      ctx.repos.passkeys.create({
        userId: createViewer.data.user.id,
        credentialId: 'pk-cred-remote-test',
        publicKey: new Uint8Array([1, 2, 3, 4]),
        counter: 0,
        deviceType: 'singleDevice',
        backedUp: false,
        label: 'TestPasskey',
      });
      const pkJar = new CookieJar();
      const remotePkLogin = await apiRequest<{
        authenticated: boolean;
        requiresTwoFactor?: boolean;
        methods?: string[];
      }>(baseUrl, '/api/auth/login', {
        method: 'POST',
        jar: pkJar,
        headers: { 'X-Forwarded-For': '100.64.0.50' },
        body: { loginName: 'helperviewer', password: 'TestViewerPass!2026' },
      });
      assert.equal(remotePkLogin.status, 200);
      assert.equal(remotePkLogin.data.authenticated, false);
      assert.equal(remotePkLogin.data.requiresTwoFactor, true);
      assert.deepEqual(remotePkLogin.data.methods, ['passkey']);
      assert.equal(pkJar.get('dktx_session'), undefined);

      // 4. Remembered remote device invalidated when security stamp rotates (e.g. sessions/revoke-others or password change)
      const setupTotp = await apiRequest<{ secret: string }>(baseUrl, '/api/auth/totp/setup', {
        method: 'POST',
        jar,
      });
      const admWallet = new TotpWallet(setupTotp.data.secret);
      assert.equal(
        (
          await apiRequest(baseUrl, '/api/auth/totp/verify', {
            method: 'POST',
            jar,
            body: { code: admWallet.nextCode() },
          })
        ).status,
        200,
      );
      const remoteTotpJar = new CookieJar();
      const remoteTotpLogin = await apiRequest<{ authenticated: boolean }>(
        baseUrl,
        '/api/auth/login',
        {
          method: 'POST',
          jar: remoteTotpJar,
          headers: { 'X-Forwarded-For': '100.64.0.50' },
          body: {
            loginName: 'ownpcadmin',
            password: 'StrongOwnPcPass!2026',
            totpCode: admWallet.nextCode(),
          },
        },
      );
      assert.equal(remoteTotpLogin.status, 200);
      assert.equal(remoteTotpLogin.data.authenticated, true);
      assert.ok(remoteTotpJar.get('dktx_trusted_device'));

      // Remembered cookie lets next remote login succeed without TOTP
      const rememberedJar = new CookieJar();
      rememberedJar.capture([`dktx_trusted_device=${remoteTotpJar.get('dktx_trusted_device')}`]);
      const rememberedOk = await apiRequest<{ authenticated: boolean }>(
        baseUrl,
        '/api/auth/login',
        {
          method: 'POST',
          jar: rememberedJar,
          headers: { 'X-Forwarded-For': '100.64.0.50' },
          body: { loginName: 'ownpcadmin', password: 'StrongOwnPcPass!2026' },
        },
      );
      assert.equal(rememberedOk.status, 200);
      assert.equal(rememberedOk.data.authenticated, true);

      // Revoke other sessions (sign out everywhere) -> rotates securityStamp -> remembered device rejected!
      assert.equal(
        (
          await apiRequest(baseUrl, '/api/auth/sessions/revoke-others', {
            method: 'POST',
            jar,
            body: {},
          })
        ).status,
        200,
      );
      const staleRememberedJar = new CookieJar();
      staleRememberedJar.capture([`dktx_trusted_device=${remoteTotpJar.get('dktx_trusted_device')}`]);
      const staleRes = await apiRequest<{ authenticated: boolean; requiresTwoFactor?: boolean }>(
        baseUrl,
        '/api/auth/login',
        {
          method: 'POST',
          jar: staleRememberedJar,
          headers: { 'X-Forwarded-For': '100.64.0.50' },
          body: { loginName: 'ownpcadmin', password: 'StrongOwnPcPass!2026' },
        },
      );
      assert.equal(staleRes.status, 200);
      assert.equal(staleRes.data.authenticated, false);
      assert.equal(staleRes.data.requiresTwoFactor, true);
    } finally {
      await ctx.close();
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('PR 22 fixes: external connection-check without publicIp returns not-tested; kick/broadcast require typed name only; boolean flags reject string "false"', async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), 'dktx-pr22-'));
    const ctx = createApp({
      host: '127.0.0.1',
      port: 0,
      dataDir: tmpDir,
      dbPath: join(tmpDir, 'dktx.sqlite'),
      masterKeyPath: join(tmpDir, 'master.key'),
      setupTokenPath: join(tmpDir, 'bootstrap.token'),
      rpId: 'localhost',
      rpOrigin: 'http://localhost',
      syncIntervalMs: 600_000,
    });
    await new Promise<void>((resolve) => ctx.server.listen(0, '127.0.0.1', resolve));
    const addr = ctx.server.address();
    assert.ok(addr && typeof addr === 'object');
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      const setupToken = readFileSync(ctx.config.setupTokenPath, 'utf8').trim();
      const jar = new CookieJar();
      const boot = await apiRequest(baseUrl, '/api/auth/bootstrap', {
        method: 'POST',
        jar,
        body: { setupToken, loginName: 'pr22admin', password: 'StrongPr22Pass!2026' },
      });
      assert.equal(boot.status, 201, boot.rawText);

      const seedRes = await apiRequest<{ accounts: OracleAccountSummary[] }>(
        baseUrl,
        '/api/accounts/seed-sandbox',
        { method: 'POST', jar, body: { stepUp: { typedConfirmation: 'sandbox' } } },
      );
      assert.equal(seedRes.status, 201, seedRes.rawText);
      const opAcc = seedRes.data.accounts.find((a) => a.privilegeMode === 'operator');
      assert.ok(opAcc);
      const inst = ctx.repos.instances
        .listInstances()
        .find((i) => i.oracleAccountId === opAcc.id);
      assert.ok(inst);

      // Force publicIp = null on instance so external check cannot fall back to Tailscale/bridge URL
      ctx.repos.instances.upsertInstance({
        ...inst,
        publicIp: null,
      });

      const pairRes = await apiRequest(baseUrl, `/api/hnmo/${inst.id}/pair`, {
        method: 'POST',
        jar,
        body: {
          bridgeBaseUrl: 'http://100.64.0.10:8080',
          pairingCode: 'PR22-TEST',
          deviceName: 'PR22 Test',
          stepUp: { typedConfirmation: inst.displayName },
        },
      });
      assert.equal(pairRes.status, 200, pairRes.rawText);

      // Item 1: external check without publicIp returns tested: false + notTestedReason
      const extNoIp = await apiRequest<{
        tested?: boolean;
        ok: boolean;
        testedFrom?: string | null;
        notTestedReason?: string | null;
      }>(baseUrl, `/api/hnmo/${inst.id}/connection-check`, {
        method: 'POST',
        jar,
        body: { scope: 'external' },
      });
      assert.equal(extNoIp.status, 200, extNoIp.rawText);
      assert.equal(extNoIp.data.tested, false);
      assert.equal(extNoIp.data.ok, false);
      assert.equal(extNoIp.data.testedFrom, null);
      assert.match(extNoIp.data.notTestedReason ?? '', /no public ip/i);

      // Item 6: string "false" for visible / enabled is rejected with 400 (not coerced to true)
      const badVis = await apiRequest(baseUrl, `/api/hnmo/${inst.id}/action`, {
        method: 'POST',
        jar,
        body: {
          action: 'set-season-visibility',
          season: 's6',
          payload: { visible: 'false' },
        },
      });
      assert.equal(badVis.status, 400, badVis.rawText);

      const badAuto = await apiRequest(baseUrl, `/api/hnmo/${inst.id}/action`, {
        method: 'POST',
        jar,
        body: {
          action: 'set-autostart',
          payload: { enabled: 'false' },
        },
      });
      assert.equal(badAuto.status, 400, badAuto.rawText);

      // Item 2 (Main 01:15): kick-player & broadcast do NOT require typing machine name; emergency-lock still does
      const kickOk = await apiRequest<{ ok: boolean }>(baseUrl, `/api/hnmo/${inst.id}/action`, {
        method: 'POST',
        jar,
        body: {
          action: 'kick-player',
          season: 's6',
          payload: { realm: 's6', playerName: 'Player1' },
        },
      });
      assert.equal(kickOk.status, 200, kickOk.rawText);
      assert.equal(kickOk.data.ok, true);

      const bcastOk = await apiRequest<{ ok: boolean }>(baseUrl, `/api/hnmo/${inst.id}/action`, {
        method: 'POST',
        jar,
        body: {
          action: 'broadcast',
          payload: { message: 'Hello players' },
        },
      });
      assert.equal(bcastOk.status, 200, bcastOk.rawText);
      assert.equal(bcastOk.data.ok, true);

      const lockNoTyped = await apiRequest(baseUrl, `/api/hnmo/${inst.id}/action`, {
        method: 'POST',
        jar,
        body: {
          action: 'emergency-lock',
        },
      });
      assert.equal(lockNoTyped.status, 428, lockNoTyped.rawText);

      // Items 1 & 2 (HVR-109): Operator gets 403 on host:start, start (no season), kick-player, broadcast;
      // Admin gets 428 without typed name on host:start and 409 when HNMO is already running.
      const opUserRes = await apiRequest(baseUrl, '/api/users', {
        method: 'POST',
        jar,
        body: {
          loginName: 'pr22op',
          password: 'StrongOperator!2026',
          role: 'Operator',
        },
      });
      assert.equal(opUserRes.status, 201, opUserRes.rawText);
      const opJar = new CookieJar();
      const opLogin = await apiRequest(baseUrl, '/api/auth/login', {
        method: 'POST',
        jar: opJar,
        body: { loginName: 'pr22op', password: 'StrongOperator!2026' },
      });
      assert.equal(opLogin.status, 200, opLogin.rawText);

      assert.equal(
        (await apiRequest(baseUrl, `/api/hnmo/${inst.id}/action`, {
          method: 'POST',
          jar: opJar,
          body: { action: 'host:start' },
        })).status,
        403,
      );
      assert.equal(
        (await apiRequest(baseUrl, `/api/hnmo/${inst.id}/action`, {
          method: 'POST',
          jar: opJar,
          body: { action: 'start' },
        })).status,
        403,
      );
      assert.equal(
        (await apiRequest(baseUrl, `/api/hnmo/${inst.id}/action`, {
          method: 'POST',
          jar: opJar,
          body: { action: 'kick-player', season: 's6', payload: { realm: 's6', playerName: 'P1' } },
        })).status,
        403,
      );
      assert.equal(
        (await apiRequest(baseUrl, `/api/hnmo/${inst.id}/action`, {
          method: 'POST',
          jar: opJar,
          body: { action: 'broadcast', payload: { message: 'Hi' } },
        })).status,
        403,
      );

      // Admin without typed name on host:start -> 428; with typed name while healthy -> 409
      assert.equal(
        (await apiRequest(baseUrl, `/api/hnmo/${inst.id}/action`, {
          method: 'POST',
          jar,
          body: { action: 'host:start' },
        })).status,
        428,
      );

      // Poll first so lastStatus.healthy is true
      await apiRequest(baseUrl, `/api/hnmo/${inst.id}/poll`, { method: 'POST', jar });
      assert.equal(
        (await apiRequest(baseUrl, `/api/hnmo/${inst.id}/action`, {
          method: 'POST',
          jar,
          body: { action: 'host:start', stepUp: { typedConfirmation: inst.displayName } },
        })).status,
        409,
      );

      // Point 1 (09:31): lastStatus.healthy is true, but live HNMO is unreachable -> goes through to restartHost & returns plain 502 (NOT 409)
      const origGetStatus = ctx.hnmoBridge.getStatus.bind(ctx.hnmoBridge);
      const origRestartHost = ctx.hnmoBridge.restartHost.bind(ctx.hnmoBridge);
      try {
        ctx.hnmoBridge.getStatus = async () => {
          throw new Error('connect ECONNREFUSED');
        };
        ctx.hnmoBridge.restartHost = async () => {
          throw new Error('connect ECONNREFUSED');
        };
        const unreachableStart = await apiRequest<{ error?: string }>(
          baseUrl,
          `/api/hnmo/${inst.id}/action`,
          {
            method: 'POST',
            jar,
            body: { action: 'host:start', stepUp: { typedConfirmation: inst.displayName } },
          },
        );
        assert.equal(unreachableStart.status, 502, unreachableStart.rawText);
        assert.match(unreachableStart.data.error ?? '', /doesn't answer on that computer/i);

        // Timeout (BRIDGE_UNREACHABLE) -> 502 "HNMO doesn't answer on that computer..."
        ctx.hnmoBridge.restartHost = async () => {
          throw new HnmoBridgeError(
            'BRIDGE_UNREACHABLE',
            'request timed out after 8000ms',
            '/api/control/v2/restart',
          );
        };
        const timeoutStart = await apiRequest<{ error?: string }>(
          baseUrl,
          `/api/hnmo/${inst.id}/action`,
          {
            method: 'POST',
            jar,
            body: { action: 'host:start', stepUp: { typedConfirmation: inst.displayName } },
          },
        );
        assert.equal(timeoutStart.status, 502, timeoutStart.rawText);
        assert.match(timeoutStart.data.error ?? '', /doesn't answer on that computer/i);

        // Refusal from an HNMO that DOES answer (BRIDGE_HTTP_ERROR) -> keeps its own message & status
        ctx.hnmoBridge.getStatus = async (t) => {
          const st = await origGetStatus(t);
          return { ...st, healthy: false, crashState: { crashed: true, reasonCode: 'EXIT' } };
        };
        ctx.hnmoBridge.restartHost = async () => {
          throw new HnmoBridgeError(
            'BRIDGE_HTTP_ERROR',
            'Pairing ended on this computer.',
            '/api/control/v2/restart',
            403,
          );
        };
        const refusedStart = await apiRequest<{ error?: string; code?: string }>(
          baseUrl,
          `/api/hnmo/${inst.id}/action`,
          {
            method: 'POST',
            jar,
            body: { action: 'host:start', stepUp: { typedConfirmation: inst.displayName } },
          },
        );
        assert.equal(refusedStart.status, 403, refusedStart.rawText);
        assert.equal(refusedStart.data.error, 'Pairing ended on this computer.');
        assert.equal(refusedStart.data.code, 'REPAIR_REQUIRED');

        // HNMO 1.0.8 without update door (404) -> update-check returns friendly unsupported response
        const origCheckUpdate = ctx.hnmoBridge.checkUpdate.bind(ctx.hnmoBridge);
        try {
          ctx.hnmoBridge.checkUpdate = async () => {
            throw new HnmoBridgeError('BRIDGE_HTTP_ERROR', 'Not Found', '/api/control/v2/update?check=1', 404);
          };
          const res108 = await apiRequest<{ unsupported?: boolean; message?: string; messageVi?: string }>(
            baseUrl,
            `/api/hnmo/${inst.id}/action`,
            { method: 'POST', jar, body: { action: 'update-check', payload: { check: true } } },
          );
          assert.equal(res108.status, 200, res108.rawText);
          assert.equal(res108.data.unsupported, true);
          assert.match(res108.data.message ?? '', /1\.0\.8/);
          assert.match(res108.data.messageVi ?? '', /1\.0\.8/);
        } finally {
          ctx.hnmoBridge.checkUpdate = origCheckUpdate;
        }

        // Crashed -> Start goes through (200 OK)
        ctx.hnmoBridge.getStatus = async (t) => {
          const st = await origGetStatus(t);
          return { ...st, healthy: false, crashState: { crashed: true, reasonCode: 'EXIT' } };
        };
        ctx.hnmoBridge.restartHost = origRestartHost;
        const crashedStart = await apiRequest<{ ok: boolean }>(
          baseUrl,
          `/api/hnmo/${inst.id}/action`,
          {
            method: 'POST',
            jar,
            body: { action: 'host:start', stepUp: { typedConfirmation: inst.displayName } },
          },
        );
        assert.equal(crashedStart.status, 200, crashedStart.rawText);
        assert.equal(crashedStart.data.ok, true);
      } finally {
        ctx.hnmoBridge.getStatus = origGetStatus;
        ctx.hnmoBridge.restartHost = origRestartHost;
      }

      // Item 8 & Item 4 (HVR-109): encrypted backup download writes audit log; orphan delete checks server gone + audit log
      const encExport = await apiRequest<{ entry: { id: string; fileName: string } }>(
        baseUrl,
        `/api/hnmo/${inst.id}/encrypted-backup`,
        { method: 'POST', jar, body: {} },
      );
      assert.equal(encExport.status, 200, encExport.rawText);

      const dlRes = await fetch(`${baseUrl}/api/hnmo/${inst.id}/encrypted-backups/${encExport.data.entry.id}/download`, {
        headers: { Cookie: jar.header() },
      });
      assert.equal(dlRes.status, 200);
      await dlRes.arrayBuffer();
      await new Promise((r) => setTimeout(r, 80));

      const dlAudit = ctx.repos.db
        .prepare("SELECT operation FROM audit_log WHERE operation = 'hnmo:encrypted_backup_download'")
        .all();
      assert.ok(dlAudit.length >= 1);

      // Orphan delete while server still exists -> 409
      const orphanWhileAlive = await apiRequest(
        baseUrl,
        `/api/hnmo/encrypted-backups/orphans/${encExport.data.entry.id}`,
        { method: 'DELETE', jar, body: { stepUp: { typedConfirmation: encExport.data.entry.fileName } } },
      );
      assert.equal(orphanWhileAlive.status, 409);

      // Remove instance, then orphan delete requires typed confirmation and writes audit log
      ctx.repos.db.prepare('DELETE FROM instances WHERE id = ?').run(inst.id);
      const orphanNoConfirm = await apiRequest(
        baseUrl,
        `/api/hnmo/encrypted-backups/orphans/${encExport.data.entry.id}`,
        { method: 'DELETE', jar, body: {} },
      );
      assert.equal(orphanNoConfirm.status, 428);

      const orphanOk = await apiRequest(
        baseUrl,
        `/api/hnmo/encrypted-backups/orphans/${encExport.data.entry.id}`,
        { method: 'DELETE', jar, body: { stepUp: { typedConfirmation: encExport.data.entry.fileName } } },
      );
      assert.equal(orphanOk.status, 200, orphanOk.rawText);
      const orphanAudit = ctx.repos.db
        .prepare("SELECT operation FROM audit_log WHERE operation = 'hnmo:encrypted_backup_orphan_delete'")
        .all();
      assert.ok(orphanAudit.length >= 1);
    } finally {
      await ctx.close();
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
