import assert from 'node:assert/strict';
import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Writable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { WebSocket, WebSocketServer } from 'ws';
import {
  DEFAULT_ALERT_RULES,
  DEFAULT_ALWAYS_FREE_QUOTA,
  type AccountUsageReport,
  type ControlV2StatusResponse,
  type HnmoControlStatus,
  type OracleAccountSummary,
  type SafetyLockRecord,
  type VpsInstance,
} from '@dktx/shared';
import { loadConfig } from '../src/config.js';
import { openDatabase } from '../src/db/database.js';
import { createRepositories } from '../src/db/repositories.js';
import { CryptoVault } from '../src/security/cryptoVault.js';
import { resolveTrustedCallbackOrigin } from '../src/security/googleAuth.js';
import {
  AlertEngine,
  checkTlsCertExpiry,
} from '../src/services/alertEngine.js';
import {
  HnmoBridgeClient,
  HnmoBridgeError,
} from '../src/services/hnmoBridge.js';
import {
  exportAndStoreEncryptedBackup,
  runNightlyEncryptedBackupsIfDue,
} from '../src/services/hnmoEncryptedBackup.js';

function decryptHnmoEncryptedPayloadForTest(
  encryptedBuffer: Buffer,
  recoveryKey: string,
): Buffer {
  const magic = Buffer.from('HNMO-ENC-V1\n', 'utf8');
  const iv = encryptedBuffer.subarray(magic.byteLength, magic.byteLength + 12);
  const tag = encryptedBuffer.subarray(magic.byteLength + 12, magic.byteLength + 28);
  const ciphertext = encryptedBuffer.subarray(magic.byteLength + 28);
  const key = createHash('sha256').update(recoveryKey, 'utf8').digest();
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}
import { SafetyLockManager } from '../src/services/safetyLock.js';
import { HelperSshTicketService } from '../src/services/helperTicket.js';
import {
  attachSshTunnelWebSocket,
  SshTicketService,
  type SshTicketClaims,
} from '../src/services/sshTunnel.js';
import { SyncWorker } from '../src/services/syncWorker.js';
import {
  auditTailscaleAclPolicy,
  buildRecommendedTailscaleAcl,
  fetchAndAuditTailscaleAcl,
  normalizeTailscaleOwnerIdentity,
  parseTailscaleHuJson,
} from '../src/services/tailscaleAcl.js';

function createTestRepos() {
  const db = openDatabase(':memory:');
  const vault = new CryptoVault(randomBytes(32));
  const repos = createRepositories(db, vault);
  const config = loadConfig({
    dataDir: 'memory',
    dbPath: ':memory:',
    masterKeyPath: 'memory-key',
    vapidSubject: 'mailto:alerts@dktx.invalid',
  });
  return { db, repos, config };
}

function makeSampleInstance(overrides: Partial<VpsInstance> = {}): VpsInstance {
  return {
    id: 'inst-1',
    oracleAccountId: 'acc-1',
    accountLabel: 'Primary Sandbox',
    compartmentId: 'comp-1',
    compartmentName: 'workloads',
    region: 'ap-singapore-1',
    ociInstanceId: 'ocid1.instance.oc1.mock.test01',
    displayName: 'arm-node-01',
    shape: 'VM.Standard.A1.Flex',
    ocpus: 2,
    memoryGb: 12,
    osType: 'linux',
    osName: 'Ubuntu 24.04',
    lifecycleState: 'RUNNING',
    tailscaleIp: '100.64.10.11',
    tailscaleHostname: 'arm-node-01.tailnet.ts.net',
    tailscaleNodeId: null,
    privateIp: '10.0.1.11',
    publicIp: '198.51.100.11',
    sshPort: 22,
    sshUsername: 'ubuntu',
    rdpPort: 3389,
    rdpUsername: 'Administrator',
    isAlwaysFreeCandidate: true,
    windowsLicenseNotice: null,
    tlsCheckUrl: null,
    tlsCertExpiresAt: null,
    hnmoLinked: false,
    lastSeenAt: new Date().toISOString(),
    latestMetric: {
      timestampUtc: new Date().toISOString(),
      cpuPercent: 25,
      memoryPercent: 40,
      diskUsedPercent: 35,
      diskReadBytesPerSec: 1000,
      diskWriteBytesPerSec: 1000,
      netInBytesPerSec: 50_000,
      netOutBytesPerSec: 60_000,
      uptimeSeconds: 86_400,
    },
    volumes: [],
    idleRisk: {
      atRisk: false,
      cpuP95_7d: 25,
      memoryP95_7d: 40,
      networkUtilP95_7d: 12,
      reason: null,
    },
    ...overrides,
  };
}

function makeSampleAccount(
  overrides: Partial<OracleAccountSummary> = {},
): OracleAccountSummary {
  const now = new Date().toISOString();
  return {
    id: 'acc-1',
    label: 'Primary Sandbox',
    tenancyOcidMasked: 'ocid1.tenancy.oc1..***000001',
    userOcidMasked: 'ocid1.user.oc1..***000001',
    homeRegion: 'ap-singapore-1',
    regions: ['ap-singapore-1'],
    keyFingerprint: '00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff',
    hasPrivateKey: false,
    privilegeMode: 'read_only',
    providerMode: 'sandbox_mock',
    enabled: true,
    quota: { ...DEFAULT_ALWAYS_FREE_QUOTA },
    compartments: [],
    lastSyncAt: null,
    lastSyncStatus: 'never',
    lastError: null,
    instanceCount: 1,
    runningCount: 1,
    monthlyCostUsd: 0,
    currency: 'USD',
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

test('SafetyLockManager auto-reverts unconfirmed lock after TTL and audits hash chain', async () => {
  const { db, repos } = createTestRepos();
  try {
    const revertedCalls: Array<{
      lock: SafetyLockRecord;
      payload: Record<string, unknown>;
    }> = [];

    const manager = new SafetyLockManager(
      repos,
      repos.audit,
      async (lock, payload) => {
        revertedCalls.push({ lock, payload });
      },
    );

    const proposed = await manager.propose({
      instanceId: null,
      kind: 'firewall',
      description: 'Restrict SSH port 22 to Tailscale subnet',
      proposedBy: 'admin-user',
      rollbackSummary: 'Restore prior firewall allow rule',
      rollbackPayload: { previousRuleId: 'rule-42', allowCidr: '100.64.0.0/10' },
      ttlSeconds: 0.05,
    });

    assert.equal(proposed.status, 'pending');
    assert.equal(revertedCalls.length, 0);

    await delay(140);

    const updated = repos.safetyLocks.getById(proposed.id);
    assert.ok(updated);
    assert.equal(updated.status, 'reverted');
    assert.ok(updated.resolvedAt);
    assert.equal(revertedCalls.length, 1);
    assert.deepEqual(revertedCalls[0].payload, {
      previousRuleId: 'rule-42',
      allowCidr: '100.64.0.0/10',
    });

    const auditVerify = repos.audit.verifyChain();
    assert.equal(auditVerify.valid, true);
    assert.equal(auditVerify.checkedCount, 2);

    manager.dispose();
  } finally {
    db.close();
  }
});

test('SafetyLockManager confirm cancels timer and prevents auto-revert', async () => {
  const { db, repos } = createTestRepos();
  try {
    let revertCount = 0;
    const manager = new SafetyLockManager(repos, repos.audit, async () => {
      revertCount += 1;
    });

    const lock = await manager.propose({
      instanceId: null,
      kind: 'ssh_config',
      description: 'Disable password auth in sshd_config',
      proposedBy: 'admin-user',
      rollbackSummary: 'Re-enable previous sshd_config',
      rollbackPayload: { backupPath: '/etc/ssh/sshd_config.bak' },
      ttlSeconds: 0.08,
    });

    const confirmed = await manager.confirm(lock.id, {
      userId: 'u-1',
      loginName: 'admin-user',
      role: 'Administrator',
      sourceIp: '127.0.0.1',
    });
    assert.equal(confirmed.status, 'confirmed');

    await delay(140);
    assert.equal(revertCount, 0);
    assert.equal(repos.safetyLocks.getById(lock.id)?.status, 'confirmed');

    await assert.rejects(
      () => manager.revert(lock.id, 'admin-user', 'too_late'),
      /already confirmed/,
    );

    manager.dispose();
  } finally {
    db.close();
  }
});

test('SafetyLockManager recoverOnStartup reverts expired locks immediately and re-arms active locks', async () => {
  const { db, repos } = createTestRepos();
  try {
    const revertedIds: Array<{ id: string; payload: Record<string, unknown> }> =
      [];

    // Seed an already-expired pending lock and a still-active pending lock directly in DB.
    const expiredLock = repos.safetyLocks.create({
      kind: 'tailscale',
      description: 'Expired pending change during server restart',
      proposedBy: 'admin-user',
      deadlineAt: new Date(Date.now() - 5_000).toISOString(),
      rollbackSummary: 'Restore tailscale ACL',
      rollbackPayload: { aclVersion: 7 },
    });

    const futureLock = repos.safetyLocks.create({
      kind: 'auth_policy',
      description: 'Pending auth policy waiting confirmation',
      proposedBy: 'admin-user',
      deadlineAt: new Date(Date.now() + 90).toISOString(),
      rollbackSummary: 'Restore auth policy',
      rollbackPayload: { requireMfa: false },
    });

    const manager = new SafetyLockManager(
      repos,
      repos.audit,
      async (lock, payload) => {
        revertedIds.push({ id: lock.id, payload });
      },
    );

    const summary = await manager.recoverOnStartup();
    assert.equal(summary.reverted, 1);
    assert.equal(summary.armed, 1);
    assert.equal(summary.failed, 0);

    assert.equal(repos.safetyLocks.getById(expiredLock.id)?.status, 'reverted');
    assert.equal(repos.safetyLocks.getById(futureLock.id)?.status, 'pending');
    assert.deepEqual(revertedIds[0], {
      id: expiredLock.id,
      payload: { aclVersion: 7 },
    });

    await delay(160);

    assert.equal(repos.safetyLocks.getById(futureLock.id)?.status, 'reverted');
    assert.equal(revertedIds.length, 2);
    assert.deepEqual(revertedIds[1], {
      id: futureLock.id,
      payload: { requireMfa: false },
    });

    manager.dispose();
  } finally {
    db.close();
  }
});

test('SafetyLockManager marks revert_failed when onRevert throws', async () => {
  const { db, repos } = createTestRepos();
  try {
    const manager = new SafetyLockManager(repos, repos.audit, async () => {
      throw new Error('Tailscale daemon unreachable');
    });

    const lock = await manager.propose({
      kind: 'tailscale',
      description: 'Update mesh route',
      proposedBy: 'admin',
      rollbackSummary: 'Restore old route',
      ttlSeconds: 60,
    });

    const failed = await manager.revert(lock.id, 'admin', 'manual_abort');
    assert.equal(failed.status, 'revert_failed');
    assert.match(failed.errorMessage ?? '', /Tailscale daemon unreachable/);

    manager.dispose();
  } finally {
    db.close();
  }
});

test('AlertEngine persists VAPID keys, evaluates instance/account/HNMO rules, and deletes 410/404 push subscriptions', async () => {
  const { db, repos, config } = createTestRepos();
  try {
    // Seed a user so push_subscriptions FK is satisfied.
    const user = repos.users.create({
      loginName: 'operator1',
      passwordHash: 'scrypt:dummy',
      role: 'Operator',
    });

    repos.pushSubscriptions.upsert({
      userId: user.id,
      endpoint: 'https://push.example.invalid/ok',
      p256dh: 'p256dh-ok',
      auth: 'auth-ok',
    });
    repos.pushSubscriptions.upsert({
      userId: user.id,
      endpoint: 'https://push.example.invalid/gone-410',
      p256dh: 'p256dh-410',
      auth: 'auth-410',
    });
    repos.pushSubscriptions.upsert({
      userId: user.id,
      endpoint: 'https://push.example.invalid/missing-404',
      p256dh: 'p256dh-404',
      auth: 'auth-404',
    });

    const deliveredEndpoints: string[] = [];
    const engine = new AlertEngine(repos, config, {
      sendNotification: async (sub) => {
        deliveredEndpoints.push(sub.endpoint);
        if (sub.endpoint.endsWith('/gone-410')) {
          throw Object.assign(new Error('Gone'), { statusCode: 410 });
        }
        if (sub.endpoint.endsWith('/missing-404')) {
          throw Object.assign(new Error('Not Found'), { statusCode: 404 });
        }
        return { statusCode: 201, body: '', headers: {} };
      },
      probeTlsCert: async () => ({
        expiresAt: new Date(Date.now() + 4 * 86_400_000).toISOString(),
        daysRemaining: 4,
      }),
    });

    const pubKey = engine.getVapidPublicKey();
    assert.ok(pubKey.length > 20);
    assert.equal(repos.kvConfig.get('vapid_public_key'), pubKey);
    assert.ok(repos.kvConfig.get('vapid_private_key'));

    // Re-instantiating AlertEngine reuses persisted VAPID keys rather than rotating them.
    const engine2 = new AlertEngine(repos, config);
    assert.equal(engine2.getVapidPublicKey(), pubKey);

    // Seed account + instance in DB so FK references in alerts table succeed.
    const account = repos.oracleAccounts.createAccount({
      label: 'Sandbox',
      tenancyOcid: 'ocid1.tenancy.oc1..sandboxtest001',
      userOcid: 'ocid1.user.oc1..sandboxuser001',
      homeRegion: 'ap-singapore-1',
      keyFingerprint: '00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff',
      providerMode: 'sandbox_mock',
    });
    const dbInstance = repos.instances.upsertInstance({
      oracleAccountId: account.id,
      compartmentId: 'comp-1',
      region: 'ap-singapore-1',
      ociInstanceId: 'ocid1.instance.oc1.mock.alert01',
      displayName: 'edge-01',
      shape: 'VM.Standard.A1.Flex',
      ocpus: 2,
      memoryGb: 12,
      lifecycleState: 'STOPPED',
      tlsCheckUrl: 'https://edge-01.tailnet.ts.net',
    });

    const evalInstance: VpsInstance = makeSampleInstance({
      id: dbInstance.id,
      oracleAccountId: account.id,
      displayName: 'edge-01',
      lifecycleState: 'STOPPED',
      tlsCheckUrl: 'https://edge-01.tailnet.ts.net',
      tlsCertExpiresAt: null,
      latestMetric: {
        timestampUtc: new Date().toISOString(),
        cpuPercent: 95,
        memoryPercent: 91,
        diskUsedPercent: 89,
        diskReadBytesPerSec: 0,
        diskWriteBytesPerSec: 0,
        netInBytesPerSec: 0,
        netOutBytesPerSec: 0,
        uptimeSeconds: 0,
      },
      idleRisk: {
        atRisk: true,
        cpuP95_7d: 3.1,
        memoryP95_7d: 8.4,
        networkUtilP95_7d: 2.0,
        reason: 'Low 7d P95 utilization',
      },
    });

    const instanceAlerts = await engine.evaluateInstanceAlerts(
      evalInstance,
      DEFAULT_ALERT_RULES,
    );
    const categories = new Set(instanceAlerts.map((a) => a.category));
    assert.deepEqual(
      categories,
      new Set([
        'instance_down',
        'high_cpu',
        'high_memory',
        'disk_almost_full',
        'idle_reclamation_risk',
        'cert_expiring',
      ]),
    );

    // Expired 410 and 404 push subscriptions were deleted on first push delivery.
    const remainingSubs = repos.pushSubscriptions.listAll();
    assert.equal(remainingSubs.length, 1);
    assert.equal(remainingSubs[0].endpoint, 'https://push.example.invalid/ok');
    assert.ok(deliveredEndpoints.includes('https://push.example.invalid/ok'));

    // Deduplication prevents duplicate unacked alerts on immediate re-evaluation.
    const deduped = await engine.evaluateInstanceAlerts(
      evalInstance,
      DEFAULT_ALERT_RULES,
    );
    assert.equal(deduped.length, 0);

    // Account cost + Always Free limit evaluation.
    const usage: AccountUsageReport = {
      accountId: account.id,
      accountLabel: account.label,
      periodStart: new Date(Date.now() - 2 * 86_400_000).toISOString(),
      periodEnd: new Date().toISOString(),
      totalCostUsd: 24.5,
      forecastMonthEndUsd: 367.5,
      currency: 'USD',
      ampereOcpuHoursUsed: 1350, // 90% of 1500
      ampereGbHoursUsed: 5000,
      amdMicroCountUsed: 1,
      blockStorageGbUsed: 190, // 95% of 200
      volumeBackupsCountUsed: 2,
      outboundEgressGbUsed: 100,
      quota: { ...DEFAULT_ALWAYS_FREE_QUOTA },
      usageSource: 'sandbox_mock',
    };

    const accAlerts = await engine.evaluateAccountAlerts(
      makeSampleAccount({ id: account.id, label: account.label }),
      usage,
      DEFAULT_ALERT_RULES,
    );
    assert.deepEqual(
      new Set(accAlerts.map((a) => a.category)),
      new Set(['unusual_cost', 'free_tier_limit']),
    );

    // HNMO alert evaluation.
    const hnmoStatus: HnmoControlStatus = {
      webGame: true,
      webGameState: 'running',
      webGameReason: null,
      desktopReady: true,
      database: true,
      gameServer: false,
      gameServerDownReason: 'Process exited',
      adminPanel: true,
      realmStatuses: [
        {
          season: 's6',
          name: 'Season 6',
          enabled: true,
          running: false,
          webReady: false,
          state: 'stopped',
          downReason: 'Crash',
        },
      ],
      backups: [
        {
          fileName: 'corrupt.zip',
          sizeBytes: 0,
          createdAtUtc: new Date().toISOString(),
          hasDatabaseDump: false,
        },
      ],
      backupTotalBytes: 0,
      disk: {
        freeMb: 1024,
        totalMb: 50_000,
        usedPercent: 98,
        lowDiskWarning: true,
      },
      crashWatch: {
        autoRestartOnCrash: true,
        maxRestartsPerHour: 3,
        delaySeconds: 10,
        unacknowledgedCount: 2,
        incidents: [
          {
            id: 'inc-1',
            timeUtc: new Date().toISOString(),
            reason: 'AccessViolation',
            acknowledged: false,
          },
        ],
      },
    };

    const hnmoAlerts = await engine.evaluateHnmoAlerts(
      makeSampleInstance({ id: dbInstance.id, oracleAccountId: account.id }),
      hnmoStatus,
    );
    const hnmoCats = new Set(hnmoAlerts.map((a) => a.category));
    assert.ok(hnmoCats.has('hnmo_realm_down'));
    assert.ok(hnmoCats.has('hnmo_crash_loop'));
    assert.ok(hnmoCats.has('backup_failed'));

    // checkTlsCertExpiry cleanly returns null for non-HTTPS URLs and unreachable ports.
    assert.equal(await checkTlsCertExpiry('http://127.0.0.1:8080'), null);
    assert.equal(await checkTlsCertExpiry('https://127.0.0.1:1', 300), null);
  } finally {
    db.close();
  }
});

test('HnmoBridgeClient uses Control API v2 with Authorization Bearer, enforces private URLs/redirects, and parses v2 errors & pairing', async () => {
  let fetchCalled = false;
  const seenRequests: Array<{
    url: string;
    method: string;
    authHeader: string | null;
    legacyHostTokenHeader: string | null;
    body: string | null;
    redirect: RequestRedirect | undefined;
  }> = [];

  const mockV2Status: ControlV2StatusResponse = {
    apiVersion: 'v2',
    version: '1.0.9',
    adminUrl: 'https://hnmo-host.tailnet.ts.net:8080/adminpanel/',
    websiteAdminPath: 'adminpanel',
    healthy: true,
    uptimeSeconds: 7200,
    disk: {
      freeBytes: 20_000_000_000,
      totalBytes: 50_000_000_000,
      saveBytes: 500_000_000,
      lowDiskWarning: false,
    },
    lastBackupUtc: '2026-12-20T00:00:00Z',
    crashWatch: {
      autoRestartOnCrash: true,
      unacknowledgedCount: 0,
      totalIncidents: 0,
    },
    updateAvailable: true,
    hostWindow: {
      maintenance: true,
      weekendBoost: true,
      scheduledRestart: {
        active: true,
        minutes: 10,
        targetUtc: '2026-12-20T01:00:00Z',
        remainingSeconds: 420,
      },
    },
    realms: [
      {
        realm: 's6',
        displayName: 'Season 6.3',
        enabled: true,
        running: true,
        webReady: true,
        desktopReady: true,
        state: 'ready',
        onlineCount: 12,
        connectServerPort: 44406,
        adminPort: 8095,
      },
      {
        realm: 's9',
        displayName: 'Season 9',
        enabled: true,
        running: true,
        webReady: true,
        desktopReady: true,
        state: 'ready',
        onlineCount: 8,
        connectServerPort: 44506,
        adminPort: 8096,
      },
      {
        realm: 'arena',
        displayName: 'Arena',
        enabled: true,
        running: true,
        webReady: true,
        desktopReady: true,
        state: 'ready',
        onlineCount: 4,
        connectServerPort: 44606,
        adminPort: 8097,
      },
      {
        realm: 'classic',
        displayName: 'Classic 0.97d',
        enabled: true,
        running: true,
        webReady: true,
        desktopReady: true,
        state: 'ready',
        onlineCount: 5,
        connectServerPort: 44706,
        adminPort: 8098,
      },
    ],
  };

  let redirectForceFail = false;
  let nextMockError: { status: number; body: unknown } | null = null;
  const client = new HnmoBridgeClient({
    allowedTailnetSuffix: 'tailnet.ts.net',
    fetchFn: async (input, init) => {
      fetchCalled = true;
      const headers = new Headers(init?.headers);
      const urlStr = String(input);
      seenRequests.push({
        url: urlStr,
        method: init?.method ?? 'GET',
        authHeader: headers.get('Authorization'),
        legacyHostTokenHeader: headers.get('X-HNMO-Host-Token'),
        body: typeof init?.body === 'string' ? init.body : null,
        redirect: init?.redirect,
      });

      if (redirectForceFail) {
        if (init?.redirect !== 'error') {
          return new Response(null, { status: 302, headers: { location: 'https://evil.example/' } });
        }
        throw new TypeError('fetch failed: unexpected redirect');
      }

      if (nextMockError) {
        const err = nextMockError;
        nextMockError = null;
        return new Response(JSON.stringify(err.body), {
          status: err.status,
          headers: { 'content-type': 'application/json' },
        });
      }

      if (urlStr.endsWith('/api/control/pairing/redeem')) {
        return new Response(
          JSON.stringify({
            deviceId: 'dev-42',
            name: 'Owner HVR',
            role: 'Administrator',
            token: 'paired-bearer-secret-42',
            createdUtc: '2026-12-20T05:00:00Z',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }

      if (urlStr.endsWith('/api/control/v2/status')) {
        return new Response(JSON.stringify(mockV2Status), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }

      if (urlStr.endsWith('/api/control/v2/backups')) {
        return new Response(
          JSON.stringify({
            apiVersion: 'v2',
            totalBytes: 1024,
            backups: [
              {
                fileName: 'snap.zip',
                sizeBytes: 1024,
                createdUtc: '2026-12-20T01:00:00Z',
                hasDatabaseDump: true,
                databases: ['hnmo'],
                realms: ['s6', 'classic'],
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }

      if (urlStr.endsWith('/api/control/v2/backups/snap.zip')) {
        return new Response(new Uint8Array([0x50, 0x4b, 0x05, 0x06]), {
          status: 200,
          headers: { 'content-type': 'application/zip' },
        });
      }

      return new Response(JSON.stringify({ apiVersion: 'v2', ok: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    },
  });

  // Public IP & public DNS rejected before any network dial
  await assert.rejects(
    () =>
      client.getStatus({
        bridgeBaseUrl: 'https://203.0.113.50:8080',
        bearerToken: 'secret-token-value',
      }),
    (err: unknown) =>
      err instanceof HnmoBridgeError && err.code === 'INVALID_BRIDGE_URL',
  );
  assert.equal(fetchCalled, false);

  await assert.rejects(
    () =>
      client.getStatus({
        bridgeBaseUrl: 'https://bridge.public-example.org',
        bearerToken: 'secret-token-value',
      }),
    (err: unknown) =>
      err instanceof HnmoBridgeError && err.code === 'INVALID_BRIDGE_URL',
  );
  assert.equal(fetchCalled, false);

  // Pairing redeem extracts QR code and sends no token headers
  const redeemed = await client.redeemPairing('https://100.64.0.10:8080/', {
    code: 'hnmo-pair://PAIR-7711-AB',
    name: 'Owner HVR',
  });
  assert.equal(redeemed.token, 'paired-bearer-secret-42');
  assert.equal(redeemed.role, 'Administrator');
  const pairReq = seenRequests[seenRequests.length - 1]!;
  assert.equal(pairReq.url, 'https://100.64.0.10:8080/api/control/pairing/redeem');
  assert.equal(pairReq.authHeader, null);
  assert.equal(pairReq.legacyHostTokenHeader, null);
  assert.equal(JSON.parse(pairReq.body ?? '{}').code, 'PAIR-7711-AB');

  // Unified v2 pairing error envelope (050416508)
  nextMockError = {
    status: 400,
    body: {
      apiVersion: 'v2',
      ok: false,
      error: 'invalid_pairing_code',
      message: 'Pairing code is invalid.',
      messageVi: 'Mã ghép nối không hợp lệ.',
      details: {},
    },
  };
  await assert.rejects(
    () => client.redeemPairing('https://100.64.0.10:8080', { code: 'BAD-CODE', name: 'PC' }),
    (err: unknown) =>
      err instanceof HnmoBridgeError &&
      err.statusCode === 400 &&
      err.bridgeErrorCode === 'invalid_pairing_code' &&
      err.messageVi === 'Mã ghép nối không hợp lệ.',
  );

  // Legacy pairing error shape + v2 error envelope both handled cleanly
  nextMockError = { status: 401, body: { error: 'pairing_expired' } };
  await assert.rejects(
    () => client.redeemPairing('https://100.64.0.10:8080', { code: 'OLD-1', name: 'PC' }),
    (err: unknown) =>
      err instanceof HnmoBridgeError &&
      err.statusCode === 401 &&
      err.bridgeErrorCode === 'pairing_expired',
  );

  // Status + hostWindow + backups normalized cleanly across all 4 realms
  const status = await client.getStatus({
    bridgeBaseUrl: 'https://100.64.0.10:8080/',
    bearerToken: 'bridge-test-token',
  });
  assert.equal(status.apiVersion, 'v2');
  assert.equal(status.gameServer, true);
  assert.equal(status.updateAvailableBool, true);
  assert.equal(status.websiteAdminPath, 'adminpanel');
  assert.equal(status.maintenance, true);
  assert.equal(status.emergencyLocked, true);
  assert.equal(status.weekendBoost, true);
  assert.equal(status.scheduledRestart?.active, true);
  assert.equal(status.scheduledRestart?.minutes, 10);
  assert.equal(status.scheduledRestart?.remainingSeconds, 420);
  assert.equal(status.realms?.length, 4);
  assert.equal(status.backups[0]?.fileName, 'snap.zip');
  assert.equal(status.totalOnlinePlayers, 29);

  // Foreign tailnet rejected
  await assert.rejects(
    () =>
      client.getStatus({
        bridgeBaseUrl: 'https://rogue-host.foreign-tailnet.ts.net:8443',
        bearerToken: 'secret-token-value',
      }),
    (err: unknown) =>
      err instanceof HnmoBridgeError && err.code === 'INVALID_BRIDGE_URL',
  );

  // Validation guards reject missing confirmText / invalid minutes / bad fileName
  const tailTarget = {
    bridgeBaseUrl: 'https://hnmo-host.tailnet.ts.net:8443',
    bearerToken: 'bridge-test-token',
  };
  await assert.rejects(
    () => client.emergencyLock(tailTarget, {}),
    (err: unknown) => err instanceof HnmoBridgeError && err.code === 'INVALID_ARGUMENT',
  );
  await assert.rejects(
    () => client.triggerRestore(tailTarget, { fileName: 'snap.zip' }),
    (err: unknown) => err instanceof HnmoBridgeError && err.code === 'INVALID_ARGUMENT',
  );
  await assert.rejects(
    () => client.startRestartCountdown(tailTarget, { minutes: 15 }),
    (err: unknown) => err instanceof HnmoBridgeError && err.code === 'INVALID_ARGUMENT',
  );
  await assert.rejects(
    () => client.downloadBackup(tailTarget, '../evil.zip'),
    (err: unknown) => err instanceof HnmoBridgeError && err.code === 'INVALID_ARGUMENT',
  );

  // Exercise all Control API v2 routes & exact request payloads
  await client.controlRealm(tailTarget, 'classic', 'restart');
  await client.restartHost(tailTarget, { confirmText: 'win-hnmo-box' });
  await client.triggerBackup(tailTarget, { includeDatabase: true });
  await client.triggerRestore(tailTarget, {
    fileName: 'snap.zip',
    restoreDatabase: true,
    confirmText: 'win-hnmo-box',
  });
  await client.downloadBackup(tailTarget, 'snap.zip');
  await client.setMaintenance(tailTarget, { enabled: true });
  await client.setWeekendBoost(tailTarget, { enabled: true });
  await client.startRestartCountdown(tailTarget, { minutes: 10 });
  await client.cancelRestartCountdown(tailTarget);
  await client.getLogs(tailTarget, {
    lines: 100,
    realm: 'classic',
    file: 'classic-gameserver.log',
    q: 'Online',
  });
  await client.getPlayers(tailTarget, 'classic');
  await client.getOperationStatus(tailTarget, 'op-123');
  await client.checkUpdate(tailTarget, true);
  await client.triggerUpdate(tailTarget);
  await client.emergencyLock(tailTarget, { confirmText: 'win-hnmo-box' });

  const v2Reqs = seenRequests.filter((r) => r.url.includes('/api/control/v2/'));
  assert.ok(v2Reqs.length >= 16);
  assert.ok(v2Reqs.every((r) => r.authHeader === 'Bearer bridge-test-token'));
  assert.ok(v2Reqs.every((r) => r.legacyHostTokenHeader === null));
  assert.ok(v2Reqs.every((r) => r.redirect === 'error'));

  const findReq = (suffix: string) => v2Reqs.find((r) => r.url.includes(suffix));
  const findPostReq = (suffix: string) =>
    v2Reqs.find((r) => r.method === 'POST' && r.url.includes(suffix));
  assert.ok(findPostReq('/api/control/v2/realms/classic/restart'));
  assert.equal(JSON.parse(findPostReq('/api/control/v2/restart')!.body ?? '{}').confirmText, 'win-hnmo-box');
  assert.ok(findReq('/api/control/v2/update?check=1'));
  assert.equal(JSON.parse(findPostReq('/api/control/v2/update')!.body ?? '{}').confirm, true);
  assert.equal(JSON.parse(findPostReq('/api/control/v2/emergency-lock')!.body ?? '{}').confirmText, 'win-hnmo-box');
  assert.equal(JSON.parse(findPostReq('/api/control/v2/restore')!.body ?? '{}').confirmText, 'win-hnmo-box');
  assert.equal(JSON.parse(findPostReq('/api/control/v2/host-window/restart-countdown')!.body ?? '{}').minutes, 10);
  assert.ok(findReq('/api/control/v2/logs?realm=classic&file=classic-gameserver.log&q=Online&lines=100'));
  assert.ok(findReq('/api/control/v2/players?realm=classic'));
  assert.ok(findReq('/api/control/v2/backups/snap.zip'));
  assert.ok(findReq('/api/control/v2/operations/op-123'));

  // Verify ControlV2ErrorResponse 403 insufficient_role metadata extraction
  nextMockError = {
    status: 403,
    body: {
      apiVersion: 'v2',
      ok: false,
      error: 'insufficient_role',
      message: 'This action requires the Administrator role.',
      messageVi: 'Thao tác này yêu cầu quyền Administrator.',
      details: { requiredRole: 'Administrator', actualRole: 'Operator' },
    },
  };
  await assert.rejects(
    () => client.triggerUpdate(tailTarget),
    (err: unknown) =>
      err instanceof HnmoBridgeError &&
      err.statusCode === 403 &&
      err.bridgeErrorCode === 'insufficient_role' &&
      err.messageVi === 'Thao tác này yêu cầu quyền Administrator.' &&
      err.errorDetails?.requiredRole === 'Administrator',
  );

  // Redirect responses must fail closed because redirect='error' is passed alongside Authorization: Bearer
  redirectForceFail = true;
  await assert.rejects(
    () => client.getV2Status(tailTarget),
    (err: unknown) => err instanceof HnmoBridgeError && err.code === 'BRIDGE_UNREACHABLE',
  );
  redirectForceFail = false;

  const failingClient = new HnmoBridgeClient({
    fetchFn: async () => {
      throw new Error('connect ECONNREFUSED');
    },
  });
  await assert.rejects(
    () =>
      failingClient.getStatus({
        bridgeBaseUrl: 'https://100.64.0.10:8080',
        bearerToken: 'super-secret-bearer-token',
      }),
    (err: unknown) =>
      err instanceof HnmoBridgeError &&
      err.code === 'BRIDGE_UNREACHABLE' &&
      !err.message.includes('super-secret-bearer-token'),
  );

  // Backup download streaming enforces Content-Length cap, chunked stream cap, and body timeout
  const cappedContentLenClient = new HnmoBridgeClient({
    allowedTailnetSuffix: 'tailnet.ts.net',
    maxBackupDownloadBytes: 64,
    fetchFn: async () =>
      new Response(new Uint8Array(32), {
        status: 200,
        headers: {
          'content-type': 'application/zip',
          'content-length': '4096',
        },
      }),
  });
  await assert.rejects(
    () => cappedContentLenClient.openBackupDownloadStream(tailTarget, 'snap.zip'),
    (err: unknown) => err instanceof HnmoBridgeError && err.statusCode === 413,
  );

  const cappedChunkedClient = new HnmoBridgeClient({
    allowedTailnetSuffix: 'tailnet.ts.net',
    maxBackupDownloadBytes: 50,
    fetchFn: async () => {
      const bodyStream = new ReadableStream<Uint8Array>({
        start(ctrl) {
          ctrl.enqueue(new Uint8Array(30).fill(0x41));
          ctrl.enqueue(new Uint8Array(30).fill(0x42));
          ctrl.close();
        },
      });
      return new Response(bodyStream, {
        status: 200,
        headers: { 'content-type': 'application/zip' },
      });
    },
  });
  const chunkedOpened = await cappedChunkedClient.openBackupDownloadStream(tailTarget, 'snap.zip');
  await assert.rejects(
    async () => {
      for await (const _chunk of chunkedOpened.stream) {
        // consume stream until cap triggers
      }
    },
    (err: unknown) => err instanceof HnmoBridgeError && err.statusCode === 413,
  );

  const stalledBodyClient = new HnmoBridgeClient({
    allowedTailnetSuffix: 'tailnet.ts.net',
    backupBodyTimeoutMs: 40,
    fetchFn: async (_url, init) => {
      const bodyStream = new ReadableStream<Uint8Array>({
        start(ctrl) {
          ctrl.enqueue(new Uint8Array(8).fill(0x50));
          init?.signal?.addEventListener('abort', () => {
            try {
              ctrl.error(new Error('aborted'));
            } catch {
              // ignore already closed
            }
          });
        },
      });
      return new Response(bodyStream, {
        status: 200,
        headers: { 'content-type': 'application/zip' },
      });
    },
  });
  const stalledOpened = await stalledBodyClient.openBackupDownloadStream(tailTarget, 'snap.zip');
  await assert.rejects(
    async () => {
      for await (const _chunk of stalledOpened.stream) {
        // wait for body timeout
      }
    },
    (err: unknown) =>
      err instanceof HnmoBridgeError &&
      err.code === 'BRIDGE_UNREACHABLE' &&
      err.statusCode === 504,
  );

  // Follow-up 1: Stalled HTTP error response body must time out instead of hanging forever
  const stalledErrorBodyClient = new HnmoBridgeClient({
    allowedTailnetSuffix: 'tailnet.ts.net',
    backupErrorBodyTimeoutMs: 40,
    fetchFn: async (_url, init) => {
      const bodyStream = new ReadableStream<Uint8Array>({
        start(ctrl) {
          init?.signal?.addEventListener('abort', () => {
            try {
              ctrl.error(new Error('aborted'));
            } catch {
              // ignore already closed
            }
          });
        },
      });
      return new Response(bodyStream, {
        status: 500,
        headers: { 'content-type': 'application/json' },
      });
    },
  });
  await assert.rejects(
    () => stalledErrorBodyClient.openBackupDownloadStream(tailTarget, 'snap.zip'),
    (err: unknown) =>
      err instanceof HnmoBridgeError &&
      err.code === 'BRIDGE_UNREACHABLE' &&
      err.statusCode === 504,
  );

  // Follow-up 2: Slow steady backup delivering chunks every 25ms succeeds past a 45ms idle timeout
  const steadySlowClient = new HnmoBridgeClient({
    allowedTailnetSuffix: 'tailnet.ts.net',
    backupBodyTimeoutMs: 45,
    fetchFn: async () => {
      const bodyStream = new ReadableStream<Uint8Array>({
        async start(ctrl) {
          for (let i = 0; i < 4; i++) {
            await delay(25);
            ctrl.enqueue(new Uint8Array(8).fill(0x5a));
          }
          ctrl.close();
        },
      });
      return new Response(bodyStream, {
        status: 200,
        headers: { 'content-type': 'application/zip' },
      });
    },
  });
  const steadyOpened = await steadySlowClient.openBackupDownloadStream(tailTarget, 'snap.zip');
  let steadyBytes = 0;
  for await (const chunk of steadyOpened.stream) {
    steadyBytes += (chunk as Buffer).byteLength;
  }
  assert.equal(steadyBytes, 32);

  // Pull-based backpressure: 4 MiB body into a slow 16 KiB sink must complete without hanging at 64 KiB
  const fourMibBytes = 4 * 1024 * 1024;
  const chunkSize = 64 * 1024;
  const sourcePayload = randomBytes(fourMibBytes);
  const expectedHash = createHash('sha256').update(sourcePayload).digest('hex');

  const slowSinkClient = new HnmoBridgeClient({
    allowedTailnetSuffix: 'tailnet.ts.net',
    maxBackupDownloadBytes: fourMibBytes + 1024,
    backupBodyTimeoutMs: 2_000,
    backupTotalTimeoutMs: 15_000,
    fetchFn: async () => {
      let offset = 0;
      const bodyStream = new ReadableStream<Uint8Array>({
        pull(ctrl) {
          if (offset >= sourcePayload.byteLength) {
            ctrl.close();
            return;
          }
          const end = Math.min(offset + chunkSize, sourcePayload.byteLength);
          ctrl.enqueue(sourcePayload.subarray(offset, end));
          offset = end;
        },
      });
      return new Response(bodyStream, {
        status: 200,
        headers: {
          'content-type': 'application/zip',
          'content-length': String(fourMibBytes),
        },
      });
    },
  });

  const backpressureOpened = await slowSinkClient.openBackupDownloadStream(tailTarget, 'snap.zip');
  let receivedBytes = 0;
  const sinkHash = createHash('sha256');
  const slowSink = new Writable({
    highWaterMark: 16 * 1024,
    write(chunk: Buffer, _encoding, cb) {
      receivedBytes += chunk.byteLength;
      sinkHash.update(chunk);
      setTimeout(cb, 1);
    },
  });
  await pipeline(backpressureOpened.stream, slowSink);
  assert.equal(receivedBytes, fourMibBytes);
  assert.equal(sinkHash.digest('hex'), expectedHash);

  // Overall download deadline terminates both continuous slow streams and stalled-sink backpressure
  const totalDeadlineClient = new HnmoBridgeClient({
    allowedTailnetSuffix: 'tailnet.ts.net',
    backupBodyTimeoutMs: 120,
    backupTotalTimeoutMs: 55,
    fetchFn: async (_url, init) => {
      let stopped = false;
      init?.signal?.addEventListener('abort', () => {
        stopped = true;
      });
      const bodyStream = new ReadableStream<Uint8Array>({
        async pull(ctrl) {
          if (stopped) return;
          await delay(15);
          if (stopped) return;
          ctrl.enqueue(new Uint8Array(32 * 1024).fill(0x41));
        },
      });
      return new Response(bodyStream, {
        status: 200,
        headers: { 'content-type': 'application/zip' },
      });
    },
  });

  const deadlineOpened = await totalDeadlineClient.openBackupDownloadStream(tailTarget, 'snap.zip');
  await assert.rejects(
    async () => {
      for await (const _chunk of deadlineOpened.stream) {
        // Consume until overall deadline hits
      }
    },
    (err: unknown) =>
      err instanceof HnmoBridgeError &&
      err.code === 'BRIDGE_UNREACHABLE' &&
      err.statusCode === 504 &&
      /overall deadline/i.test(err.message),
  );

  let upstreamAbortedOnFrozenSink = false;
  const frozenSinkClient = new HnmoBridgeClient({
    allowedTailnetSuffix: 'tailnet.ts.net',
    backupBodyTimeoutMs: 2_000,
    backupTotalTimeoutMs: 50,
    fetchFn: async (_url, init) => {
      init?.signal?.addEventListener('abort', () => {
        upstreamAbortedOnFrozenSink = true;
      });
      const bodyStream = new ReadableStream<Uint8Array>({
        pull(ctrl) {
          ctrl.enqueue(new Uint8Array(64 * 1024).fill(0x42));
        },
      });
      return new Response(bodyStream, {
        status: 200,
        headers: { 'content-type': 'application/zip' },
      });
    },
  });

  const frozenOpened = await frozenSinkClient.openBackupDownloadStream(tailTarget, 'snap.zip');
  const frozenSink = new Writable({
    highWaterMark: 16 * 1024,
    write(_chunk, _encoding, _cb) {
      // Intentionally never invoke callback so Readable push() stops returning true
    },
  });
  await assert.rejects(
    () => pipeline(frozenOpened.stream, frozenSink),
    (err: unknown) =>
      err instanceof HnmoBridgeError &&
      err.code === 'BRIDGE_UNREACHABLE' &&
      err.statusCode === 504,
  );
  assert.equal(upstreamAbortedOnFrozenSink, true);
});

test('SshTicketService enforces single-use consumption, TTL expiration, and private-mesh policy', () => {
  let fakeNow = 1_700_000_000_000;
  const service = new SshTicketService(30_000, () => fakeNow);

  assert.throws(
    () =>
      service.issue({
        userId: 'u-1',
        role: 'Operator',
        instanceId: 'inst-1',
        host: '198.51.100.20',
        port: 22,
        username: 'ubuntu',
        sandboxMode: false,
      }),
    /non-private-mesh/,
  );

  const issued = service.issue({
    userId: 'u-1',
    role: 'Operator',
    instanceId: 'inst-1',
    host: '100.64.10.11',
    port: 22,
    username: 'ubuntu',
    sandboxMode: false,
  });

  const first = service.consume(issued.ticket);
  assert.ok(first);
  assert.equal(first.host, '100.64.10.11');
  assert.equal(first.userId, 'u-1');

  // Single-use: second consumption fails.
  assert.equal(service.consume(issued.ticket), null);

  // TTL expiry: ticket expires after 30s.
  const expiring = service.issue({
    userId: 'u-1',
    role: 'Operator',
    instanceId: 'inst-1',
    host: '100.64.10.11',
    port: 22,
    username: 'ubuntu',
    sandboxMode: true,
  });
  fakeNow += 30_001;
  assert.equal(service.consume(expiring.ticket), null);
});

test('attachSshTunnelWebSocket rejects invalid tickets & non-private hosts, supports sandbox interactive shell and raw TCP bridging', async () => {
  const { db, repos } = createTestRepos();
  const tickets = new SshTicketService(30_000);

  // Start a loopback TCP echo server for testing raw TCP bridging.
  const tcpServer = net.createServer((socket) => {
    socket.on('data', (chunk) => {
      socket.write(Buffer.concat([Buffer.from('ECHO:'), chunk]));
    });
  });
  await new Promise<void>((resolve) => tcpServer.listen(0, '127.0.0.1', resolve));
  const tcpAddr = tcpServer.address() as net.AddressInfo;

  const wss = new WebSocketServer({ host: '127.0.0.1', port: 0 });
  await new Promise<void>((resolve) => wss.once('listening', resolve));
  const wssAddr = wss.address() as net.AddressInfo;

  attachSshTunnelWebSocket(wss, tickets, repos.audit);

  try {
    // 1. Invalid ticket closes with 4401.
    const invalidClose = await new Promise<{ code: number }>((resolve) => {
      const ws = new WebSocket(`ws://127.0.0.1:${wssAddr.port}/?ticket=bad-token`);
      ws.once('close', (code) => resolve({ code }));
    });
    assert.equal(invalidClose.code, 4401);

    // 2. Non-private-mesh host from a custom verifier closes with 4403 before net.createConnection.
    const wssBlocked = new WebSocketServer({ host: '127.0.0.1', port: 0 });
    await new Promise<void>((resolve) => wssBlocked.once('listening', resolve));
    const blockedAddr = wssBlocked.address() as net.AddressInfo;
    attachSshTunnelWebSocket(
      wssBlocked,
      {
        consume: (): SshTicketClaims => ({
          userId: 'u-1',
          role: 'Operator',
          instanceId: 'inst-public',
          host: '198.51.100.99',
          port: 22,
          username: 'ubuntu',
          sandboxMode: false,
        }),
      },
      repos.audit,
    );
    const blockedClose = await new Promise<{ code: number }>((resolve) => {
      const ws = new WebSocket(`ws://127.0.0.1:${blockedAddr.port}/?ticket=any`);
      ws.once('close', (code) => resolve({ code }));
    });
    assert.equal(blockedClose.code, 4403);
    await new Promise<void>((resolve) => wssBlocked.close(() => resolve()));

    // 3. Sandbox mode interactive prompt works end-to-end.
    const sandboxTicket = tickets.issue({
      userId: 'u-1',
      loginName: 'operator1',
      role: 'Operator',
      instanceId: 'arm-sandbox-01',
      host: '100.64.10.11',
      port: 22,
      username: 'ubuntu',
      sandboxMode: true,
    });

    const sandboxOutput = await new Promise<string>((resolve, reject) => {
      const ws = new WebSocket(
        `ws://127.0.0.1:${wssAddr.port}/?ticket=${encodeURIComponent(sandboxTicket.ticket)}`,
      );
      let buffer = '';
      let sentCmd = false;
      ws.on('message', (data) => {
        buffer += Buffer.isBuffer(data) ? data.toString('utf8') : String(data);
        if (!sentCmd && buffer.includes('ubuntu@arm-sandbox-01:~$ ')) {
          sentCmd = true;
          ws.send('whoami\r');
        } else if (sentCmd && buffer.includes('ubuntu\r\n')) {
          ws.send('exit\r');
        }
      });
      ws.once('close', () => resolve(buffer));
      ws.once('error', reject);
    });
    assert.match(sandboxOutput, /Interactive SSH simulation/);
    assert.match(sandboxOutput, /ubuntu\r\n/);

    // 4. Raw TCP tunnel over loopback bridges bytes cleanly.
    const tcpTicket = tickets.issue({
      userId: 'u-1',
      loginName: 'operator1',
      role: 'Operator',
      instanceId: 'inst-loopback',
      host: '127.0.0.1',
      port: tcpAddr.port,
      username: 'ubuntu',
      sandboxMode: false,
    });

    const echoed = await new Promise<string>((resolve, reject) => {
      const ws = new WebSocket(
        `ws://127.0.0.1:${wssAddr.port}/?ticket=${encodeURIComponent(tcpTicket.ticket)}`,
      );
      ws.once('open', () => {
        ws.send(Buffer.from('SSH-2.0-OpenSSH_test'));
      });
      ws.once('message', (data) => {
        const text = Buffer.isBuffer(data) ? data.toString('utf8') : String(data);
        ws.close(1000);
        resolve(text);
      });
      ws.once('error', reject);
    });
    assert.equal(echoed, 'ECHO:SSH-2.0-OpenSSH_test');

    // 5. Reject SSH ticket TTL > 60s and enforce idle disconnect + audit log.
    assert.throws(() => new SshTicketService(61_000), /60s/);

    const wssIdle = new WebSocketServer({ host: '127.0.0.1', port: 0 });
    await new Promise<void>((resolve) => wssIdle.once('listening', resolve));
    const idleAddr = wssIdle.address() as net.AddressInfo;
    attachSshTunnelWebSocket(wssIdle, tickets, repos.audit, { idleTimeoutMs: 60 });

    const idleTicket = tickets.issue({
      userId: 'u-idle',
      loginName: 'operator1',
      role: 'Operator',
      instanceId: 'inst-idle-check',
      host: '127.0.0.1',
      port: tcpAddr.port,
      username: 'ubuntu',
      sandboxMode: false,
    });
    const idleClose = await new Promise<{ code: number; reason: string }>((resolve) => {
      const ws = new WebSocket(
        `ws://127.0.0.1:${idleAddr.port}/?ticket=${encodeURIComponent(idleTicket.ticket)}`,
      );
      ws.once('close', (code, reason) => resolve({ code, reason: reason.toString('utf8') }));
    });
    assert.equal(idleClose.code, 1000);
    assert.match(idleClose.reason, /Idle timeout/);
    const idleAudit = repos.audit.list(20);
    assert.ok(
      idleAudit.entries.some(
        (e) =>
          e.operation === 'ssh.tunnel.disconnect' &&
          e.targetId === 'inst-idle-check' &&
          typeof e.detailsJson === 'string' &&
          e.detailsJson.includes('idle_timeout_15m'),
      ),
    );
    await new Promise<void>((resolve) => wssIdle.close(() => resolve()));
  } finally {
    await new Promise<void>((resolve) => wss.close(() => resolve()));
    await new Promise<void>((resolve) => tcpServer.close(() => resolve()));
    db.close();
  }
});

test('SyncWorker syncAllEnabledAccounts isolates per-account failures and polls linked HNMO Bridges', async () => {
  const { db, repos, config } = createTestRepos();
  try {
    const okAccount = repos.oracleAccounts.createAccount({
      label: 'Sandbox Account',
      tenancyOcid: 'ocid1.tenancy.oc1..sandboxok0001',
      userOcid: 'ocid1.user.oc1..sandboxok0001',
      homeRegion: 'ap-singapore-1',
      keyFingerprint: '00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff',
      providerMode: 'sandbox_mock',
    });

    const brokenOciAccount = repos.oracleAccounts.createAccount({
      label: 'Broken OCI Account',
      tenancyOcid: 'ocid1.tenancy.oc1..brokenoci001',
      userOcid: 'ocid1.user.oc1..brokenoci001',
      homeRegion: 'ap-tokyo-1',
      keyFingerprint: '11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00',
      providerMode: 'oci',
      // Missing privateKeyPem should fail only this account cleanly.
    });

    const alertEngine = new AlertEngine(repos, config, {
      sendNotification: async () => ({ statusCode: 201, body: '', headers: {} }),
    });
    const hnmoBridge = new HnmoBridgeClient({ mockMode: true });
    const worker = new SyncWorker(
      repos,
      alertEngine,
      hnmoBridge,
      repos.audit,
      60_000,
    );

    // First sync creates sandbox instances.
    const firstSummary = await worker.syncAllEnabledAccounts();
    assert.equal(firstSummary.accountsProcessed, 2);
    assert.equal(firstSummary.succeeded, 1);
    assert.equal(firstSummary.failed, 1);

    const refreshedOk = repos.oracleAccounts.getAccountById(okAccount.id)!;
    const refreshedBroken = repos.oracleAccounts.getAccountById(
      brokenOciAccount.id,
    )!;
    assert.equal(refreshedOk.lastSyncStatus, 'ok');
    assert.equal(refreshedOk.instanceCount, 2);
    assert.equal(refreshedBroken.lastSyncStatus, 'error');
    assert.match(refreshedBroken.lastError ?? '', /private key/i);

    // Link an HNMO bridge to the Windows mock instance and verify polling updates status.
    const instances = repos.instances.listInstances({
      oracleAccountId: okAccount.id,
    });
    const winInstance = instances.find((i) => i.osType === 'windows')!;
    repos.hnmoLinks.upsertPairedLink({
      instanceId: winInstance.id,
      bridgeBaseUrl: 'https://100.64.0.10:8080',
      bearerToken: 'mock-hnmo-token',
      pairedDeviceId: 'dev-sync-test',
      pairedDeviceName: 'Sync Worker HVR',
      pairedRole: 'Administrator',
      enabled: true,
    });

    const secondSummary = await worker.syncAllEnabledAccounts();
    const okResult = secondSummary.results.find(
      (r) => r.accountId === okAccount.id,
    )!;
    assert.equal(okResult.ok, true);
    assert.equal(okResult.hnmoPolledCount, 1);

    const updatedLink = repos.hnmoLinks.getLinkByInstanceId(winInstance.id)!;
    assert.ok(updatedLink.lastPolledAt);
    assert.equal(updatedLink.lastError, null);
    assert.ok(updatedLink.lastStatus?.gameServer);
    assert.equal(updatedLink.lastStatus?.apiVersion, 'v2');

    worker.start();
    worker.stop();
  } finally {
    db.close();
  }
});

test('Mode T Tailscale ACL generator, HuJSON parser, and owner-only auditor catch wildcards, CIDRs, aliases, ranges, SSH & Funnel', () => {
  assert.equal(normalizeTailscaleOwnerIdentity(' Owner@Example.COM '), 'owner@example.com');
  assert.throws(() => normalizeTailscaleOwnerIdentity('*'));
  assert.throws(() => normalizeTailscaleOwnerIdentity('autogroup:member'));
  assert.throws(() => normalizeTailscaleOwnerIdentity('tag:mgmt'));

  const generated = buildRecommendedTailscaleAcl({
    ownerIdentity: 'owner@example.com',
    gamePorts: ['80', '443', '44405'],
  });
  const parsedGenerated = parseTailscaleHuJson(generated);
  const cleanAudit = auditTailscaleAclPolicy(parsedGenerated, {
    ownerIdentities: ['owner@example.com'],
    tailnet: 'example.ts.net',
    gamePorts: ['80', '443', '44405'],
  });
  assert.equal(cleanAudit.safe, true);
  assert.equal(cleanAudit.findings.length, 0);

  // HuJSON comments, trailing commas, and non-owner exposure across wildcards, CIDRs, hosts aliases,
  // tag:game ranges/extra ports, SSH on tag:game/tag:mgmt, and Funnel in nodeAttrs
  const exposedHuJson = `{
    // Preserves URL string literal despite //
    "hosts": {
      "ctrl-alias": "100.64.0.10",
    },
    "tagOwners": {
      "tag:mgmt": ["autogroup:owner", "friend@example.com"],
      "tag:game": ["autogroup:owner"],
    },
    "acls": [
      { "action": "accept", "src": ["autogroup:member"], "dst": ["*:22"] },
      { "action": "accept", "src": ["autogroup:member"], "dst": ["100.64.0.0/10:*"] },
      { "action": "accept", "src": ["autogroup:member"], "dst": ["ctrl-alias:443"] },
      { "action": "accept", "src": ["autogroup:shared"], "dst": ["tag:game:1-65535"] },
      { "action": "accept", "src": ["group:friends"], "dst": ["tag:game:8080"] },
      { "action": "accept", "src": ["autogroup:member"], "dst": ["tag:game:22"] },
    ],
    "grants": [
      { "src": ["friend@example.com"], "dst": ["100.64.0.50:3410"] },
      { "src": ["autogroup:shared"], "dst": ["tag:game"], "ip": ["tcp:1-1024", "8095"] },
    ],
    "ssh": [
      { "action": "accept", "src": ["autogroup:shared"], "dst": ["tag:mgmt"] },
      { "action": "accept", "src": ["autogroup:member"], "dst": ["tag:game"] },
    ],
    "nodeAttrs": [
      { "target": ["tag:game"], "attr": ["funnel"] },
      { "target": ["*"], "attr": ["funnel"] },
    ],
  }`;

  const warned = auditTailscaleAclPolicy(exposedHuJson, {
    ownerIdentities: ['owner@example.com'],
    tailnet: 'example.ts.net',
    gamePorts: ['80', '443', '44405'],
  });
  assert.equal(warned.safe, false);
  const criticalTexts = warned.findings
    .filter((f) => f.severity === 'critical')
    .map((f) => `${f.ruleSummary} => ${f.message}`)
    .join('\n');
  assert.match(criticalTexts, /friend@example\.com/);
  assert.match(criticalTexts, /\*:22/);
  assert.match(criticalTexts, /100\.64\.0\.0\/10:\*/);
  assert.match(criticalTexts, /ctrl-alias:443/);
  assert.match(criticalTexts, /100\.64\.0\.50:3410/);
  assert.match(criticalTexts, /1-65535/);
  assert.match(criticalTexts, /8080/);
  assert.match(criticalTexts, /8095/);
  assert.match(criticalTexts, /ssh:.*tag:mgmt/i);
  assert.match(criticalTexts, /ssh:.*tag:game/i);
  assert.match(criticalTexts, /Funnel.*tag:game/i);
  assert.match(criticalTexts, /Funnel.*\*/i);
});

test('fetchAndAuditTailscaleAcl queries tailnet ACL API with Bearer token and redacts token on errors', async () => {
  const token = 'stub-tailscale-acl-token-12345';
  let mode: 'unsafe_acl' | 'error_echo' = 'unsafe_acl';

  const stubServer = createServer((req, res) => {
    assert.equal(req.url, '/api/v2/tailnet/example.ts.net/acl');
    assert.equal(req.headers.authorization, `Bearer ${token}`);
    if (mode === 'error_echo') {
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      res.end(`Forbidden for token ${token}`);
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        tagOwners: { 'tag:mgmt': ['autogroup:owner'] },
        acls: [{ action: 'accept', src: ['*'], dst: ['tag:mgmt:22'] }],
      }),
    );
  });

  await new Promise<void>((resolve) => stubServer.listen(0, '127.0.0.1', resolve));
  try {
    const addr = stubServer.address();
    assert.ok(addr && typeof addr === 'object');
    const apiBaseUrl = `http://127.0.0.1:${addr.port}`;

    const audit = await fetchAndAuditTailscaleAcl({
      tailnet: 'example.ts.net',
      apiToken: token,
      ownerIdentity: 'owner@example.com',
      apiBaseUrl,
    });
    assert.equal(audit.safe, false);
    assert.equal(audit.source, 'tailscale_api');
    assert.ok(audit.findings.some((f) => f.severity === 'critical'));

    mode = 'error_echo';
    await assert.rejects(
      () =>
        fetchAndAuditTailscaleAcl({
          tailnet: 'example.ts.net',
          apiToken: token,
          apiBaseUrl,
        }),
      (err: Error) => {
        assert.match(err.message, /HTTP 403/);
        assert.equal(err.message.includes(token), false, 'API token must be redacted from errors');
        assert.match(err.message, /\[REDACTED\]/);
        return true;
      },
    );
  } finally {
    await new Promise<void>((resolve) => stubServer.close(() => resolve()));
  }
});

test('SyncWorker suggests discovered OCI regions without silently mutating account.regions or homeRegion', async () => {
  const { db, repos, config } = createTestRepos();
  try {
    const account = repos.oracleAccounts.createAccount({
      label: 'Primary OCI Account',
      tenancyOcid: 'ocid1.tenancy.oc1..regiontest001',
      userOcid: 'ocid1.user.oc1..regiontest001',
      homeRegion: 'ap-singapore-1',
      regions: ['ap-singapore-1'],
      keyFingerprint: 'aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99',
      providerMode: 'sandbox_mock',
    });

    const alertEngine = new AlertEngine(repos, config, {
      sendNotification: async () => ({ statusCode: 201, body: '', headers: {} }),
    });
    const hnmoBridge = new HnmoBridgeClient({ mockMode: true });
    const worker = new SyncWorker(repos, alertEngine, hnmoBridge, repos.audit, 60_000, {
      providerFactory: () => ({
        async syncAccount() {
          return {
            compartments: [{ id: 'comp-root', name: 'root', lifecycleState: 'ACTIVE' }],
            instances: [],
            usage: {
              periodStart: '2026-12-01T00:00:00.000Z',
              periodEnd: '2026-12-21T00:00:00.000Z',
              totalCostUsd: 0,
              forecastMonthEndUsd: 0,
              currency: 'USD',
              ampereOcpuHoursUsed: 0,
              ampereGbHoursUsed: 0,
              amdMicroCountUsed: 0,
              blockStorageGbUsed: 0,
              volumeBackupsCountUsed: 0,
              outboundEgressGbUsed: 0,
              quota: DEFAULT_ALWAYS_FREE_QUOTA,
              usageSource: 'sandbox_mock',
            },
            discoveredRegions: ['ap-singapore-1', 'ap-sydney-1'],
            detectedHomeRegion: 'ap-sydney-1',
          };
        },
      }),
    });

    const summary = await worker.syncAllEnabledAccounts();
    assert.equal(summary.succeeded, 1);

    const afterSync = repos.oracleAccounts.getAccountById(account.id)!;
    assert.deepEqual(afterSync.regions, ['ap-singapore-1']);
    assert.equal(afterSync.homeRegion, 'ap-singapore-1');

    const storedSuggestion = JSON.parse(
      repos.kvConfig.get(`region_suggestion:${account.id}`) ?? 'null',
    ) as { missingRegions: string[]; suggestedHomeRegion: string | null } | null;
    assert.ok(storedSuggestion);
    assert.deepEqual(storedSuggestion.missingRegions, ['ap-sydney-1']);
    assert.equal(storedSuggestion.suggestedHomeRegion, 'ap-sydney-1');

    const alerts = repos.alerts.listAlerts({ unacknowledgedOnly: true });
    assert.ok(alerts.some((a) => a.category === 'region_discovery' && a.oracleAccountId === account.id));
  } finally {
    db.close();
  }
});

test('HelperSshTicketService issues Ed25519-signed tickets bound to private-mesh hosts and rejects tampering', () => {
  const { db, repos } = createTestRepos();
  try {
    let fakeNow = 1_750_000_000_000;
    const svc = new HelperSshTicketService({
      kvConfig: repos.kvConfig,
      ttlMs: 45_000,
      nowMs: () => fakeNow,
    });

    assert.throws(
      () =>
        svc.issue({
          userId: 'u-1',
          loginName: 'admin',
          role: 'Administrator',
          instanceId: 'inst-pub',
          displayName: 'public-box',
          host: '198.51.100.12',
          port: 22,
          username: 'ubuntu',
        }),
      /non-private-mesh/,
    );

    const issued = svc.issue({
      userId: 'u-1',
      loginName: 'admin',
      role: 'Administrator',
      instanceId: 'inst-1',
      displayName: 'hnmo-linux',
      host: '100.64.0.22',
      port: 22,
      username: 'opc',
    });
    assert.match(issued.keyId, /^[0-9a-f]{16}$/);
    const claims = svc.verify(issued.ticket);
    assert.ok(claims);
    assert.equal(claims.host, '100.64.0.22');
    assert.equal(claims.username, 'opc');

    // Tampered payload fails verification
    const [p, s] = issued.ticket.split('.');
    const alteredPayload = Buffer.from(
      JSON.stringify({ ...claims, host: '100.64.0.99' }),
      'utf8',
    ).toString('base64url');
    assert.equal(svc.verify(`${alteredPayload}.${s}`), null);
    assert.ok(svc.verify(`${p}.${s}`));

    // Expiry fails verification
    fakeNow += 46_000;
    assert.equal(svc.verify(issued.ticket), null);
  } finally {
    db.close();
  }
});

test('resolveTrustedCallbackOrigin preserves loopback/allowlist origins and rejects spoofed Host/Origin headers', () => {
  const cfg = loadConfig({
    dataDir: 'memory',
    dbPath: ':memory:',
    masterKeyPath: 'memory-key',
    rpOrigin: 'http://localhost:3410',
    allowedOrigins: ['https://dktx-host.tailnet.ts.net'],
  });

  // Loopback equivalence: 127.0.0.1 matches localhost:3410 so OAuth state cookie matches
  assert.equal(
    resolveTrustedCallbackOrigin(cfg, {
      headers: { host: '127.0.0.1:3410' },
      socket: {} as net.Socket,
    }),
    'http://127.0.0.1:3410',
  );

  // Configured allowlist origin (including behind TLS reverse proxy where socket.encrypted may be false)
  assert.equal(
    resolveTrustedCallbackOrigin(cfg, {
      headers: { host: 'dktx-host.tailnet.ts.net' },
      socket: {} as net.Socket,
    }),
    'https://dktx-host.tailnet.ts.net',
  );

  // Spoofed Host header and foreign Origin header are rejected -> falls back to rpOrigin
  assert.equal(
    resolveTrustedCallbackOrigin(cfg, {
      headers: {
        origin: 'https://evil.example',
        host: 'attacker.example:3410',
      },
      socket: {} as net.Socket,
    }),
    'http://localhost:3410',
  );
  assert.equal(
    resolveTrustedCallbackOrigin(cfg, {
      headers: {
        host: 'evil.example',
      },
      socket: { encrypted: true } as unknown as net.Socket,
    }),
    'http://localhost:3410',
  );
});

test('HnmoBridgeClient PR 2: supports theme sync (without mutating brand), crashState/faults, connection check, launcher actions, and needs_google', async () => {
  const mockClient = new HnmoBridgeClient({ mockMode: true });
  const target = {
    bridgeBaseUrl: 'http://100.64.0.10:8080',
    bearerToken: 'mock-token',
    mockMode: true,
  };

  // Sync theme, autostart, season visibility, kick, broadcast, connection-check in mock mode
  const themeRes = await mockClient.syncTheme(target, 'violet');
  assert.equal(themeRes.ok, true);
  assert.equal(themeRes.theme, 'violet');

  const visRes = await mockClient.setSeasonVisibility(target, 's6', false);
  assert.equal(visRes.ok, true);
  assert.equal(visRes.visible, false);

  const autoRes = await mockClient.setAutostart(target, false);
  assert.equal(autoRes.ok, true);
  assert.equal(autoRes.autostartEnabled, false);

  const kickRes = await mockClient.kickPlayer(target, { realm: 's6', playerName: 'TestHero' });
  assert.equal(kickRes.ok, true);

  const bcastRes = await mockClient.broadcastMessage(target, { message: 'Server maintenance in 5m' });
  assert.equal(bcastRes.ok, true);

  const localCheck = await mockClient.checkConnection(target, 'local');
  assert.equal(localCheck.ok, true);
  assert.equal(localCheck.scope, 'local');
  assert.equal(localCheck.website.port, 8080);

  const extCheck = await mockClient.checkConnection(target, 'external');
  assert.equal(extCheck.ok, true);
  assert.equal(extCheck.scope, 'external');

  const statusAfter = await mockClient.getStatus(target);
  assert.equal(statusAfter.theme, 'violet');
  assert.equal(statusAfter.autostartEnabled, false);
  assert.equal(statusAfter.realmStatuses?.[0]?.visible, false);

  // Custom fetch: verify needs_google error forwarding and brand + crashState + faults pass-through
  const sentThemeBodies: unknown[] = [];
  const customClient = new HnmoBridgeClient({
    fetchFn: async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.endsWith('/api/control/pairing/redeem')) {
        return new Response(
          JSON.stringify({
            error: 'needs_google',
            message: 'Host Google sign-in required.',
          }),
          { status: 409, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/control/v2/theme')) {
        sentThemeBodies.push(JSON.parse(String(init?.body ?? '{}')));
        return new Response(JSON.stringify({ ok: true, theme: 'blue' }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url.endsWith('/api/control/v2/status')) {
        const v2: ControlV2StatusResponse = {
          apiVersion: 'v2',
          version: '1.0.9',
          adminUrl: 'http://100.64.0.10:8080/adminpanel/',
          websiteAdminPath: 'adminpanel',
          healthy: false,
          uptimeSeconds: 0,
          disk: { freeBytes: 10, totalBytes: 100, saveBytes: 5, lowDiskWarning: false },
          lastBackupUtc: null,
          crashWatch: { autoRestartOnCrash: true, unacknowledgedCount: 1, totalIncidents: 1 },
          updateAvailable: false,
          hostWindow: {
            maintenance: false,
            weekendBoost: false,
            scheduledRestart: { active: false, minutes: null, targetUtc: null, remainingSeconds: null },
          },
          theme: 'blue',
          brand: { accent: '#ff9900', background: '#111111' },
          crashState: {
            crashed: true,
            reasonCode: 'DB_START_FAILED',
            messageEn: 'Database failed to start.',
            messageVi: 'Không khởi động được cơ sở dữ liệu.',
            stoppedAtUtc: '2026-12-25T10:00:00Z',
          },
          faults: [
            {
              code: 'PORT_BLOCKED',
              reasonCode: 'PORT_BLOCKED',
              severity: 'error',
              target: '44405',
              messageEn: 'Port 44405 blocked.',
              messageVi: 'Cổng 44405 bị chặn.',
              fixEn: 'Open TCP 44405 in firewall.',
              fixVi: 'Mở cổng TCP 44405 trên tường lửa.',
            },
          ],
          realms: [],
        };
        return new Response(JSON.stringify(v2), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url.endsWith('/api/control/v2/backups')) {
        return new Response(JSON.stringify({ apiVersion: 'v2', totalBytes: 0, backups: [] }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return new Response('{}', { status: 200 });
    },
  });

  await assert.rejects(
    () => customClient.redeemPairing('http://100.64.0.10:8080', { code: 'ABCD-1234', name: 'PC' }, false),
    (err: unknown) => err instanceof HnmoBridgeError && err.bridgeErrorCode === 'needs_google',
  );

  await customClient.syncTheme(
    { bridgeBaseUrl: 'http://100.64.0.10:8080', bearerToken: 'tok', mockMode: false },
    'blue',
  );
  assert.deepEqual(sentThemeBodies, [{ theme: 'blue' }]);

  const st = await customClient.getStatus({
    bridgeBaseUrl: 'http://100.64.0.10:8080',
    bearerToken: 'tok',
    mockMode: false,
  });
  assert.equal(st.brand?.accent, '#ff9900');
  assert.equal(st.crashState?.crashed, true);
  assert.equal(st.crashState?.reasonCode, 'DB_START_FAILED');
  assert.equal(st.faults?.length, 1);
  assert.equal(st.faults?.[0]?.reasonCode, 'PORT_BLOCKED');
});

test('PR 3 encrypted nightly backup: anonymizes filename, keeps last 7, never stores key, and restores byte-for-byte with recovery key', async () => {
  const { db, repos } = createTestRepos();
  const tmpDir = mkdtempSync(join(tmpdir(), 'dktx-pr3-enc-'));
  try {
    const acc = repos.oracleAccounts.createAccount({
      label: 'PR3 Account',
      providerMode: 'sandbox_mock',
      homeRegion: 'ap-singapore-1',
      regions: ['ap-singapore-1'],
      privilegeMode: 'operator',
      tenancyOcid: 'ocid1.tenancy.oc1..mockpr3',
      userOcid: 'ocid1.user.oc1..mockpr3',
      keyFingerprint: 'aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99',
    });
    const inst = repos.instances.upsertInstance({
      oracleAccountId: acc.id,
      ociInstanceId: 'ocid1.instance.oc1.sin.pr3',
      displayName: 'sg-a1-secret-host',
      region: 'ap-singapore-1',
      compartmentId: 'ocid1.compartment.oc1..pr3',
      lifecycleState: 'RUNNING',
      shape: 'VM.Standard.A1.Flex',
      ocpus: 4,
      memoryGb: 24,
      publicIp: null,
      privateIp: '10.0.0.10',
      tailscaleIp: '100.64.0.10',
      tailscaleHostname: 'sg-a1-secret-host.tailnet.ts.net',
      osName: 'Windows',
    });
    repos.hnmoLinks.upsertPairedLink({
      instanceId: inst.id,
      bridgeBaseUrl: 'http://100.64.0.10:8080',
      bearerToken: 'tok-pr3',
      pairedDeviceId: 'dev-pr3',
      pairedDeviceName: 'HVR',
      pairedRole: 'Administrator',
    });

    // Recovery key exists ONLY on HNMO / owner's offline copy — NEVER passed to HVR!
    const recoveryKey = `HNMO-REC-${randomBytes(16).toString('hex')}`;
    const originalPlaintext = Buffer.from(
      JSON.stringify({
        secretDatabaseDump: 'CREATE TABLE Character (Name TEXT); INSERT INTO Character VALUES ("Hero1");',
        realm: 's6',
      }),
      'utf8',
    );

    let seq = 0;
    const bridge = new HnmoBridgeClient({
      fetchFn: async () => {
        seq += 1;
        const iv = randomBytes(12);
        const aesKey = createHash('sha256').update(recoveryKey, 'utf8').digest();
        const cipher = createCipheriv('aes-256-gcm', aesKey, iv);
        const ciphertext = Buffer.concat([cipher.update(originalPlaintext), cipher.final()]);
        const tag = cipher.getAuthTag();
        const encryptedPayload = Buffer.concat([
          Buffer.from('HNMO-ENC-V1\n', 'utf8'),
          iv,
          tag,
          ciphertext,
        ]);
        const sha256 = createHash('sha256').update(encryptedPayload).digest('hex');
        const createdUtc = new Date(Date.UTC(2026, 11, 25, 1, seq, 0)).toISOString();

        return new Response(encryptedPayload, {
          status: 200,
          headers: {
            'content-type': 'application/octet-stream',
            // Intentionally include host name in header to verify HVR strips/anonymizes it!
            'x-backup-filename': `sg-a1-secret-host-backup-${seq}.enc`,
            'x-backup-sha256': sha256,
            'x-backup-size-bytes': String(encryptedPayload.byteLength),
            'x-backup-created-utc': createdUtc,
          },
        });
      },
    });

    const target = {
      bridgeBaseUrl: 'http://100.64.0.10:8080',
      bearerToken: 'tok-pr3',
      mockMode: false,
    };

    // Export 9 backups -> retention must prune oldest 2 and keep last 7
    const testClockStartMs = new Date(2026, 11, 26, 3, 0, 0).getTime();
    let lastPruned = 0;
    for (let i = 0; i < 9; i += 1) {
      const res = await exportAndStoreEncryptedBackup({
        instanceId: inst.id,
        target,
        hnmoBridge: bridge,
        hnmoLinks: repos.hnmoLinks,
        backupsRootDir: tmpDir,
        nowMs: testClockStartMs + i * 1_000,
      });
      lastPruned = res.prunedCount;
    }
    assert.equal(lastPruned, 1);

    const retained = repos.hnmoLinks.listEncryptedBackups(inst.id);
    assert.equal(retained.length, 7);

    // Filenames on disk must NOT name the host, and only 7 files exist on disk
    const instanceBackupDir = join(tmpDir, inst.id.replace(/[^a-zA-Z0-9_-]/g, '_'));
    const diskFiles = readdirSync(instanceBackupDir);
    assert.equal(diskFiles.length, 7);
    for (const f of diskFiles) {
      assert.equal(f.toLowerCase().includes('sg-a1-secret-host'), false);
    }

    // Stored file is encrypted ciphertext (no plaintext leak, no recoveryKey stored)
    const newest = retained[0]!;
    const diskBytes = readFileSync(newest.storedPath);
    assert.equal(diskBytes.toString('utf8').includes('secretDatabaseDump'), false);
    assert.equal(diskBytes.toString('utf8').includes(recoveryKey), false);

    // Real restore test: decrypt stored .enc file using ONLY the recovery key
    const restored = decryptHnmoEncryptedPayloadForTest(diskBytes, recoveryKey);
    assert.deepEqual(restored, originalPlaintext);

    // Wrong recovery key fails authentication tag check
    assert.throws(() => decryptHnmoEncryptedPayloadForTest(diskBytes, 'WRONG-RECOVERY-KEY'));

    // Point 5: HNMO sending the same x-backup-filename twice must NOT overwrite older copy
    const sameNameBridge = new HnmoBridgeClient({
      fetchFn: async () => {
        const buf = Buffer.concat([
          Buffer.from('HNMO-ENC-V1\n', 'utf8'),
          Buffer.from('opaque-enc-payload', 'utf8'),
        ]);
        const sha = createHash('sha256').update(buf).digest('hex');
        return new Response(buf, {
          status: 200,
          headers: {
            'x-backup-filename': 'duplicate-name.enc',
            'x-backup-sha256': sha,
            'x-backup-size-bytes': String(buf.byteLength),
            'x-backup-created-utc': '2026-12-25T02:00:00Z',
          },
        });
      },
    });
    const dup1 = await exportAndStoreEncryptedBackup({
      instanceId: inst.id,
      target,
      hnmoBridge: sameNameBridge,
      hnmoLinks: repos.hnmoLinks,
      backupsRootDir: tmpDir,
      nowMs: testClockStartMs + 20_000,
    });
    const dup2 = await exportAndStoreEncryptedBackup({
      instanceId: inst.id,
      target,
      hnmoBridge: sameNameBridge,
      hnmoLinks: repos.hnmoLinks,
      backupsRootDir: tmpDir,
      nowMs: testClockStartMs + 21_000,
    });
    assert.notEqual(dup1.entry.fileName, dup2.entry.fileName);

    // Point 2: Missing x-backup-sha256 or wrong size is refused AND does NOT prune existing 7 copies
    const badHeaderBridge = new HnmoBridgeClient({
      fetchFn: async () =>
        new Response(Buffer.from('bad', 'utf8'), {
          status: 200,
          headers: {
            'x-backup-size-bytes': '3',
            'x-backup-created-utc': '2026-12-25T02:05:00Z',
          },
        }),
    });
    await assert.rejects(
      () =>
        exportAndStoreEncryptedBackup({
          instanceId: inst.id,
          target,
          hnmoBridge: badHeaderBridge,
          hnmoLinks: repos.hnmoLinks,
          backupsRootDir: tmpDir,
        }),
      /x-backup-sha256/i,
    );
    assert.equal(repos.hnmoLinks.listEncryptedBackups(inst.id).length, 7);

    // Point 6: Insufficient free disk space is refused cleanly
    await assert.rejects(
      () =>
        exportAndStoreEncryptedBackup({
          instanceId: inst.id,
          target,
          hnmoBridge: sameNameBridge,
          hnmoLinks: repos.hnmoLinks,
          backupsRootDir: tmpDir,
          getFreeSpaceBytes: async () => 1024,
        }),
      /not enough free disk space/i,
    );

    // Point 3: Stalled stream aborts after idleTimeoutMs instead of hanging forever
    const stalledBridge = new HnmoBridgeClient({
      fetchFn: async () => {
        const stalledStream = new ReadableStream<Uint8Array>({
          start() {
            // Intentionally never enqueue or close
          },
        });
        return new Response(stalledStream, {
          status: 200,
          headers: {
            'x-backup-sha256': 'a'.repeat(64),
            'x-backup-size-bytes': '100',
            'x-backup-created-utc': '2026-12-25T02:10:00Z',
          },
        });
      },
    });
    await assert.rejects(
      () =>
        exportAndStoreEncryptedBackup({
          instanceId: inst.id,
          target,
          hnmoBridge: stalledBridge,
          hnmoLinks: repos.hnmoLinks,
          backupsRootDir: tmpDir,
          idleTimeoutMs: 80,
        }),
      /stalled/i,
    );

    // Point 4: Exponential backoff after failure (>= 1h) skips immediate retry and runs after 61m
    const linkAfterFail = repos.hnmoLinks.getLinkByInstanceId(inst.id)!;
    const failAtMs = Date.parse(linkAfterFail.encryptedBackup!.lastAttemptAt!);
    const backoffSkip = await runNightlyEncryptedBackupsIfDue({
      hnmoBridge: bridge,
      hnmoLinks: repos.hnmoLinks,
      instances: repos.instances,
      oracleAccounts: repos.oracleAccounts,
      backupsRootDir: tmpDir,
      nowMs: failAtMs + 30 * 60 * 1000,
    });
    assert.equal(backoffSkip.length, 0);

    // Point 4 (PR 23-2): Size 0 is refused and keeps existing 7 copies
    const zeroSizeBridge = new HnmoBridgeClient({
      fetchFn: async () => {
        const empty = Buffer.alloc(0);
        const sha = createHash('sha256').update(empty).digest('hex');
        return new Response(empty, {
          status: 200,
          headers: {
            'x-backup-sha256': sha,
            'x-backup-size-bytes': '0',
            'x-backup-created-utc': '2026-12-25T02:15:00Z',
          },
        });
      },
    });
    await assert.rejects(
      () =>
        exportAndStoreEncryptedBackup({
          instanceId: inst.id,
          target,
          hnmoBridge: zeroSizeBridge,
          hnmoLinks: repos.hnmoLinks,
          backupsRootDir: tmpDir,
        }),
      /size 0/i,
    );
    assert.equal(repos.hnmoLinks.listEncryptedBackups(inst.id).length, 7);

    // Point 2 (PR 23-2): Skewed x-backup-created-utc (+/- 10 years) does NOT break arrival ordering or due checks
    let skewSeq = 0;
    const skewedBridge = new HnmoBridgeClient({
      fetchFn: async () => {
        skewSeq += 1;
        const buf = Buffer.concat([
          Buffer.from('HNMO-ENC-V1\n', 'utf8'),
          Buffer.from(`skew-payload-${skewSeq}`, 'utf8'),
        ]);
        const sha = createHash('sha256').update(buf).digest('hex');
        const remoteUtc = skewSeq === 1 ? '2036-01-01T00:00:00Z' : '2016-01-01T00:00:00Z';
        return new Response(buf, {
          status: 200,
          headers: {
            'x-backup-sha256': sha,
            'x-backup-size-bytes': String(buf.byteLength),
            'x-backup-created-utc': remoteUtc,
          },
        });
      },
    });
    const baseArrivalMs = new Date(2026, 11, 26, 4, 0, 0).getTime();
    const firstSkew = await exportAndStoreEncryptedBackup({
      instanceId: inst.id,
      instanceLabel: inst.displayName,
      target,
      hnmoBridge: skewedBridge,
      hnmoLinks: repos.hnmoLinks,
      backupsRootDir: tmpDir,
      nowMs: baseArrivalMs,
    });
    for (let k = 1; k <= 7; k += 1) {
      await exportAndStoreEncryptedBackup({
        instanceId: inst.id,
        instanceLabel: inst.displayName,
        target,
        hnmoBridge: skewedBridge,
        hnmoLinks: repos.hnmoLinks,
        backupsRootDir: tmpDir,
        nowMs: baseArrivalMs + k * 60_000,
      });
    }
    const afterSkew = repos.hnmoLinks.listEncryptedBackups(inst.id);
    assert.equal(afterSkew.length, 7);
    assert.equal(
      afterSkew.some((b) => b.id === firstSkew.entry.id),
      false,
      'Oldest copy by arrival must be pruned even if its remote header said +10 years (2036)',
    );

    // Point 5 (PR 23-2): Nightly scheduler skips outside 03:00-05:00 when < 24h & same/next day,
    // runs at most 1 auto copy per day, AND runs at any hour when >= 24h have elapsed!
    const sameDayAfternoon = new Date(2026, 11, 26, 14, 0, 0).getTime();
    const skipSameDay = await runNightlyEncryptedBackupsIfDue({
      hnmoBridge: bridge,
      hnmoLinks: repos.hnmoLinks,
      instances: repos.instances,
      oracleAccounts: repos.oracleAccounts,
      backupsRootDir: tmpDir,
      nowMs: sameDayAfternoon,
    });
    assert.equal(skipSameDay.length, 0);

    // Next day at 14:00 (> 24h since baseArrivalMs 04:00 Dec 26) -> due at ANY hour!
    const nextDayAfternoon = new Date(2026, 11, 27, 14, 0, 0).getTime();
    const dueAfter24h = await runNightlyEncryptedBackupsIfDue({
      hnmoBridge: bridge,
      hnmoLinks: repos.hnmoLinks,
      instances: repos.instances,
      oracleAccounts: repos.oracleAccounts,
      backupsRootDir: tmpDir,
      nowMs: nextDayAfternoon,
    });
    assert.equal(dueAfter24h.length, 1);
    assert.equal(dueAfter24h[0]?.ok, true);

    // Second run same day -> skipped (at most 1 automatic copy per day)
    const skipSecondSameDay = await runNightlyEncryptedBackupsIfDue({
      hnmoBridge: bridge,
      hnmoLinks: repos.hnmoLinks,
      instances: repos.instances,
      oracleAccounts: repos.oracleAccounts,
      backupsRootDir: tmpDir,
      nowMs: nextDayAfternoon + 2 * 60 * 60 * 1000,
    });
    assert.equal(skipSecondSameDay.length, 0);

    // Item 4 (HVR-109): Manual copies are kept apart from the 7 nightly ones
    await exportAndStoreEncryptedBackup({
      instanceId: inst.id,
      instanceLabel: inst.displayName,
      target,
      hnmoBridge: bridge,
      hnmoLinks: repos.hnmoLinks,
      backupsRootDir: tmpDir,
      source: 'manual',
      nowMs: nextDayAfternoon + 60_000,
    });
    assert.equal(repos.hnmoLinks.listEncryptedBackups(inst.id, 'nightly').length, 7);
    assert.equal(repos.hnmoLinks.listEncryptedBackups(inst.id, 'manual').length, 1);

    // Item 5 (HVR-109): Unencrypted stream (e.g. plain ZIP/JSON) is refused on first bytes
    const plainZipBridge = new HnmoBridgeClient({
      fetchFn: async () => {
        const plain = Buffer.from('PK\x03\x04plain-unencrypted-zip-payload', 'utf8');
        const sha = createHash('sha256').update(plain).digest('hex');
        return new Response(plain, {
          status: 200,
          headers: {
            'x-backup-sha256': sha,
            'x-backup-size-bytes': String(plain.byteLength),
            'x-backup-created-utc': '2026-12-26T00:00:00Z',
          },
        });
      },
    });
    await assert.rejects(
      () =>
        exportAndStoreEncryptedBackup({
          instanceId: inst.id,
          target,
          hnmoBridge: plainZipBridge,
          hnmoLinks: repos.hnmoLinks,
          backupsRootDir: tmpDir,
        }),
      /unencrypted/i,
    );

    // Item 6 (HVR-109): Stream sending more bytes than announced stops immediately
    const overSizeBridge = new HnmoBridgeClient({
      fetchFn: async () => {
        const chunk = Buffer.concat([Buffer.from('HNMO-ENC-V1\n', 'utf8'), Buffer.alloc(64, 0x41)]);
        const sha = createHash('sha256').update(chunk).digest('hex');
        return new Response(chunk, {
          status: 200,
          headers: {
            'x-backup-sha256': sha,
            'x-backup-size-bytes': '10',
            'x-backup-created-utc': '2026-12-26T00:00:00Z',
          },
        });
      },
    });
    await assert.rejects(
      () =>
        exportAndStoreEncryptedBackup({
          instanceId: inst.id,
          target,
          hnmoBridge: overSizeBridge,
          hnmoLinks: repos.hnmoLinks,
          backupsRootDir: tmpDir,
        }),
      /exceeded announced size/i,
    );

    // Item 7 (HVR-109): Stores keyId returned by HNMO (x-backup-key-id), not requested keyId
    const keyHeaderBridge = new HnmoBridgeClient({
      fetchFn: async () => {
        const enc = Buffer.concat([Buffer.from('HNMO-ENC-V1\n', 'utf8'), randomBytes(32)]);
        const sha = createHash('sha256').update(enc).digest('hex');
        return new Response(enc, {
          status: 200,
          headers: {
            'x-backup-sha256': sha,
            'x-backup-size-bytes': String(enc.byteLength),
            'x-backup-created-utc': '2026-12-26T00:00:00Z',
            'x-backup-key-id': 'hnmo-rotated-key-2026',
          },
        });
      },
    });
    const keyRes = await exportAndStoreEncryptedBackup({
      instanceId: inst.id,
      instanceLabel: inst.displayName,
      target,
      hnmoBridge: keyHeaderBridge,
      hnmoLinks: repos.hnmoLinks,
      backupsRootDir: tmpDir,
      keyId: 'old-requested-key',
      source: 'manual',
      nowMs: nextDayAfternoon + 120_000,
    });
    assert.equal(keyRes.entry.keyId, 'hnmo-rotated-key-2026');
    assert.equal(repos.hnmoLinks.getLinkByInstanceId(inst.id)?.encryptedBackup?.keyId, 'hnmo-rotated-key-2026');

    // Point 3 (PR 23-2): Removing the server keeps its backup copies as orphans instead of silently cascading away
    db.prepare('DELETE FROM instances WHERE id = ?').run(inst.id);
    const orphans = repos.hnmoLinks.listOrphanEncryptedBackups();
    assert.ok(orphans.length >= 7);
    assert.equal(orphans[0]?.instanceLabel, 'sg-a1-secret-host');
  } finally {
    db.close();
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('HnmoBridgeClient uses longOperationTimeoutMs for triggerBackup and triggerRestore and surfaces 409 in-progress', async () => {
  let activeCalls = 0;
  const client = new HnmoBridgeClient({
    timeoutMs: 25,
    longOperationTimeoutMs: 250,
    fetchFn: async (_url, init) => {
      activeCalls += 1;
      const callNum = activeCalls;
      if (callNum === 2) {
        return new Response(
          JSON.stringify({
            apiVersion: 'v2',
            ok: false,
            error: 'restore_in_progress',
            message: 'Another backup restore is already in progress.',
          }),
          { status: 409, headers: { 'content-type': 'application/json' } },
        );
      }
      await new Promise<void>((resolve, reject) => {
        const t = setTimeout(resolve, 75);
        init?.signal?.addEventListener('abort', () => {
          clearTimeout(t);
          reject(new DOMException('The operation was aborted.', 'AbortError'));
        });
      });
      return new Response(
        JSON.stringify({
          apiVersion: 'v2',
          ok: true,
          fileName: 'hnmo-backup-test.zip',
          dbRestored: true,
          restarted: true,
          message: 'Backup and database restored. Realms restarted.',
          messageVi: 'Đã khôi phục bản sao lưu và cơ sở dữ liệu. Các server đã chạy lại.',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    },
  });

  const target = {
    bridgeBaseUrl: 'http://100.64.0.10:8080',
    bearerToken: 'tok-timeout',
    mockMode: false,
  };

  // Normal status call still uses short timeoutMs (25ms) and aborts at 75ms
  await assert.rejects(() => client.getV2Status(target), /timed out after 25ms/);

  // triggerRestore waits for longOperationTimeoutMs (250ms) and succeeds despite 75ms > 25ms
  activeCalls = 0;
  const okRestore = await client.triggerRestore(target, {
    fileName: 'hnmo-backup-test.zip',
    restoreDatabase: true,
    confirmText: 'host-1',
  });
  assert.equal(okRestore.ok, true);
  assert.equal(okRestore.restarted, true);

  // Second press while restore is running surfaces 409 restore_in_progress cleanly
  await assert.rejects(
    () =>
      client.triggerRestore(target, {
        fileName: 'hnmo-backup-test.zip',
        restoreDatabase: true,
        confirmText: 'host-1',
      }),
    (err: unknown) =>
      err instanceof HnmoBridgeError &&
      err.statusCode === 409 &&
      err.bridgeErrorCode === 'restore_in_progress',
  );
});
