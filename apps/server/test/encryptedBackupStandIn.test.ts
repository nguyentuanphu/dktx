import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import type { OrphanEncryptedBackupEntry } from '@dktx/shared';
import { createApp } from '../src/app.js';
import { openDatabase } from '../src/db/database.js';
import { DktxRepositories } from '../src/db/repositories.js';
import { CryptoVault } from '../src/security/cryptoVault.js';
import { HnmoBridgeClient } from '../src/services/hnmoBridge.js';
import {
  exportAndStoreEncryptedBackup,
  runNightlyEncryptedBackupsIfDue,
} from '../src/services/hnmoEncryptedBackup.js';

function makeEncryptedPayload(label: string): { buf: Buffer; sha256: string } {
  const buf = Buffer.concat([
    Buffer.from('HNMO-ENC-V1\n', 'utf8'),
    Buffer.from(`encrypted-archive-${label}-` + 'x'.repeat(256), 'utf8'),
  ]);
  const sha256 = createHash('sha256').update(buf).digest('hex');
  return { buf, sha256 };
}

test('Encrypted nightly backup against HTTP stand-in: bad hash discarded keeping 7 good, nightly retry, full disk, and 1.0.8 404', async () => {
  const workDir = await mkdtemp(join(tmpdir(), 'dktx-enc-standin-'));
  const backupsDir = join(workDir, 'backups');
  const dbPath = join(workDir, 'dktx.sqlite');
  const vault = new CryptoVault(randomBytes(32));
  const db = openDatabase(dbPath);
  const repos = new DktxRepositories(db, vault);
  const bridge = new HnmoBridgeClient();

  let mode: 'good' | 'bad_hash' | 'old_108' = 'good';
  let seq = 0;
  const server = createServer((req, res) => {
    const url = (req.url || '').split('?')[0];
    if (req.method === 'POST' && url === '/api/control/v2/backups/encrypted-export') {
      if (mode === 'old_108') {
        res.statusCode = 404;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ error: 'Not Found' }));
        return;
      }
      seq += 1;
      const { buf, sha256 } = makeEncryptedPayload(`copy-${seq}`);
      const announcedSha = mode === 'bad_hash' ? '0'.repeat(64) : sha256;
      res.statusCode = 200;
      res.setHeader('Content-Type', 'application/octet-stream');
      res.setHeader('x-backup-filename', `standin-${seq}.enc`);
      res.setHeader('x-backup-sha256', announcedSha);
      res.setHeader('x-backup-size-bytes', String(buf.byteLength));
      res.setHeader('x-backup-created-utc', new Date(Date.UTC(2026, 11, 20 + seq, 2, 0, 0)).toISOString());
      res.setHeader('x-backup-key-id', 'standin-key-1');
      res.end(buf);
      return;
    }
    res.statusCode = 404;
    res.end();
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  assert.ok(addr && typeof addr !== 'string');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const acc = repos.oracleAccounts.createAccount({
      label: 'StandIn Account',
      providerMode: 'oci',
      homeRegion: 'ap-singapore-1',
      regions: ['ap-singapore-1'],
      privilegeMode: 'operator',
      tenancyOcid: 'ocid1.tenancy.oc1..standin',
      userOcid: 'ocid1.user.oc1..standin',
      keyFingerprint: 'aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99',
    });
    const inst = repos.instances.upsertInstance({
      oracleAccountId: acc.id,
      ociInstanceId: 'hnmo-standin-1',
      displayName: 'HNMO StandIn',
      region: 'ap-singapore-1',
      compartmentId: 'ocid1.compartment.oc1..standin',
      lifecycleState: 'RUNNING',
      shape: 'HNMO',
      ocpus: 2,
      memoryGb: 8,
      publicIp: null,
      privateIp: '127.0.0.1',
      tailscaleIp: '127.0.0.1',
      tailscaleHostname: '127.0.0.1',
      osName: 'Windows',
    });
    repos.hnmoLinks.upsertPairedLink({
      instanceId: inst.id,
      bridgeBaseUrl: baseUrl,
      bearerToken: 'tok-standin-1',
      pairedDeviceId: 'dev-1',
      pairedDeviceName: 'HVR App',
      pairedRole: 'Administrator',
    });
    const creds = repos.hnmoLinks.getDecryptedCredentials(inst.id);
    assert.ok(creds);
    const target = { bridgeBaseUrl: creds.bridgeBaseUrl, bearerToken: creds.bearerToken };

    // 1. Store 7 good copies
    for (let i = 0; i < 7; i += 1) {
      await exportAndStoreEncryptedBackup({
        instanceId: inst.id,
        target,
        hnmoBridge: bridge,
        hnmoLinks: repos.hnmoLinks,
        backupsRootDir: backupsDir,
        source: 'nightly',
        nowMs: Date.UTC(2026, 11, 20 + i, 2, 0, 0),
        getFreeSpaceBytes: async () => 10 * 1024 * 1024 * 1024,
      });
    }
    assert.equal(repos.hnmoLinks.listEncryptedBackups(inst.id).length, 7);

    // 2. Bad hash from stand-in -> thrown away, 7 good ones stay, no .tmp left
    mode = 'bad_hash';
    await assert.rejects(
      () =>
        exportAndStoreEncryptedBackup({
          instanceId: inst.id,
          target,
          hnmoBridge: bridge,
          hnmoLinks: repos.hnmoLinks,
          backupsRootDir: backupsDir,
          source: 'nightly',
          nowMs: Date.UTC(2026, 11, 27, 2, 0, 0),
          getFreeSpaceBytes: async () => 10 * 1024 * 1024 * 1024,
        }),
      /SHA-256 mismatch/i,
    );
    assert.equal(repos.hnmoLinks.listEncryptedBackups(inst.id).length, 7);
    const instDir = join(backupsDir, inst.id.replace(/[^a-zA-Z0-9_-]/g, '_'));
    const filesAfterBadHash = await readdir(instDir);
    assert.equal(filesAfterBadHash.filter((f) => f.includes('.tmp-')).length, 0);
    assert.equal(filesAfterBadHash.length, 7);

    // 3. Full disk -> fails cleanly, 7 good ones stay
    mode = 'good';
    await assert.rejects(
      () =>
        exportAndStoreEncryptedBackup({
          instanceId: inst.id,
          target,
          hnmoBridge: bridge,
          hnmoLinks: repos.hnmoLinks,
          backupsRootDir: backupsDir,
          source: 'nightly',
          nowMs: Date.UTC(2026, 11, 27, 3, 0, 0),
          getFreeSpaceBytes: async () => 1024,
        }),
      /free disk space/i,
    );
    assert.equal(repos.hnmoLinks.listEncryptedBackups(inst.id).length, 7);

    // 4. HNMO 1.0.8 without encrypted-export (404) -> clean error, 7 good ones stay
    mode = 'old_108';
    await assert.rejects(
      () =>
        exportAndStoreEncryptedBackup({
          instanceId: inst.id,
          target,
          hnmoBridge: bridge,
          hnmoLinks: repos.hnmoLinks,
          backupsRootDir: backupsDir,
          source: 'nightly',
          nowMs: Date.UTC(2026, 11, 27, 4, 0, 0),
          getFreeSpaceBytes: async () => 10 * 1024 * 1024 * 1024,
        }),
      /404|1\.0\.9/i,
    );
    assert.equal(repos.hnmoLinks.listEncryptedBackups(inst.id).length, 7);

    // 5. Nightly backup with no connection (stand-in closed) -> records error & consecutiveFailures, then retries when back online
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    const nightFailMs = Date.UTC(2026, 11, 28, 2, 0, 0);
    const failRun = await runNightlyEncryptedBackupsIfDue({
      hnmoBridge: bridge,
      hnmoLinks: repos.hnmoLinks,
      instances: repos.instances,
      oracleAccounts: repos.oracleAccounts,
      backupsRootDir: backupsDir,
      nowMs: nightFailMs,
    });
    assert.equal(failRun.length, 1);
    assert.equal(failRun[0].ok, false);
    const afterFailLink = repos.hnmoLinks.getLinkByInstanceId(inst.id);
    assert.ok(afterFailLink?.encryptedBackup?.lastError);
    assert.equal(afterFailLink?.encryptedBackup?.consecutiveFailures, 4);
    assert.ok(afterFailLink?.encryptedBackup?.lastBackupAt); // still knows since when no new copy

    // Re-open stand-in on the same port and retry after backoff elapses
    mode = 'good';
    await new Promise<void>((resolve) => server.listen(addr.port, '127.0.0.1', () => resolve()));
    const retryRun = await runNightlyEncryptedBackupsIfDue({
      hnmoBridge: bridge,
      hnmoLinks: repos.hnmoLinks,
      instances: repos.instances,
      oracleAccounts: repos.oracleAccounts,
      backupsRootDir: backupsDir,
      nowMs: nightFailMs + 9 * 60 * 60 * 1000,
    });
    assert.equal(retryRun.length, 1);
    assert.equal(retryRun[0].ok, true);
    assert.equal(repos.hnmoLinks.listEncryptedBackups(inst.id).length, 7);
    const afterOkLink = repos.hnmoLinks.getLinkByInstanceId(inst.id);
    assert.equal(afterOkLink?.encryptedBackup?.lastError, null);
    assert.equal(afterOkLink?.encryptedBackup?.consecutiveFailures, 0);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    db.close();
    await rm(workDir, { recursive: true, force: true });
  }
});

test('Orphan encrypted backups route: remove computer, list orphans with instanceLabel, and download copy', async () => {
  const workDir = await mkdtemp(join(tmpdir(), 'dktx-orphan-route-'));
  const standIn = createServer((req, res) => {
    const url = (req.url || '').split('?')[0];
    if (req.method === 'POST' && url === '/api/control/pairing/redeem') {
      res.setHeader('Content-Type', 'application/json');
      res.end(
        JSON.stringify({
          deviceId: 'dev-orphan-1',
          name: 'HVR App',
          role: 'Administrator',
          token: 'tok-orphan-1',
          createdUtc: new Date().toISOString(),
          serverName: 'HNMO Removed Host 99',
          backupKeyId: 'rec-key-99',
          backupKeySaved: true,
        }),
      );
      return;
    }
    if (req.method === 'POST' && url === '/api/control/v2/backups/encrypted-export') {
      const { buf, sha256 } = makeEncryptedPayload('orphan-copy-1');
      res.statusCode = 200;
      res.setHeader('Content-Type', 'application/octet-stream');
      res.setHeader('x-backup-filename', 'orphan-1.enc');
      res.setHeader('x-backup-sha256', sha256);
      res.setHeader('x-backup-size-bytes', String(buf.byteLength));
      res.setHeader('x-backup-created-utc', new Date().toISOString());
      res.setHeader('x-backup-key-id', 'rec-key-99');
      res.end(buf);
      return;
    }
    res.statusCode = 404;
    res.end();
  });

  await new Promise<void>((resolve) => standIn.listen(0, '127.0.0.1', () => resolve()));
  const standInAddr = standIn.address();
  assert.ok(standInAddr && typeof standInAddr !== 'string');
  const standInUrl = `http://127.0.0.1:${standInAddr.port}`;

  const appCtx = createApp({
    dataDir: workDir,
    dbPath: join(workDir, 'dktx.sqlite'),
    masterKeyPath: join(workDir, 'master.key'),
    setupTokenPath: join(workDir, 'bootstrap.token'),
    port: 0,
  });
  await new Promise<void>((resolve) => appCtx.server.listen(0, '127.0.0.1', () => resolve()));
  const appAddr = appCtx.server.address();
  assert.ok(appAddr && typeof appAddr !== 'string');
  const baseUrl = `http://127.0.0.1:${appAddr.port}`;

  try {
    const setupToken = (await readFile(join(workDir, 'bootstrap.token'), 'utf8')).trim();
    const bootRes = await fetch(`${baseUrl}/api/auth/bootstrap`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl },
      body: JSON.stringify({
        setupToken,
        loginName: 'admin',
        password: 'OrphanTest-Password-2026!',
      }),
    });
    assert.equal(bootRes.status, 201);
    const setCookies = bootRes.headers.getSetCookie?.() ?? [];
    const cookieHeader = setCookies.map((c) => c.split(';')[0]).join('; ');
    assert.ok(cookieHeader.length > 0);

    const pairRes = await fetch(`${baseUrl}/api/hnmo/pair-new`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: cookieHeader },
      body: JSON.stringify({
        bridgeBaseUrl: standInUrl,
        pairingCode: 'PAIR-ORPHAN-99',
        deviceName: 'HVR App',
      }),
    });
    assert.equal(pairRes.status, 201);
    const paired = (await pairRes.json()) as { instance: { id: string } };
    const instanceId = paired.instance.id;

    // pair-new kicks off an initial background encrypted backup; wait for it to finish cleanly
    let backupsCount = 0;
    for (let i = 0; i < 40; i += 1) {
      const listRes = await fetch(`${baseUrl}/api/hnmo/${instanceId}/encrypted-backups`, {
        headers: { Cookie: cookieHeader },
      });
      assert.equal(listRes.status, 200);
      const listJson = (await listRes.json()) as { backups: unknown[] };
      backupsCount = listJson.backups.length;
      if (backupsCount >= 1) break;
      await new Promise((r) => setTimeout(r, 50));
    }
    if (backupsCount === 0) {
      const expRes = await fetch(`${baseUrl}/api/hnmo/${instanceId}/encrypted-backup`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: cookieHeader },
        body: JSON.stringify({}),
      });
      const expText = await expRes.text();
      assert.equal(expRes.status, 200, `Expected 200, got ${expRes.status}: ${expText}`);
    }

    // Remove the computer from instances (simulating a removed/lost computer)
    appCtx.repos.db.prepare('DELETE FROM instances WHERE id = ?').run(instanceId);

    const orphansRes = await fetch(`${baseUrl}/api/hnmo/encrypted-backups/orphans`, {
      headers: { Cookie: cookieHeader },
    });
    assert.equal(orphansRes.status, 200);
    const orphansJson = (await orphansRes.json()) as { backups: OrphanEncryptedBackupEntry[] };
    assert.equal(orphansJson.backups.length, 1);
    assert.equal(orphansJson.backups[0].instanceLabel, 'HNMO Removed Host 99');
    assert.equal(orphansJson.backups[0].keyId, 'rec-key-99');

    const dlRes = await fetch(
      `${baseUrl}/api/hnmo/${encodeURIComponent(orphansJson.backups[0].instanceId)}/encrypted-backups/${encodeURIComponent(orphansJson.backups[0].id)}/download`,
      { headers: { Cookie: cookieHeader } },
    );
    assert.equal(dlRes.status, 200);
    const dlText = await dlRes.text();
    assert.ok(dlText.startsWith('HNMO-ENC-V1\n'));
  } finally {
    await appCtx.close();
    standIn.closeAllConnections?.();
    await new Promise<void>((resolve) => standIn.close(() => resolve()));
    await rm(workDir, { recursive: true, force: true });
  }
});
