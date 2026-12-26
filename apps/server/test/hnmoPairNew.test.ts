import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import type { HnmoLinkSummary, OracleAccountSummary, VpsInstance } from '@dktx/shared';
import { createApp, type DktxAppContext } from '../src/app.js';
import { computeTotpCode } from '../src/security/auth.js';

const GOOD_CODE = 'GOOD-2345';
const HNMO_SERVER_NAME = 'HNMO Sài Gòn';

class Jar {
  private readonly cookies = new Map<string, string>();

  capture(setCookies: string[]): void {
    for (const raw of setCookies) {
      const first = raw.split(';')[0] ?? '';
      const eq = first.indexOf('=');
      if (eq <= 0) continue;
      const name = first.slice(0, eq).trim();
      const value = first.slice(eq + 1).trim();
      if (value) this.cookies.set(name, value);
      else this.cookies.delete(name);
    }
  }

  header(): string {
    return Array.from(this.cookies.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');
  }
}

async function call<T = unknown>(
  baseUrl: string,
  path: string,
  jar: Jar,
  opts: { method?: string; body?: unknown } = {},
): Promise<{ status: number; data: T; rawText: string }> {
  const method = opts.method ?? 'GET';
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (method !== 'GET') headers['X-DKTX-CSRF'] = '1';
  const cookie = jar.header();
  if (cookie) headers.Cookie = cookie;
  let body: string | undefined;
  if (opts.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(opts.body);
  }
  const res = await fetch(`${baseUrl}${path}`, { method, headers, body });
  const setCookies = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
  jar.capture(setCookies);
  const rawText = await res.text();
  let data: unknown = null;
  try {
    data = rawText ? JSON.parse(rawText) : null;
  } catch {
    data = rawText;
  }
  return { status: res.status, data: data as T, rawText };
}

/** Minimal stand-in for an HNMO server answering the one-time pairing call. */
function startFakeHnmo(): Promise<{ server: Server; url: string; redeemCalls: () => number }> {
  let calls = 0;
  const server = createServer((req, res) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += String(chunk);
    });
    req.on('end', () => {
      if (req.method === 'POST' && req.url === '/api/control/pairing/redeem') {
        calls += 1;
        const body = raw ? (JSON.parse(raw) as { code?: string; name?: string }) : {};
        if (body.code === GOOD_CODE) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              deviceId: 'dev-7f3a',
              name: body.name ?? 'HVR',
              role: 'Administrator',
              token: 'fake-device-token-0123456789',
              createdUtc: new Date().toISOString(),
              serverName: HNMO_SERVER_NAME,
            }),
          );
          return;
        }
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'invalid_code', message: 'Pairing code is invalid or expired.' }));
        return;
      }
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'not_found' }));
    });
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      const port = addr && typeof addr === 'object' ? addr.port : 0;
      resolve({ server, url: `http://127.0.0.1:${port}`, redeemCalls: () => calls });
    });
  });
}

/** A loopback port with nothing listening on it. */
async function closedLoopbackPort(): Promise<number> {
  const probe = createServer();
  await new Promise<void>((resolve) => probe.listen(0, '127.0.0.1', resolve));
  const addr = probe.address();
  const port = addr && typeof addr === 'object' ? addr.port : 0;
  await new Promise<void>((resolve) => probe.close(() => resolve()));
  return port;
}

function countRows(ctx: DktxAppContext): { instances: number; links: number; accounts: number } {
  const one = (sql: string) => Number((ctx.repos.db.prepare(sql).get() as { n: number }).n);
  return {
    instances: one('SELECT COUNT(*) AS n FROM instances'),
    links: one('SELECT COUNT(*) AS n FROM hnmo_links'),
    accounts: one('SELECT COUNT(*) AS n FROM oracle_accounts'),
  };
}

describe('Pair with HNMO when HVR has no machine yet', () => {
  let tmpDir: string;
  let ctx: DktxAppContext;
  let baseUrl: string;
  const jar = new Jar();
  let fakeHnmo: Awaited<ReturnType<typeof startFakeHnmo>>;

  const config = () => ({
    host: '127.0.0.1',
    port: 0,
    dataDir: tmpDir,
    dbPath: join(tmpDir, 'dktx.sqlite'),
    masterKeyPath: join(tmpDir, 'master.key'),
    rpId: 'localhost',
    rpOrigin: 'http://localhost:3410',
    cookieSecure: false,
    syncIntervalMs: 3_600_000,
  });

  const listen = async (app: DktxAppContext): Promise<string> => {
    await new Promise<void>((resolve) => app.server.listen(0, '127.0.0.1', resolve));
    const addr = app.server.address();
    assert.ok(addr && typeof addr === 'object');
    return `http://127.0.0.1:${addr.port}`;
  };

  before(async () => {
    tmpDir = mkdtempSync(join(tmpdir(), 'dktx-pair-new-'));
    fakeHnmo = await startFakeHnmo();
    ctx = createApp(config());
    baseUrl = await listen(ctx);

    const setupToken = readFileSync(ctx.config.setupTokenPath, 'utf8').trim();
    const boot = await call<{ totpSetup: { secret: string } }>(baseUrl, '/api/auth/bootstrap', jar, {
      method: 'POST',
      body: { loginName: 'pairadmin', password: 'StrongPairPass!2026', setupToken },
    });
    assert.equal(boot.status, 201, boot.rawText);
    const code = computeTotpCode(boot.data.totpSetup.secret, Math.floor(Date.now() / 1000 / 30));
    const verify = await call(baseUrl, '/api/auth/totp/verify', jar, { method: 'POST', body: { code } });
    assert.equal(verify.status, 200, verify.rawText);
  });

  after(async () => {
    await ctx.close();
    await new Promise<void>((resolve) => fakeHnmo.server.close(() => resolve()));
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it('starts with no machines at all', () => {
    assert.deepEqual(countRows(ctx), { instances: 0, links: 0, accounts: 0 });
  });

  it('rejects a public address before contacting anything and stores nothing', async () => {
    const before = fakeHnmo.redeemCalls();
    const res = await call<{ code: string; messageVi?: string; error: string }>(baseUrl, '/api/hnmo/pair-new', jar, {
      method: 'POST',
      body: { bridgeBaseUrl: 'https://public-host.example.com:8080', pairingCode: GOOD_CODE },
    });
    assert.equal(res.status, 400, res.rawText);
    assert.equal(res.data.code, 'INVALID_BRIDGE_URL');
    assert.ok(res.data.messageVi && res.data.messageVi.length > 0);
    assert.ok(res.data.error.length > 0);
    assert.equal(fakeHnmo.redeemCalls(), before);
    assert.deepEqual(countRows(ctx), { instances: 0, links: 0, accounts: 0 });
  });

  it('leaves nothing behind when HNMO refuses the code', async () => {
    const res = await call<{ code: string; messageVi?: string; error: string }>(baseUrl, '/api/hnmo/pair-new', jar, {
      method: 'POST',
      body: { bridgeBaseUrl: fakeHnmo.url, pairingCode: 'WRONG-0000' },
    });
    assert.equal(res.status, 400, res.rawText);
    assert.equal(res.data.code, 'PAIRING_CODE_REJECTED');
    assert.match(res.data.messageVi ?? '', /mã/i);
    assert.match(res.data.error, /code/i);
    assert.equal(res.rawText.includes('fake-device-token'), false);
    assert.deepEqual(countRows(ctx), { instances: 0, links: 0, accounts: 0 });
  });

  it('leaves nothing behind when nothing answers at the address', async () => {
    const port = await closedLoopbackPort();
    const res = await call<{ code: string; messageVi?: string }>(baseUrl, '/api/hnmo/pair-new', jar, {
      method: 'POST',
      body: { bridgeBaseUrl: `http://127.0.0.1:${port}`, pairingCode: GOOD_CODE },
    });
    assert.equal(res.status, 504, res.rawText);
    assert.equal(res.data.code, 'HNMO_UNREACHABLE');
    assert.ok((res.data.messageVi ?? '').length > 0);
    assert.deepEqual(countRows(ctx), { instances: 0, links: 0, accounts: 0 });
  });

  it('creates exactly one machine named after the HNMO server, with its link', async () => {
    const res = await call<{ instance: VpsInstance; link: HnmoLinkSummary; serverName: string }>(
      baseUrl,
      '/api/hnmo/pair-new',
      jar,
      {
        method: 'POST',
        body: { bridgeBaseUrl: fakeHnmo.url, pairingCode: `hnmo-pair://${GOOD_CODE}`, deviceName: 'HVR test' },
      },
    );
    assert.equal(res.status, 201, res.rawText);
    assert.equal(res.data.serverName, HNMO_SERVER_NAME);
    assert.equal(res.data.instance.displayName, HNMO_SERVER_NAME);
    assert.equal(res.data.link.hasPairedDevice, true);
    assert.equal(res.data.link.pairedRole, 'Administrator');
    assert.equal(res.rawText.includes('fake-device-token'), false);

    const rows = countRows(ctx);
    assert.equal(rows.instances, 1);
    assert.equal(rows.links, 1);

    const instances = ctx.repos.instances.listInstances();
    assert.equal(instances.length, 1);
    assert.equal(instances[0]?.displayName, HNMO_SERVER_NAME);
    assert.equal(instances[0]?.hnmoLinked, true);

    // The holder of HNMO-only machines is not an Oracle account: lists and setup counts ignore it.
    const accounts = await call<{ accounts: OracleAccountSummary[] }>(baseUrl, '/api/accounts', jar);
    assert.equal(accounts.status, 200);
    assert.equal(accounts.data.accounts.length, 0);

    // Pairing the same address again reuses the machine instead of adding a copy.
    const again = await call<{ instance: VpsInstance }>(baseUrl, '/api/hnmo/pair-new', jar, {
      method: 'POST',
      body: { bridgeBaseUrl: `${fakeHnmo.url}/`, pairingCode: GOOD_CODE },
    });
    assert.equal(again.status, 201, again.rawText);
    assert.equal(again.data.instance.id, res.data.instance.id);
    assert.equal(countRows(ctx).instances, 1);

    // The background Oracle sync skips it without errors.
    const sync = await ctx.syncWorker.syncAllEnabledAccounts();
    assert.equal(sync.failed, 0);
  });

  it('keeps the paired machine after the control plane restarts', async () => {
    const before = ctx.repos.instances.listInstances();
    assert.equal(before.length, 1);
    const instanceId = before[0]!.id;

    await ctx.close();
    ctx = createApp(config());
    baseUrl = await listen(ctx);

    const instances = ctx.repos.instances.listInstances();
    assert.equal(instances.length, 1);
    assert.equal(instances[0]?.id, instanceId);
    assert.equal(instances[0]?.displayName, HNMO_SERVER_NAME);
    const creds = ctx.repos.hnmoLinks.getDecryptedCredentials(instanceId);
    assert.equal(creds?.bearerToken, 'fake-device-token-0123456789');
    assert.equal(creds?.bridgeBaseUrl, fakeHnmo.url);

    const dashboard = await call<{ instances: VpsInstance[]; hnmoLinks: HnmoLinkSummary[] }>(
      baseUrl,
      '/api/dashboard',
      jar,
    );
    assert.equal(dashboard.status, 200, dashboard.rawText);
    assert.equal(dashboard.data.instances.length, 1);
    assert.equal(dashboard.data.instances[0]?.displayName, HNMO_SERVER_NAME);
    assert.equal(dashboard.data.hnmoLinks.length, 1);
  });
});
