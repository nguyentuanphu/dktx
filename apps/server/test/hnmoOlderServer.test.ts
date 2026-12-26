import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { createApp, type DktxAppContext } from '../src/app.js';
import { computeTotpCode } from '../src/security/auth.js';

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

type AnswerMode = 'ok' | '404' | '404-backup-not-found' | '404-operation-not-found' | '403-insufficient-role' | '403-forbidden-peer' | '409' | '401' | 'slow' | 'broken-json';

function startOlderHnmoStandIn(): Promise<{
  server: Server;
  url: string;
  setMode: (next: AnswerMode) => void;
}> {
  let mode: AnswerMode = 'ok';
  const server = createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => {
      raw += String(c);
    });
    req.on('end', () => {
      if (req.method === 'POST' && req.url === '/api/control/pairing/redeem') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            deviceId: 'dev-108',
            name: 'HVR',
            role: 'Administrator',
            token: 'older-hnmo-token-123456',
            createdUtc: new Date().toISOString(),
            serverName: 'HNMO 1.0.8 Server',
          }),
        );
        return;
      }

      if (mode === 'slow') {
        setTimeout(() => {
          if (!res.writableEnded) {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end('{}');
          }
        }, 600);
        return;
      }

      if (mode === 'broken-json') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{not-valid-json');
        return;
      }

      if (mode === '404') {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'not_found' }));
        return;
      }

      if (mode === '404-backup-not-found') {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            error: 'backup_not_found',
            message: 'Backup file no longer exists on HNMO.',
            messageVi: 'Bản sao lưu không còn trên máy chủ HNMO.',
          }),
        );
        return;
      }

      if (mode === '404-operation-not-found') {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            error: 'operation_not_found',
            message: 'Operation ID was not found on HNMO.',
            messageVi: 'Không tìm thấy thao tác này trên máy chủ HNMO.',
          }),
        );
        return;
      }

      if (mode === '403-insufficient-role') {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            error: 'insufficient_role',
            message: 'This device may only view; this button needs a higher role.',
            messageVi: 'Thiết bị này chỉ được xem, nút này cần quyền cao hơn.',
          }),
        );
        return;
      }

      if (mode === '403-forbidden-peer') {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            error: 'forbidden_peer',
            message: 'This peer address is not allowed by HNMO.',
            messageVi: 'Địa chỉ máy này không nằm trong danh sách cho phép của HNMO.',
          }),
        );
        return;
      }

      if (mode === '409') {
        res.writeHead(409, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'conflict', message: 'HNMO is busy right now.' }));
        return;
      }

      if (mode === '401') {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          apiVersion: 'v2',
          healthy: true,
          version: '1.0.8',
          realms: [],
        }),
      );
    });
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      const port = addr && typeof addr === 'object' ? addr.port : 0;
      resolve({
        server,
        url: `http://127.0.0.1:${port}`,
        setMode: (next) => {
          mode = next;
        },
      });
    });
  });
}

describe('Older HNMO (1.0.8) stand-in server responses: 404, 409, 401, slow, broken JSON', () => {
  let tmpDir: string;
  let ctx: DktxAppContext;
  let baseUrl: string;
  let instanceId: string;
  let totpSecret: string;
  const jar = new Jar();
  let standIn: Awaited<ReturnType<typeof startOlderHnmoStandIn>>;

  const stepUp = () => ({
    totpCode: computeTotpCode(totpSecret, Math.floor(Date.now() / 1000 / 30)),
    typedConfirmation: 'HNMO 1.0.8 Server',
  });

  before(async () => {
    tmpDir = mkdtempSync(join(tmpdir(), 'dktx-older-hnmo-'));
    standIn = await startOlderHnmoStandIn();
    ctx = createApp(
      {
        host: '127.0.0.1',
        port: 0,
        dataDir: tmpDir,
        dbPath: join(tmpDir, 'dktx.sqlite'),
        masterKeyPath: join(tmpDir, 'master.key'),
        rpId: 'localhost',
        rpOrigin: 'http://localhost:3410',
        cookieSecure: false,
        syncIntervalMs: 3_600_000,
      },
      { hnmoBridgeTimeoutMs: 250 },
    );

    await new Promise<void>((resolve) => ctx.server.listen(0, '127.0.0.1', resolve));
    const addr = ctx.server.address();
    assert.ok(addr && typeof addr === 'object');
    baseUrl = `http://127.0.0.1:${addr.port}`;

    const setupToken = readFileSync(ctx.config.setupTokenPath, 'utf8').trim();
    const boot = await call<{ totpSetup: { secret: string } }>(baseUrl, '/api/auth/bootstrap', jar, {
      method: 'POST',
      body: { loginName: 'hnmo108admin', password: 'StrongOlderPass!2026', setupToken },
    });
    assert.equal(boot.status, 201, boot.rawText);
    totpSecret = boot.data.totpSetup.secret;
    const verify = await call(baseUrl, '/api/auth/totp/verify', jar, {
      method: 'POST',
      body: { code: stepUp().totpCode },
    });
    assert.equal(verify.status, 200, verify.rawText);

    const paired = await call<{ instance: { id: string } }>(baseUrl, '/api/hnmo/pair-new', jar, {
      method: 'POST',
      body: { bridgeBaseUrl: standIn.url, pairingCode: 'PAIR-1080', stepUp: stepUp() },
    });
    assert.equal(paired.status, 201, paired.rawText);
    instanceId = paired.data.instance.id;
  });

  after(async () => {
    await ctx.close();
    await new Promise<void>((resolve) => standIn.server.close(() => resolve()));
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it('404: update-check reports unsupported (needs HNMO 1.0.9) and action buttons return NEEDS_HNMO_109 without "failed"', async () => {
    standIn.setMode('404');

    const check = await call<{ unsupported: boolean; message: string; messageVi: string }>(
      baseUrl,
      `/api/hnmo/${instanceId}/action`,
      jar,
      { method: 'POST', body: { action: 'update-check', stepUp: stepUp() } },
    );
    assert.equal(check.status, 200, check.rawText);
    assert.equal(check.data.unsupported, true);
    assert.match(check.data.message, /1\.0\.9/);
    assert.match(check.data.messageVi, /1\.0\.9/);
    assert.doesNotMatch(check.data.message, /\bfailed\b/i);

    const upd = await call<{ code: string; error: string; messageVi: string }>(
      baseUrl,
      `/api/hnmo/${instanceId}/action`,
      jar,
      { method: 'POST', body: { action: 'update', stepUp: stepUp() } },
    );
    assert.equal(upd.status, 404, upd.rawText);
    assert.equal(upd.data.code, 'NEEDS_HNMO_109');
    assert.match(upd.data.error, /1\.0\.9/);
    assert.match(upd.data.messageVi, /1\.0\.9/);
    assert.doesNotMatch(upd.data.error, /\bfailed\b/i);
  });

  it('409: returns 409 with plain guidance and never "failed"', async () => {
    standIn.setMode('409');
    const res = await call<{ error: string; messageVi: string }>(
      baseUrl,
      `/api/hnmo/${instanceId}/action`,
      jar,
      { method: 'POST', body: { action: 'update', stepUp: stepUp() } },
    );
    assert.equal(res.status, 409, res.rawText);
    assert.ok(res.data.error.length > 0);
    assert.ok(res.data.messageVi.length > 0);
    assert.doesNotMatch(res.data.error, /\bfailed\b/i);
    assert.doesNotMatch(res.data.messageVi, /\bfailed\b/i);
  });

  it('401: returns 403 REPAIR_REQUIRED with plain Vietnamese & English guidance', async () => {
    standIn.setMode('401');
    const res = await call<{ code: string; rePairRequired: boolean; error: string; messageVi: string }>(
      baseUrl,
      `/api/hnmo/${instanceId}/action`,
      jar,
      { method: 'POST', body: { action: 'broadcast', payload: { message: 'hello' }, stepUp: stepUp() } },
    );
    assert.equal(res.status, 403, res.rawText);
    assert.equal(res.data.code, 'REPAIR_REQUIRED');
    assert.equal(res.data.rePairRequired, true);
    assert.match(res.data.messageVi, /ghép nối lại/i);
    assert.doesNotMatch(res.data.error, /\bfailed\b/i);
  });

  it('slow response: times out cleanly with 504 HNMO_TIMEOUT and plain VI/EN message', async () => {
    standIn.setMode('slow');
    const res = await call<{ code: string; error: string; messageVi: string }>(
      baseUrl,
      `/api/hnmo/${instanceId}/action`,
      jar,
      { method: 'POST', body: { action: 'logs', stepUp: stepUp() } },
    );
    assert.equal(res.status, 504, res.rawText);
    assert.equal(res.data.code, 'HNMO_TIMEOUT');
    assert.match(res.data.error, /too long/i);
    assert.match(res.data.messageVi, /quá chậm/i);
    assert.doesNotMatch(res.data.error, /\bfailed\b/i);
  });

  it('broken JSON: returns 502 INVALID_RESPONSE with plain VI/EN message', async () => {
    standIn.setMode('broken-json');
    const res = await call<{ code: string; error: string; messageVi: string }>(
      baseUrl,
      `/api/hnmo/${instanceId}/action`,
      jar,
      { method: 'POST', body: { action: 'players', stepUp: stepUp() } },
    );
    assert.equal(res.status, 502, res.rawText);
    assert.equal(res.data.code, 'INVALID_RESPONSE');
    assert.match(res.data.error, /1\.0\.9/);
    assert.match(res.data.messageVi, /1\.0\.9/);
    assert.doesNotMatch(res.data.error, /\bfailed\b/i);
  });

  it('404 with HNMO 1.0.9 error code (backup_not_found) keeps 404, bridgeErrorCode, and HNMO message/messageVi', async () => {
    standIn.setMode('404-backup-not-found');
    const res = await call<{ code: string; bridgeErrorCode: string; error: string; messageVi: string }>(
      baseUrl,
      `/api/hnmo/${instanceId}/action`,
      jar,
      { method: 'POST', body: { action: 'restore', payload: { fileName: 'missing.zip' }, stepUp: stepUp() } },
    );
    assert.equal(res.status, 404, res.rawText);
    assert.notEqual(res.data.code, 'NEEDS_HNMO_109');
    assert.equal(res.data.bridgeErrorCode, 'backup_not_found');
    assert.equal(res.data.error, 'Backup file no longer exists on HNMO.');
    assert.equal(res.data.messageVi, 'Bản sao lưu không còn trên máy chủ HNMO.');
  });

  it('404 with HNMO 1.0.9 error code (operation_not_found) keeps 404, bridgeErrorCode, and HNMO message/messageVi', async () => {
    standIn.setMode('404-operation-not-found');
    const res = await call<{ code: string; bridgeErrorCode: string; error: string; messageVi: string }>(
      baseUrl,
      `/api/hnmo/${instanceId}/action`,
      jar,
      { method: 'POST', body: { action: 'logs', stepUp: stepUp() } },
    );
    assert.equal(res.status, 404, res.rawText);
    assert.notEqual(res.data.code, 'NEEDS_HNMO_109');
    assert.equal(res.data.bridgeErrorCode, 'operation_not_found');
    assert.equal(res.data.error, 'Operation ID was not found on HNMO.');
    assert.equal(res.data.messageVi, 'Không tìm thấy thao tác này trên máy chủ HNMO.');
  });

  it('403 insufficient_role keeps 403, keeps pairing (no rePairRequired), and shows HNMO message/messageVi', async () => {
    standIn.setMode('403-insufficient-role');
    const res = await call<{
      code: string;
      rePairRequired?: boolean;
      bridgeErrorCode: string;
      error: string;
      messageVi: string;
    }>(baseUrl, `/api/hnmo/${instanceId}/action`, jar, {
      method: 'POST',
      body: { action: 'broadcast', payload: { message: 'hello' }, stepUp: stepUp() },
    });
    assert.equal(res.status, 403, res.rawText);
    assert.notEqual(res.data.code, 'REPAIR_REQUIRED');
    assert.equal(Boolean(res.data.rePairRequired), false);
    assert.equal(res.data.bridgeErrorCode, 'insufficient_role');
    assert.equal(res.data.error, 'This device may only view; this button needs a higher role.');
    assert.equal(res.data.messageVi, 'Thiết bị này chỉ được xem, nút này cần quyền cao hơn.');
  });

  it('403 forbidden_peer keeps 403, keeps pairing (no rePairRequired), and shows HNMO message/messageVi', async () => {
    standIn.setMode('403-forbidden-peer');
    const res = await call<{
      code: string;
      rePairRequired?: boolean;
      bridgeErrorCode: string;
      error: string;
      messageVi: string;
    }>(baseUrl, `/api/hnmo/${instanceId}/action`, jar, {
      method: 'POST',
      body: { action: 'logs', stepUp: stepUp() },
    });
    assert.equal(res.status, 403, res.rawText);
    assert.notEqual(res.data.code, 'REPAIR_REQUIRED');
    assert.equal(Boolean(res.data.rePairRequired), false);
    assert.equal(res.data.bridgeErrorCode, 'forbidden_peer');
    assert.equal(res.data.error, 'This peer address is not allowed by HNMO.');
    assert.equal(res.data.messageVi, 'Địa chỉ máy này không nằm trong danh sách cho phép của HNMO.');
  });
});
