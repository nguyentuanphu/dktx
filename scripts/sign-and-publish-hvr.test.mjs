import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync, sign as edSign, verify as edVerify } from 'node:crypto';
import fs from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { inflateRawSync } from 'node:zlib';
import { packageHvrRelease } from './package-hvr-release.mjs';
import {
  DEFAULT_KEY_ID_PATH,
  HVR_SIGN_DOMAIN,
  MAX_ARCHIVE_BYTES,
  PINNED_HVR_KEY_ID,
  getExpectedHvrKeyId,
  normalizeManifestAssets,
  resolveOidcToken,
  runPublish,
  runSign,
} from './sign-and-publish-hvr.mjs';

function computeKeyId(spkiPem) {
  const body = spkiPem
    .replace(/-----BEGIN PUBLIC KEY-----/g, '')
    .replace(/-----END PUBLIC KEY-----/g, '')
    .replace(/\s+/g, '');
  return createHash('sha256').update(Buffer.from(body, 'base64')).digest('hex').slice(0, 16);
}

describe('scripts/sign-and-publish-hvr.mjs (OIDC + committed key pin)', () => {
  it('pins the dedicated live Hub HVR key ID in config/hvr-key-id.txt and still fails closed on placeholder pin files', async () => {
    assert.equal(PINNED_HVR_KEY_ID, '62602187510a3e9c');
    assert.equal(getExpectedHvrKeyId(DEFAULT_KEY_ID_PATH), '62602187510a3e9c');

    const workDir = fs.mkdtempSync(path.join(tmpdir(), 'dktx-sign-placeholder-'));
    try {
      const placeholderPinPath = path.join(workDir, 'placeholder-key-id.txt');
      fs.writeFileSync(placeholderPinPath, 'PLACEHOLDER-HVR-KEY-ID\n', 'utf8');
      fs.writeFileSync(
        path.join(workDir, 'release-meta.json'),
        JSON.stringify({
          version: '0.2.99',
          commit: 'abcdef12',
          releaseDate: '2026-12-18',
          lockfileSha256: 'a'.repeat(64),
          assets: {},
        }),
      );

      await assert.rejects(
        () =>
          runSign({
            dir: workDir,
            hubUrl: 'https://hnmo.au',
            keyIdPath: placeholderPinPath,
            oidcToken: 'stub.jwt.token',
          }),
        /placeholder/i,
      );
    } finally {
      fs.rmSync(workDir, { recursive: true, force: true });
    }
  });

  it('rejects missing OIDC token, rejects key ID mismatch, never prints token on 401/403 or success, and completes OIDC sign+publish', async () => {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const expectedKeyId = computeKeyId(pubPem);

    const workDir = fs.mkdtempSync(path.join(tmpdir(), 'dktx-sign-oidc-'));
    const pinPath = path.join(workDir, 'hvr-key-id.txt');
    const distDir = path.join(workDir, 'release');
    fs.mkdirSync(distDir, { recursive: true });
    fs.writeFileSync(pinPath, `${expectedKeyId}\n`, 'utf8');
    fs.writeFileSync(
      path.join(distDir, 'release-meta.json'),
      JSON.stringify({
        version: '0.2.50',
        commit: 'deadbeef',
        releaseDate: '2026-12-18',
        lockfileSha256: 'b'.repeat(64),
        assets: {
          windowsExe: { file: 'HVR.exe', sha256: 'c'.repeat(64), size: 10 },
          windowsZip: { file: 'HVR-Windows-x64.zip', sha256: 'd'.repeat(64), size: 20 },
          linuxTar: { file: 'HVR-linux-control-plane.tar.gz', sha256: 'e'.repeat(64), size: 30 },
        },
      }),
    );

    const secretOidcToken = 'header.payload.super-secret-oidc-jwt-value';
    let mode = 'normal';
    const seenAuthHeaders = [];
    const issuedTokens = [];
    const usedJtiTokens = new Set();
    let oidcCounter = 0;

    const server = createServer(async (req, res) => {
      const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (req.headers.authorization) {
        seenAuthHeaders.push({ path: reqUrl.pathname, auth: req.headers.authorization });
      }

      if (req.method === 'GET' && reqUrl.pathname === '/_oidc') {
        oidcCounter += 1;
        const jwt = `header.payload.single-use-jti-${oidcCounter}`;
        issuedTokens.push({
          audience: reqUrl.searchParams.get('audience'),
          auth: req.headers.authorization,
          jwt,
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ value: jwt }));
        return;
      }

      if (req.method === 'GET' && reqUrl.pathname === '/api/hvr/release-key') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            keyId: mode === 'mismatch_key' ? '0123456789abcdef' : expectedKeyId,
            publicPem: pubPem,
          }),
        );
        return;
      }

      const chunks = [];
      for await (const c of req) {
        chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
      }
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');

      if (req.method === 'POST' && reqUrl.pathname === '/api/hvr/release-sign') {
        if (mode === 'deny_401') {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: `Invalid OIDC token ${secretOidcToken}` }));
          return;
        }
        if (usedJtiTokens.has(req.headers.authorization)) {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Replayed single-use jti rejected' }));
          return;
        }
        usedJtiTokens.add(req.headers.authorization);
        const sigPayload = Buffer.from(body.payload, 'base64');
        const sigB64 = edSign(null, sigPayload, privateKey).toString('base64');
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            keyId: mode === 'mismatch_sign_key' ? 'fedcba9876543210' : expectedKeyId,
            signature: sigB64,
          }),
        );
        return;
      }

      if (req.method === 'POST' && reqUrl.pathname === '/api/hvr/publish') {
        if (mode === 'deny_403') {
          res.writeHead(403, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: `Forbidden caller token ${secretOidcToken}` }));
          return;
        }
        if (usedJtiTokens.has(req.headers.authorization)) {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Replayed single-use jti rejected' }));
          return;
        }
        usedJtiTokens.add(req.headers.authorization);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, tag: body.tag }));
        return;
      }

      res.writeHead(404);
      res.end();
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    assert.ok(addr && typeof addr === 'object');
    const hubUrl = `http://127.0.0.1:${addr.port}`;

    try {
      // 1. No token (including ignoring removed HVR_OIDC_TOKEN env) -> fail closed before HTTP request
      assert.equal(getExpectedHvrKeyId(pinPath), expectedKeyId);
      await assert.rejects(
        () =>
          runSign({
            dir: distDir,
            hubUrl,
            keyIdPath: pinPath,
            env: { HVR_OIDC_TOKEN: secretOidcToken },
          }),
        /OIDC token unavailable/i,
      );
      await assert.rejects(
        () =>
          runPublish({
            dir: distDir,
            hubUrl,
            env: { HVR_OIDC_TOKEN: secretOidcToken },
          }),
        /OIDC token unavailable/i,
      );
      assert.equal(seenAuthHeaders.length, 0);

      // 2. Mismatched key ID from Hub -> fail closed before spending an OIDC token
      const oidcEnv = {
        ACTIONS_ID_TOKEN_REQUEST_URL: `${hubUrl}/_oidc?api-version=2.0`,
        ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'actions-req-token-secret',
      };
      mode = 'mismatch_key';
      await assert.rejects(
        () =>
          runSign({
            dir: distDir,
            hubUrl,
            keyIdPath: pinPath,
            env: oidcEnv,
          }),
        /Refusing non-HVR signing key/,
      );
      assert.equal(issuedTokens.length, 0);

      // 3. HTTP 401 on sign & HTTP 403 on publish -> clear error, token NEVER leaked
      mode = 'deny_401';
      await assert.rejects(
        () =>
          runSign({
            dir: distDir,
            hubUrl,
            keyIdPath: pinPath,
            oidcToken: secretOidcToken,
            env: {},
          }),
        (err) =>
          err instanceof Error &&
          err.message.includes('HTTP 401') &&
          !err.message.includes(secretOidcToken),
      );

      mode = 'deny_403';
      await assert.rejects(
        () =>
          runPublish({
            dir: distDir,
            hubUrl,
            oidcToken: secretOidcToken,
            env: {},
          }),
        (err) =>
          err instanceof Error &&
          err.message.includes('HTTP 403') &&
          !err.message.includes(secretOidcToken),
      );

      // 4. Mismatched key ID inside /api/hvr/release-sign response -> fail closed
      mode = 'mismatch_sign_key';
      await assert.rejects(
        () =>
          runSign({
            dir: distDir,
            hubUrl,
            keyIdPath: pinPath,
            oidcToken: secretOidcToken,
            env: {},
          }),
        /Key ID mismatch/,
      );

      // 5. Full OIDC sign + publish roundtrip -> script fetches 2 separate fresh tokens right before each Hub call (single-use jti), masks them, never leaks in logs/files
      mode = 'normal';
      const logs = [];
      const maskedSecrets = [];
      await runSign({
        dir: distDir,
        hubUrl,
        keyIdPath: pinPath,
        env: oidcEnv,
        log: (m) => logs.push(String(m)),
        maskSecret: (s) => maskedSecrets.push(s),
      });
      await runPublish({
        dir: distDir,
        hubUrl,
        env: oidcEnv,
        log: (m) => logs.push(String(m)),
        maskSecret: (s) => maskedSecrets.push(s),
      });

      assert.equal(issuedTokens.length, 2);
      assert.notEqual(issuedTokens[0].jwt, issuedTokens[1].jwt);
      assert.equal(issuedTokens[0].audience, hubUrl);
      assert.equal(issuedTokens[1].audience, hubUrl);
      assert.deepEqual(maskedSecrets, [issuedTokens[0].jwt, issuedTokens[1].jwt]);

      const manifestText = fs.readFileSync(path.join(distDir, 'hvr-manifest.json'), 'utf8');
      const sigText = fs.readFileSync(path.join(distDir, 'hvr-manifest.json.sig'), 'utf8');
      assert.equal(JSON.parse(sigText).keyId, expectedKeyId);
      assert.equal(JSON.parse(manifestText).keyId, expectedKeyId);
      for (const secret of [secretOidcToken, issuedTokens[0].jwt, issuedTokens[1].jwt, oidcEnv.ACTIONS_ID_TOKEN_REQUEST_TOKEN]) {
        assert.ok(logs.every((l) => !l.includes(secret)));
        assert.ok(!manifestText.includes(secret));
        assert.ok(!sigText.includes(secret));
      }
      assert.ok(
        seenAuthHeaders.some(
          (h) => h.path === '/api/hvr/release-sign' && h.auth === `Bearer ${issuedTokens[0].jwt}`,
        ),
      );
      assert.ok(
        seenAuthHeaders.some(
          (h) => h.path === '/api/hvr/publish' && h.auth === `Bearer ${issuedTokens[1].jwt}`,
        ),
      );

      // 6. Direct resolveOidcToken sends audience=https://hnmo.au and rejects malformed non-JWT token responses
      let sawAudience = null;
      let sawBearer = null;
      const fetchedOidc = await resolveOidcToken({
        hub: 'https://hnmo.au',
        env: oidcEnv,
        maskSecret: (s) => maskedSecrets.push(s),
        fetchImpl: async (u, init) => {
          const parsed = new URL(String(u));
          sawAudience = parsed.searchParams.get('audience');
          sawBearer = new Headers(init?.headers).get('authorization');
          return new Response(JSON.stringify({ value: 'fresh.jwt.value' }), { status: 200 });
        },
      });
      assert.equal(fetchedOidc, 'fresh.jwt.value');
      assert.equal(sawAudience, 'https://hnmo.au');
      assert.equal(sawBearer, 'bearer actions-req-token-secret');
      await assert.rejects(
        () =>
          resolveOidcToken({
            hub: 'https://hnmo.au',
            env: oidcEnv,
            fetchImpl: async () => new Response(JSON.stringify({ value: 'not-a-jwt' }), { status: 200 }),
          }),
        /Failed to obtain valid GitHub OIDC token/i,
      );
    } finally {
      await new Promise((resolve) => server.close(() => resolve()));
      fs.rmSync(workDir, { recursive: true, force: true });
    }
  });

  it('signs optional assets.windowsArm64Zip cleanly, validates descriptors, and keeps /api/hvr/publish payload Hub-compatible', async () => {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const expectedKeyId = computeKeyId(pubPem);

    assert.throws(
      () =>
        normalizeManifestAssets({
          windowsZip: { file: 'HVR-Windows-x64.zip', sha256: 'a'.repeat(64), size: 10 },
          windowsArm64Zip: { file: '../evil.zip', sha256: 'b'.repeat(64), size: 20 },
        }),
      /invalid windowsArm64Zip/i,
    );
    assert.throws(
      () =>
        normalizeManifestAssets({
          windowsArm64Zip: { file: 'HVR-Windows-arm64.zip', sha256: 'bad', size: 20 },
        }),
      /invalid windowsArm64Zip/i,
    );
    assert.throws(
      () =>
        normalizeManifestAssets({
          windowsArm64Zip: {
            file: 'HVR-Windows-arm64.zip',
            sha256: 'b'.repeat(64),
            size: MAX_ARCHIVE_BYTES + 1,
          },
        }),
      /invalid windowsArm64Zip/i,
    );
    assert.throws(
      () =>
        normalizeManifestAssets({
          windowsZip: {
            file: 'HVR-Windows-x64.zip',
            sha256: 'a'.repeat(64),
            size: MAX_ARCHIVE_BYTES + 1,
          },
        }),
      /invalid windowsZip/i,
    );
    assert.equal(
      normalizeManifestAssets({
        windowsZip: {
          file: 'HVR-Windows-x64.zip',
          sha256: 'A'.repeat(64),
          size: MAX_ARCHIVE_BYTES,
        },
      }).windowsZip.sha256,
      'a'.repeat(64),
    );
    assert.equal(
      'windowsArm64Zip' in
        normalizeManifestAssets({
          windowsZip: { file: 'HVR-Windows-x64.zip', sha256: 'a'.repeat(64), size: 10 },
        }),
      false,
    );

    const workDir = fs.mkdtempSync(path.join(tmpdir(), 'dktx-sign-arm64-'));
    const pinPath = path.join(workDir, 'hvr-key-id.txt');
    const distDir = path.join(workDir, 'release');
    fs.mkdirSync(distDir, { recursive: true });
    fs.writeFileSync(pinPath, `${expectedKeyId}\n`, 'utf8');
    fs.writeFileSync(
      path.join(distDir, 'release-meta.json'),
      JSON.stringify({
        version: '0.2.51',
        commit: 'arm64beef',
        releaseDate: '2026-12-21',
        lockfileSha256: 'b'.repeat(64),
        assets: {
          windowsExe: { file: 'HVR.exe', sha256: 'c'.repeat(64), size: 10 },
          windowsZip: { file: 'HVR-Windows-x64.zip', sha256: 'd'.repeat(64), size: 20 },
          windowsArm64Zip: { file: 'HVR-Windows-arm64.zip', sha256: 'F'.repeat(64), size: 25 },
          linuxTar: { file: 'HVR-linux-control-plane.tar.gz', sha256: 'e'.repeat(64), size: 30 },
        },
      }),
    );

    let publishBody = null;
    const server = createServer(async (req, res) => {
      const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (req.method === 'GET' && reqUrl.pathname === '/api/hvr/release-key') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ keyId: expectedKeyId, publicPem: pubPem }));
        return;
      }
      const chunks = [];
      for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
      if (req.method === 'POST' && reqUrl.pathname === '/api/hvr/release-sign') {
        const sigPayload = Buffer.from(body.payload, 'base64');
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            keyId: expectedKeyId,
            signature: edSign(null, sigPayload, privateKey).toString('base64'),
          }),
        );
        return;
      }
      if (req.method === 'POST' && reqUrl.pathname === '/api/hvr/publish') {
        publishBody = body;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, tag: body.tag }));
        return;
      }
      res.writeHead(404);
      res.end();
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    assert.ok(addr && typeof addr === 'object');
    const hubUrl = `http://127.0.0.1:${addr.port}`;

    try {
      await runSign({
        dir: distDir,
        hubUrl,
        keyIdPath: pinPath,
        oidcToken: 'hdr.pay.sig1',
        log: () => {},
      });
      await runPublish({
        dir: distDir,
        hubUrl,
        oidcToken: 'hdr.pay.sig2',
        log: () => {},
      });

      const manifestBytes = fs.readFileSync(path.join(distDir, 'hvr-manifest.json'));
      const manifestJson = JSON.parse(manifestBytes.toString('utf8'));
      const sigJson = JSON.parse(fs.readFileSync(path.join(distDir, 'hvr-manifest.json.sig'), 'utf8'));

      assert.deepEqual(manifestJson.assets.windowsArm64Zip, {
        file: 'HVR-Windows-arm64.zip',
        sha256: 'f'.repeat(64),
        size: 25,
      });
      assert.equal(
        edVerify(
          null,
          Buffer.concat([Buffer.from(HVR_SIGN_DOMAIN, 'utf8'), manifestBytes]),
          pubPem,
          Buffer.from(sigJson.signature, 'base64'),
        ),
        true,
      );
      assert.deepEqual(publishBody, { tag: '0.2.51' });
    } finally {
      await new Promise((resolve) => server.close(() => resolve()));
      fs.rmSync(workDir, { recursive: true, force: true });
    }
  });
});

describe('Hub calls use a fresh single-use OIDC token per attempt', () => {
  const oidcEnv = {
    ACTIONS_ID_TOKEN_REQUEST_URL: 'https://oidc.example.test/token?api-version=2.0',
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'actions-req-token-secret',
  };

  function makeReleaseDir(pinKeyId) {
    const workDir = fs.mkdtempSync(path.join(tmpdir(), 'dktx-fresh-oidc-'));
    fs.writeFileSync(
      path.join(workDir, 'release-meta.json'),
      JSON.stringify({
        version: '0.2.77',
        commit: 'cafebabe',
        releaseDate: '2026-12-22',
        lockfileSha256: 'a'.repeat(64),
        assets: { windowsExe: { file: 'HVR.exe', sha256: 'c'.repeat(64), size: 10 } },
      }),
    );
    const pinPath = path.join(workDir, 'hvr-key-id.txt');
    if (pinKeyId) fs.writeFileSync(pinPath, `${pinKeyId}\n`, 'utf8');
    return { workDir, pinPath };
  }

  // Fake fetch: issues a new OIDC JWT on every token request, and answers Hub calls from a
  // per-path queue of responses. Records the Authorization header of every Hub call.
  function makeFakeFetch(hubResponses, extra = {}) {
    const issued = [];
    const hubCalls = [];
    const fetchImpl = async (u, init) => {
      const url = new URL(String(u));
      if (url.hostname === 'oidc.example.test') {
        const jwt = `hdr.pay.single-use-jti-secret-${issued.length + 1}`;
        issued.push(jwt);
        return new Response(JSON.stringify({ value: jwt }), { status: 200 });
      }
      if (extra[url.pathname]) return extra[url.pathname](init);
      const auth = new Headers(init?.headers).get('authorization');
      hubCalls.push({ path: url.pathname, auth });
      const queue = hubResponses[url.pathname];
      assert.ok(queue && queue.length > 0, `unexpected Hub call to ${url.pathname}`);
      const next = queue.shift();
      if (next instanceof Error) throw next;
      return typeof next === 'function' ? next(init) : next;
    };
    return { fetchImpl, issued, hubCalls };
  }

  const json = (status, body) => new Response(JSON.stringify(body), { status });

  it('publish: 502 then 200 retries with two DIFFERENT tokens', async () => {
    const { workDir } = makeReleaseDir();
    try {
      const { fetchImpl, issued, hubCalls } = makeFakeFetch({
        '/api/hvr/publish': [json(502, { error: 'storage' }), json(200, { ok: true })],
      });
      const sleeps = [];
      const logs = [];
      await runPublish({
        dir: workDir,
        hubUrl: 'https://hnmo.au',
        env: oidcEnv,
        fetchImpl,
        maskSecret: () => {},
        sleep: async (ms) => sleeps.push(ms),
        log: (m) => logs.push(String(m)),
      });
      assert.equal(hubCalls.length, 2);
      assert.equal(issued.length, 2);
      assert.notEqual(issued[0], issued[1]);
      assert.equal(hubCalls[0].auth, `Bearer ${issued[0]}`);
      assert.equal(hubCalls[1].auth, `Bearer ${issued[1]}`);
      assert.equal(sleeps.length, 1);
      assert.ok(logs.some((l) => l.includes('Published HVR v0.2.77')));
    } finally {
      fs.rmSync(workDir, { recursive: true, force: true });
    }
  });

  it('publish: 403 is not retried and surfaces the Hub error code', async () => {
    const { workDir } = makeReleaseDir();
    try {
      const { fetchImpl, issued, hubCalls } = makeFakeFetch({
        '/api/hvr/publish': [json(403, { error: 'refused' }), json(200, { ok: true })],
      });
      await assert.rejects(
        () =>
          runPublish({
            dir: workDir,
            hubUrl: 'https://hnmo.au',
            env: oidcEnv,
            fetchImpl,
            maskSecret: () => {},
            sleep: async () => {},
          }),
        (err) => err instanceof Error && err.message.includes('HTTP 403') && err.message.includes('refused'),
      );
      assert.equal(hubCalls.length, 1);
      assert.equal(issued.length, 1);
    } finally {
      fs.rmSync(workDir, { recursive: true, force: true });
    }
  });

  it('publish: retries 429, 408 and network errors, each with a fresh token', async () => {
    const { workDir } = makeReleaseDir();
    try {
      const { fetchImpl, issued, hubCalls } = makeFakeFetch({
        '/api/hvr/publish': [
          json(429, { error: 'rate' }),
          json(408, { error: 'timeout' }),
          new TypeError('fetch failed'),
          json(200, { ok: true }),
        ],
      });
      await runPublish({
        dir: workDir,
        hubUrl: 'https://hnmo.au',
        env: oidcEnv,
        fetchImpl,
        maskSecret: () => {},
        sleep: async () => {},
        log: () => {},
      });
      assert.equal(hubCalls.length, 4);
      assert.equal(new Set(issued).size, 4);
      assert.deepEqual(
        hubCalls.map((c) => c.auth),
        issued.map((t) => `Bearer ${t}`),
      );
    } finally {
      fs.rmSync(workDir, { recursive: true, force: true });
    }
  });

  it('publish: exhausted 5xx retries report the Hub error code and redact every token', async () => {
    const { workDir } = makeReleaseDir();
    try {
      const echo = (init) =>
        json(502, {
          error: `storage ${new Headers(init?.headers).get('authorization')} actions-req-token-secret`,
        });
      const { fetchImpl, issued, hubCalls } = makeFakeFetch({
        '/api/hvr/publish': [echo, echo, echo, echo],
      });
      let caught;
      try {
        await runPublish({
          dir: workDir,
          hubUrl: 'https://hnmo.au',
          env: oidcEnv,
          fetchImpl,
          maskSecret: () => {},
          sleep: async () => {},
        });
      } catch (err) {
        caught = err;
      }
      assert.ok(caught instanceof Error);
      assert.equal(hubCalls.length, 4);
      assert.equal(new Set(issued).size, 4);
      assert.match(caught.message, /HVR publish failed after 4 attempt\(s\) \(last HTTP 502\): storage/);
      for (const secret of [...issued, oidcEnv.ACTIONS_ID_TOKEN_REQUEST_TOKEN]) {
        assert.ok(!caught.message.includes(secret), 'error message leaked a secret');
      }
      assert.ok(caught.message.includes('[REDACTED]'));
    } finally {
      fs.rmSync(workDir, { recursive: true, force: true });
    }
  });

  it('publish: tokens echoed in a 403 body are redacted', async () => {
    const { workDir } = makeReleaseDir();
    try {
      const { fetchImpl, issued } = makeFakeFetch({
        '/api/hvr/publish': [
          (init) => json(403, { error: `refused ${new Headers(init?.headers).get('authorization')}` }),
        ],
      });
      let caught;
      try {
        await runPublish({
          dir: workDir,
          hubUrl: 'https://hnmo.au',
          env: oidcEnv,
          fetchImpl,
          maskSecret: () => {},
          sleep: async () => {},
        });
      } catch (err) {
        caught = err;
      }
      assert.ok(caught instanceof Error);
      assert.equal(issued.length, 1);
      assert.ok(!caught.message.includes(issued[0]));
      assert.ok(caught.message.includes('refused'));
    } finally {
      fs.rmSync(workDir, { recursive: true, force: true });
    }
  });

  it('sign: 502 then 200 retries with two DIFFERENT tokens; 403 is not retried', async () => {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const keyId = computeKeyId(pubPem);
    const { workDir, pinPath } = makeReleaseDir(keyId);
    const keyEndpoint = { '/api/hvr/release-key': () => json(200, { keyId, publicPem: pubPem }) };
    const signOk = (init) => {
      const body = JSON.parse(init.body);
      const sig = edSign(null, Buffer.from(body.payload, 'base64'), privateKey).toString('base64');
      return json(200, { keyId, signature: sig });
    };
    try {
      const ok = makeFakeFetch({ '/api/hvr/release-sign': [json(502, { error: 'storage' }), signOk] }, keyEndpoint);
      await runSign({
        dir: workDir,
        hubUrl: 'https://hnmo.au',
        keyIdPath: pinPath,
        env: oidcEnv,
        fetchImpl: ok.fetchImpl,
        maskSecret: () => {},
        sleep: async () => {},
        log: () => {},
      });
      assert.equal(ok.hubCalls.length, 2);
      assert.equal(ok.issued.length, 2);
      assert.notEqual(ok.issued[0], ok.issued[1]);
      assert.equal(ok.hubCalls[0].auth, `Bearer ${ok.issued[0]}`);
      assert.equal(ok.hubCalls[1].auth, `Bearer ${ok.issued[1]}`);
      assert.ok(fs.existsSync(path.join(workDir, 'hvr-manifest.json.sig')));

      const denied = makeFakeFetch(
        { '/api/hvr/release-sign': [json(403, { error: 'refused' }), signOk] },
        keyEndpoint,
      );
      await assert.rejects(
        () =>
          runSign({
            dir: workDir,
            hubUrl: 'https://hnmo.au',
            keyIdPath: pinPath,
            env: oidcEnv,
            fetchImpl: denied.fetchImpl,
            maskSecret: () => {},
            sleep: async () => {},
          }),
        (err) => err instanceof Error && err.message.includes('HTTP 403') && err.message.includes('refused'),
      );
      assert.equal(denied.hubCalls.length, 1);
      assert.equal(denied.issued.length, 1);
    } finally {
      fs.rmSync(workDir, { recursive: true, force: true });
    }
  });

  it('an explicit (non-refreshable) token is used for one attempt only, never replayed', async () => {
    const { workDir } = makeReleaseDir();
    try {
      const { fetchImpl, hubCalls } = makeFakeFetch({
        '/api/hvr/publish': [json(502, { error: 'storage' }), json(200, { ok: true })],
      });
      await assert.rejects(
        () =>
          runPublish({
            dir: workDir,
            hubUrl: 'https://hnmo.au',
            oidcToken: 'hdr.pay.explicit-secret',
            env: {},
            fetchImpl,
            maskSecret: () => {},
            sleep: async () => {},
          }),
        (err) =>
          err instanceof Error &&
          err.message.includes('HTTP 502') &&
          err.message.includes('storage') &&
          !err.message.includes('hdr.pay.explicit-secret'),
      );
      assert.equal(hubCalls.length, 1);
    } finally {
      fs.rmSync(workDir, { recursive: true, force: true });
    }
  });
});

function readZipEntries(zipPath) {
  const buf = fs.readFileSync(zipPath);
  let eocdOffset = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65558); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  assert.ok(eocdOffset >= 0, 'ZIP EOCD header missing');
  const cdCount = buf.readUInt16LE(eocdOffset + 10);
  let p = buf.readUInt32LE(eocdOffset + 16);
  const files = new Map();
  for (let idx = 0; idx < cdCount; idx++) {
    assert.equal(buf.readUInt32LE(p), 0x02014b50);
    const method = buf.readUInt16LE(p + 10);
    const compSize = buf.readUInt32LE(p + 20);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const localOffset = buf.readUInt32LE(p + 42);
    const name = buf.subarray(p + 46, p + 46 + nameLen).toString('utf8').replaceAll('\\', '/');
    p += 46 + nameLen + extraLen + commentLen;
    if (name.endsWith('/')) continue;

    const lNameLen = buf.readUInt16LE(localOffset + 26);
    const lExtraLen = buf.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + lNameLen + lExtraLen;
    const raw = buf.subarray(dataStart, dataStart + compSize);
    const data = method === 0 ? raw : method === 8 ? inflateRawSync(raw) : raw;
    files.set(name, data);
  }
  return files;
}

describe('scripts/package-hvr-release.mjs (x64 + optional ARM64 Windows bundles)', () => {
  function createFakeRepoFixture() {
    const root = fs.mkdtempSync(path.join(tmpdir(), 'dktx-pack-hvr-'));
    const write = (rel, content) => {
      const full = path.join(root, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content);
    };
    write('VERSION', '0.2.60\n');
    write('package.json', '{"name":"dktx","version":"0.1.0"}\n');
    write('package-lock.json', '{"lockfileVersion":3,"name":"dktx"}\n');
    write('README.md', '# HVR\n');
    write('Start-Dktx-Local.cmd', '@echo off\n');
    write('Start-Dktx-Local.ps1', 'Write-Host ok\n');
    write('Deploy-To-Linux-Vps.cmd', '@echo off\n');
    write('Deploy-To-Linux-Vps.ps1', 'Write-Host ok\n');
    write('packages/shared/package.json', '{"name":"@dktx/shared"}\n');
    write('packages/shared/dist/src/index.js', 'export const ok = true;\n');
    write('apps/server/package.json', '{"name":"@dktx/server"}\n');
    write('apps/server/dist/src/index.js', 'console.log("ok");\n');
    write('apps/web/package.json', '{"name":"@dktx/web"}\n');
    write('apps/web/dist/index.html', '<html>ok</html>\n');
    write('scripts/install-linux-vps.sh', '#!/bin/bash\n');
    write('docs/SETUP_GUIDE.md', '# Guide\n');
    write('node_modules/stub-dep/package.json', '{"name":"stub-dep"}\n');
    write('dist/HVR/HVR.exe', 'x64-binary-bytes');
    write('dist/HVR/WebView2Loader.dll', 'x64-webview2-loader');
    return root;
  }

  it('keeps bare x64-only packaging working when ARM64 binary is absent, and packages HVR-Windows-arm64.zip when supplied or auto-discovered', () => {
    const repo = createFakeRepoFixture();
    try {
      const prodDeps = [
        { srcDir: path.join(repo, 'node_modules', 'stub-dep'), relTarget: path.join('node_modules', 'stub-dep') },
      ];

      // 1. Bare run without ARM64 binary -> no windowsArm64Zip
      const x64OnlyMeta = packageHvrRelease({
        repoRoot: repo,
        commit: 'deadbeef',
        out: 'dist/release-x64-only',
        prodDepEntries: prodDeps,
        log: () => {},
      });
      assert.equal('windowsArm64Zip' in x64OnlyMeta.assets, false);
      assert.equal(fs.existsSync(path.join(repo, 'dist/release-x64-only/HVR-Windows-x64.zip')), true);
      assert.equal(fs.existsSync(path.join(repo, 'dist/release-x64-only/HVR-Windows-arm64.zip')), false);

      // 2. Explicit --arm64-exe path missing -> throws cleanly
      assert.throws(
        () =>
          packageHvrRelease({
            repoRoot: repo,
            arm64Exe: 'dist/missing-arm64/HVR.exe',
            out: 'dist/release-err',
            prodDepEntries: prodDeps,
            log: () => {},
          }),
        /ARM64 single-file binary not found/i,
      );

      // 3. Explicit --arm64-exe with sibling ARM64 WebView2Loader.dll -> stages separate HVR-Windows-arm64.zip + assets.windowsArm64Zip
      const customArm64Dir = path.join(repo, 'custom-arm64');
      fs.mkdirSync(customArm64Dir, { recursive: true });
      fs.writeFileSync(path.join(customArm64Dir, 'HVR.exe'), 'arm64-binary-bytes');
      fs.writeFileSync(path.join(customArm64Dir, 'WebView2Loader.dll'), 'arm64-webview2-loader');

      const dualMeta = packageHvrRelease({
        repoRoot: repo,
        commit: 'arm64commit',
        arm64Exe: 'custom-arm64/HVR.exe',
        out: 'dist/release-dual',
        prodDepEntries: prodDeps,
        log: () => {},
      });
      assert.equal(dualMeta.assets.windowsArm64Zip?.file, 'HVR-Windows-arm64.zip');
      assert.match(dualMeta.assets.windowsArm64Zip?.sha256 ?? '', /^[0-9a-f]{64}$/);
      assert.ok((dualMeta.assets.windowsArm64Zip?.size ?? 0) > 0);

      const x64Entries = readZipEntries(path.join(repo, 'dist/release-dual/HVR-Windows-x64.zip'));
      const arm64Entries = readZipEntries(path.join(repo, 'dist/release-dual/HVR-Windows-arm64.zip'));
      assert.equal(x64Entries.get('HVR.exe')?.toString('utf8'), 'x64-binary-bytes');
      assert.equal(x64Entries.get('WebView2Loader.dll')?.toString('utf8'), 'x64-webview2-loader');
      assert.equal(arm64Entries.get('HVR.exe')?.toString('utf8'), 'arm64-binary-bytes');
      assert.equal(arm64Entries.get('WebView2Loader.dll')?.toString('utf8'), 'arm64-webview2-loader');
      assert.equal(arm64Entries.has('Start-Dktx-Local.cmd'), true);
      assert.equal(arm64Entries.has('Deploy-To-Linux-Vps.ps1'), true);
      assert.equal(arm64Entries.has('apps/server/dist/src/index.js'), true);
      assert.equal(arm64Entries.has('apps/web/dist/index.html'), true);
      assert.equal(arm64Entries.has('node_modules/@dktx/shared/dist/src/index.js'), true);
      assert.equal(arm64Entries.has('node_modules/stub-dep/package.json'), true);

      // 4. Stale dist/HVR-arm64/HVR.exe is NOT auto-included when --arm64-exe / arm64Exe is omitted,
      //    and dangling --arm64-exe CLI flag fails cleanly rather than falling back silently.
      fs.mkdirSync(path.join(repo, 'dist/HVR-arm64'), { recursive: true });
      fs.writeFileSync(path.join(repo, 'dist/HVR-arm64/HVR.exe'), 'stale-arm64-bytes');
      const noFlagMeta = packageHvrRelease({
        repoRoot: repo,
        commit: 'noautoarm64',
        out: 'dist/release-no-auto',
        prodDepEntries: prodDeps,
        log: () => {},
      });
      assert.equal('windowsArm64Zip' in noFlagMeta.assets, false);
      assert.equal(fs.existsSync(path.join(repo, 'dist/release-no-auto/HVR-Windows-arm64.zip')), false);

      assert.throws(
        () =>
          execFileSync(
            process.execPath,
            [path.join(path.dirname(fileURLToPath(import.meta.url)), 'package-hvr-release.mjs'), '--arm64-exe'],
            { cwd: repo, encoding: 'utf8', stdio: 'pipe' },
          ),
        /Missing value for flag --arm64-exe/i,
      );
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });
});
