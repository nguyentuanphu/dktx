import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign as edSign } from 'node:crypto';
import fs from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  DEFAULT_KEY_ID_PATH,
  PINNED_HVR_KEY_ID,
  getExpectedHvrKeyId,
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
});
