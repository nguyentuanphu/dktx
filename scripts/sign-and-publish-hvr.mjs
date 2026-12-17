#!/usr/bin/env node
/**
 * Signs HVR release metadata via a dedicated HVR Ed25519 key (strictly separate from HNMO's
 * game release key) and triggers HVR release publication after Cloudflare R2 upload succeeds.
 *
 * Uses dedicated `HVR_PUBLISH_KEY` (never reusing HNMO's game release key) and fails closed when the
 * HVR key ID/public key is still set to its unconfigured placeholder.
 *
 * Usage:
 *   node scripts/sign-and-publish-hvr.mjs sign --dir dist/release [--notes-en "..."] [--notes-vi "..."]
 *   node scripts/sign-and-publish-hvr.mjs publish --dir dist/release
 */
import { createHash, createHmac, verify as edVerify } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const DEFAULT_HVR_HUB_URL = 'https://hnmo.au';
const HVR_SIGN_DOMAIN = 'HNMO-HVR-MANIFEST-V1\n';
const PINNED_HVR_KEY_ID = 'PLACEHOLDER-HVR-KEY-ID';

function parseArgs(argv) {
  const cmd = argv[0];
  const opts = {};
  for (let i = 1; i < argv.length; i++) {
    const k = argv[i];
    if (k.startsWith('--') && i + 1 < argv.length) {
      opts[k.slice(2)] = argv[i + 1];
      i++;
    }
  }
  return { cmd, opts };
}

function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function assertHubUrl(raw) {
  const hub = (raw || DEFAULT_HVR_HUB_URL).trim().replace(/\/+$/, '');
  if (!/^https:\/\//i.test(hub) && !/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/i.test(hub)) {
    throw new Error('HUB_URL must start with https:// (or loopback http:// for tests).');
  }
  return hub;
}

function getHvrPublishSecret() {
  const secret = (process.env.HVR_PUBLISH_KEY || '').trim();
  if (secret.length < 32) {
    throw new Error('HVR_PUBLISH_KEY is missing or shorter than 32 characters.');
  }
  return secret;
}

function getExpectedHvrKeyId() {
  const keyId = (process.env.HVR_EXPECTED_KEY_ID || PINNED_HVR_KEY_ID).trim();
  if (!/^[0-9a-f]{16}$/i.test(keyId) || keyId.includes('PLACEHOLDER')) {
    throw new Error(
      'Dedicated HVR key ID is still unconfigured placeholder. Supply HVR_EXPECTED_KEY_ID (or update pinned HVR key) first.',
    );
  }
  return keyId.toLowerCase();
}

async function fetchJsonWithRetry(url, init, attempts = 4) {
  let lastErr;
  for (let attempt = 1; attempt <= attempts; attempt++) {
    try {
      const res = await fetch(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(25000) });
      const text = await res.text();
      let data = {};
      try {
        data = JSON.parse(text);
      } catch {
        data = { raw: text.slice(0, 200) };
      }
      if (res.status >= 500 || res.status === 429) {
        lastErr = new Error(`HTTP ${res.status}: ${data.error || res.statusText}`);
      } else {
        return { status: res.status, ok: res.ok, data };
      }
    } catch (err) {
      lastErr = err;
    }
    if (attempt < attempts) {
      await new Promise((r) => setTimeout(r, 1500 * attempt));
    }
  }
  throw lastErr ?? new Error('Request failed');
}

async function runSign(dir, opts) {
  const hub = assertHubUrl(process.env.HUB_URL);
  const secret = getHvrPublishSecret();
  const expectedKeyId = getExpectedHvrKeyId();

  const meta = JSON.parse(fs.readFileSync(path.join(dir, 'release-meta.json'), 'utf8'));
  if (!meta.lockfileSha256 || !/^[0-9a-f]{64}$/i.test(meta.lockfileSha256)) {
    throw new Error('release-meta.json is missing lockfileSha256 supply-chain pin.');
  }

  const keyUrl = (process.env.HVR_KEY_URL || `${hub}/api/hvr/release-key`).trim();
  const signUrl = (process.env.HVR_SIGN_URL || `${hub}/api/hvr/release-sign`).trim();

  const keyRes = await fetchJsonWithRetry(keyUrl, { method: 'GET' });
  if (!keyRes.ok || !keyRes.data.keyId || !keyRes.data.publicPem) {
    throw new Error(
      `Dedicated HVR release key unavailable (${keyRes.status}): create HVR release key on hub first.`,
    );
  }
  if (String(keyRes.data.keyId).toLowerCase() !== expectedKeyId) {
    throw new Error(
      `Refusing non-HVR signing key "${keyRes.data.keyId}" (expected dedicated HVR key "${expectedKeyId}").`,
    );
  }

  const manifestDoc = {
    schemaVersion: 1,
    artifactType: 'hnmo-vps-remote',
    channel: 'official',
    version: meta.version,
    releaseDate: meta.releaseDate,
    commit: meta.commit,
    keyId: expectedKeyId,
    lockfileSha256: meta.lockfileSha256.toLowerCase(),
    notes: {
      en: (opts['notes-en'] || process.env.HVR_NOTES_EN || `HNMO VPS Remote (HVR) v${meta.version}`).slice(0, 4000),
      vi: (opts['notes-vi'] || process.env.HVR_NOTES_VI || `HNMO VPS Remote (HVR) v${meta.version}`).slice(0, 4000),
    },
    assets: meta.assets,
  };

  const manifestBytes = Buffer.from(JSON.stringify(manifestDoc, null, 2), 'utf8');
  const signPayload = Buffer.concat([Buffer.from(HVR_SIGN_DOMAIN, 'utf8'), manifestBytes]);
  const stamp = String(Math.floor(Date.now() / 1000));
  const requestSig = createHmac('sha256', secret)
    .update(`hvr-sign\n${meta.version}\nhvr-manifest\n${sha256Hex(signPayload)}\n${stamp}`)
    .digest('hex');

  const signRes = await fetchJsonWithRetry(signUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      tag: meta.version,
      kind: 'hvr-manifest',
      payload: signPayload.toString('base64'),
      timestamp: Number(stamp),
      signature: requestSig,
    }),
  });

  if (!signRes.ok) {
    throw new Error(`Hub rejected hvr-manifest signature (${signRes.status}): ${JSON.stringify(signRes.data)}`);
  }
  if (String(signRes.data.keyId || '').toLowerCase() !== expectedKeyId) {
    throw new Error(`Key ID mismatch from HVR signer: expected ${expectedKeyId}, got ${signRes.data.keyId}`);
  }
  const rawSig = Buffer.from(signRes.data.signature, 'base64');
  if (!edVerify(null, signPayload, keyRes.data.publicPem, rawSig)) {
    throw new Error('Ed25519 signature verification failed against HVR public key.');
  }

  fs.writeFileSync(path.join(dir, 'hvr-manifest.json'), manifestBytes);
  fs.writeFileSync(
    path.join(dir, 'hvr-manifest.json.sig'),
    `${JSON.stringify(
      {
        schemaVersion: 1,
        algorithm: 'ed25519',
        keyId: expectedKeyId,
        signature: signRes.data.signature,
      },
      null,
      2,
    )}\n`,
    'utf8',
  );
  console.log(`Signed hvr-manifest.json for v${meta.version} (HVR keyId=${expectedKeyId}).`);
}

async function runPublish(dir) {
  const hub = assertHubUrl(process.env.HUB_URL);
  const secret = getHvrPublishSecret();

  const meta = JSON.parse(fs.readFileSync(path.join(dir, 'release-meta.json'), 'utf8'));
  const stamp = String(Math.floor(Date.now() / 1000));
  const sig = createHmac('sha256', secret)
    .update(`publish-hvr\n${meta.version}\n${stamp}`)
    .digest('hex');

  const res = await fetchJsonWithRetry(`${hub}/api/hvr/publish`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      tag: meta.version,
      timestamp: Number(stamp),
      signature: sig,
    }),
  });

  if (res.status === 409 && (res.data.error === 'held' || res.data.error === 'superseded')) {
    console.warn(`::warning::Hub did not move to v${meta.version} (${res.data.error}); R2 artifacts are uploaded.`);
    return;
  }
  if (!res.ok) {
    throw new Error(`Hub publish failed (${res.status}): ${JSON.stringify(res.data)}`);
  }
  console.log(`Published HVR v${meta.version} to hub cleanly:`, res.data);
}

async function main() {
  const { cmd, opts } = parseArgs(process.argv.slice(2));
  const dir = path.resolve(opts.dir || 'dist/release');
  if (cmd === 'sign') {
    await runSign(dir, opts);
  } else if (cmd === 'publish') {
    await runPublish(dir);
  } else {
    throw new Error('Usage: sign-and-publish-hvr.mjs <sign|publish> --dir <release-dir>');
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
