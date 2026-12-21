#!/usr/bin/env node
/**
 * Signs HVR release metadata via a dedicated HVR Ed25519 key (strictly separate from HNMO's
 * game release key) and triggers HVR release publication after Cloudflare R2 upload succeeds.
 *
 * Authenticates to Hub using a GitHub Actions OIDC token (`Authorization: Bearer <token>`)
 * and verifies the Hub's HVR key ID strictly against the committed pin (`config/hvr-key-id.txt`),
 * failing closed while placeholder or when any token/key verification check fails.
 *
 * Usage:
 *   node scripts/sign-and-publish-hvr.mjs sign --dir dist/release [--notes-en "..."] [--notes-vi "..."]
 *   node scripts/sign-and-publish-hvr.mjs publish --dir dist/release
 */
import { verify as edVerify } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

export const DEFAULT_HVR_HUB_URL = 'https://hnmo.au';
export const HVR_SIGN_DOMAIN = 'HNMO-HVR-MANIFEST-V1\n';
export const DEFAULT_KEY_ID_PATH = path.resolve(REPO_ROOT, 'config', 'hvr-key-id.txt');

export function loadPinnedHvrKeyId(keyIdPath = DEFAULT_KEY_ID_PATH) {
  try {
    const raw = fs.readFileSync(keyIdPath, 'utf8');
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      return trimmed;
    }
  } catch {
    // Fall back to fail-closed placeholder if pin file cannot be read.
  }
  return 'PLACEHOLDER-HVR-KEY-ID';
}

export const PINNED_HVR_KEY_ID = loadPinnedHvrKeyId();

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

export function assertHubUrl(raw) {
  const hub = (raw || DEFAULT_HVR_HUB_URL).trim().replace(/\/+$/, '');
  if (!/^https:\/\//i.test(hub) && !/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/i.test(hub)) {
    throw new Error('HUB_URL must start with https:// (or loopback http:// for tests).');
  }
  return hub;
}

export function redactSecrets(text, secretValues = []) {
  let out = String(text ?? '');
  for (const s of secretValues) {
    if (typeof s === 'string' && s.length >= 4) {
      out = out.split(s).join('[REDACTED]');
    }
  }
  return out;
}

const JWT_PATTERN = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

export function getExpectedHvrKeyId(keyIdPath = DEFAULT_KEY_ID_PATH) {
  const keyId = loadPinnedHvrKeyId(keyIdPath);
  if (!/^[0-9a-f]{16}$/i.test(keyId) || /placeholder/i.test(keyId)) {
    throw new Error(
      'Pinned HVR key ID is still an unconfigured placeholder (config/hvr-key-id.txt). Refusing until real HVR key pin is committed.',
    );
  }
  return keyId.toLowerCase();
}

function getOidcRequestConfig(env = process.env) {
  const reqUrl = (env.ACTIONS_ID_TOKEN_REQUEST_URL || '').trim();
  const reqToken = (env.ACTIONS_ID_TOKEN_REQUEST_TOKEN || '').trim();
  if (!reqUrl || !reqToken) {
    throw new Error(
      'GitHub OIDC token unavailable (missing ACTIONS_ID_TOKEN_REQUEST_URL / ACTIONS_ID_TOKEN_REQUEST_TOKEN; requires id-token: write permission). Refusing to contact Hub.',
    );
  }
  return { reqUrl, reqToken };
}

function defaultMaskSecret(secret, env = process.env) {
  if (env.GITHUB_ACTIONS === 'true') {
    process.stdout.write(`::add-mask::${secret}\n`);
  }
}

export async function resolveOidcToken({
  oidcToken,
  hub,
  env = process.env,
  fetchImpl = fetch,
  maskSecret = (secret) => defaultMaskSecret(secret, env),
}) {
  const explicit = (oidcToken ?? '').trim();
  if (explicit) {
    if (!JWT_PATTERN.test(explicit)) {
      throw new Error('GitHub OIDC token has an invalid JWT format.');
    }
    maskSecret(explicit);
    return explicit;
  }

  const { reqUrl, reqToken } = getOidcRequestConfig(env);

  const sep = reqUrl.includes('?') ? '&' : '?';
  const targetUrl = `${reqUrl}${sep}audience=${encodeURIComponent(hub)}`;
  const { status, ok, data } = await fetchJsonWithRetry(
    targetUrl,
    {
      method: 'GET',
      headers: {
        Authorization: `bearer ${reqToken}`,
        Accept: 'application/json',
      },
    },
    { fetchImpl, secretsToRedact: [reqToken], attempts: 2 },
  );

  const value = typeof data?.value === 'string' ? data.value.trim() : '';
  if (!ok || !JWT_PATTERN.test(value)) {
    throw new Error(`Failed to obtain valid GitHub OIDC token (HTTP ${status}). Refusing to continue.`);
  }
  maskSecret(value);
  return value;
}

export function isRetryableStatus(status) {
  return status >= 500 || status === 429 || status === 408;
}

async function parseJsonResponse(res) {
  const text = await res.text();
  try {
    return JSON.parse(text);
  } catch {
    return { raw: text.slice(0, 200) };
  }
}

function defaultSleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function fetchJsonWithRetry(
  url,
  init,
  { fetchImpl = fetch, secretsToRedact = [], attempts = 4, sleep = defaultSleep } = {},
) {
  let lastErr;
  for (let attempt = 1; attempt <= attempts; attempt++) {
    try {
      const res = await fetchImpl(url, {
        ...init,
        redirect: 'error',
        signal: AbortSignal.timeout(25000),
      });
      const data = await parseJsonResponse(res);
      if (isRetryableStatus(res.status)) {
        const msg = redactSecrets(data.error || res.statusText, secretsToRedact);
        lastErr = new Error(`HTTP ${res.status}: ${msg}`);
      } else {
        return { status: res.status, ok: res.ok, data };
      }
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : String(err);
      lastErr = new Error(redactSecrets(rawMsg, secretsToRedact));
    }
    if (attempt < attempts) {
      await sleep(1500 * attempt);
    }
  }
  throw lastErr ?? new Error('Request failed');
}

/**
 * Calls a Hub endpoint that authenticates with a single-use GitHub OIDC token (the Hub
 * enforces a one-time `jti`). A fresh token is requested right before EVERY attempt, so a
 * retry after a transient failure (5xx, 429, 408, network error) never replays a token the
 * Hub may already have consumed. Any other status (including every 4xx) is returned to the
 * caller without retry. Every token is added to `secretsToRedact` (mutated in place).
 *
 * An explicit `oidcToken` cannot be refreshed, so it is used for a single attempt only.
 */
export async function hubCallWithFreshOidc({
  url,
  buildInit,
  label,
  oidcToken,
  hub,
  env = process.env,
  fetchImpl = fetch,
  maskSecret,
  secretsToRedact,
  attempts = 4,
  sleep = defaultSleep,
}) {
  const explicit = Boolean((oidcToken ?? '').trim());
  const maxAttempts = explicit ? 1 : attempts;
  let lastFailure = null;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const token = await resolveOidcToken({ oidcToken, hub, env, fetchImpl, maskSecret });
    secretsToRedact.push(token);
    try {
      const res = await fetchImpl(url, {
        ...buildInit(token),
        redirect: 'error',
        signal: AbortSignal.timeout(25000),
      });
      const data = await parseJsonResponse(res);
      if (!isRetryableStatus(res.status)) {
        return { status: res.status, ok: res.ok, data, attempts: attempt };
      }
      lastFailure = { status: res.status, data };
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : String(err);
      lastFailure = { status: 0, data: { error: rawMsg } };
    }
    if (attempt < maxAttempts) {
      await sleep(1500 * attempt);
    }
  }
  const where = lastFailure.status ? `HTTP ${lastFailure.status}` : 'network error';
  const detail = redactSecrets(hubErrorDetail(lastFailure.data), secretsToRedact).slice(0, 300);
  throw new Error(`${label} failed after ${maxAttempts} attempt(s) (last ${where}): ${detail}`);
}

function hubErrorDetail(data) {
  return typeof data?.error === 'string'
    ? data.error
    : typeof data?.message === 'string'
      ? data.message
      : JSON.stringify(data ?? {});
}

function formatSafeHubError(prefix, status, data, secretsToRedact) {
  const rawDetail = hubErrorDetail(data);
  const safeDetail = redactSecrets(rawDetail, secretsToRedact).slice(0, 300);
  if (status === 401 || status === 403) {
    return `${prefix} rejected by Hub authorization (HTTP ${status}): ${safeDetail}`;
  }
  return `${prefix} failed (HTTP ${status}): ${safeDetail}`;
}

export const MAX_ARCHIVE_BYTES = 250 * 1024 * 1024;

const ARCHIVE_ASSET_SPECS = [
  ['windowsExe', '.exe'],
  ['windowsZip', '.zip'],
  ['windowsArm64Zip', '.zip'],
  ['linuxTar', '.tar.gz'],
];

function validateArchiveDescriptor(desc, key, requiredExt) {
  if (
    !desc ||
    typeof desc !== 'object' ||
    Array.isArray(desc) ||
    typeof desc.file !== 'string' ||
    desc.file.includes('..') ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(desc.file) ||
    !desc.file.toLowerCase().endsWith(requiredExt) ||
    desc.file.length <= requiredExt.length ||
    typeof desc.sha256 !== 'string' ||
    !/^[0-9a-f]{64}$/i.test(desc.sha256) ||
    typeof desc.size !== 'number' ||
    !Number.isSafeInteger(desc.size) ||
    desc.size <= 0 ||
    desc.size > MAX_ARCHIVE_BYTES
  ) {
    throw new Error(`release-meta.json contains an invalid ${key} asset descriptor.`);
  }
  return {
    file: desc.file,
    sha256: desc.sha256.toLowerCase(),
    size: desc.size,
  };
}

export function normalizeManifestAssets(rawAssets) {
  if (!rawAssets || typeof rawAssets !== 'object' || Array.isArray(rawAssets)) {
    throw new Error('release-meta.json is missing valid assets metadata.');
  }
  const out = {};
  for (const [key, requiredExt] of ARCHIVE_ASSET_SPECS) {
    if (rawAssets[key] !== undefined && rawAssets[key] !== null) {
      out[key] = validateArchiveDescriptor(rawAssets[key], key, requiredExt);
    }
  }
  return out;
}

export async function runSign({
  dir,
  notesEn,
  notesVi,
  hubUrl,
  keyUrl,
  signUrl,
  keyIdPath = DEFAULT_KEY_ID_PATH,
  oidcToken,
  env = process.env,
  fetchImpl = fetch,
  log = console.log,
  maskSecret,
  sleep = defaultSleep,
} = {}) {
  const resolvedDir = path.resolve(dir || 'dist/release');
  const hub = assertHubUrl(hubUrl ?? env.HUB_URL);
  const expectedKeyId = getExpectedHvrKeyId(keyIdPath);
  if (!(oidcToken ?? '').trim()) {
    getOidcRequestConfig(env);
  }
  const baseSecrets = [env.ACTIONS_ID_TOKEN_REQUEST_TOKEN];

  const meta = JSON.parse(fs.readFileSync(path.join(resolvedDir, 'release-meta.json'), 'utf8'));
  if (!meta.lockfileSha256 || !/^[0-9a-f]{64}$/i.test(meta.lockfileSha256)) {
    throw new Error('release-meta.json is missing lockfileSha256 supply-chain pin.');
  }

  const targetKeyUrl = (keyUrl ?? env.HVR_KEY_URL ?? `${hub}/api/hvr/release-key`).trim();
  const targetSignUrl = (signUrl ?? env.HVR_SIGN_URL ?? `${hub}/api/hvr/release-sign`).trim();

  const keyRes = await fetchJsonWithRetry(
    targetKeyUrl,
    { method: 'GET' },
    { fetchImpl, secretsToRedact: baseSecrets, sleep },
  );
  if (!keyRes.ok || !keyRes.data.keyId || !keyRes.data.publicPem) {
    throw new Error(
      `Dedicated HVR release key unavailable (HTTP ${keyRes.status}): create HVR release key on hub first.`,
    );
  }
  if (String(keyRes.data.keyId).toLowerCase() !== expectedKeyId) {
    throw new Error(
      `Refusing non-HVR signing key "${redactSecrets(keyRes.data.keyId, baseSecrets)}" (expected pinned HVR key "${expectedKeyId}").`,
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
      en: (notesEn || env.HVR_NOTES_EN || `HNMO VPS Remote (HVR) v${meta.version}`).slice(0, 4000),
      vi: (notesVi || env.HVR_NOTES_VI || `HNMO VPS Remote (HVR) v${meta.version}`).slice(0, 4000),
    },
    assets: normalizeManifestAssets(meta.assets),
  };

  const manifestBytes = Buffer.from(JSON.stringify(manifestDoc, null, 2), 'utf8');
  const signPayload = Buffer.concat([Buffer.from(HVR_SIGN_DOMAIN, 'utf8'), manifestBytes]);

  // A fresh OIDC token is fetched immediately before EVERY /api/hvr/release-sign attempt (single-use jti).
  const secretsToRedact = [env.ACTIONS_ID_TOKEN_REQUEST_TOKEN];
  const signBody = JSON.stringify({
    tag: meta.version,
    kind: 'hvr-manifest',
    payload: signPayload.toString('base64'),
  });
  const signRes = await hubCallWithFreshOidc({
    url: targetSignUrl,
    label: 'HVR manifest sign',
    buildInit: (token) => ({
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: signBody,
    }),
    oidcToken,
    hub,
    env,
    fetchImpl,
    maskSecret,
    secretsToRedact,
    sleep,
  });

  if (!signRes.ok) {
    throw new Error(formatSafeHubError('HVR manifest sign', signRes.status, signRes.data, secretsToRedact));
  }
  if (String(signRes.data.keyId || '').toLowerCase() !== expectedKeyId) {
    throw new Error(
      `Key ID mismatch from HVR signer: expected ${expectedKeyId}, got ${redactSecrets(signRes.data.keyId, secretsToRedact)}`,
    );
  }
  const rawSig = Buffer.from(String(signRes.data.signature || ''), 'base64');
  if (rawSig.length !== 64 || !edVerify(null, signPayload, keyRes.data.publicPem, rawSig)) {
    throw new Error('Ed25519 signature verification failed against HVR public key.');
  }

  fs.writeFileSync(path.join(resolvedDir, 'hvr-manifest.json'), manifestBytes);
  fs.writeFileSync(
    path.join(resolvedDir, 'hvr-manifest.json.sig'),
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
  log(`Signed hvr-manifest.json for v${meta.version} (HVR keyId=${expectedKeyId}).`);
}

export async function runPublish({
  dir,
  hubUrl,
  publishUrl,
  oidcToken,
  env = process.env,
  fetchImpl = fetch,
  log = console.log,
  warn = console.warn,
  maskSecret,
  sleep = defaultSleep,
} = {}) {
  const resolvedDir = path.resolve(dir || 'dist/release');
  const hub = assertHubUrl(hubUrl ?? env.HUB_URL);
  if (!(oidcToken ?? '').trim()) {
    getOidcRequestConfig(env);
  }

  const meta = JSON.parse(fs.readFileSync(path.join(resolvedDir, 'release-meta.json'), 'utf8'));
  const targetPublishUrl = (publishUrl ?? `${hub}/api/hvr/publish`).trim();

  // A fresh OIDC token is fetched immediately before EVERY /api/hvr/publish attempt (single-use jti).
  const secretsToRedact = [env.ACTIONS_ID_TOKEN_REQUEST_TOKEN];
  const publishBody = JSON.stringify({ tag: meta.version });
  const res = await hubCallWithFreshOidc({
    url: targetPublishUrl,
    label: 'HVR publish',
    buildInit: (token) => ({
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: publishBody,
    }),
    oidcToken,
    hub,
    env,
    fetchImpl,
    maskSecret,
    secretsToRedact,
    sleep,
  });

  if (res.status === 409 && (res.data.error === 'held' || res.data.error === 'superseded')) {
    warn(`::warning::Hub did not move to v${meta.version} (${res.data.error}); R2 artifacts are uploaded.`);
    return;
  }
  if (!res.ok) {
    throw new Error(formatSafeHubError('HVR publish', res.status, res.data, secretsToRedact));
  }
  log(`Published HVR v${meta.version} to hub cleanly.`);
}

async function main() {
  const { cmd, opts } = parseArgs(process.argv.slice(2));
  if (cmd === 'sign') {
    await runSign({
      dir: opts.dir || 'dist/release',
      notesEn: opts['notes-en'],
      notesVi: opts['notes-vi'],
    });
  } else if (cmd === 'publish') {
    await runPublish({
      dir: opts.dir || 'dist/release',
    });
  } else {
    throw new Error('Usage: sign-and-publish-hvr.mjs <sign|publish> --dir <release-dir>');
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename)) {
  main().catch((err) => {
    const raw = err instanceof Error ? err.message : String(err);
    const redacted = redactSecrets(raw, [process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN]);
    console.error(redacted);
    process.exit(1);
  });
}
