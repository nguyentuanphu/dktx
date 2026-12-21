import { createHash, createPublicKey, verify as edVerify } from 'node:crypto';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import {
  DEFAULT_HVR_LINUX_DOWNLOAD_URL,
  DEFAULT_HVR_UPDATE_FEED_URL,
  type HvrUpdateStatus,
} from '@dktx/shared';

const execFileAsync = promisify(execFile);

export const HVR_MANIFEST_SIGN_DOMAIN = 'HNMO-HVR-MANIFEST-V1\n';
export const PINNED_HVR_KEY_ID = '62602187510a3e9c';
export const PINNED_HVR_PUBLIC_KEY_PEM =
  '-----BEGIN PUBLIC KEY-----\n' +
  'MCowBQYDK2VwAyEAl4mhk1Uk0gFti4yeGJmCLaAzrhDrqxc3DqZ1MFD0nBw=\n' +
  '-----END PUBLIC KEY-----';

const PLACEHOLDER_KEY_MARKER = 'PLACEHOLDER';

const MAX_MANIFEST_BYTES = 512 * 1024;
const MAX_SIG_BYTES = 8 * 1024;
const MAX_ARCHIVE_BYTES = 250 * 1024 * 1024;

export interface HvrUpdaterOptions {
  updateUrl?: string;
  /**
   * Optional public key PEM override (intended for tests or admin-only `HVR_RELEASE_PUBLIC_KEY` env override).
   */
  trustedPublicKeyPem?: string;
  allowLoopbackForTests?: boolean;
  workspaceRoot?: string;
  fetchImpl?: typeof fetch;
}

interface HvrAssetDescriptorDoc {
  file: string;
  sha256: string;
  size: number;
}

interface HvrManifestDoc {
  schemaVersion: number;
  artifactType: string;
  channel: string;
  version: string;
  releaseDate: string;
  commit: string;
  keyId: string;
  lockfileSha256?: string;
  notes?: { en?: string; vi?: string };
  assets: {
    windowsExe?: HvrAssetDescriptorDoc;
    windowsZip?: HvrAssetDescriptorDoc;
    windowsArm64Zip?: HvrAssetDescriptorDoc;
    linuxTar?: HvrAssetDescriptorDoc;
  };
}

export function computeKeyId(publicPem: string): string {
  const der = createPublicKey(publicPem).export({ type: 'spki', format: 'der' });
  return createHash('sha256').update(der).digest('hex').slice(0, 16);
}

export function findWorkspaceRoot(startHint?: string): string | null {
  const seeds = [
    startHint,
    process.cwd(),
    path.dirname(fileURLToPath(import.meta.url)),
  ].filter((x): x is string => Boolean(x));

  for (const seed of seeds) {
    let dir = path.resolve(seed);
    for (let depth = 0; depth < 8; depth++) {
      if (
        fs.existsSync(path.join(dir, 'package.json')) &&
        fs.existsSync(path.join(dir, 'apps', 'server', 'package.json'))
      ) {
        return dir;
      }
      const parent = path.dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
  }
  return null;
}

export function getInstalledHvrVersion(workspaceHint?: string): { version: string; commit: string | null } {
  const envVer = (process.env.HVR_APP_VERSION || '').trim();
  if (/^\d+\.\d+\.\d+$/.test(envVer)) {
    return { version: envVer, commit: null };
  }

  const root = findWorkspaceRoot(workspaceHint);
  if (root) {
    try {
      const versionJson = path.join(root, 'version.json');
      if (fs.existsSync(versionJson)) {
        const parsed = JSON.parse(fs.readFileSync(versionJson, 'utf8')) as {
          version?: unknown;
          commit?: unknown;
        };
        if (typeof parsed.version === 'string' && /^\d+\.\d+\.\d+$/.test(parsed.version.trim())) {
          return {
            version: parsed.version.trim(),
            commit: typeof parsed.commit === 'string' ? parsed.commit.trim() : null,
          };
        }
      }
    } catch {
      // Fall through cleanly.
    }

    try {
      const versionFile = path.join(root, 'VERSION');
      if (fs.existsSync(versionFile)) {
        const v = fs.readFileSync(versionFile, 'utf8').trim();
        if (/^\d+\.\d+\.\d+$/.test(v)) {
          return { version: v, commit: null };
        }
      }
    } catch {
      // Ignore VERSION read errors.
    }
  }

  return { version: '0.2.0', commit: null };
}

export function compareSemver(a: string, b: string): number {
  const pa = a.replace(/^v/i, '').split('.').map(Number);
  const pb = b.replace(/^v/i, '').split('.').map(Number);
  if (pa.length !== 3 || pb.length !== 3 || pa.some(Number.isNaN) || pb.some(Number.isNaN)) {
    return a.localeCompare(b);
  }
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  }
  return 0;
}

function isSafeUpdateUrl(raw: string | undefined, allowLoopback: boolean): boolean {
  if (!raw || typeof raw !== 'string') return false;
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    return false;
  }
  if (parsed.username || parsed.password) return false;
  if (parsed.protocol === 'https:') return true;
  return (
    allowLoopback &&
    parsed.protocol === 'http:' &&
    (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost')
  );
}

function isSafeZipFileName(raw: unknown): raw is string {
  if (typeof raw !== 'string') return false;
  if (raw.length <= 4 || raw.trim() !== raw) return false;
  if (raw.includes('/') || raw.includes('\\') || raw.includes('..')) return false;
  return /^[A-Za-z0-9][A-Za-z0-9._-]*\.zip$/i.test(raw);
}

function isValidZipAssetDescriptor(raw: unknown): raw is HvrAssetDescriptorDoc {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return false;
  const candidate = raw as Partial<HvrAssetDescriptorDoc>;
  return (
    isSafeZipFileName(candidate.file) &&
    typeof candidate.sha256 === 'string' &&
    /^[0-9a-f]{64}$/i.test(candidate.sha256) &&
    typeof candidate.size === 'number' &&
    Number.isSafeInteger(candidate.size) &&
    candidate.size > 0 &&
    candidate.size <= MAX_ARCHIVE_BYTES
  );
}

export function deriveSiblingArchiveUrl(
  baseUrl: string | undefined,
  safeFileName: string,
  allowLoopback: boolean,
): string | null {
  if (!isSafeZipFileName(safeFileName) || !isSafeUpdateUrl(baseUrl, allowLoopback)) {
    return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(baseUrl!.trim());
  } catch {
    return null;
  }
  if (parsed.search || parsed.hash || parsed.username || parsed.password) {
    return null;
  }
  if (!parsed.pathname || parsed.pathname === '/' || parsed.pathname.endsWith('/')) {
    return null;
  }
  const nextPath = parsed.pathname.replace(/\/[^/]+$/, `/${safeFileName}`);
  if (!nextPath.endsWith(`/${safeFileName}`)) {
    return null;
  }
  const candidate = `${parsed.origin}${nextPath}`;
  if (!isSafeUpdateUrl(candidate, allowLoopback)) {
    return null;
  }
  try {
    if (new URL(candidate).origin !== parsed.origin) return null;
  } catch {
    return null;
  }
  return candidate;
}

function isDirectoryWritable(dir: string | null): boolean {
  if (!dir) return false;
  try {
    fs.accessSync(dir, fs.constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

async function readBoundedBytes(res: Response, maxBytes: number): Promise<Buffer> {
  const contentLen = Number(res.headers.get('content-length'));
  if (Number.isFinite(contentLen) && contentLen > maxBytes) {
    throw new Error('Remote response exceeds allowed byte limit.');
  }
  const ab = await res.arrayBuffer();
  if (ab.byteLength > maxBytes) {
    throw new Error('Remote response exceeds allowed byte limit.');
  }
  return Buffer.from(ab);
}

export async function verifyHvrRemoteRelease(options: HvrUpdaterOptions = {}): Promise<{
  status: HvrUpdateStatus;
  manifest?: HvrManifestDoc;
}> {
  const allowLoopback = options.allowLoopbackForTests === true;
  const fetchFn = options.fetchImpl ?? fetch;
  const feedUrl =
    options.updateUrl?.trim() ||
    (process.env.HVR_UPDATE_URL || '').trim() ||
    DEFAULT_HVR_UPDATE_FEED_URL;
  // Admin-only override: HVR_RELEASE_PUBLIC_KEY is strictly for host-local key rotation or testing.
  const envPublicKeyOverride = (process.env.HVR_RELEASE_PUBLIC_KEY || '').trim();
  const explicitOverride = options.trustedPublicKeyPem?.trim() || envPublicKeyOverride;
  if (!options.trustedPublicKeyPem?.trim() && envPublicKeyOverride) {
    console.warn(
      '[hvr-updater] SECURITY WARNING: Admin-only HVR_RELEASE_PUBLIC_KEY environment override is active; overriding pinned HVR public key.',
    );
  }
  const usingCompiledPin = !explicitOverride;
  const pubPem = explicitOverride || PINNED_HVR_PUBLIC_KEY_PEM;

  const { version: currentVersion } = getInstalledHvrVersion(options.workspaceRoot);
  const root = findWorkspaceRoot(options.workspaceRoot);
  const canSelfUpdateServer =
    process.platform !== 'win32' && isDirectoryWritable(root);

  const makeFailure = (msg: string): { status: HvrUpdateStatus } => ({
    status: {
      ok: false,
      updateAvailable: false,
      currentVersion,
      latestVersion: null,
      manifestVerified: false,
      commit: null,
      keyId: null,
      notesEn: null,
      notesVi: null,
      publishedAt: null,
      platform: process.platform,
      canSelfUpdateServer,
      downloads: null,
      statusMessage: msg,
    },
  });

  if (!isSafeUpdateUrl(feedUrl, allowLoopback)) {
    return makeFailure('Update feed URL must use HTTPS.');
  }

  if (
    pubPem.includes(PLACEHOLDER_KEY_MARKER) ||
    (usingCompiledPin && PINNED_HVR_KEY_ID.includes(PLACEHOLDER_KEY_MARKER))
  ) {
    return makeFailure(
      'Pinned HVR Ed25519 release public key is a placeholder. Updates fail closed until the owner configures the dedicated HVR public key.',
    );
  }

  let expectedKeyId: string;
  try {
    expectedKeyId = computeKeyId(pubPem);
  } catch {
    return makeFailure('Configured Ed25519 release public key is invalid.');
  }

  if (usingCompiledPin && expectedKeyId.toLowerCase() !== PINNED_HVR_KEY_ID.toLowerCase()) {
    return makeFailure('Pinned HVR Ed25519 key ID mismatch.');
  }

  let feedRes: Response;
  try {
    feedRes = await fetchFn(feedUrl, {
      redirect: 'error',
      signal: AbortSignal.timeout(8000),
    });
  } catch (err) {
    return makeFailure(
      `Unable to contact HVR update feed: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (feedRes.status === 404) {
    return {
      status: {
        ok: true,
        updateAvailable: false,
        currentVersion,
        latestVersion: null,
        manifestVerified: false,
        commit: null,
        keyId: expectedKeyId,
        notesEn: null,
        notesVi: null,
        publishedAt: null,
        platform: process.platform,
        canSelfUpdateServer,
        downloads: null,
        statusMessage: 'No HVR release has been published on the Hub yet.',
      },
    };
  }

  if (!feedRes.ok) {
    return makeFailure(`Update feed returned HTTP ${feedRes.status}.`);
  }

  const feed = (await feedRes.json().catch(() => null)) as {
    tag_name?: string;
    key_id?: string;
    published_at?: string;
    manifest_url?: string;
    signature_url?: string;
    downloads?: {
      windows_exe?: string;
      windows_zip?: string;
      windows_arm64_zip?: string;
      linux_tar?: string;
    };
  } | null;

  if (!feed || typeof feed.tag_name !== 'string' || !/^\d+\.\d+\.\d+$/.test(feed.tag_name)) {
    return makeFailure('Update feed returned malformed version metadata.');
  }

  if (
    typeof feed.key_id === 'string' &&
    feed.key_id.trim() &&
    feed.key_id.trim().toLowerCase() !== expectedKeyId.toLowerCase()
  ) {
    return makeFailure('Update feed key ID does not match the pinned HVR signing key.');
  }

  if (
    !isSafeUpdateUrl(feed.manifest_url, allowLoopback) ||
    !isSafeUpdateUrl(feed.signature_url, allowLoopback)
  ) {
    return makeFailure('Update feed lacks valid manifest or signature HTTPS URLs.');
  }

  let manBytes: Buffer;
  let sigBytes: Buffer;
  try {
    const [manRes, sigRes] = await Promise.all([
      fetchFn(feed.manifest_url!, { redirect: 'error', signal: AbortSignal.timeout(8000) }),
      fetchFn(feed.signature_url!, { redirect: 'error', signal: AbortSignal.timeout(8000) }),
    ]);
    if (!manRes.ok || !sigRes.ok) {
      return makeFailure(
        `Failed to fetch release manifest metadata (${manRes.status}/${sigRes.status}).`,
      );
    }
    manBytes = await readBoundedBytes(manRes, MAX_MANIFEST_BYTES);
    sigBytes = await readBoundedBytes(sigRes, MAX_SIG_BYTES);
  } catch (err) {
    return makeFailure(
      `Failed to fetch release signature files: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  let sigJson: {
    schemaVersion?: unknown;
    algorithm?: unknown;
    keyId?: unknown;
    signature?: unknown;
  };
  try {
    sigJson = JSON.parse(sigBytes.toString('utf8')) as typeof sigJson;
  } catch {
    return makeFailure('Release signature document is invalid JSON.');
  }

  if (
    sigJson.schemaVersion !== 1 ||
    sigJson.algorithm !== 'ed25519' ||
    typeof sigJson.keyId !== 'string' ||
    sigJson.keyId.toLowerCase() !== expectedKeyId.toLowerCase() ||
    typeof sigJson.signature !== 'string'
  ) {
    return makeFailure('Release signature metadata rejected (key ID or algorithm mismatch).');
  }

  const signedPayload = Buffer.concat([
    Buffer.from(HVR_MANIFEST_SIGN_DOMAIN, 'utf8'),
    manBytes,
  ]);
  const rawSig = Buffer.from(sigJson.signature, 'base64');
  if (rawSig.length !== 64 || !edVerify(null, signedPayload, pubPem, rawSig)) {
    return makeFailure('Ed25519 release signature verification failed.');
  }

  let manifest: HvrManifestDoc;
  try {
    manifest = JSON.parse(manBytes.toString('utf8')) as HvrManifestDoc;
  } catch {
    return makeFailure('Signed manifest is not valid JSON.');
  }

  if (
    manifest.schemaVersion !== 1 ||
    manifest.artifactType !== 'hnmo-vps-remote' ||
    manifest.channel !== 'official' ||
    manifest.version !== feed.tag_name ||
    typeof manifest.keyId !== 'string' ||
    manifest.keyId.trim().toLowerCase() !== expectedKeyId.toLowerCase() ||
    !manifest.assets ||
    typeof manifest.assets !== 'object' ||
    Array.isArray(manifest.assets)
  ) {
    return makeFailure('Signed manifest contents failed validation.');
  }

  if (!isValidZipAssetDescriptor(manifest.assets.windowsZip)) {
    return makeFailure('Signed manifest windowsZip asset failed validation.');
  }

  const arm64Asset = manifest.assets.windowsArm64Zip;
  if (arm64Asset !== undefined && arm64Asset !== null && !isValidZipAssetDescriptor(arm64Asset)) {
    return makeFailure('Signed manifest windowsArm64Zip asset failed validation.');
  }

  const rawFeedArm64Zip = feed.downloads?.windows_arm64_zip;
  if (rawFeedArm64Zip !== undefined && rawFeedArm64Zip !== null && typeof rawFeedArm64Zip !== 'string') {
    return makeFailure('Update feed windows_arm64_zip URL is invalid or unsafe.');
  }
  const trimmedFeedArm64Zip =
    typeof rawFeedArm64Zip === 'string' ? rawFeedArm64Zip.trim() : '';
  if (trimmedFeedArm64Zip.length > 0) {
    if (!arm64Asset) {
      return makeFailure('Update feed provides windows_arm64_zip without a signed manifest windowsArm64Zip asset.');
    }
    if (!isSafeUpdateUrl(trimmedFeedArm64Zip, allowLoopback)) {
      return makeFailure('Update feed windows_arm64_zip URL is invalid or unsafe.');
    }
  }

  const windowsZipUrl = isSafeUpdateUrl(feed.downloads?.windows_zip, allowLoopback)
    ? feed.downloads!.windows_zip!.trim()
    : null;
  let windowsArm64ZipUrl: string | null = null;
  if (arm64Asset) {
    if (trimmedFeedArm64Zip.length > 0 && isSafeUpdateUrl(trimmedFeedArm64Zip, allowLoopback)) {
      windowsArm64ZipUrl = trimmedFeedArm64Zip;
    } else if (windowsZipUrl) {
      windowsArm64ZipUrl = deriveSiblingArchiveUrl(windowsZipUrl, arm64Asset.file, allowLoopback);
    }
  }

  const updateAvailable = compareSemver(currentVersion, manifest.version) < 0;
  return {
    manifest,
    status: {
      ok: true,
      updateAvailable,
      currentVersion,
      latestVersion: manifest.version,
      manifestVerified: true,
      commit: manifest.commit ?? null,
      keyId: expectedKeyId,
      notesEn: manifest.notes?.en ?? null,
      notesVi: manifest.notes?.vi ?? null,
      publishedAt: feed.published_at ?? null,
      platform: process.platform,
      canSelfUpdateServer,
      downloads: {
        windowsExe: isSafeUpdateUrl(feed.downloads?.windows_exe, allowLoopback)
          ? feed.downloads!.windows_exe!.trim()
          : null,
        windowsZip: windowsZipUrl,
        windowsArm64Zip: windowsArm64ZipUrl,
        linuxTar: isSafeUpdateUrl(feed.downloads?.linux_tar, allowLoopback)
          ? feed.downloads!.linux_tar!.trim()
          : null,
      },
      statusMessage: updateAvailable
        ? `Verified release v${manifest.version} available (current v${currentVersion}).`
        : `Up to date on v${currentVersion}.`,
    },
  };
}

export async function applyLinuxServerUpdate(
  options: HvrUpdaterOptions = {},
): Promise<{ ok: boolean; updatedTo?: string; restarted?: boolean; message: string }> {
  if (process.platform === 'win32') {
    return {
      ok: false,
      message: 'On Windows PC, click Update via HVR.exe so both the tray launcher and backend/web update atomically.',
    };
  }

  const root = findWorkspaceRoot(options.workspaceRoot);
  if (!root || !isDirectoryWritable(root)) {
    return {
      ok: false,
      message: `Install directory is read-only under systemd hardening. Run on the VPS: curl -fsSL ${DEFAULT_HVR_LINUX_DOWNLOAD_URL} -o /tmp/hvr.tar.gz && sudo tar -C /opt/dktx -xzf /tmp/hvr.tar.gz && sudo systemctl restart dktx`,
    };
  }

  const check = await verifyHvrRemoteRelease(options);
  if (!check.status.ok || !check.status.manifestVerified || !check.manifest) {
    return { ok: false, message: check.status.statusMessage };
  }
  if (!check.status.updateAvailable) {
    return { ok: true, message: check.status.statusMessage };
  }

  const expectedLockHash =
    typeof check.manifest.lockfileSha256 === 'string'
      ? check.manifest.lockfileSha256.trim().toLowerCase()
      : '';
  if (!/^[0-9a-f]{64}$/.test(expectedLockHash)) {
    return {
      ok: false,
      message: 'Signed manifest is missing lockfileSha256 supply-chain pin. Refusing update.',
    };
  }

  const linuxUrl = check.status.downloads?.linuxTar;
  const linuxAsset = check.manifest.assets?.linuxTar;
  if (!linuxUrl || !linuxAsset || linuxAsset.size <= 0 || linuxAsset.size > MAX_ARCHIVE_BYTES) {
    return { ok: false, message: 'Signed Linux bundle URL or checksum is missing.' };
  }

  const fetchFn = options.fetchImpl ?? fetch;
  const tarRes = await fetchFn(linuxUrl, {
    redirect: 'error',
    signal: AbortSignal.timeout(120_000),
  });
  if (!tarRes.ok) {
    return { ok: false, message: `Linux bundle download failed (HTTP ${tarRes.status}).` };
  }
  const bytes = await readBoundedBytes(tarRes, MAX_ARCHIVE_BYTES);
  if (bytes.byteLength !== linuxAsset.size) {
    return { ok: false, message: 'Linux bundle byte size does not match signed manifest.' };
  }
  const digest = createHash('sha256').update(bytes).digest('hex');
  if (digest !== linuxAsset.sha256.toLowerCase()) {
    return { ok: false, message: 'Linux bundle SHA-256 verification failed.' };
  }

  const workDir = fs.mkdtempSync(path.join(tmpdir(), 'hvr-linux-upd-'));
  const tarFile = path.join(workDir, 'HVR-linux-control-plane.tar.gz');
  const extractDir = path.join(workDir, 'staged');
  try {
    fs.mkdirSync(extractDir, { recursive: true });
    fs.writeFileSync(tarFile, bytes);
    await execFileAsync('tar', ['-xzf', tarFile, '-C', extractDir], { timeout: 60_000 });

    const stagedLockPath = path.join(extractDir, 'package-lock.json');
    if (!fs.existsSync(stagedLockPath)) {
      return {
        ok: false,
        message: 'Extracted Linux bundle is missing package-lock.json. Refusing update.',
      };
    }
    const stagedLockHash = createHash('sha256')
      .update(fs.readFileSync(stagedLockPath))
      .digest('hex');
    if (stagedLockHash !== expectedLockHash) {
      return {
        ok: false,
        message: 'Extracted package-lock.json hash does not match signed lockfileSha256. Refusing update.',
      };
    }

    const lockPath = path.join(root, 'package-lock.json');
    const prevLockHash = fs.existsSync(lockPath)
      ? createHash('sha256').update(fs.readFileSync(lockPath)).digest('hex')
      : '';
    const hasBundledNodeModules = fs.existsSync(path.join(extractDir, 'node_modules'));
    if (!hasBundledNodeModules && prevLockHash !== stagedLockHash) {
      return {
        ok: false,
        message:
          'Lockfile changed since install and bundle does not contain pre-packaged node_modules. Refusing unverified post-update npm install.',
      };
    }

    // Apply pre-verified extraction cleanly into workspace root (no npm ci post-verification).
    fs.cpSync(extractDir, root, { recursive: true, force: true });
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }

  return {
    ok: true,
    updatedTo: check.manifest.version,
    restarted: true,
    message: `Verified & installed HVR v${check.manifest.version}. Restarting server cleanly...`,
  };
}
