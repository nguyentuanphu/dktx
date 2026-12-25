import { createHash, randomBytes } from 'node:crypto';
import { createWriteStream } from 'node:fs';
import { mkdir, rename, rm, statfs } from 'node:fs/promises';
import { join } from 'node:path';
import { Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import type { HnmoEncryptedBackupEntry } from '@dktx/shared';
import type { DktxRepositories } from '../db/repositories.js';
import type { HnmoBridgeClient, HnmoBridgeTarget } from './hnmoBridge.js';

export const MAX_RETAINED_ENCRYPTED_BACKUPS = 7;
export const NIGHTLY_BACKUP_INTERVAL_MS = 24 * 60 * 60 * 1000;
export const BASE_FAILURE_BACKOFF_MS = 60 * 60 * 1000; // 1 hour minimum
export const MIN_FREE_SPACE_MARGIN_BYTES = 64 * 1024 * 1024; // 64 MiB headroom
export const DEFAULT_ENCRYPTED_BACKUP_MAGIC = Buffer.from('HNMO-ENC-V1\n', 'utf8');

const inFlightByInstance = new Set<string>();
let filenameCounter = 0;

/**
 * Generates a unique, host-anonymous `.enc` filename chosen strictly by HVR.
 */
export function generateEncryptedBackupFilename(createdUtc: string = new Date().toISOString()): string {
  filenameCounter = (filenameCounter + 1) % 1_000_000;
  const compactTs = createdUtc
    .replace(/[-:]/g, '')
    .replace(/\.\d+Z$/, 'Z')
    .replace(/[^0-9A-Za-z]/g, '');
  const seq = String(filenameCounter).padStart(4, '0');
  return `hnmo-enc-${compactTs || Date.now()}-${seq}-${randomBytes(4).toString('hex')}.enc`;
}

/**
 * Computes exponential failure backoff (>= 1h, capped at 24h).
 */
export function computeEncryptedBackupBackoffMs(consecutiveFailures: number): number {
  if (!Number.isFinite(consecutiveFailures) || consecutiveFailures <= 0) return 0;
  const exponent = Math.min(5, Math.floor(consecutiveFailures) - 1);
  return Math.min(NIGHTLY_BACKUP_INTERVAL_MS, BASE_FAILURE_BACKOFF_MS * 2 ** exponent);
}

export async function getAvailableDiskBytes(dirPath: string): Promise<number> {
  const stats = await statfs(dirPath);
  return Number(stats.bavail) * Number(stats.bsize);
}

function formatLocalCalendarDate(ms: number): string {
  const d = new Date(ms);
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
}

export interface ExportEncryptedBackupParams {
  instanceId: string;
  instanceLabel?: string | null;
  target: HnmoBridgeTarget;
  hnmoBridge: Pick<HnmoBridgeClient, 'openEncryptedBackupStream'>;
  hnmoLinks: Pick<
    DktxRepositories['hnmoLinks'],
    | 'addEncryptedBackupRecord'
    | 'listEncryptedBackups'
    | 'deleteEncryptedBackupRecord'
    | 'recordEncryptedBackupResult'
    | 'getLinkByInstanceId'
  >;
  backupsRootDir: string;
  keyId?: string;
  source?: 'nightly' | 'manual';
  expectedMagic?: Buffer | null;
  headerTimeoutMs?: number;
  idleTimeoutMs?: number;
  maxRetained?: number;
  nowMs?: number;
  getFreeSpaceBytes?: (dirPath: string) => Promise<number>;
}

/**
 * Pulls an opaque pre-encrypted archive stream from HNMO Bridge using `pipeline`,
 * verifies free disk space, exact byte length, and SHA-256 before committing or
 * pruning older copies beyond `maxRetained` (default 7).
 */
export async function exportAndStoreEncryptedBackup(
  params: ExportEncryptedBackupParams,
): Promise<{ entry: HnmoEncryptedBackupEntry; prunedCount: number }> {
  if (inFlightByInstance.has(params.instanceId)) {
    throw new Error('An encrypted backup is already running for this server.');
  }
  inFlightByInstance.add(params.instanceId);

  const maxRetained = Math.max(1, params.maxRetained ?? MAX_RETAINED_ENCRYPTED_BACKUPS);
  const safeInstanceDir = params.instanceId.replace(/[^a-zA-Z0-9_-]/g, '_');
  const instanceDir = join(params.backupsRootDir, safeInstanceDir);
  let tmpPath = '';

  try {
    await mkdir(instanceDir, { recursive: true, mode: 0o700 });

    const linkBefore = params.hnmoLinks.getLinkByInstanceId(params.instanceId);
    const effectiveKeyId = params.keyId ?? linkBefore?.encryptedBackup?.keyId ?? undefined;

    const opened = await params.hnmoBridge.openEncryptedBackupStream(params.target, {
      keyId: effectiveKeyId,
      headerTimeoutMs: params.headerTimeoutMs,
      idleTimeoutMs: params.idleTimeoutMs,
    });

    if (!opened.sha256 || !/^[0-9a-f]{64}$/.test(opened.sha256)) {
      opened.abort();
      throw new Error('Refusing encrypted backup without a valid x-backup-sha256 checksum.');
    }
    if (!Number.isInteger(opened.contentLength) || opened.contentLength <= 0) {
      opened.abort();
      throw new Error('Refusing encrypted backup with size 0 or invalid x-backup-size-bytes header.');
    }

    const freeBytesFn = params.getFreeSpaceBytes ?? getAvailableDiskBytes;
    const freeBytes = await freeBytesFn(instanceDir);
    const requiredBytes = opened.contentLength + MIN_FREE_SPACE_MARGIN_BYTES;
    if (freeBytes < requiredBytes) {
      opened.abort();
      throw new Error(
        'Not enough free disk space on this machine to save the encrypted backup.',
      );
    }

    const source = params.source === 'manual' ? 'manual' : 'nightly';
    const expectedMagic =
      params.expectedMagic === undefined ? DEFAULT_ENCRYPTED_BACKUP_MAGIC : params.expectedMagic;
    const receivedAtIso = new Date(params.nowMs ?? Date.now()).toISOString();
    const fileName = generateEncryptedBackupFilename(receivedAtIso);
    const finalPath = join(instanceDir, fileName);
    tmpPath = `${finalPath}.tmp-${randomBytes(4).toString('hex')}`;

    const hash = createHash('sha256');
    let sizeBytes = 0;
    let headerChecked = !expectedMagic || expectedMagic.byteLength === 0;
    let headerBuf = Buffer.alloc(0);

    const meterTransform = new Transform({
      transform(chunk, _encoding, callback) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        if (sizeBytes + buf.byteLength > opened.contentLength) {
          callback(
            new Error(
              `Encrypted backup exceeded announced size of ${opened.contentLength} bytes.`,
            ),
          );
          return;
        }
        if (!headerChecked && expectedMagic) {
          headerBuf = Buffer.concat([headerBuf, buf]);
          if (headerBuf.byteLength >= expectedMagic.byteLength) {
            if (!headerBuf.subarray(0, expectedMagic.byteLength).equals(expectedMagic)) {
              callback(
                new Error(
                  'Refusing unencrypted or unrecognized backup stream (invalid encrypted header).',
                ),
              );
              return;
            }
            headerChecked = true;
            headerBuf = Buffer.alloc(0);
          }
        }
        hash.update(buf);
        sizeBytes += buf.byteLength;
        callback(null, buf);
      },
      flush(callback) {
        if (!headerChecked && expectedMagic) {
          callback(
            new Error(
              'Refusing unencrypted or truncated backup stream (missing encrypted header).',
            ),
          );
          return;
        }
        callback();
      },
    });

    await pipeline(
      opened.stream,
      meterTransform,
      createWriteStream(tmpPath, { mode: 0o600 }),
    );

    if (sizeBytes <= 0 || sizeBytes !== opened.contentLength) {
      throw new Error(
        `Encrypted backup size mismatch (expected ${opened.contentLength} bytes, got ${sizeBytes}).`,
      );
    }

    const computedSha = hash.digest('hex');
    if (computedSha !== opened.sha256.toLowerCase()) {
      throw new Error(
        `Encrypted backup SHA-256 mismatch (expected ${opened.sha256}, got ${computedSha}).`,
      );
    }

    await rename(tmpPath, finalPath);
    tmpPath = '';

    const entry = params.hnmoLinks.addEncryptedBackupRecord({
      instanceId: params.instanceId,
      instanceLabel: params.instanceLabel ?? null,
      fileName,
      sha256: computedSha,
      sizeBytes,
      createdUtc: opened.createdUtc,
      storedPath: finalPath,
      keyId: opened.keyId ?? null,
      source,
      receivedAt: receivedAtIso,
    });

    // Use HVR's own arrival clock (not HNMO's header clock) and store only HNMO's returned keyId.
    params.hnmoLinks.recordEncryptedBackupResult(params.instanceId, {
      lastBackupAt: receivedAtIso,
      sha256: computedSha,
      keyId: opened.keyId ?? null,
      error: null,
      attemptAt: receivedAtIso,
    });

    // Prune ONLY nightly copies beyond maxRetained (keep manual copies apart from the 7 nightly ones).
    let prunedCount = 0;
    if (source === 'nightly') {
      const nightlyCopies = params.hnmoLinks.listEncryptedBackups(params.instanceId, 'nightly');
      for (const stale of nightlyCopies.slice(maxRetained)) {
        params.hnmoLinks.deleteEncryptedBackupRecord(stale.id);
        await rm(stale.storedPath, { force: true }).catch(() => {});
        prunedCount += 1;
      }
    }

    return { entry, prunedCount };
  } catch (err) {
    if (tmpPath) {
      await rm(tmpPath, { force: true }).catch(() => {});
    }
    const msg = err instanceof Error ? err.message : String(err);
    params.hnmoLinks.recordEncryptedBackupResult(params.instanceId, { error: msg });
    throw err;
  } finally {
    inFlightByInstance.delete(params.instanceId);
  }
}

/**
 * Runs nightly encrypted backups beside sync (one at a time per server),
 * honoring >= 1h exponential backoff after failures and 24h cadence after success.
 */
export async function runNightlyEncryptedBackupsIfDue(params: {
  hnmoBridge: Pick<HnmoBridgeClient, 'openEncryptedBackupStream'>;
  hnmoLinks: DktxRepositories['hnmoLinks'];
  instances: Pick<DktxRepositories['instances'], 'getInstanceById'>;
  oracleAccounts: Pick<DktxRepositories['oracleAccounts'], 'getAccountById'>;
  backupsRootDir: string;
  nowMs?: number;
}): Promise<Array<{ instanceId: string; ok: boolean; error?: string }>> {
  const nowMs = params.nowMs ?? Date.now();
  const links = params.hnmoLinks.listLinks();
  const results: Array<{ instanceId: string; ok: boolean; error?: string }> = [];

  for (const link of links) {
    if (!link.enabled || !link.hasPairedDevice || link.rePairRequired) continue;
    if (!link.encryptedBackup?.nightlyEnabled) continue;
    if (inFlightByInstance.has(link.instanceId)) continue;

    const failures = link.encryptedBackup.consecutiveFailures ?? 0;
    if (failures > 0 && link.encryptedBackup.lastAttemptAt) {
      const lastAttemptMs = Date.parse(link.encryptedBackup.lastAttemptAt);
      const backoffMs = computeEncryptedBackupBackoffMs(failures);
      if (Number.isFinite(lastAttemptMs) && nowMs - lastAttemptMs < backoffMs) {
        continue;
      }
    }

    const nightlyCopies = params.hnmoLinks.listEncryptedBackups(link.instanceId, 'nightly');
    const latestNightly = nightlyCopies[0];
    const lastNightlyAt = latestNightly
      ? Date.parse(latestNightly.receivedAt)
      : link.encryptedBackup.lastBackupAt
        ? Date.parse(link.encryptedBackup.lastBackupAt)
        : NaN;

    if (Number.isFinite(lastNightlyAt)) {
      // At most 1 automatic nightly copy per local calendar day.
      if (formatLocalCalendarDate(lastNightlyAt) === formatLocalCalendarDate(nowMs)) {
        continue;
      }
      // Due at any hour if >= 24h have elapsed; otherwise wait for the 03:00-05:00 local window.
      const elapsedMs = nowMs - lastNightlyAt;
      if (elapsedMs < NIGHTLY_BACKUP_INTERVAL_MS) {
        const hour = new Date(nowMs).getHours();
        if (hour < 3 || hour >= 5) {
          continue;
        }
      }
    }

    const creds = params.hnmoLinks.getDecryptedCredentials(link.instanceId);
    if (!creds) continue;
    const inst = params.instances.getInstanceById(link.instanceId);
    const acc = inst ? params.oracleAccounts.getAccountById(inst.oracleAccountId) : null;
    const mockMode = acc?.providerMode === 'sandbox_mock';

    try {
      await exportAndStoreEncryptedBackup({
        instanceId: link.instanceId,
        instanceLabel: inst?.displayName ?? null,
        target: {
          bridgeBaseUrl: creds.bridgeBaseUrl,
          bearerToken: creds.bearerToken,
          mockMode,
        },
        hnmoBridge: params.hnmoBridge,
        hnmoLinks: params.hnmoLinks,
        backupsRootDir: params.backupsRootDir,
        nowMs,
      });
      results.push({ instanceId: link.instanceId, ok: true });
    } catch (err) {
      results.push({
        instanceId: link.instanceId,
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  return results;
}
