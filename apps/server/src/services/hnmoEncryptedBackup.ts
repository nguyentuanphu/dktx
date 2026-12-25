import { createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { createWriteStream } from 'node:fs';
import { mkdir, rename, rm } from 'node:fs/promises';
import { join } from 'node:path';
import type { HnmoEncryptedBackupEntry } from '@dktx/shared';
import type { DktxRepositories } from '../db/repositories.js';
import type { HnmoBridgeClient, HnmoBridgeTarget } from './hnmoBridge.js';

export const MAX_RETAINED_ENCRYPTED_BACKUPS = 7;
export const NIGHTLY_BACKUP_INTERVAL_MS = 24 * 60 * 60 * 1000;
const ENC_MAGIC_HEADER = Buffer.from('HNMO-ENC-V1\n', 'utf8');

/**
 * Ensures the encrypted backup filename never exposes the host or instance name.
 */
export function sanitizeAnonymousBackupFilename(
  rawFileName: string | null | undefined,
  hostNames: Array<string | null | undefined> = [],
  createdUtc: string = new Date().toISOString(),
): string {
  const compactTs = createdUtc.replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z').replace(/[^0-9A-Za-z]/g, '');
  const fallback = `hnmo-enc-${compactTs || Date.now()}-${randomBytes(3).toString('hex')}.enc`;
  const trimmed = typeof rawFileName === 'string' ? rawFileName.trim() : '';
  if (!trimmed || !/^[a-zA-Z0-9._-]+\.enc$/.test(trimmed)) {
    return fallback;
  }
  const lower = trimmed.toLowerCase();
  for (const host of hostNames) {
    const cleanHost = typeof host === 'string' ? host.trim().toLowerCase() : '';
    if (cleanHost.length >= 2 && lower.includes(cleanHost)) {
      return fallback;
    }
  }
  return trimmed;
}

/**
 * Decrypts a `HNMO-ENC-V1` encrypted backup buffer using ONLY the owner's recovery key.
 */
export function decryptHnmoEncryptedPayload(
  encryptedBuffer: Buffer,
  recoveryKey: string,
): Buffer {
  const minLength = ENC_MAGIC_HEADER.byteLength + 12 + 16;
  if (
    encryptedBuffer.byteLength < minLength ||
    !encryptedBuffer.subarray(0, ENC_MAGIC_HEADER.byteLength).equals(ENC_MAGIC_HEADER)
  ) {
    throw new Error('Invalid HNMO-ENC-V1 encrypted backup header.');
  }
  const ivStart = ENC_MAGIC_HEADER.byteLength;
  const tagStart = ivStart + 12;
  const dataStart = tagStart + 16;
  const iv = encryptedBuffer.subarray(ivStart, tagStart);
  const tag = encryptedBuffer.subarray(tagStart, dataStart);
  const ciphertext = encryptedBuffer.subarray(dataStart);
  const key = createHash('sha256').update(recoveryKey, 'utf8').digest();
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

export interface ExportEncryptedBackupParams {
  instanceId: string;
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
  hostNames?: Array<string | null | undefined>;
  keyId?: string;
  maxRetained?: number;
}

/**
 * Pulls a pre-encrypted archive stream from HNMO Bridge, verifies its SHA-256,
 * saves it under `backupsRootDir/<instanceId>/`, and prunes older copies beyond `maxRetained` (default 7).
 * The encryption key never touches this server.
 */
export async function exportAndStoreEncryptedBackup(
  params: ExportEncryptedBackupParams,
): Promise<{ entry: HnmoEncryptedBackupEntry; prunedCount: number }> {
  const maxRetained = Math.max(1, params.maxRetained ?? MAX_RETAINED_ENCRYPTED_BACKUPS);
  const safeInstanceDir = params.instanceId.replace(/[^a-zA-Z0-9_-]/g, '_');
  const instanceDir = join(params.backupsRootDir, safeInstanceDir);
  await mkdir(instanceDir, { recursive: true, mode: 0o700 });

  const linkBefore = params.hnmoLinks.getLinkByInstanceId(params.instanceId);
  const effectiveKeyId = params.keyId ?? linkBefore?.encryptedBackup?.keyId ?? undefined;

  const opened = await params.hnmoBridge.openEncryptedBackupStream(params.target, {
    keyId: effectiveKeyId,
  });

  const fileName = sanitizeAnonymousBackupFilename(
    opened.fileName,
    params.hostNames ?? [],
    opened.createdUtc,
  );
  const finalPath = join(instanceDir, fileName);
  const tmpPath = `${finalPath}.tmp-${randomBytes(4).toString('hex')}`;

  const hash = createHash('sha256');
  let sizeBytes = 0;

  try {
    const out = createWriteStream(tmpPath, { mode: 0o600 });
    await new Promise<void>((resolve, reject) => {
      out.on('error', reject);
      opened.stream.on('error', reject);
      opened.stream.on('data', (chunk: Buffer | Uint8Array) => {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        hash.update(buf);
        sizeBytes += buf.byteLength;
      });
      opened.stream.pipe(out);
      out.on('finish', resolve);
    });

    const computedSha = hash.digest('hex');
    if (opened.sha256 && computedSha !== opened.sha256.toLowerCase()) {
      throw new Error(
        `Encrypted backup SHA-256 mismatch (expected ${opened.sha256}, got ${computedSha}).`,
      );
    }

    await rename(tmpPath, finalPath);

    const entry = params.hnmoLinks.addEncryptedBackupRecord({
      instanceId: params.instanceId,
      fileName,
      sha256: computedSha,
      sizeBytes,
      createdUtc: opened.createdUtc,
      storedPath: finalPath,
      keyId: opened.keyId ?? effectiveKeyId ?? null,
    });

    params.hnmoLinks.recordEncryptedBackupResult(params.instanceId, {
      lastBackupAt: opened.createdUtc,
      sha256: computedSha,
      error: null,
    });

    const all = params.hnmoLinks.listEncryptedBackups(params.instanceId);
    let prunedCount = 0;
    for (const stale of all.slice(maxRetained)) {
      params.hnmoLinks.deleteEncryptedBackupRecord(stale.id);
      await rm(stale.storedPath, { force: true }).catch(() => {});
      prunedCount += 1;
    }

    return { entry, prunedCount };
  } catch (err) {
    await rm(tmpPath, { force: true }).catch(() => {});
    const msg = err instanceof Error ? err.message : String(err);
    params.hnmoLinks.recordEncryptedBackupResult(params.instanceId, { error: msg });
    throw err;
  }
}

/**
 * Runs nightly encrypted backups for every paired, enabled link whose `nightlyEnabled`
 * flag is on and whose last encrypted copy is missing or >= 24h old.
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

    const lastAt = link.encryptedBackup.lastBackupAt
      ? Date.parse(link.encryptedBackup.lastBackupAt)
      : NaN;
    if (Number.isFinite(lastAt) && nowMs - lastAt < NIGHTLY_BACKUP_INTERVAL_MS) {
      continue;
    }

    const creds = params.hnmoLinks.getDecryptedCredentials(link.instanceId);
    if (!creds) continue;
    const inst = params.instances.getInstanceById(link.instanceId);
    const acc = inst ? params.oracleAccounts.getAccountById(inst.oracleAccountId) : null;
    const mockMode = acc?.providerMode === 'sandbox_mock';

    try {
      await exportAndStoreEncryptedBackup({
        instanceId: link.instanceId,
        target: {
          bridgeBaseUrl: creds.bridgeBaseUrl,
          bearerToken: creds.bearerToken,
          mockMode,
        },
        hnmoBridge: params.hnmoBridge,
        hnmoLinks: params.hnmoLinks,
        backupsRootDir: params.backupsRootDir,
        hostNames: inst ? [inst.displayName, inst.tailscaleHostname] : [],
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
