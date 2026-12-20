export interface SshHostKeySummary {
  algorithm: string;
  fingerprintSha256: string;
}

export interface SshHostPinRecord {
  fingerprintSha256: string;
  algorithm: string;
  pinnedAt: string;
}

export interface KeyValueStorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

export type TofuEvaluation =
  | { status: 'first_use'; received: SshHostKeySummary }
  | { status: 'trusted'; pinned: SshHostPinRecord }
  | { status: 'mismatch'; pinned: SshHostPinRecord; received: SshHostKeySummary };

export function makeTofuStorageKey(instanceId: string, host: string, port: number): string {
  return `dktx.ssh.tofu.${instanceId}.${host.trim().toLowerCase()}:${port}`;
}

export function readPinnedSshHostKey(
  storage: KeyValueStorageLike | null | undefined,
  instanceId: string,
  host: string,
  port: number,
): SshHostPinRecord | null {
  if (!storage) return null;
  try {
    const raw = storage.getItem(makeTofuStorageKey(instanceId, host, port));
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<SshHostPinRecord>;
    if (
      typeof parsed?.fingerprintSha256 === 'string' &&
      parsed.fingerprintSha256.startsWith('SHA256:')
    ) {
      return {
        fingerprintSha256: parsed.fingerprintSha256,
        algorithm: typeof parsed.algorithm === 'string' ? parsed.algorithm : 'unknown',
        pinnedAt: typeof parsed.pinnedAt === 'string' ? parsed.pinnedAt : '',
      };
    }
    return null;
  } catch {
    return null;
  }
}

export function writePinnedSshHostKey(
  storage: KeyValueStorageLike | null | undefined,
  instanceId: string,
  host: string,
  port: number,
  info: SshHostKeySummary,
): SshHostPinRecord {
  const record: SshHostPinRecord = {
    fingerprintSha256: info.fingerprintSha256,
    algorithm: info.algorithm,
    pinnedAt: new Date().toISOString(),
  };
  if (storage) {
    storage.setItem(makeTofuStorageKey(instanceId, host, port), JSON.stringify(record));
  }
  return record;
}

export function evaluateSshHostKeyTofu(
  storage: KeyValueStorageLike | null | undefined,
  instanceId: string,
  host: string,
  port: number,
  received: SshHostKeySummary,
): TofuEvaluation {
  const pinned = readPinnedSshHostKey(storage, instanceId, host, port);
  if (!pinned) {
    return { status: 'first_use', received };
  }
  if (pinned.fingerprintSha256 === received.fingerprintSha256) {
    return { status: 'trusted', pinned };
  }
  return { status: 'mismatch', pinned, received };
}

/**
 * Generates a single-line POSIX command that safely appends this browser device's
 * non-extractable public key to `~/.ssh/authorized_keys`. Never handles private key material.
 */
export function buildAuthorizedKeysInstallCommand(publicKeyOpenSsh: string): string {
  const clean = publicKeyOpenSsh.replace(/[\r\n]+/g, ' ').trim();
  const escaped = clean.replace(/'/g, "'\\''");
  return `mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo '${escaped}' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys`;
}

/**
 * Generates an idempotent POSIX command to append a new device key once connected with an existing key
 * without creating duplicate lines in `~/.ssh/authorized_keys`.
 */
export function buildAppendNewKeyCommand(publicKeyOpenSsh: string): string {
  const clean = publicKeyOpenSsh.replace(/[\r\n]+/g, ' ').trim();
  const escaped = clean.replace(/'/g, "'\\''");
  return `mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && (grep -qxF '${escaped}' ~/.ssh/authorized_keys || echo '${escaped}' >> ~/.ssh/authorized_keys) && chmod 600 ~/.ssh/authorized_keys && echo "__HVR_KEY_ADDED__"`;
}

export function buildCredentialFreeRdpFilename(displayName: string, instanceId: string): string {
  const slug = displayName
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return `${slug || instanceId || 'hvr-windows'}.rdp`;
}
