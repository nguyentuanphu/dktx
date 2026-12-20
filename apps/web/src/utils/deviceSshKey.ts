export type DeviceSshAlgorithm = 'ssh-ed25519' | 'ecdsa-sha2-nistp256';

export interface DeviceSshIdentity {
  algorithm: DeviceSshAlgorithm;
  publicKeyOpenSsh: string;
  publicKeyBlob: Uint8Array;
  fingerprintSha256: string;
  nonExtractable: boolean;
  createdAt: string;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
}

const DB_NAME = 'dktx_ssh_device_keys_v1';
const STORE_NAME = 'identities';
const RECORD_KEY = 'default';

function encodeUint32(val: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, val >>> 0, false);
  return out;
}

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((sum, c) => sum + c.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

function encodeSshStringBytes(bytes: Uint8Array): Uint8Array {
  return concatBytes(encodeUint32(bytes.byteLength), bytes);
}

function encodeSshText(text: string): Uint8Array {
  return encodeSshStringBytes(new TextEncoder().encode(text));
}

function encodeSshMpintUnsigned(rawPositiveBytes: Uint8Array): Uint8Array {
  let i = 0;
  while (i < rawPositiveBytes.length && rawPositiveBytes[i] === 0) {
    i += 1;
  }
  const trimmed = rawPositiveBytes.subarray(i);
  if (trimmed.length === 0) {
    return encodeUint32(0);
  }
  if (trimmed[0]! >= 0x80) {
    const padded = new Uint8Array(trimmed.length + 1);
    padded[0] = 0;
    padded.set(trimmed, 1);
    return encodeSshStringBytes(padded);
  }
  return encodeSshStringBytes(trimmed);
}

function toBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.byteLength; i += 1) {
    bin += String.fromCharCode(bytes[i]!);
  }
  return btoa(bin);
}

export async function computeSshKeyFingerprint(keyBlob: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array(keyBlob)));
  return `SHA256:${toBase64(digest).replace(/=+$/, '')}`;
}

async function buildPublicBlob(
  algorithm: DeviceSshAlgorithm,
  publicKey: CryptoKey,
): Promise<Uint8Array> {
  if (algorithm === 'ssh-ed25519') {
    let rawPub: Uint8Array;
    try {
      rawPub = new Uint8Array(await crypto.subtle.exportKey('raw', publicKey));
    } catch {
      const spki = new Uint8Array(await crypto.subtle.exportKey('spki', publicKey));
      rawPub = spki.subarray(spki.byteLength - 32);
    }
    return concatBytes(encodeSshText('ssh-ed25519'), encodeSshStringBytes(rawPub));
  }

  const rawP256 = new Uint8Array(await crypto.subtle.exportKey('raw', publicKey));
  return concatBytes(
    encodeSshText('ecdsa-sha2-nistp256'),
    encodeSshText('nistp256'),
    encodeSshStringBytes(rawP256),
  );
}

async function generateHardwareNonExtractableIdentity(): Promise<DeviceSshIdentity> {
  const subtle = crypto.subtle;
  let algorithm: DeviceSshAlgorithm = 'ssh-ed25519';
  let keyPair: CryptoKeyPair;

  try {
    const generated = await subtle.generateKey(
      { name: 'Ed25519' } as AlgorithmIdentifier,
      false,
      ['sign', 'verify'],
    );
    keyPair = generated as CryptoKeyPair;
  } catch {
    algorithm = 'ecdsa-sha2-nistp256';
    const generated = await subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign', 'verify'],
    );
    keyPair = generated as CryptoKeyPair;
  }

  const publicKeyBlob = await buildPublicBlob(algorithm, keyPair.publicKey);
  const fingerprintSha256 = await computeSshKeyFingerprint(publicKeyBlob);
  const publicKeyOpenSsh = `${algorithm} ${toBase64(publicKeyBlob)} hvr-device`;

  return {
    algorithm,
    publicKeyOpenSsh,
    publicKeyBlob,
    fingerprintSha256,
    nonExtractable: keyPair.privateKey.extractable === false,
    createdAt: new Date().toISOString(),
    privateKey: keyPair.privateKey,
    publicKey: keyPair.publicKey,
  };
}

function openKeysDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') {
      reject(new Error('IndexedDB unavailable'));
      return;
    }
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('IndexedDB open failed'));
  });
}

let inMemoryFallback: DeviceSshIdentity | null = null;

async function idbGetIdentity(): Promise<DeviceSshIdentity | null> {
  try {
    const db = await openKeysDb();
    return await new Promise<DeviceSshIdentity | null>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readonly');
      const req = tx.objectStore(STORE_NAME).get(RECORD_KEY);
      req.onsuccess = () => resolve((req.result as DeviceSshIdentity | undefined) ?? null);
      req.onerror = () => reject(req.error ?? new Error('IndexedDB read failed'));
    });
  } catch {
    return inMemoryFallback;
  }
}

async function idbPutIdentity(identity: DeviceSshIdentity): Promise<void> {
  inMemoryFallback = identity;
  try {
    const db = await openKeysDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      const req = tx.objectStore(STORE_NAME).put(identity, RECORD_KEY);
      req.onsuccess = () => resolve();
      req.onerror = () => reject(req.error ?? new Error('IndexedDB write failed'));
    });
  } catch {
    // Non-fatal in memory-only test environments.
  }
}

/**
 * Loads or generates this device's non-extractable WebCrypto SSH keypair (`extractable: false`).
 * Private keys stay strictly in browser WebCrypto + IndexedDB and are never uploaded or logged.
 */
export async function getOrCreateDeviceSshIdentity(): Promise<DeviceSshIdentity> {
  const existing = await idbGetIdentity();
  if (existing?.privateKey && existing?.publicKeyBlob && existing?.publicKeyOpenSsh) {
    return existing;
  }
  const fresh = await generateHardwareNonExtractableIdentity();
  await idbPutIdentity(fresh);
  return fresh;
}

export async function rotateDeviceSshIdentity(): Promise<DeviceSshIdentity> {
  const fresh = await generateHardwareNonExtractableIdentity();
  await idbPutIdentity(fresh);
  return fresh;
}

/**
 * Signs an RFC 4252 userauth challenge using the non-extractable WebCrypto private key,
 * returning the SSH-encoded signature blob (`string(alg) + string(sigBytes)`).
 */
export async function signWithDeviceSshIdentity(
  identity: DeviceSshIdentity,
  challengeBytes: Uint8Array,
): Promise<Uint8Array> {
  const payload = new Uint8Array(challengeBytes);
  if (identity.algorithm === 'ssh-ed25519') {
    const rawSig = new Uint8Array(
      await crypto.subtle.sign({ name: 'Ed25519' } as AlgorithmIdentifier, identity.privateKey, payload),
    );
    return concatBytes(encodeSshText('ssh-ed25519'), encodeSshStringBytes(rawSig));
  }

  const rawIeee1363 = new Uint8Array(
    await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, identity.privateKey, payload),
  );
  const r = rawIeee1363.subarray(0, 32);
  const s = rawIeee1363.subarray(32, 64);
  const inner = concatBytes(encodeSshMpintUnsigned(r), encodeSshMpintUnsigned(s));
  return concatBytes(encodeSshText('ecdsa-sha2-nistp256'), encodeSshStringBytes(inner));
}
