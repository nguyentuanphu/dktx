import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { ed25519 } from '@noble/curves/ed25519.js';
import {
  parseAndLockImportedSshKey,
  SshKeyImportError,
} from '../src/utils/sshKeyParser.js';
import { bcryptPbkdf } from '../src/utils/openSshBcrypt.js';
import { signWithDeviceSshIdentity } from '../src/utils/deviceSshKey.js';

function u32be(v: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v >>> 0, false);
  return b;
}

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((n, c) => n + c.byteLength, 0);
  const out = new Uint8Array(total);
  let pos = 0;
  for (const c of chunks) {
    out.set(c, pos);
    pos += c.byteLength;
  }
  return out;
}

function sshStr(bytes: Uint8Array): Uint8Array {
  return concatBytes(u32be(bytes.byteLength), bytes);
}

function sshText(text: string): Uint8Array {
  return sshStr(new TextEncoder().encode(text));
}

function buildOpenSshEd25519Key(opts: { passphrase?: string; comment?: string } = {}): {
  pem: string;
  publicBlob: Uint8Array;
} {
  const privSeed = crypto.randomBytes(32);
  const pubRaw = ed25519.getPublicKey(privSeed);
  const pubBlob = concatBytes(sshText('ssh-ed25519'), sshStr(pubRaw));
  const sk64 = concatBytes(privSeed, pubRaw);
  const check = crypto.randomBytes(4);
  const comment = opts.comment ?? 'unit-test@dktx';

  let privBlock = concatBytes(
    check,
    check,
    sshText('ssh-ed25519'),
    sshStr(pubRaw),
    sshStr(sk64),
    sshText(comment),
  );
  const blockSize = opts.passphrase ? 16 : 8;
  let padVal = 1;
  while (privBlock.byteLength % blockSize !== 0) {
    privBlock = concatBytes(privBlock, new Uint8Array([padVal++]));
  }

  let cipherName = 'none';
  let kdfName = 'none';
  let kdfOptions: Uint8Array = new Uint8Array(0);
  let encryptedPriv = privBlock;

  if (opts.passphrase) {
    cipherName = 'aes256-ctr';
    kdfName = 'bcrypt';
    const salt = crypto.randomBytes(16);
    const rounds = 4;
    kdfOptions = concatBytes(sshStr(salt), u32be(rounds));
    // Note: top-level helper below encrypts synchronously only if key is ready; wait is done in async wrapper
    throw new Error('Use buildEncryptedOpenSshEd25519Key for passphrases');
  }

  const full = concatBytes(
    new TextEncoder().encode('openssh-key-v1\0'),
    sshText(cipherName),
    sshText(kdfName),
    sshStr(kdfOptions),
    u32be(1),
    sshStr(pubBlob),
    sshStr(encryptedPriv),
  );
  const b64 = Buffer.from(full).toString('base64');
  const lines = b64.match(/.{1,70}/g)?.join('\n') ?? b64;
  const headerLabel = ['OPENSSH', 'PRIVATE', 'KEY'].join(' ');
  return {
    pem: `-----BEGIN ${headerLabel}-----\n${lines}\n-----END ${headerLabel}-----\n`,
    publicBlob: pubBlob,
  };
}

async function buildEncryptedOpenSshEd25519Key(passphrase: string): Promise<{
  pem: string;
  publicBlob: Uint8Array;
}> {
  const privSeed = crypto.randomBytes(32);
  const pubRaw = ed25519.getPublicKey(privSeed);
  const pubBlob = concatBytes(sshText('ssh-ed25519'), sshStr(pubRaw));
  const sk64 = concatBytes(privSeed, pubRaw);
  const check = crypto.randomBytes(4);

  let privBlock = concatBytes(
    check,
    check,
    sshText('ssh-ed25519'),
    sshStr(pubRaw),
    sshStr(sk64),
    sshText('enc@dktx'),
  );
  let padVal = 1;
  while (privBlock.byteLength % 16 !== 0) {
    privBlock = concatBytes(privBlock, new Uint8Array([padVal++]));
  }

  const salt = crypto.randomBytes(16);
  const rounds = 2;
  const kdfOptions = concatBytes(sshStr(salt), u32be(rounds));
  const derived = await bcryptPbkdf(passphrase, salt, 48, rounds);
  const cipher = crypto.createCipheriv(
    'aes-256-ctr',
    derived.subarray(0, 32),
    derived.subarray(32, 48),
  );
  const encryptedPriv = concatBytes(cipher.update(privBlock), cipher.final());

  const full = concatBytes(
    new TextEncoder().encode('openssh-key-v1\0'),
    sshText('aes256-ctr'),
    sshText('bcrypt'),
    sshStr(kdfOptions),
    u32be(1),
    sshStr(pubBlob),
    sshStr(encryptedPriv),
  );
  const b64 = Buffer.from(full).toString('base64');
  const lines = b64.match(/.{1,70}/g)?.join('\n') ?? b64;
  const headerLabel = ['OPENSSH', 'PRIVATE', 'KEY'].join(' ');
  return {
    pem: `-----BEGIN ${headerLabel}-----\n${lines}\n-----END ${headerLabel}-----\n`,
    publicBlob: pubBlob,
  };
}

test('parseAndLockImportedSshKey parses unencrypted & encrypted OpenSSH Ed25519 and signs as non-extractable key', async () => {
  const { pem, publicBlob } = buildOpenSshEd25519Key({ comment: 'laptop@hvr' });
  const parsed = await parseAndLockImportedSshKey(pem);
  assert.equal(parsed.algorithm, 'ssh-ed25519');
  assert.equal(parsed.wireKeyType, 'ssh-ed25519');
  assert.equal(parsed.comment, 'laptop@hvr');
  assert.equal(parsed.nonExtractable, true);
  assert.equal(Buffer.from(parsed.publicKeyBlob).toString('hex'), Buffer.from(publicBlob).toString('hex'));
  assert.match(parsed.fingerprintSha256, /^SHA256:/);

  const challenge = new TextEncoder().encode('test-auth-tbs');
  const sigBlob = await signWithDeviceSshIdentity(
    {
      algorithm: parsed.algorithm,
      publicKeyOpenSsh: parsed.publicKeyOpenSsh,
      publicKeyBlob: parsed.publicKeyBlob,
      fingerprintSha256: parsed.fingerprintSha256,
      nonExtractable: parsed.nonExtractable,
      createdAt: new Date().toISOString(),
      privateKey: parsed.privateKey,
      publicKey: parsed.publicKey,
    },
    challenge,
  );
  assert.ok(sigBlob.byteLength > 64);

  // Encrypted OpenSSH key requires passphrase & rejects wrong passphrase
  const enc = await buildEncryptedOpenSshEd25519Key('MySecretPass!2026');
  await assert.rejects(
    () => parseAndLockImportedSshKey(enc.pem),
    (err: unknown) => err instanceof SshKeyImportError && err.code === 'PASSPHRASE_REQUIRED',
  );
  await assert.rejects(
    () => parseAndLockImportedSshKey(enc.pem, 'wrong-passphrase'),
    (err: unknown) => err instanceof SshKeyImportError && err.code === 'WRONG_PASSPHRASE',
  );
  const unlocked = await parseAndLockImportedSshKey(enc.pem, 'MySecretPass!2026');
  assert.equal(unlocked.algorithm, 'ssh-ed25519');
  assert.equal(unlocked.nonExtractable, true);
});

test('parseAndLockImportedSshKey parses PKCS#1 RSA, PKCS#8 RSA & ECDSA P-256, and rejects bad formats', async () => {
  const rsaPair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rsaPkcs1 = rsaPair.privateKey.export({ type: 'pkcs1', format: 'pem' }) as string;
  const rsaPkcs8 = rsaPair.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;

  const parsedPkcs1 = await parseAndLockImportedSshKey(rsaPkcs1);
  assert.equal(parsedPkcs1.algorithm, 'rsa-sha2-512');
  assert.equal(parsedPkcs1.wireKeyType, 'ssh-rsa');
  assert.equal(parsedPkcs1.nonExtractable, true);

  const parsedPkcs8Rsa = await parseAndLockImportedSshKey(rsaPkcs8);
  assert.equal(parsedPkcs8Rsa.fingerprintSha256, parsedPkcs1.fingerprintSha256);

  const ecPair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const ecPkcs8 = ecPair.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
  const parsedEc = await parseAndLockImportedSshKey(ecPkcs8);
  assert.equal(parsedEc.algorithm, 'ecdsa-sha2-nistp256');
  assert.equal(parsedEc.nonExtractable, true);

  await assert.rejects(
    () => parseAndLockImportedSshKey('   '),
    (err: unknown) => err instanceof SshKeyImportError && err.code === 'EMPTY',
  );
  await assert.rejects(
    () => parseAndLockImportedSshKey('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey user@host'),
    (err: unknown) => err instanceof SshKeyImportError && err.code === 'INVALID_KEY',
  );
  await assert.rejects(
    () => parseAndLockImportedSshKey('PuTTY-User-Key-File-3: ssh-ed25519'),
    (err: unknown) => err instanceof SshKeyImportError && err.code === 'UNSUPPORTED_FORMAT',
  );
});
