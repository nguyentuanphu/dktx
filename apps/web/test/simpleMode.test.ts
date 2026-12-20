import assert from 'node:assert/strict';
import test from 'node:test';
import { webcrypto } from 'node:crypto';
import {
  buildAuthorizedKeysInstallCommand,
  buildCredentialFreeRdpFilename,
  evaluateSshHostKeyTofu,
  makeTofuStorageKey,
  readPinnedSshHostKey,
  writePinnedSshHostKey,
  type KeyValueStorageLike,
} from '../src/utils/sshTofuPin.js';
import {
  getOrCreateDeviceSshIdentity,
  rotateDeviceSshIdentity,
  signWithDeviceSshIdentity,
} from '../src/utils/deviceSshKey.js';
import { translatePlainAlert, translatePlainError } from '../src/utils/plainErrors.js';
import { COMMON_OCI_REGIONS } from '../src/utils/dashboardFilters.js';

if (!globalThis.crypto) {
  Object.defineProperty(globalThis, 'crypto', { value: webcrypto });
}

class MemoryStorage implements KeyValueStorageLike {
  private readonly map = new Map<string, string>();
  getItem(key: string): string | null {
    return this.map.get(key) ?? null;
  }
  setItem(key: string, value: string): void {
    this.map.set(key, value);
  }
}

test('strict TOFU host-key pinning detects first_use, trusted match, and loud mismatch', () => {
  const storage = new MemoryStorage();
  const key = makeTofuStorageKey('inst-sg-1', '100.64.0.10', 22);
  assert.equal(key, 'dktx.ssh.tofu.inst-sg-1.100.64.0.10:22');
  assert.equal(readPinnedSshHostKey(storage, 'inst-sg-1', '100.64.0.10', 22), null);

  const first = evaluateSshHostKeyTofu(storage, 'inst-sg-1', '100.64.0.10', 22, {
    algorithm: 'ssh-ed25519',
    fingerprintSha256: 'SHA256:aaa111',
  });
  assert.equal(first.status, 'first_use');

  writePinnedSshHostKey(storage, 'inst-sg-1', '100.64.0.10', 22, {
    algorithm: 'ssh-ed25519',
    fingerprintSha256: 'SHA256:aaa111',
  });

  const trusted = evaluateSshHostKeyTofu(storage, 'inst-sg-1', '100.64.0.10', 22, {
    algorithm: 'ssh-ed25519',
    fingerprintSha256: 'SHA256:aaa111',
  });
  assert.equal(trusted.status, 'trusted');

  const mismatch = evaluateSshHostKeyTofu(storage, 'inst-sg-1', '100.64.0.10', 22, {
    algorithm: 'ssh-ed25519',
    fingerprintSha256: 'SHA256:MITM999',
  });
  assert.equal(mismatch.status, 'mismatch');
  if (mismatch.status === 'mismatch') {
    assert.equal(mismatch.pinned.fingerprintSha256, 'SHA256:aaa111');
    assert.equal(mismatch.received.fingerprintSha256, 'SHA256:MITM999');
  }
});

test('authorized_keys command builder & credential-less .rdp filename sanitizer stay safe', () => {
  const cmd = buildAuthorizedKeysInstallCommand("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIUser'Key\nnext");
  assert.match(cmd, /^mkdir -p ~\/\.ssh && chmod 700 ~\/\.ssh && echo '/);
  assert.ok(!cmd.includes('\n'));
  assert.ok(cmd.includes("'\\''Key"));
  assert.equal(buildCredentialFreeRdpFilename('HNMO Windows (Sydney)', 'inst-2'), 'hnmo-windows-sydney.rdp');
});

test('device WebCrypto SSH keypair is non-extractable, signs challenges, and rotates cleanly', async () => {
  const id1 = await getOrCreateDeviceSshIdentity();
  assert.equal(id1.nonExtractable, true);
  assert.equal(id1.privateKey.extractable, false);
  assert.match(id1.fingerprintSha256, /^SHA256:/);
  assert.ok(
    id1.publicKeyOpenSsh.startsWith('ssh-ed25519 ') ||
      id1.publicKeyOpenSsh.startsWith('ecdsa-sha2-nistp256 '),
  );

  await assert.rejects(async () => {
    await crypto.subtle.exportKey('pkcs8', id1.privateKey);
  });

  const challenge = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
  const sig = await signWithDeviceSshIdentity(id1, challenge);
  assert.ok(sig.byteLength > 32);

  const id2 = await rotateDeviceSshIdentity();
  assert.equal(id2.privateKey.extractable, false);
  assert.notEqual(id2.fingerprintSha256, id1.fingerprintSha256);
});

test('translatePlainError translates technical codes to plain VI/EN guidance', () => {
  const tsErr = translatePlainError('ECONNREFUSED 100.64.10.12:22', 'vi');
  assert.match(tsErr.title, /Chưa kết nối/);
  assert.ok(tsErr.steps.length >= 2);
  assert.ok(!tsErr.summary.includes('ECONNREFUSED'));

  const hostMismatch = translatePlainError('host_key_changed', 'en');
  assert.match(hostMismatch.title, /fingerprint changed/i);

  const roErr = translatePlainError('NotAuthorizedOrNotFound in read_only policy', 'vi');
  assert.match(roErr.title, /Chỉ xem/);

  assert.equal(COMMON_OCI_REGIONS[0], 'ap-singapore-1');
  assert.equal(COMMON_OCI_REGIONS[1], 'ap-sydney-1');

  const diskAlert = translatePlainAlert(
    {
      category: 'disk',
      title: 'Ổ đĩa sắp đầy (87%)',
      message: 'Disk used reached 87% — Tailscale SSH 100.64.x check recommended.',
      instanceName: 'arm-core',
      metricValue: '87%',
      thresholdValue: '85%',
    },
    'vi',
  );
  assert.match(diskAlert.title, /Ổ đĩa sắp đầy/);

  const quotaAlert = translatePlainAlert(
    {
      category: 'cost',
      title: 'OCI Always Free quota warning',
      message: 'Approaching monthly egress or compute hours threshold.',
    },
    'vi',
  );
  assert.match(quotaAlert.title, /Gói Miễn phí/);

  const validationErr = translatePlainError('Vui lòng điền đủ Tenancy OCID và User OCID.', 'vi');
  assert.match(validationErr.title, /còn thiếu/i);
});
