import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, webcrypto } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import {
  buildAppendNewKeyCommand,
  buildAuthorizedKeysInstallCommand,
  buildCredentialFreeRdpFilename,
  evaluateSshHostKeyTofu,
  makeTofuStorageKey,
  readPinnedSshHostKey,
  writePinnedSshHostKey,
  type KeyValueStorageLike,
} from '../src/utils/sshTofuPin.js';
import {
  deleteImportedSshKey,
  getImportedSshKeyMetadata,
  getOrCreateDeviceSshIdentity,
  importDeviceSshKey,
  rotateDeviceSshIdentity,
  signWithDeviceSshIdentity,
  unlockImportedSshIdentityAfter2Fa,
} from '../src/utils/deviceSshKey.js';
import { SshKeyImportError, parseAndLockImportedSshKey } from '../src/utils/sshKeyParser.js';
import {
  hasExplicitCollapsePref,
  hasGuideBeenUsed,
  markGuideUsed,
  readCollapsePref,
  writeCollapsePref,
} from '../src/utils/collapsePrefs.js';
import {
  detectOsKindFromInstance,
  getDefaultUsernameForOsKind,
} from '../src/utils/osSelection.js';
import { translatePlainAlert, translatePlainError } from '../src/utils/plainErrors.js';
import {
  buildBillableCostSummary,
  COMMON_OCI_REGIONS,
} from '../src/utils/dashboardFilters.js';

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

test('collapsePrefs persists per-device collapse state & guide usage flags', () => {
  const store = new MemoryStorage();
  assert.equal(hasExplicitCollapsePref('oracle-policy', store), false);
  assert.equal(readCollapsePref('oracle-policy', false, store), false);
  assert.equal(readCollapsePref('oracle-step2', true, store), true);
  writeCollapsePref('oracle-policy', true, store);
  assert.equal(hasExplicitCollapsePref('oracle-policy', store), true);
  assert.equal(readCollapsePref('oracle-policy', false, store), true);
  assert.equal(hasGuideBeenUsed('rdp-phone-guide', store), false);
  markGuideUsed('rdp-phone-guide', store);
  assert.equal(hasGuideBeenUsed('rdp-phone-guide', store), true);
});

test('detectOsKindFromInstance auto-selects Windows, Ubuntu, and Linux khác cleanly', () => {
  assert.equal(
    detectOsKindFromInstance({ osType: 'windows', osName: 'Windows Server 2022', sshUsername: 'opc' }),
    'windows',
  );
  assert.equal(
    detectOsKindFromInstance({ osType: 'linux', osName: 'Canonical Ubuntu 24.04', sshUsername: 'ubuntu' }),
    'ubuntu',
  );
  assert.equal(
    detectOsKindFromInstance({ osType: 'linux', osName: 'Oracle Linux 9', sshUsername: 'opc' }),
    'linux_other',
  );
  assert.equal(getDefaultUsernameForOsKind('ubuntu'), 'ubuntu');
  assert.equal(getDefaultUsernameForOsKind('linux_other'), 'opc');
  assert.equal(getDefaultUsernameForOsKind('windows'), 'Administrator');
});

test('parseAndLockImportedSshKey & importDeviceSshKey support Oracle PKCS#1 RSA .key non-extractably', async () => {
  const { privateKey: pkcs1Pem } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
  });

  const meta = await importDeviceSshKey('oracle-vm-key', pkcs1Pem);
  assert.equal(meta.label, 'oracle-vm-key');
  assert.equal(meta.algorithm, 'rsa-sha2-512');
  assert.equal(meta.nonExtractable, true);
  assert.match(meta.fingerprintSha256, /^SHA256:/);
  assert.equal('privateKey' in meta, false);

  const metaRead = await getImportedSshKeyMetadata();
  assert.equal(metaRead?.fingerprintSha256, meta.fingerprintSha256);

  const unlocked = await unlockImportedSshIdentityAfter2Fa();
  assert.equal(unlocked.privateKey.extractable, false);
  const sig = await signWithDeviceSshIdentity(unlocked, new Uint8Array([9, 8, 7, 6]));
  assert.ok(sig.byteLength > 200);

  await deleteImportedSshKey();
  assert.equal(await getImportedSshKeyMetadata(), null);

  // Rejects PuTTY .ppk and public keys clearly
  await assert.rejects(
    async () => parseAndLockImportedSshKey('PuTTY-User-Key-File-2: ssh-rsa'),
    (e: unknown) => e instanceof SshKeyImportError && e.code === 'UNSUPPORTED_FORMAT',
  );
  await assert.rejects(
    async () => parseAndLockImportedSshKey('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest user@host'),
    (e: unknown) => e instanceof SshKeyImportError && e.code === 'INVALID_KEY',
  );

  const appendCmd = buildAppendNewKeyCommand('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINewDevice');
  assert.match(appendCmd, /grep -qxF .*authorized_keys/);
});

test('parseAndLockImportedSshKey decrypts passphrase-protected OpenSSH bcrypt keys via ssh-keygen', async () => {
  const tmpDir = mkdtempSync(join(tmpdir(), 'dktx-keytest-'));
  try {
    const keyPath = join(tmpDir, 'id_ed25519_enc');
    execFileSync(
      'ssh-keygen',
      ['-t', 'ed25519', '-N', 'PassPhrase!2026', '-f', keyPath, '-q', '-C', 'enc-test'],
      { stdio: 'pipe' },
    );
    const encPem = readFileSync(keyPath, 'utf8');
    const pubExpected = readFileSync(`${keyPath}.pub`, 'utf8').trim();

    await assert.rejects(
      async () => parseAndLockImportedSshKey(encPem),
      (e: unknown) => e instanceof SshKeyImportError && e.code === 'PASSPHRASE_REQUIRED',
    );
    await assert.rejects(
      async () => parseAndLockImportedSshKey(encPem, 'WrongPass!'),
      (e: unknown) => e instanceof SshKeyImportError && e.code === 'WRONG_PASSPHRASE',
    );

    const parsed = await parseAndLockImportedSshKey(encPem, 'PassPhrase!2026');
    assert.equal(parsed.algorithm, 'ssh-ed25519');
    assert.equal(parsed.nonExtractable, true);
    assert.equal(parsed.privateKey.extractable, false);
    assert.equal(parsed.publicKeyOpenSsh.split(' ').slice(0, 2).join(' '), pubExpected.split(' ').slice(0, 2).join(' '));
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('buildBillableCostSummary distinguishes $0 Free Tier vs paid Windows license reason', () => {
  const freeVi = buildBillableCostSummary(
    {
      combinedMonthlyCostUsd: 0,
      currency: 'USD',
      instances: [{ osType: 'linux', windowsLicenseNotice: null, isAlwaysFreeCandidate: true }],
    },
    'vi',
  );
  assert.equal(freeVi.isFree, true);
  assert.equal(freeVi.label, 'Chi phí ngoài gói miễn phí tháng này');
  assert.equal(freeVi.headline, '$0 – trong gói miễn phí');
  assert.equal(freeVi.reason, null);

  const winVi = buildBillableCostSummary(
    {
      combinedMonthlyCostUsd: 113.56,
      currency: 'USD',
      instances: [
        { osType: 'linux', windowsLicenseNotice: null, isAlwaysFreeCandidate: true },
        {
          osType: 'windows',
          windowsLicenseNotice: 'Windows Server license fees apply even on Always Free shapes.',
          isAlwaysFreeCandidate: false,
        },
      ],
    },
    'vi',
  );
  assert.equal(winVi.isFree, false);
  assert.equal(winVi.label, 'Chi phí ngoài gói miễn phí tháng này');
  assert.equal(winVi.headline, '⚠ $113.56');
  assert.match(winVi.reason ?? '', /Bản quyền Windows/);
});
