import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

test('install-linux-vps.sh pins official Node v24.24.0 arm64/x64 SHA-256 and sets secure directory traversal', () => {
  const installer = fs.readFileSync(path.join(REPO_ROOT, 'scripts', 'install-linux-vps.sh'), 'utf8');

  assert.equal(installer.includes('\r\n'), false, 'install-linux-vps.sh must use LF line endings');
  assert.match(installer, /^PINNED_NODE_VERSION="v24\.24\.0"$/m);
  assert.match(
    installer,
    /^PINNED_NODE_SHA256_X64="e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17"$/m,
  );
  assert.match(
    installer,
    /^PINNED_NODE_SHA256_ARM64="1d72b6c0f94bed300f455af7a57c373b1b899cf6768c51176b336a200db5de31"$/m,
  );

  // Prebuilt HVR-linux-control-plane copy preserves bundled production node_modules
  assert.match(installer, /node_modules\/@dktx\/shared[\s\S]*?tar -C "\$SOURCE_DIR" --exclude='\.\/\.git'/);

  // /etc/dktx must allow User=dktx to traverse into /etc/dktx/keys/master.key (0600 dktx:dktx)
  assert.match(installer, /chown root:dktx "\$ENV_DIR"/);
  assert.match(installer, /chmod 750 "\$ENV_DIR"/);
  assert.match(installer, /chmod 600 "\$MASTER_KEY_FILE"/);
  assert.match(installer, /export PATH="\/usr\/local\/bin:\$PATH"/);
  assert.match(installer, /hash -r/);
  assert.match(installer, /apt-get update -y[\s\S]*?gnupg/);
  assert.match(installer, /rm -rf "\$INSTALL_DIR\/packages\/shared\/dist"/);
  assert.match(installer, /systemctl restart dktx\.service/);

  // ci-smoke-linux-vps.sh must also stay LF-only
  const smokeScript = fs.readFileSync(path.join(REPO_ROOT, 'scripts', 'ci-smoke-linux-vps.sh'), 'utf8');
  assert.equal(smokeScript.includes('\r\n'), false, 'ci-smoke-linux-vps.sh must use LF line endings');
});

test('package-hvr-release.mjs --linux-only builds prebuilt arch-neutral control-plane tarball without native .node addons', () => {
  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), 'dktx-linux-pack-test-'));
  try {
    execFileSync(
      process.execPath,
      [
        path.join(REPO_ROOT, 'scripts', 'package-hvr-release.mjs'),
        '--linux-only',
        '--tag',
        '0.2.99',
        '--commit',
        'testcommit1234',
        '--out',
        tmpOut,
      ],
      { cwd: REPO_ROOT, stdio: 'pipe' },
    );

    const tarPath = path.join(tmpOut, 'HVR-linux-control-plane.tar.gz');
    assert.equal(fs.existsSync(tarPath), true);
    assert.equal(fs.existsSync(path.join(tmpOut, 'HVR.exe')), false);
    assert.equal(fs.existsSync(path.join(tmpOut, 'HVR-Windows-x64.zip')), false);

    const meta = JSON.parse(fs.readFileSync(path.join(tmpOut, 'release-meta.json'), 'utf8'));
    assert.equal(meta.version, '0.2.99');
    assert.match(meta.lockfileSha256, /^[0-9a-f]{64}$/);
    assert.equal(meta.assets.linuxTar.file, 'HVR-linux-control-plane.tar.gz');
    assert.equal(meta.assets.windowsExe, undefined);

    const tarList = execFileSync('tar', ['-tzf', tarPath], { encoding: 'utf8' });
    assert.match(tarList, /apps\/server\/dist\/src\/index\.js/);
    assert.match(tarList, /apps\/web\/dist\/index\.html/);
    assert.match(tarList, /node_modules\/@dktx\/shared\/dist\/src\/index\.js/);
    assert.match(tarList, /scripts\/install-linux-vps\.sh/);
    assert.match(tarList, /version\.json/);
    assert.equal(/\.node$/m.test(tarList), false, 'Prebuilt Linux tarball must not ship platform-specific .node binaries');
    assert.equal(/HVR\.exe/m.test(tarList), false);
  } finally {
    fs.rmSync(tmpOut, { recursive: true, force: true });
  }
});

test('package-hvr-release.mjs --linux-only preserves pre-existing Windows artifacts and metadata in outDir', () => {
  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), 'dktx-linux-preserve-test-'));
  try {
    const dummyExe = path.join(tmpOut, 'HVR.exe');
    const dummyZip = path.join(tmpOut, 'HVR-Windows-x64.zip');
    fs.writeFileSync(dummyExe, 'existing-win-exe');
    fs.writeFileSync(dummyZip, 'existing-win-zip');
    const existingMeta = {
      version: '0.2.0',
      commit: 'prevcommit',
      releaseDate: '2026-12-20',
      lockfileSha256: 'a'.repeat(64),
      assets: {
        windowsExe: { file: 'HVR.exe', sha256: 'b'.repeat(64), size: 16 },
        windowsZip: { file: 'HVR-Windows-x64.zip', sha256: 'c'.repeat(64), size: 16 },
      },
    };
    fs.writeFileSync(path.join(tmpOut, 'release-meta.json'), JSON.stringify(existingMeta, null, 2));

    execFileSync(
      process.execPath,
      [
        path.join(REPO_ROOT, 'scripts', 'package-hvr-release.mjs'),
        '--linux-only',
        '--tag',
        '0.2.99',
        '--commit',
        'testcommit1234',
        '--out',
        tmpOut,
      ],
      { cwd: REPO_ROOT, stdio: 'pipe' },
    );

    assert.equal(fs.existsSync(dummyExe), true);
    assert.equal(fs.readFileSync(dummyExe, 'utf8'), 'existing-win-exe');
    assert.equal(fs.existsSync(dummyZip), true);
    assert.equal(fs.existsSync(path.join(tmpOut, 'HVR-linux-control-plane.tar.gz')), true);

    const updatedMeta = JSON.parse(fs.readFileSync(path.join(tmpOut, 'release-meta.json'), 'utf8'));
    assert.equal(updatedMeta.version, '0.2.99');
    assert.deepEqual(updatedMeta.assets.windowsExe, existingMeta.assets.windowsExe);
    assert.deepEqual(updatedMeta.assets.windowsZip, existingMeta.assets.windowsZip);
    assert.equal(updatedMeta.assets.linuxTar.file, 'HVR-linux-control-plane.tar.gz');
  } finally {
    fs.rmSync(tmpOut, { recursive: true, force: true });
  }
});
