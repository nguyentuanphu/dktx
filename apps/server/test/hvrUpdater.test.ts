import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as edSign } from 'node:crypto';
import test from 'node:test';
import {
  HVR_MANIFEST_SIGN_DOMAIN,
  computeKeyId,
  deriveSiblingArchiveUrl,
  verifyHvrRemoteRelease,
} from '../src/services/hvrUpdater.js';

function createSignedFeedFetch(options: {
  assets: Record<string, unknown>;
  downloads: Record<string, unknown>;
  tag?: string;
}) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const keyId = computeKeyId(pubPem);
  const tag = options.tag ?? '99.3.0';

  const manifestDoc = {
    schemaVersion: 1,
    artifactType: 'hnmo-vps-remote',
    channel: 'official',
    version: tag,
    releaseDate: '2026-12-21',
    commit: 'arm64test',
    keyId,
    lockfileSha256: 'f'.repeat(64),
    notes: { en: 'ARM64 release notes', vi: 'Ghi chu ARM64' },
    assets: options.assets,
  };
  const manBytes = Buffer.from(JSON.stringify(manifestDoc), 'utf8');
  const sigB64 = edSign(
    null,
    Buffer.concat([Buffer.from(HVR_MANIFEST_SIGN_DOMAIN, 'utf8'), manBytes]),
    privateKey,
  ).toString('base64');

  const fetchImpl = (async (url: string) => {
    if (url === 'https://hub.example/api/hvr/latest') {
      return new Response(
        JSON.stringify({
          tag_name: tag,
          key_id: keyId,
          published_at: '2026-12-21T04:00:00Z',
          manifest_url: 'https://cdn.example/hvr/hvr-manifest.json',
          signature_url: 'https://cdn.example/hvr/hvr-manifest.json.sig',
          downloads: options.downloads,
        }),
        { status: 200 },
      );
    }
    if (url === 'https://cdn.example/hvr/hvr-manifest.json') {
      return new Response(manBytes, { status: 200 });
    }
    if (url === 'https://cdn.example/hvr/hvr-manifest.json.sig') {
      return new Response(
        JSON.stringify({ schemaVersion: 1, algorithm: 'ed25519', keyId, signature: sigB64 }),
        { status: 200 },
      );
    }
    return new Response(null, { status: 404 });
  }) as typeof fetch;

  return { pubPem, keyId, fetchImpl };
}

test('verifyHvrRemoteRelease supports windowsArm64Zip via sibling derivation, explicit URL, and legacy fallback', async () => {
  const validAssets = {
    windowsExe: { file: 'HVR.exe', sha256: 'a'.repeat(64), size: 100 },
    windowsZip: { file: 'HVR-Windows-x64.zip', sha256: 'b'.repeat(64), size: 200 },
    windowsArm64Zip: { file: 'HVR-Windows-arm64.zip', sha256: 'c'.repeat(64), size: 300 },
    linuxTar: { file: 'HVR-linux-control-plane.tar.gz', sha256: 'd'.repeat(64), size: 400 },
  };

  // 1. Sibling derivation when feed omits windows_arm64_zip (no Hub code change required)
  {
    const { pubPem, fetchImpl } = createSignedFeedFetch({
      assets: validAssets,
      downloads: {
        windows_exe: 'https://cdn.example/hvr/HVR.exe',
        windows_zip: 'https://cdn.example/hvr/HVR-Windows-x64.zip',
        linux_tar: 'https://cdn.example/hvr/HVR-linux-control-plane.tar.gz',
      },
    });
    const res = await verifyHvrRemoteRelease({
      updateUrl: 'https://hub.example/api/hvr/latest',
      trustedPublicKeyPem: pubPem,
      fetchImpl,
    });
    assert.equal(res.status.ok, true);
    assert.equal(res.status.manifestVerified, true);
    assert.equal(res.status.downloads?.windowsZip, 'https://cdn.example/hvr/HVR-Windows-x64.zip');
    assert.equal(res.status.downloads?.windowsArm64Zip, 'https://cdn.example/hvr/HVR-Windows-arm64.zip');
  }

  // 2. Explicit windows_arm64_zip in feed overrides sibling path cleanly
  {
    const { pubPem, fetchImpl } = createSignedFeedFetch({
      assets: validAssets,
      downloads: {
        windows_zip: 'https://cdn.example/hvr/HVR-Windows-x64.zip',
        windows_arm64_zip: 'https://cdn.example/hvr/arm64/HVR-Windows-arm64.zip',
      },
    });
    const res = await verifyHvrRemoteRelease({
      updateUrl: 'https://hub.example/api/hvr/latest',
      trustedPublicKeyPem: pubPem,
      fetchImpl,
    });
    assert.equal(res.status.ok, true);
    assert.equal(
      res.status.downloads?.windowsArm64Zip,
      'https://cdn.example/hvr/arm64/HVR-Windows-arm64.zip',
    );
  }

  // 3. Backward-compatible legacy manifest/feed without windowsArm64Zip (including empty/whitespace windows_arm64_zip)
  for (const emptyArm64 of [undefined, null, '', '   ']) {
    const { windowsArm64Zip: _omit, ...legacyAssets } = validAssets;
    const { pubPem, fetchImpl } = createSignedFeedFetch({
      assets: legacyAssets,
      downloads: {
        windows_zip: 'https://cdn.example/hvr/HVR-Windows-x64.zip',
        linux_tar: 'https://cdn.example/hvr/HVR-linux-control-plane.tar.gz',
        ...(emptyArm64 !== undefined ? { windows_arm64_zip: emptyArm64 } : {}),
      },
    });
    const res = await verifyHvrRemoteRelease({
      updateUrl: 'https://hub.example/api/hvr/latest',
      trustedPublicKeyPem: pubPem,
      fetchImpl,
    });
    assert.equal(res.status.ok, true);
    assert.equal(res.status.manifestVerified, true);
    assert.equal(res.status.downloads?.windowsZip, 'https://cdn.example/hvr/HVR-Windows-x64.zip');
    assert.equal(res.status.downloads?.windowsArm64Zip, null);
  }

  // 4. Dual-arch manifest with empty/whitespace windows_arm64_zip derives sibling URL cleanly
  for (const emptyArm64 of ['', '   ']) {
    const { pubPem, fetchImpl } = createSignedFeedFetch({
      assets: validAssets,
      downloads: {
        windows_zip: 'https://cdn.example/hvr/HVR-Windows-x64.zip',
        windows_arm64_zip: emptyArm64,
      },
    });
    const res = await verifyHvrRemoteRelease({
      updateUrl: 'https://hub.example/api/hvr/latest',
      trustedPublicKeyPem: pubPem,
      fetchImpl,
    });
    assert.equal(res.status.ok, true);
    assert.equal(res.status.downloads?.windowsArm64Zip, 'https://cdn.example/hvr/HVR-Windows-arm64.zip');
  }
});

test('verifyHvrRemoteRelease and deriveSiblingArchiveUrl fail closed on invalid windowsArm64Zip inputs', async () => {
  assert.equal(
    deriveSiblingArchiveUrl('https://cdn.example/hvr/HVR-Windows-x64.zip', 'HVR-Windows-arm64.zip', false),
    'https://cdn.example/hvr/HVR-Windows-arm64.zip',
  );
  assert.equal(deriveSiblingArchiveUrl('https://cdn.example', 'HVR-Windows-arm64.zip', false), null);
  assert.equal(deriveSiblingArchiveUrl('https://cdn.example/hvr/', 'HVR-Windows-arm64.zip', false), null);
  assert.equal(
    deriveSiblingArchiveUrl('https://cdn.example/download?asset=win', 'HVR-Windows-arm64.zip', false),
    null,
  );
  assert.equal(
    deriveSiblingArchiveUrl('https://cdn.example/hvr/HVR-Windows-x64.zip', '../evil.zip', false),
    null,
  );

  const baseAssets = {
    windowsExe: { file: 'HVR.exe', sha256: 'a'.repeat(64), size: 100 },
    windowsZip: { file: 'HVR-Windows-x64.zip', sha256: 'b'.repeat(64), size: 200 },
    linuxTar: { file: 'HVR-linux-control-plane.tar.gz', sha256: 'd'.repeat(64), size: 400 },
  };

  // Invalid filename traversal on windowsZip (manifest asset parity) and windowsArm64Zip
  for (const badWinZip of ['../evil.zip', 'sub/x64.zip', 'HVR-Windows-x64.exe', 'HVR-Windows-x64.zip\n']) {
    const { pubPem, fetchImpl } = createSignedFeedFetch({
      assets: {
        ...baseAssets,
        windowsZip: { file: badWinZip, sha256: 'b'.repeat(64), size: 200 },
      },
      downloads: { windows_zip: 'https://cdn.example/hvr/HVR-Windows-x64.zip' },
    });
    const res = await verifyHvrRemoteRelease({
      updateUrl: 'https://hub.example/api/hvr/latest',
      trustedPublicKeyPem: pubPem,
      fetchImpl,
    });
    assert.equal(res.status.ok, false);
    assert.equal(res.status.manifestVerified, false);
    assert.match(res.status.statusMessage, /windowsZip/i);
  }

  // Consistent URL trimming across windows_exe, windows_zip, windows_arm64_zip, and linux_tar
  {
    const { pubPem, fetchImpl } = createSignedFeedFetch({
      assets: {
        ...baseAssets,
        windowsArm64Zip: { file: 'HVR-Windows-arm64.zip', sha256: 'c'.repeat(64), size: 300 },
      },
      downloads: {
        windows_exe: '  https://cdn.example/hvr/HVR.exe  ',
        windows_zip: '  https://cdn.example/hvr/HVR-Windows-x64.zip  ',
        windows_arm64_zip: '  https://cdn.example/hvr/HVR-Windows-arm64.zip  ',
        linux_tar: '  https://cdn.example/hvr/HVR-linux-control-plane.tar.gz  ',
      },
    });
    const res = await verifyHvrRemoteRelease({
      updateUrl: 'https://hub.example/api/hvr/latest',
      trustedPublicKeyPem: pubPem,
      fetchImpl,
    });
    assert.equal(res.status.ok, true);
    assert.equal(res.status.downloads?.windowsExe, 'https://cdn.example/hvr/HVR.exe');
    assert.equal(res.status.downloads?.windowsZip, 'https://cdn.example/hvr/HVR-Windows-x64.zip');
    assert.equal(res.status.downloads?.windowsArm64Zip, 'https://cdn.example/hvr/HVR-Windows-arm64.zip');
    assert.equal(res.status.downloads?.linuxTar, 'https://cdn.example/hvr/HVR-linux-control-plane.tar.gz');
  }

  // Invalid filename traversal in signed manifest
  for (const badFile of ['../evil.zip', 'sub/arm64.zip', 'arm64..zip', 'HVR-Windows-arm64.exe', 'HVR-Windows-arm64.zip\n']) {
    const { pubPem, fetchImpl } = createSignedFeedFetch({
      assets: {
        ...baseAssets,
        windowsArm64Zip: { file: badFile, sha256: 'c'.repeat(64), size: 300 },
      },
      downloads: { windows_zip: 'https://cdn.example/hvr/HVR-Windows-x64.zip' },
    });
    const res = await verifyHvrRemoteRelease({
      updateUrl: 'https://hub.example/api/hvr/latest',
      trustedPublicKeyPem: pubPem,
      fetchImpl,
    });
    assert.equal(res.status.ok, false);
    assert.equal(res.status.manifestVerified, false);
  }

  // Bad hash and zero size
  for (const badDesc of [
    { file: 'HVR-Windows-arm64.zip', sha256: 'bad-hash', size: 300 },
    { file: 'HVR-Windows-arm64.zip', sha256: 'c'.repeat(64), size: 0 },
  ]) {
    const { pubPem, fetchImpl } = createSignedFeedFetch({
      assets: { ...baseAssets, windowsArm64Zip: badDesc },
      downloads: { windows_zip: 'https://cdn.example/hvr/HVR-Windows-x64.zip' },
    });
    const res = await verifyHvrRemoteRelease({
      updateUrl: 'https://hub.example/api/hvr/latest',
      trustedPublicKeyPem: pubPem,
      fetchImpl,
    });
    assert.equal(res.status.ok, false);
    assert.equal(res.status.manifestVerified, false);
  }

  // Feed advertises windows_arm64_zip without signed manifest.assets.windowsArm64Zip
  {
    const { pubPem, fetchImpl } = createSignedFeedFetch({
      assets: baseAssets,
      downloads: {
        windows_zip: 'https://cdn.example/hvr/HVR-Windows-x64.zip',
        windows_arm64_zip: 'https://cdn.example/hvr/HVR-Windows-arm64.zip',
      },
    });
    const res = await verifyHvrRemoteRelease({
      updateUrl: 'https://hub.example/api/hvr/latest',
      trustedPublicKeyPem: pubPem,
      fetchImpl,
    });
    assert.equal(res.status.ok, false);
    assert.match(res.status.statusMessage, /windowsArm64Zip/i);
  }

  // Feed advertises non-HTTPS or non-string windows_arm64_zip
  for (const badArm64Url of ['http://cdn.example/hvr/HVR-Windows-arm64.zip', 12345]) {
    const { pubPem, fetchImpl } = createSignedFeedFetch({
      assets: {
        ...baseAssets,
        windowsArm64Zip: { file: 'HVR-Windows-arm64.zip', sha256: 'c'.repeat(64), size: 300 },
      },
      downloads: {
        windows_zip: 'https://cdn.example/hvr/HVR-Windows-x64.zip',
        windows_arm64_zip: badArm64Url,
      },
    });
    const res = await verifyHvrRemoteRelease({
      updateUrl: 'https://hub.example/api/hvr/latest',
      trustedPublicKeyPem: pubPem,
      fetchImpl,
    });
    assert.equal(res.status.ok, false);
    assert.match(res.status.statusMessage, /windows_arm64_zip/i);
  }
});
