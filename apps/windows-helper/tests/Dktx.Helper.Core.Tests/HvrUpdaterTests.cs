using System.IO.Compression;
using System.Net;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xunit;

namespace Dktx.Helper.Core.Tests;

public sealed class HvrUpdaterTests
{
    private sealed class TestEd25519KeyPair
    {
        private readonly byte[] _scalarBytes;
        private readonly byte[] _prefix;
        private readonly byte[] _pubBytes;

        public TestEd25519KeyPair(byte[] seed32)
        {
            var h = SHA512.HashData(seed32);
            _scalarBytes = h[..32];
            _scalarBytes[0] &= 248;
            _scalarBytes[31] &= 63;
            _scalarBytes[31] |= 64;
            _prefix = h[32..64];

            var a = Ed25519Verifier.DecodeLittleEndian(_scalarBytes);
            var ptA = Ed25519Verifier.ScalarMult(a, Ed25519Verifier.BasePoint);
            _pubBytes = Ed25519Verifier.EncodePoint(ptA);

            var der = new byte[Ed25519Verifier.SpkiHeader.Length + 32];
            Ed25519Verifier.SpkiHeader.CopyTo(der, 0);
            _pubBytes.CopyTo(der, Ed25519Verifier.SpkiHeader.Length);
            PublicPem = $"-----BEGIN PUBLIC KEY-----\n{Convert.ToBase64String(der)}\n-----END PUBLIC KEY-----";
            KeyId = Convert.ToHexStringLower(SHA256.HashData(der).AsSpan(0, 8));
        }

        public string PublicPem { get; }
        public string KeyId { get; }

        public byte[] Sign(byte[] message)
        {
            var rHash = SHA512.HashData([.. _prefix, .. message]);
            var r = Ed25519Verifier.DecodeLittleEndian(rHash) % Ed25519Verifier.L;
            var ptR = Ed25519Verifier.ScalarMult(r, Ed25519Verifier.BasePoint);
            var encR = Ed25519Verifier.EncodePoint(ptR);

            var hHash = SHA512.HashData([.. encR, .. _pubBytes, .. message]);
            var k = Ed25519Verifier.DecodeLittleEndian(hHash) % Ed25519Verifier.L;
            var a = Ed25519Verifier.DecodeLittleEndian(_scalarBytes);
            var s = (r + k * a) % Ed25519Verifier.L;

            var sig = new byte[64];
            encR.CopyTo(sig, 0);
            s.TryWriteBytes(sig.AsSpan(32, 32), out _, isUnsigned: true, isBigEndian: false);
            return sig;
        }
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(responder(request));
    }

    [Fact]
    public void SemVerComparison_OrdersVersionsCorrectly()
    {
        Assert.True(HvrUpdater.CompareVersions("0.2.0", "0.2.15") < 0);
        Assert.True(HvrUpdater.CompareVersions("0.2.99", "0.3.0") < 0);
        Assert.Equal(0, HvrUpdater.CompareVersions("0.2.15", "v0.2.15"));
        Assert.True(HvrUpdater.CompareVersions("0.3.0", "0.2.99") > 0);
    }

    [Fact]
    public async Task CheckAndStage_VerifiesEd25519ManifestAndSha256_AndRejectsCorruptionOrZipSlip()
    {
        var signer = new TestEd25519KeyPair(Enumerable.Range(1, 32).Select(i => (byte)i).ToArray());

        byte[] BuildZip(string entryPath, string content)
        {
            using var ms = new MemoryStream();
            using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            {
                var entry = zip.CreateEntry(entryPath);
                using var writer = new StreamWriter(entry.Open(), Encoding.UTF8);
                writer.Write(content);
            }
            return ms.ToArray();
        }

        var goodZipBytes = BuildZip("HVR.exe", "fake-exe-payload");
        var zipHash = Convert.ToHexStringLower(SHA256.HashData(goodZipBytes));

        var manifestBytes = JsonSerializer.SerializeToUtf8Bytes(new
        {
            schemaVersion = 1,
            artifactType = "hnmo-vps-remote",
            channel = "official",
            version = "0.2.15",
            releaseDate = "2026-12-17",
            commit = "abcdef12",
            keyId = signer.KeyId,
            notes = new { en = "Bug fix", vi = "Sua loi" },
            assets = new
            {
                windowsExe = new { file = "HVR.exe", sha256 = zipHash, size = 100 },
                windowsZip = new { file = "HVR-Windows-x64.zip", sha256 = zipHash, size = goodZipBytes.Length },
                linuxTar = new { file = "HVR-linux-control-plane.tar.gz", sha256 = zipHash, size = 100 },
            },
        });

        var signedPayload = Encoding.UTF8.GetBytes(HvrUpdater.ManifestSignDomain).Concat(manifestBytes).ToArray();
        var sigJson = JsonSerializer.SerializeToUtf8Bytes(new
        {
            schemaVersion = 1,
            algorithm = "ed25519",
            keyId = signer.KeyId,
            signature = Convert.ToBase64String(signer.Sign(signedPayload)),
        });

        var serveZip = goodZipBytes;
        using var http = new HttpClient(new StubHandler(req =>
        {
            var path = req.RequestUri!.AbsolutePath;
            return path switch
            {
                "/api/hvr/latest" => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(new
                    {
                        tag_name = "0.2.15",
                        manifest_url = "https://cdn.example/hvr/hvr-manifest.json",
                        signature_url = "https://cdn.example/hvr/hvr-manifest.json.sig",
                        downloads = new
                        {
                            windows_zip = "https://cdn.example/hvr/HVR-Windows-x64.zip",
                            windows_exe = "https://cdn.example/hvr/HVR.exe",
                        },
                    })),
                },
                "/hvr/hvr-manifest.json" => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(manifestBytes),
                },
                "/hvr/hvr-manifest.json.sig" => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(sigJson),
                },
                "/hvr/HVR-Windows-x64.zip" => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(serveZip),
                },
                _ => new HttpResponseMessage(HttpStatusCode.NotFound),
            };
        }));

        // 1. Verified update detected when running 0.2.0
        var check = await HvrUpdater.CheckForUpdateAsync(
            "0.2.0",
            http,
            "https://hub.example/api/hvr/latest",
            signer.PublicPem);

        Assert.True(check.Ok);
        Assert.True(check.ManifestVerified);
        Assert.True(check.UpdateAvailable);
        Assert.Equal("0.2.15", check.LatestVersion);

        // 2. Rejects tampered signature against pinned hub public key
        var tamperedCheck = await HvrUpdater.CheckForUpdateAsync(
            "0.2.0",
            http,
            "https://hub.example/api/hvr/latest",
            Ed25519Verifier.PinnedHubPublicKeyPem);
        Assert.False(tamperedCheck.Ok);
        Assert.False(tamperedCheck.ManifestVerified);

        // 3. Valid archive downloads and extracts cleanly
        var stageDir = Path.Combine(Path.GetTempPath(), $"hvr-upd-test-{Guid.NewGuid():N}");
        try
        {
            var staged = await HvrUpdater.DownloadAndStageBundleAsync(check, stageDir, http);
            Assert.True(staged.Ok, staged.Error);
            Assert.True(File.Exists(staged.StagedExePath));

            // 4. Corrupted download hash fails and refuses extraction
            serveZip = Enumerable.Repeat((byte)0x42, goodZipBytes.Length).ToArray();
            var badHash = await HvrUpdater.DownloadAndStageBundleAsync(check, stageDir, http);
            Assert.False(badHash.Ok);
            Assert.Contains("SHA-256", badHash.Error ?? string.Empty);

            // 5. ZipSlip traversal entry is blocked
            var evilZip = BuildZip("../../evil.exe", "bad");
            var evilHash = Convert.ToHexStringLower(SHA256.HashData(evilZip));
            var evilManifest = JsonSerializer.SerializeToUtf8Bytes(new
            {
                schemaVersion = 1,
                artifactType = "hnmo-vps-remote",
                channel = "official",
                version = "0.2.16",
                releaseDate = "2026-12-17",
                commit = "abcdef12",
                keyId = signer.KeyId,
                assets = new
                {
                    windowsExe = new { file = "HVR.exe", sha256 = evilHash, size = 100 },
                    windowsZip = new { file = "HVR-Windows-x64.zip", sha256 = evilHash, size = evilZip.Length },
                    linuxTar = new { file = "HVR-linux-control-plane.tar.gz", sha256 = evilHash, size = 100 },
                },
            });
            var evilResult = new HvrUpdateCheckResult(
                Ok: true,
                UpdateAvailable: true,
                CurrentVersion: "0.2.0",
                LatestVersion: "0.2.16",
                ManifestVerified: true,
                Commit: "abcdef12",
                KeyId: signer.KeyId,
                NotesEn: null,
                NotesVi: null,
                DownloadZipUrl: "https://cdn.example/hvr/HVR-Windows-x64.zip",
                DownloadExeUrl: null,
                ExpectedZipSha256: evilHash,
                ExpectedZipSize: evilZip.Length,
                StatusMessage: "ok");
            serveZip = evilZip;
            var zipSlip = await HvrUpdater.DownloadAndStageBundleAsync(evilResult, stageDir, http);
            Assert.False(zipSlip.Ok);
            Assert.Contains("unsafe", zipSlip.Error ?? string.Empty);
        }
        finally
        {
            if (Directory.Exists(stageDir))
            {
                Directory.Delete(stageDir, recursive: true);
            }
        }
    }

    [Fact]
    public void BuildAtomicUpdaterScript_ProtectsStandaloneExeFolderAndDetectsSourceVsBundle()
    {
        var standaloneScript = HvrUpdateScriptBuilder.BuildAtomicUpdaterScript(
            waitPid: 4242,
            stagedDir: @"C:\Apps\Stage\0.2.99",
            targetExe: @"C:\Apps\HVR\HVR.exe",
            workspaceDir: null);

        Assert.Contains("Copy-Item -Path (Join-Path $staged 'HVR.exe') -Destination $exeDst -Force", standaloneScript);
        Assert.Contains("$wsDst = ''", standaloneScript);

        var bundleScript = HvrUpdateScriptBuilder.BuildAtomicUpdaterScript(
            waitPid: 4242,
            stagedDir: @"C:\Apps\Stage\0.2.99",
            targetExe: @"C:\Apps\HVR\HVR.exe",
            workspaceDir: @"C:\Apps\HVR");

        Assert.Contains("$wsDst = 'C:\\Apps\\HVR'", bundleScript);
        Assert.Contains("ci --omit=dev --no-audit --no-fund", bundleScript);
        Assert.Contains("apps\\web\\src\\App.tsx", bundleScript);
    }
}
