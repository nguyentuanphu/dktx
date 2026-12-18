using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Xunit;

namespace Dktx.Helper.Core.Tests;

public sealed class HvrUpdaterTests
{
    private sealed class TestEd25519KeyPair
    {
        private readonly Ed25519PrivateKeyParameters _privateKey;

        public TestEd25519KeyPair(byte[] seed32)
        {
            _privateKey = new Ed25519PrivateKeyParameters(seed32, 0);
            var pubBytes = _privateKey.GeneratePublicKey().GetEncoded();

            var der = new byte[Ed25519Verifier.SpkiHeader.Length + 32];
            Ed25519Verifier.SpkiHeader.CopyTo(der, 0);
            pubBytes.CopyTo(der, Ed25519Verifier.SpkiHeader.Length);
            PublicPem = $"-----BEGIN PUBLIC KEY-----\n{Convert.ToBase64String(der)}\n-----END PUBLIC KEY-----";
            KeyId = Convert.ToHexStringLower(SHA256.HashData(der).AsSpan(0, 8));
        }

        public string PublicPem { get; }
        public string KeyId { get; }

        public byte[] Sign(byte[] message)
        {
            var signer = new Ed25519Signer();
            signer.Init(true, _privateKey);
            signer.BlockUpdate(message, 0, message.Length);
            return signer.GenerateSignature();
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

        byte[] BuildZip(params (string EntryPath, string Content)[] entries)
        {
            using var ms = new MemoryStream();
            using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            {
                foreach (var (entryPath, content) in entries)
                {
                    var entry = zip.CreateEntry(entryPath);
                    using var writer = new StreamWriter(entry.Open(), new UTF8Encoding(false));
                    writer.Write(content);
                }
            }
            return ms.ToArray();
        }

        const string lockContent = "{\"lockfileVersion\":3,\"name\":\"dktx\"}";
        var lockSha256 = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(lockContent)));
        var goodZipBytes = BuildZip(("HVR.exe", "fake-exe-payload"), ("package-lock.json", lockContent));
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
            lockfileSha256 = lockSha256,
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

        // 1. Fail closed when configured with a placeholder public key
        var placeholderCheck = await HvrUpdater.CheckForUpdateAsync(
            "0.2.0",
            http,
            "https://hub.example/api/hvr/latest",
            "-----BEGIN PUBLIC KEY-----\nPLACEHOLDER_TEST\n-----END PUBLIC KEY-----");
        Assert.False(placeholderCheck.Ok);
        Assert.Contains("placeholder", placeholderCheck.StatusMessage, StringComparison.OrdinalIgnoreCase);

        // 1b. Compiled production pin rejects manifest signed with a different Ed25519 key (key ID mismatch)
        var nonPinnedSignerCheck = await HvrUpdater.CheckForUpdateAsync(
            "0.2.0",
            http,
            "https://hub.example/api/hvr/latest");
        Assert.False(nonPinnedSignerCheck.Ok);
        Assert.False(nonPinnedSignerCheck.ManifestVerified);
        Assert.Contains("key ID", nonPinnedSignerCheck.StatusMessage, StringComparison.OrdinalIgnoreCase);

        // 1c. Compiled production pin rejects signature from a different key even when spoofing the pinned keyId
        var spoofedManifestBytes = JsonSerializer.SerializeToUtf8Bytes(new
        {
            schemaVersion = 1,
            artifactType = "hnmo-vps-remote",
            channel = "official",
            version = "0.2.15",
            releaseDate = "2026-12-17",
            commit = "abcdef12",
            keyId = Ed25519Verifier.PinnedHvrKeyId,
            lockfileSha256 = lockSha256,
            notes = new { en = "Spoofed keyId test" },
            assets = new
            {
                windowsExe = new { file = "HVR.exe", sha256 = zipHash, size = 100 },
                windowsZip = new { file = "HVR-Windows-x64.zip", sha256 = zipHash, size = goodZipBytes.Length },
                linuxTar = new { file = "HVR-linux-control-plane.tar.gz", sha256 = zipHash, size = 100 },
            },
        });
        var spoofedSignedPayload = Encoding.UTF8.GetBytes(HvrUpdater.ManifestSignDomain).Concat(spoofedManifestBytes).ToArray();
        var spoofedSigJson = JsonSerializer.SerializeToUtf8Bytes(new
        {
            schemaVersion = 1,
            algorithm = "ed25519",
            keyId = Ed25519Verifier.PinnedHvrKeyId,
            signature = Convert.ToBase64String(signer.Sign(spoofedSignedPayload)),
        });
        using var spoofedHttp = new HttpClient(new StubHandler(req =>
        {
            var path = req.RequestUri!.AbsolutePath;
            return path switch
            {
                "/api/hvr/latest" => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(new
                    {
                        tag_name = "0.2.15",
                        key_id = Ed25519Verifier.PinnedHvrKeyId,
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
                    Content = new ByteArrayContent(spoofedManifestBytes),
                },
                "/hvr/hvr-manifest.json.sig" => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(spoofedSigJson),
                },
                _ => new HttpResponseMessage(HttpStatusCode.NotFound),
            };
        }));
        var spoofedPinCheck = await HvrUpdater.CheckForUpdateAsync(
            "0.2.0",
            spoofedHttp,
            "https://hub.example/api/hvr/latest");
        Assert.False(spoofedPinCheck.Ok);
        Assert.False(spoofedPinCheck.ManifestVerified);
        Assert.Contains("signature verification failed", spoofedPinCheck.StatusMessage, StringComparison.OrdinalIgnoreCase);

        // 1d. Signed manifest missing manifest.keyId fails structural validation cleanly
        var missingKeyIdManifestBytes = JsonSerializer.SerializeToUtf8Bytes(new
        {
            schemaVersion = 1,
            artifactType = "hnmo-vps-remote",
            channel = "official",
            version = "0.2.15",
            releaseDate = "2026-12-17",
            commit = "abcdef12",
            lockfileSha256 = lockSha256,
            notes = new { en = "Missing keyId test" },
            assets = new
            {
                windowsExe = new { file = "HVR.exe", sha256 = zipHash, size = 100 },
                windowsZip = new { file = "HVR-Windows-x64.zip", sha256 = zipHash, size = goodZipBytes.Length },
                linuxTar = new { file = "HVR-linux-control-plane.tar.gz", sha256 = zipHash, size = 100 },
            },
        });
        var missingKeyIdSignedPayload = Encoding.UTF8.GetBytes(HvrUpdater.ManifestSignDomain).Concat(missingKeyIdManifestBytes).ToArray();
        var missingKeyIdSigJson = JsonSerializer.SerializeToUtf8Bytes(new
        {
            schemaVersion = 1,
            algorithm = "ed25519",
            keyId = signer.KeyId,
            signature = Convert.ToBase64String(signer.Sign(missingKeyIdSignedPayload)),
        });
        using var missingKeyIdHttp = new HttpClient(new StubHandler(req =>
        {
            var path = req.RequestUri!.AbsolutePath;
            return path switch
            {
                "/api/hvr/latest" => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(new
                    {
                        tag_name = "0.2.15",
                        key_id = signer.KeyId,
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
                    Content = new ByteArrayContent(missingKeyIdManifestBytes),
                },
                "/hvr/hvr-manifest.json.sig" => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(missingKeyIdSigJson),
                },
                _ => new HttpResponseMessage(HttpStatusCode.NotFound),
            };
        }));
        var missingKeyIdCheck = await HvrUpdater.CheckForUpdateAsync(
            "0.2.0",
            missingKeyIdHttp,
            "https://hub.example/api/hvr/latest",
            signer.PublicPem);
        Assert.False(missingKeyIdCheck.Ok);
        Assert.False(missingKeyIdCheck.ManifestVerified);
        Assert.Contains("structural validation", missingKeyIdCheck.StatusMessage, StringComparison.OrdinalIgnoreCase);

        // 2. Verified update detected when running 0.2.0 against trusted key
        var check = await HvrUpdater.CheckForUpdateAsync(
            "0.2.0",
            http,
            "https://hub.example/api/hvr/latest",
            signer.PublicPem);

        Assert.True(check.Ok);
        Assert.True(check.ManifestVerified);
        Assert.True(check.UpdateAvailable);
        Assert.Equal("0.2.15", check.LatestVersion);
        Assert.Equal(lockSha256, check.ExpectedLockfileSha256);

        // 3. Rejects key ID mismatch when a different signer key is provided
        var otherSigner = new TestEd25519KeyPair(Enumerable.Repeat((byte)0x5A, 32).ToArray());
        var wrongKeyCheck = await HvrUpdater.CheckForUpdateAsync(
            "0.2.0",
            http,
            "https://hub.example/api/hvr/latest",
            otherSigner.PublicPem);
        Assert.False(wrongKeyCheck.Ok);
        Assert.False(wrongKeyCheck.ManifestVerified);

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

            // 4b. Mismatched package-lock.json vs signed lockfileSha256 is refused
            var tamperedLockZip = BuildZip(("HVR.exe", "fake-exe-payload"), ("package-lock.json", "{\"lockfileVersion\":99}"));
            var tamperedLockHash = Convert.ToHexStringLower(SHA256.HashData(tamperedLockZip));
            var badLockResult = check with
            {
                ExpectedZipSha256 = tamperedLockHash,
                ExpectedZipSize = tamperedLockZip.Length,
            };
            serveZip = tamperedLockZip;
            var lockMismatch = await HvrUpdater.DownloadAndStageBundleAsync(badLockResult, stageDir, http);
            Assert.False(lockMismatch.Ok);
            Assert.Contains("lockfileSha256", lockMismatch.Error ?? string.Empty);

            // 5. ZipSlip traversal entry is blocked
            var evilZip = BuildZip(("../../evil.exe", "bad"));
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
        Assert.DoesNotContain("npm ci", bundleScript);
        Assert.Contains("Copy-Item -Path $stagedNodeModules -Destination $dstNodeModules", bundleScript);
        Assert.Contains("refusing unverified package install", bundleScript);
    }
}
