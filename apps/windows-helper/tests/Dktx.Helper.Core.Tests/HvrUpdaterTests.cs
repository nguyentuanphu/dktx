using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Runtime.InteropServices;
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

        Assert.Contains("Copy-Item -LiteralPath (Join-Path $staged 'HVR.exe') -Destination $exeDst -Force", standaloneScript);
        Assert.Contains("$wsDst = ''", standaloneScript);
        Assert.Contains("$isHelperBundleLayout", standaloneScript);

        var bundleScript = HvrUpdateScriptBuilder.BuildAtomicUpdaterScript(
            waitPid: 4242,
            stagedDir: @"C:\Apps\Stage\0.2.99",
            targetExe: @"C:\Apps\HVR\HVR.exe",
            workspaceDir: @"C:\Apps\HVR");

        Assert.Contains("$wsDst = 'C:\\Apps\\HVR'", bundleScript);
        Assert.DoesNotContain("npm ci", bundleScript);
        Assert.DoesNotContain("Get-FileHash", bundleScript);
        Assert.Contains("Get-Sha256Hex", bundleScript);
        Assert.Contains("Copy-Item -LiteralPath $stagedNodeModules -Destination $dstNodeModules", bundleScript);
        Assert.Contains("refusing unverified package install", bundleScript);
        Assert.Contains("$loaderDst = Join-Path $exeDir 'WebView2Loader.dll'", bundleScript);
        Assert.Contains("if (Test-Path -LiteralPath $stagedLoader)", bundleScript);
        Assert.Contains("Copy-Item -LiteralPath $stagedLoader -Destination $loaderDst -Force -ErrorAction Stop", bundleScript);
        Assert.Contains("} elseif ($isHelperBundleLayout -and (Test-Path -LiteralPath $loaderDst)) {", bundleScript);
        Assert.Contains("Remove-Item -LiteralPath $loaderDst -Force -ErrorAction Stop", bundleScript);
        Assert.Contains("Write-Warning \"Failed to remove stale WebView2Loader.dll:", bundleScript);

        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var hostnameExe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "hostname.exe");
        if (!File.Exists(hostnameExe))
        {
            return;
        }

        static (int ExitCode, string Stdout, string Stderr) RunPsScript(string scriptPath)
        {
            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{scriptPath}\"",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            };
            // Simulate polluted/empty PSModulePath (e.g. pwsh parent process on Windows CI) so module-backed cmdlets fail loudly.
            psi.Environment["PSModulePath"] = string.Empty;
            using var proc = Process.Start(psi)!;
            var stdout = proc.StandardOutput.ReadToEnd();
            var stderr = proc.StandardError.ReadToEnd();
            Assert.True(proc.WaitForExit(30_000), "Updater PowerShell script timed out.");
            return (proc.ExitCode, stdout, stderr);
        }

        var tempRoot = Path.Combine(Path.GetTempPath(), $"dktx-script-exec-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        try
        {
            static void CopyExecutable(string src, string dst)
            {
                File.Copy(src, dst, overwrite: true);
                File.SetAttributes(dst, FileAttributes.Normal);
            }

            const string lockJson = "{\"lockfileVersion\":3,\"name\":\"dktx\"}";

            // 1. Helper bundle with locked stale WebView2Loader.dll: retries, warns non-fatally, updates workspace, exits 0
            var lockedBundleDir = Path.Combine(tempRoot, "locked-bundle");
            var lockedStagedDir = Path.Combine(tempRoot, "locked-staged");
            Directory.CreateDirectory(Path.Combine(lockedBundleDir, "apps", "server", "dist"));
            Directory.CreateDirectory(Path.Combine(lockedBundleDir, "node_modules", "pkg"));
            Directory.CreateDirectory(Path.Combine(lockedStagedDir, "apps", "server", "dist"));
            CopyExecutable(hostnameExe, Path.Combine(lockedBundleDir, "HVR.exe"));
            File.WriteAllText(Path.Combine(lockedBundleDir, "version.json"), "{\"version\":\"0.2.0\"}");
            File.WriteAllText(Path.Combine(lockedBundleDir, "package-lock.json"), lockJson);
            File.WriteAllText(Path.Combine(lockedBundleDir, "apps", "server", "package.json"), "{\"name\":\"@dktx/server\"}");
            File.WriteAllText(Path.Combine(lockedBundleDir, "apps", "server", "dist", "index.js"), "// old");
            var lockedLoaderPath = Path.Combine(lockedBundleDir, "WebView2Loader.dll");
            File.WriteAllText(lockedLoaderPath, "locked-stale-loader");

            CopyExecutable(hostnameExe, Path.Combine(lockedStagedDir, "HVR.exe"));
            File.WriteAllText(Path.Combine(lockedStagedDir, "version.json"), "{\"version\":\"0.2.99\"}");
            File.WriteAllText(Path.Combine(lockedStagedDir, "package-lock.json"), lockJson);
            File.WriteAllText(Path.Combine(lockedStagedDir, "apps", "server", "dist", "index.js"), "// updated-locked");

            var lockedScriptPath = Path.Combine(tempRoot, "apply-locked.ps1");
            File.WriteAllText(
                lockedScriptPath,
                HvrUpdateScriptBuilder.BuildAtomicUpdaterScript(int.MaxValue, lockedStagedDir, Path.Combine(lockedBundleDir, "HVR.exe"), lockedBundleDir),
                new UTF8Encoding(false));

            using (var lockHandle = new FileStream(lockedLoaderPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                var res = RunPsScript(lockedScriptPath);
                Assert.True(res.ExitCode == 0, $"Locked bundle update failed ({res.ExitCode}): {res.Stderr}\n{res.Stdout}");
                Assert.Contains("Failed to remove stale WebView2Loader.dll", res.Stdout + res.Stderr);
            }

            Assert.True(File.Exists(lockedLoaderPath));
            Assert.Equal("// updated-locked", File.ReadAllText(Path.Combine(lockedBundleDir, "apps", "server", "dist", "index.js")));
            Assert.Contains("0.2.99", File.ReadAllText(Path.Combine(lockedBundleDir, "version.json")));

            // 2. Shared folder outside helper bundle layout (even when workspaceDir points elsewhere) preserves unrelated WebView2Loader.dll
            var sharedDir = Path.Combine(tempRoot, "shared-tools");
            var otherWorkspace = Path.Combine(tempRoot, "other-ws");
            Directory.CreateDirectory(sharedDir);
            Directory.CreateDirectory(Path.Combine(otherWorkspace, "apps", "server", "dist"));
            Directory.CreateDirectory(Path.Combine(otherWorkspace, "node_modules", "pkg"));
            CopyExecutable(hostnameExe, Path.Combine(sharedDir, "HVR.exe"));
            var sharedLoaderPath = Path.Combine(sharedDir, "WebView2Loader.dll");
            File.WriteAllText(sharedLoaderPath, "other-app-loader");
            File.WriteAllText(Path.Combine(otherWorkspace, "package-lock.json"), lockJson);
            File.WriteAllText(Path.Combine(otherWorkspace, "apps", "server", "package.json"), "{\"name\":\"@dktx/server\"}");

            var sharedScriptPath = Path.Combine(tempRoot, "apply-shared.ps1");
            File.WriteAllText(
                sharedScriptPath,
                HvrUpdateScriptBuilder.BuildAtomicUpdaterScript(int.MaxValue, lockedStagedDir, Path.Combine(sharedDir, "HVR.exe"), otherWorkspace),
                new UTF8Encoding(false));

            var sharedRes = RunPsScript(sharedScriptPath);
            Assert.True(sharedRes.ExitCode == 0, $"Shared folder update failed ({sharedRes.ExitCode}): {sharedRes.Stderr}\n{sharedRes.Stdout}");
            Assert.Equal("other-app-loader", File.ReadAllText(sharedLoaderPath));

            // 3. Helper bundle with unlocked stale WebView2Loader.dll removes it cleanly
            var cleanBundleDir = Path.Combine(tempRoot, "clean-bundle");
            Directory.CreateDirectory(Path.Combine(cleanBundleDir, "apps", "server", "dist"));
            Directory.CreateDirectory(Path.Combine(cleanBundleDir, "node_modules", "pkg"));
            CopyExecutable(hostnameExe, Path.Combine(cleanBundleDir, "HVR.exe"));
            File.WriteAllText(Path.Combine(cleanBundleDir, "Start-Dktx-Local.cmd"), "@echo off\n");
            File.WriteAllText(Path.Combine(cleanBundleDir, "package-lock.json"), lockJson);
            File.WriteAllText(Path.Combine(cleanBundleDir, "apps", "server", "package.json"), "{\"name\":\"@dktx/server\"}");
            var cleanLoaderPath = Path.Combine(cleanBundleDir, "WebView2Loader.dll");
            File.WriteAllText(cleanLoaderPath, "unlocked-stale-loader");

            var cleanScriptPath = Path.Combine(tempRoot, "apply-clean.ps1");
            File.WriteAllText(
                cleanScriptPath,
                HvrUpdateScriptBuilder.BuildAtomicUpdaterScript(int.MaxValue, lockedStagedDir, Path.Combine(cleanBundleDir, "HVR.exe"), cleanBundleDir),
                new UTF8Encoding(false));

            var cleanRes = RunPsScript(cleanScriptPath);
            Assert.True(cleanRes.ExitCode == 0, $"Clean bundle update failed ({cleanRes.ExitCode}): {cleanRes.Stderr}\n{cleanRes.Stdout}");
            Assert.False(File.Exists(cleanLoaderPath));

            // 4. Staged WebView2Loader.dll copies cleanly when unlocked and warns non-fatally when locked
            var stagedLoaderCopyDir = Path.Combine(tempRoot, "staged-with-loader");
            var loaderTargetDir = Path.Combine(tempRoot, "loader-target-bundle");
            Directory.CreateDirectory(Path.Combine(stagedLoaderCopyDir, "apps", "server", "dist"));
            Directory.CreateDirectory(Path.Combine(loaderTargetDir, "apps", "server", "dist"));
            Directory.CreateDirectory(Path.Combine(loaderTargetDir, "node_modules", "pkg"));
            CopyExecutable(hostnameExe, Path.Combine(stagedLoaderCopyDir, "HVR.exe"));
            File.WriteAllText(Path.Combine(stagedLoaderCopyDir, "package-lock.json"), lockJson);
            File.WriteAllText(Path.Combine(stagedLoaderCopyDir, "apps", "server", "dist", "index.js"), "// with-loader");
            File.WriteAllText(Path.Combine(stagedLoaderCopyDir, "WebView2Loader.dll"), "new-arm64-loader");

            CopyExecutable(hostnameExe, Path.Combine(loaderTargetDir, "HVR.exe"));
            File.WriteAllText(Path.Combine(loaderTargetDir, "version.json"), "{\"version\":\"0.2.0\"}");
            File.WriteAllText(Path.Combine(loaderTargetDir, "package-lock.json"), lockJson);
            File.WriteAllText(Path.Combine(loaderTargetDir, "apps", "server", "package.json"), "{\"name\":\"@dktx/server\"}");

            var copyLoaderScriptPath = Path.Combine(tempRoot, "apply-copy-loader.ps1");
            File.WriteAllText(
                copyLoaderScriptPath,
                HvrUpdateScriptBuilder.BuildAtomicUpdaterScript(int.MaxValue, stagedLoaderCopyDir, Path.Combine(loaderTargetDir, "HVR.exe"), loaderTargetDir),
                new UTF8Encoding(false));
            var copyLoaderRes = RunPsScript(copyLoaderScriptPath);
            Assert.True(copyLoaderRes.ExitCode == 0, $"Staged loader copy failed ({copyLoaderRes.ExitCode}): {copyLoaderRes.Stderr}\n{copyLoaderRes.Stdout}");
            Assert.Equal("new-arm64-loader", File.ReadAllText(Path.Combine(loaderTargetDir, "WebView2Loader.dll")));

            // 4b. Locked destination WebView2Loader.dll during copy warns non-fatally and continues workspace sync
            File.WriteAllText(Path.Combine(loaderTargetDir, "apps", "server", "dist", "index.js"), "// pre-locked-copy");
            var lockedCopyScriptPath = Path.Combine(tempRoot, "apply-copy-loader-locked.ps1");
            File.WriteAllText(
                lockedCopyScriptPath,
                HvrUpdateScriptBuilder.BuildAtomicUpdaterScript(int.MaxValue, stagedLoaderCopyDir, Path.Combine(loaderTargetDir, "HVR.exe"), loaderTargetDir),
                new UTF8Encoding(false));
            using (var copyLock = new FileStream(Path.Combine(loaderTargetDir, "WebView2Loader.dll"), FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                var copyLockedRes = RunPsScript(lockedCopyScriptPath);
                Assert.True(copyLockedRes.ExitCode == 0, $"Locked staged loader copy failed ({copyLockedRes.ExitCode}): {copyLockedRes.Stderr}\n{copyLockedRes.Stdout}");
                Assert.Contains("Failed to update WebView2Loader.dll", copyLockedRes.Stdout + copyLockedRes.Stderr);
            }
            Assert.Equal("// with-loader", File.ReadAllText(Path.Combine(loaderTargetDir, "apps", "server", "dist", "index.js")));

            // 5. <wsDst>\dist\HVR-arm64 dev layout fallback cleans up stale WebView2Loader.dll safely
            var devWsDir = Path.Combine(tempRoot, "dev-ws");
            var devExeDir = Path.Combine(devWsDir, "dist", "HVR-arm64");
            Directory.CreateDirectory(Path.Combine(devWsDir, "apps", "server", "dist"));
            Directory.CreateDirectory(Path.Combine(devWsDir, "node_modules", "pkg"));
            Directory.CreateDirectory(devExeDir);
            CopyExecutable(hostnameExe, Path.Combine(devExeDir, "HVR.exe"));
            File.WriteAllText(Path.Combine(devWsDir, "package-lock.json"), lockJson);
            File.WriteAllText(Path.Combine(devWsDir, "apps", "server", "package.json"), "{\"name\":\"@dktx/server\"}");
            var devLoaderPath = Path.Combine(devExeDir, "WebView2Loader.dll");
            File.WriteAllText(devLoaderPath, "stale-dev-loader");

            var devScriptPath = Path.Combine(tempRoot, "apply-dev-layout.ps1");
            File.WriteAllText(
                devScriptPath,
                HvrUpdateScriptBuilder.BuildAtomicUpdaterScript(int.MaxValue, lockedStagedDir, Path.Combine(devExeDir, "HVR.exe"), devWsDir),
                new UTF8Encoding(false));
            var devRes = RunPsScript(devScriptPath);
            Assert.True(devRes.ExitCode == 0, $"Dev layout update failed ({devRes.ExitCode}): {devRes.Stderr}\n{devRes.Stdout}");
            Assert.False(File.Exists(devLoaderPath));

            // 6. Lockfile mismatch without bundled node_modules fails closed cleanly via Get-Sha256Hex
            File.WriteAllText(Path.Combine(devWsDir, "package-lock.json"), "{\"lockfileVersion\":3,\"name\":\"different\"}");
            File.WriteAllText(Path.Combine(devWsDir, "apps", "server", "dist", "index.js"), "// keep-unchanged");
            var mismatchScriptPath = Path.Combine(tempRoot, "apply-lock-mismatch.ps1");
            File.WriteAllText(
                mismatchScriptPath,
                HvrUpdateScriptBuilder.BuildAtomicUpdaterScript(int.MaxValue, lockedStagedDir, Path.Combine(devExeDir, "HVR.exe"), devWsDir),
                new UTF8Encoding(false));
            var mismatchRes = RunPsScript(mismatchScriptPath);
            Assert.NotEqual(0, mismatchRes.ExitCode);
            Assert.Contains("lockfile differs", mismatchRes.Stdout + mismatchRes.Stderr);
            Assert.Equal("// keep-unchanged", File.ReadAllText(Path.Combine(devWsDir, "apps", "server", "dist", "index.js")));
        }
        finally
        {
            for (var attempt = 0; attempt < 30 && Directory.Exists(tempRoot); attempt++)
            {
                try
                {
                    foreach (var file in Directory.EnumerateFiles(tempRoot, "*", SearchOption.AllDirectories))
                    {
                        File.SetAttributes(file, FileAttributes.Normal);
                    }
                    Directory.Delete(tempRoot, recursive: true);
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException && attempt < 29)
                {
                    Thread.Sleep(100);
                }
            }
        }
    }

    [Fact]
    public async Task CheckAndStage_Arm64_SelectsAndStagesArm64Zip_ViaSiblingAndExplicitFeedUrl_WhileX64KeepsX64Zip()
    {
        var signer = new TestEd25519KeyPair(Enumerable.Range(11, 32).Select(i => (byte)i).ToArray());

        static byte[] BuildZip(params (string EntryPath, string Content)[] entries)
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
        var x64ZipBytes = BuildZip(("HVR.exe", "x64-exe-payload"), ("package-lock.json", lockContent));
        var arm64ZipBytes = BuildZip(
            ("HVR.exe", "arm64-exe-payload"),
            ("WebView2Loader.dll", "arm64-loader-payload"),
            ("package-lock.json", lockContent));
        var x64Hash = Convert.ToHexStringLower(SHA256.HashData(x64ZipBytes));
        var arm64Hash = Convert.ToHexStringLower(SHA256.HashData(arm64ZipBytes));

        var dualManifestBytes = JsonSerializer.SerializeToUtf8Bytes(new
        {
            schemaVersion = 1,
            artifactType = "hnmo-vps-remote",
            channel = "official",
            version = "0.2.20",
            releaseDate = "2026-12-21",
            commit = "arm64abcd",
            keyId = signer.KeyId,
            lockfileSha256 = lockSha256,
            notes = new { en = "ARM64 release", vi = "Ban ARM64" },
            assets = new
            {
                windowsExe = new { file = "HVR.exe", sha256 = x64Hash, size = 100 },
                windowsZip = new { file = "HVR-Windows-x64.zip", sha256 = x64Hash, size = x64ZipBytes.Length },
                windowsArm64Zip = new { file = "HVR-Windows-arm64.zip", sha256 = arm64Hash, size = arm64ZipBytes.Length },
                linuxTar = new { file = "HVR-linux-control-plane.tar.gz", sha256 = x64Hash, size = 100 },
            },
        });
        var dualSigBytes = JsonSerializer.SerializeToUtf8Bytes(new
        {
            schemaVersion = 1,
            algorithm = "ed25519",
            keyId = signer.KeyId,
            signature = Convert.ToBase64String(signer.Sign(Encoding.UTF8.GetBytes(HvrUpdater.ManifestSignDomain).Concat(dualManifestBytes).ToArray())),
        });

        var legacyManifestBytes = JsonSerializer.SerializeToUtf8Bytes(new
        {
            schemaVersion = 1,
            artifactType = "hnmo-vps-remote",
            channel = "official",
            version = "0.2.19",
            releaseDate = "2026-12-20",
            commit = "x64only01",
            keyId = signer.KeyId,
            lockfileSha256 = lockSha256,
            notes = new { en = "Legacy x64-only release", vi = "Ban x64" },
            assets = new
            {
                windowsExe = new { file = "HVR.exe", sha256 = x64Hash, size = 100 },
                windowsZip = new { file = "HVR-Windows-x64.zip", sha256 = x64Hash, size = x64ZipBytes.Length },
                linuxTar = new { file = "HVR-linux-control-plane.tar.gz", sha256 = x64Hash, size = 100 },
            },
        });
        var legacySigBytes = JsonSerializer.SerializeToUtf8Bytes(new
        {
            schemaVersion = 1,
            algorithm = "ed25519",
            keyId = signer.KeyId,
            signature = Convert.ToBase64String(signer.Sign(Encoding.UTF8.GetBytes(HvrUpdater.ManifestSignDomain).Concat(legacyManifestBytes).ToArray())),
        });

        string? explicitFeedArm64Url = null;
        var serveLegacy = false;
        var requestedUrls = new List<string>();

        using var http = new HttpClient(new StubHandler(req =>
        {
            var url = req.RequestUri!.AbsoluteUri;
            requestedUrls.Add(url);
            return req.RequestUri.AbsolutePath switch
            {
                "/api/hvr/latest" => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(new
                    {
                        tag_name = serveLegacy ? "0.2.19" : "0.2.20",
                        key_id = signer.KeyId,
                        manifest_url = "https://cdn.example/hvr/hvr-manifest.json",
                        signature_url = "https://cdn.example/hvr/hvr-manifest.json.sig",
                        downloads = new
                        {
                            windows_zip = "https://cdn.example/hvr/HVR-Windows-x64.zip",
                            windows_exe = "https://cdn.example/hvr/HVR.exe",
                            windows_arm64_zip = explicitFeedArm64Url,
                        },
                    })),
                },
                "/hvr/hvr-manifest.json" => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(serveLegacy ? legacyManifestBytes : dualManifestBytes),
                },
                "/hvr/hvr-manifest.json.sig" => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(serveLegacy ? legacySigBytes : dualSigBytes),
                },
                "/hvr/HVR-Windows-x64.zip" => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(x64ZipBytes),
                },
                "/hvr/HVR-Windows-arm64.zip" or "/hvr/custom-arm64/HVR-Windows-arm64.zip" => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(arm64ZipBytes),
                },
                _ => new HttpResponseMessage(HttpStatusCode.NotFound),
            };
        }));

        var stageDir = Path.Combine(Path.GetTempPath(), $"hvr-arm64-test-{Guid.NewGuid():N}");
        try
        {
            // 1. Arm64 derives sibling URL from windows_zip when feed omits windows_arm64_zip
            var arm64SiblingCheck = await HvrUpdater.CheckForUpdateAsync(
                "0.2.0",
                http,
                "https://hub.example/api/hvr/latest",
                signer.PublicPem,
                targetArchitectureOverride: Architecture.Arm64);

            Assert.True(arm64SiblingCheck.Ok, arm64SiblingCheck.StatusMessage);
            Assert.True(arm64SiblingCheck.ManifestVerified);
            Assert.Equal("https://cdn.example/hvr/HVR-Windows-arm64.zip", arm64SiblingCheck.DownloadZipUrl);
            Assert.Equal(arm64Hash, arm64SiblingCheck.ExpectedZipSha256);
            Assert.Equal(arm64ZipBytes.Length, arm64SiblingCheck.ExpectedZipSize);

            var arm64Staged = await HvrUpdater.DownloadAndStageBundleAsync(arm64SiblingCheck, stageDir, http);
            Assert.True(arm64Staged.Ok, arm64Staged.Error);
            Assert.Contains("https://cdn.example/hvr/HVR-Windows-arm64.zip", requestedUrls);
            Assert.True(File.Exists(Path.Combine(stageDir, "0.2.20", "HVR-Windows-arm64.zip")));
            Assert.False(File.Exists(Path.Combine(stageDir, "0.2.20", "HVR-Windows-x64.zip")));
            Assert.Equal("arm64-exe-payload", File.ReadAllText(arm64Staged.StagedExePath!));
            Assert.Equal("arm64-loader-payload", File.ReadAllText(Path.Combine(arm64Staged.StagedDirectory!, "WebView2Loader.dll")));

            // 2. Arm64 honors explicit feed windows_arm64_zip when signed manifest contains windowsArm64Zip
            explicitFeedArm64Url = "https://cdn.example/hvr/custom-arm64/HVR-Windows-arm64.zip";
            requestedUrls.Clear();
            var arm64ExplicitCheck = await HvrUpdater.CheckForUpdateAsync(
                "0.2.0",
                http,
                "https://hub.example/api/hvr/latest",
                signer.PublicPem,
                targetArchitectureOverride: Architecture.Arm64);
            Assert.True(arm64ExplicitCheck.Ok, arm64ExplicitCheck.StatusMessage);
            Assert.Equal(explicitFeedArm64Url, arm64ExplicitCheck.DownloadZipUrl);
            var arm64ExplicitStaged = await HvrUpdater.DownloadAndStageBundleAsync(arm64ExplicitCheck, stageDir, http);
            Assert.True(arm64ExplicitStaged.Ok, arm64ExplicitStaged.Error);
            Assert.Contains(explicitFeedArm64Url, requestedUrls);

            // 3. X64 still selects HVR-Windows-x64.zip even when dual-arch manifest/feed includes ARM64
            requestedUrls.Clear();
            var x64Check = await HvrUpdater.CheckForUpdateAsync(
                "0.2.0",
                http,
                "https://hub.example/api/hvr/latest",
                signer.PublicPem,
                targetArchitectureOverride: Architecture.X64);
            Assert.True(x64Check.Ok, x64Check.StatusMessage);
            Assert.Equal("https://cdn.example/hvr/HVR-Windows-x64.zip", x64Check.DownloadZipUrl);
            Assert.Equal(x64Hash, x64Check.ExpectedZipSha256);
            Assert.Equal(x64ZipBytes.Length, x64Check.ExpectedZipSize);

            var x64Staged = await HvrUpdater.DownloadAndStageBundleAsync(x64Check, stageDir, http);
            Assert.True(x64Staged.Ok, x64Staged.Error);
            Assert.True(File.Exists(Path.Combine(stageDir, "0.2.20", "HVR-Windows-x64.zip")));
            Assert.Equal("x64-exe-payload", File.ReadAllText(x64Staged.StagedExePath!));

            // 3b. Default targetArchitectureOverride=null follows RuntimeInformation.ProcessArchitecture
            explicitFeedArm64Url = null;
            var defaultArchCheck = await HvrUpdater.CheckForUpdateAsync(
                "0.2.0",
                http,
                "https://hub.example/api/hvr/latest",
                signer.PublicPem);
            Assert.True(defaultArchCheck.Ok, defaultArchCheck.StatusMessage);
            var expectedDefaultUrl = RuntimeInformation.ProcessArchitecture == Architecture.Arm64
                ? "https://cdn.example/hvr/HVR-Windows-arm64.zip"
                : "https://cdn.example/hvr/HVR-Windows-x64.zip";
            var expectedDefaultHash = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? arm64Hash : x64Hash;
            long expectedDefaultSize = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? arm64ZipBytes.Length : x64ZipBytes.Length;
            Assert.Equal(expectedDefaultUrl, defaultArchCheck.DownloadZipUrl);
            Assert.Equal(expectedDefaultHash, defaultArchCheck.ExpectedZipSha256);
            Assert.Equal(expectedDefaultSize, defaultArchCheck.ExpectedZipSize);

            explicitFeedArm64Url = "https://cdn.example/hvr/custom-arm64/HVR-Windows-arm64.zip";
            var defaultArchExplicitCheck = await HvrUpdater.CheckForUpdateAsync(
                "0.2.0",
                http,
                "https://hub.example/api/hvr/latest",
                signer.PublicPem);
            Assert.True(defaultArchExplicitCheck.Ok, defaultArchExplicitCheck.StatusMessage);
            var expectedDefaultExplicitUrl = RuntimeInformation.ProcessArchitecture == Architecture.Arm64
                ? explicitFeedArm64Url
                : "https://cdn.example/hvr/HVR-Windows-x64.zip";
            Assert.Equal(expectedDefaultExplicitUrl, defaultArchExplicitCheck.DownloadZipUrl);
            Assert.Equal(expectedDefaultHash, defaultArchExplicitCheck.ExpectedZipSha256);
            Assert.Equal(expectedDefaultSize, defaultArchExplicitCheck.ExpectedZipSize);

            // 3d. Non-.zip download leaf falls back to architecture-appropriate archive filename
            Assert.Equal("HVR-Windows-arm64.zip", HvrUpdater.ResolveArchiveFileName("https://cdn.example/download", Architecture.Arm64));
            Assert.Equal("HVR-Windows-x64.zip", HvrUpdater.ResolveArchiveFileName("https://cdn.example/download", Architecture.X64));
            Assert.Equal("custom-arm64.zip", HvrUpdater.ResolveArchiveFileName("https://cdn.example/custom-arm64.zip", Architecture.Arm64));

            // 3c. Empty/whitespace windows_arm64_zip is treated uniformly as absent (derives sibling on Arm64, keeps x64 clean)
            foreach (var emptyArm64Url in new[] { "", "   " })
            {
                explicitFeedArm64Url = emptyArm64Url;
                var emptyFeedX64 = await HvrUpdater.CheckForUpdateAsync(
                    "0.2.0",
                    http,
                    "https://hub.example/api/hvr/latest",
                    signer.PublicPem,
                    targetArchitectureOverride: Architecture.X64);
                Assert.True(emptyFeedX64.Ok, emptyFeedX64.StatusMessage);
                Assert.Equal("https://cdn.example/hvr/HVR-Windows-x64.zip", emptyFeedX64.DownloadZipUrl);

                var emptyFeedArm64 = await HvrUpdater.CheckForUpdateAsync(
                    "0.2.0",
                    http,
                    "https://hub.example/api/hvr/latest",
                    signer.PublicPem,
                    targetArchitectureOverride: Architecture.Arm64);
                Assert.True(emptyFeedArm64.Ok, emptyFeedArm64.StatusMessage);
                Assert.Equal("https://cdn.example/hvr/HVR-Windows-arm64.zip", emptyFeedArm64.DownloadZipUrl);
            }

            // 4. Arm64 falls back safely to x64 WindowsZip on legacy releases lacking windowsArm64Zip (including when feed has empty windows_arm64_zip: "")
            explicitFeedArm64Url = "";
            serveLegacy = true;
            var fallbackCheck = await HvrUpdater.CheckForUpdateAsync(
                "0.2.0",
                http,
                "https://hub.example/api/hvr/latest",
                signer.PublicPem,
                targetArchitectureOverride: Architecture.Arm64);
            Assert.True(fallbackCheck.Ok, fallbackCheck.StatusMessage);
            Assert.Equal("https://cdn.example/hvr/HVR-Windows-x64.zip", fallbackCheck.DownloadZipUrl);
            Assert.Equal(x64Hash, fallbackCheck.ExpectedZipSha256);

            var legacyX64EmptyFeedCheck = await HvrUpdater.CheckForUpdateAsync(
                "0.2.0",
                http,
                "https://hub.example/api/hvr/latest",
                signer.PublicPem,
                targetArchitectureOverride: Architecture.X64);
            Assert.True(legacyX64EmptyFeedCheck.Ok, legacyX64EmptyFeedCheck.StatusMessage);
            Assert.Equal("https://cdn.example/hvr/HVR-Windows-x64.zip", legacyX64EmptyFeedCheck.DownloadZipUrl);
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
    public async Task CheckForUpdate_Arm64_RejectsInvalidAssetMetadataTraversalAndUnsignedFeedUrl()
    {
        var signer = new TestEd25519KeyPair(Enumerable.Range(41, 32).Select(i => (byte)i).ToArray());
        var validHash = new string('a', 64);
        var lockSha256 = new string('b', 64);

        async Task<HvrUpdateCheckResult> RunCaseAsync(
            object assetsObj,
            object downloadsObj,
            Architecture arch = Architecture.Arm64)
        {
            var manBytes = JsonSerializer.SerializeToUtf8Bytes(new
            {
                schemaVersion = 1,
                artifactType = "hnmo-vps-remote",
                channel = "official",
                version = "0.2.21",
                releaseDate = "2026-12-21",
                commit = "cafebabe",
                keyId = signer.KeyId,
                lockfileSha256 = lockSha256,
                assets = assetsObj,
            });
            var sigBytes = JsonSerializer.SerializeToUtf8Bytes(new
            {
                schemaVersion = 1,
                algorithm = "ed25519",
                keyId = signer.KeyId,
                signature = Convert.ToBase64String(signer.Sign(Encoding.UTF8.GetBytes(HvrUpdater.ManifestSignDomain).Concat(manBytes).ToArray())),
            });
            using var http = new HttpClient(new StubHandler(req => req.RequestUri!.AbsolutePath switch
            {
                "/api/hvr/latest" => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(new
                    {
                        tag_name = "0.2.21",
                        key_id = signer.KeyId,
                        manifest_url = "https://cdn.example/hvr/hvr-manifest.json",
                        signature_url = "https://cdn.example/hvr/hvr-manifest.json.sig",
                        downloads = downloadsObj,
                    })),
                },
                "/hvr/hvr-manifest.json" => new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(manBytes) },
                "/hvr/hvr-manifest.json.sig" => new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(sigBytes) },
                _ => new HttpResponseMessage(HttpStatusCode.NotFound),
            }));

            return await HvrUpdater.CheckForUpdateAsync(
                "0.2.0",
                http,
                "https://hub.example/api/hvr/latest",
                signer.PublicPem,
                targetArchitectureOverride: arch);
        }

        // Bad SHA-256 on windowsArm64Zip
        var badHash = await RunCaseAsync(
            new
            {
                windowsExe = new { file = "HVR.exe", sha256 = validHash, size = 10 },
                windowsZip = new { file = "HVR-Windows-x64.zip", sha256 = validHash, size = 20 },
                windowsArm64Zip = new { file = "HVR-Windows-arm64.zip", sha256 = "not-hex", size = 30 },
                linuxTar = new { file = "HVR-linux-control-plane.tar.gz", sha256 = validHash, size = 40 },
            },
            new { windows_zip = "https://cdn.example/hvr/HVR-Windows-x64.zip" });
        Assert.False(badHash.Ok);
        Assert.False(badHash.ManifestVerified);

        // Zero / negative / oversized (> 250 MiB) size on windowsArm64Zip and windowsZip
        const long oversizedBytes = (250L * 1024 * 1024) + 1;
        var badSize = await RunCaseAsync(
            new
            {
                windowsExe = new { file = "HVR.exe", sha256 = validHash, size = 10 },
                windowsZip = new { file = "HVR-Windows-x64.zip", sha256 = validHash, size = 20 },
                windowsArm64Zip = new { file = "HVR-Windows-arm64.zip", sha256 = validHash, size = 0 },
                linuxTar = new { file = "HVR-linux-control-plane.tar.gz", sha256 = validHash, size = 40 },
            },
            new { windows_zip = "https://cdn.example/hvr/HVR-Windows-x64.zip" });
        Assert.False(badSize.Ok);

        var oversizedArm64 = await RunCaseAsync(
            new
            {
                windowsExe = new { file = "HVR.exe", sha256 = validHash, size = 10 },
                windowsZip = new { file = "HVR-Windows-x64.zip", sha256 = validHash, size = 20 },
                windowsArm64Zip = new { file = "HVR-Windows-arm64.zip", sha256 = validHash, size = oversizedBytes },
                linuxTar = new { file = "HVR-linux-control-plane.tar.gz", sha256 = validHash, size = 40 },
            },
            new { windows_zip = "https://cdn.example/hvr/HVR-Windows-x64.zip" });
        Assert.False(oversizedArm64.Ok);

        var badWindowsZipFile = await RunCaseAsync(
            new
            {
                windowsExe = new { file = "HVR.exe", sha256 = validHash, size = 10 },
                windowsZip = new { file = "../evil.zip", sha256 = validHash, size = 20 },
                linuxTar = new { file = "HVR-linux-control-plane.tar.gz", sha256 = validHash, size = 40 },
            },
            new { windows_zip = "https://cdn.example/hvr/HVR-Windows-x64.zip" },
            arch: Architecture.X64);
        Assert.False(badWindowsZipFile.Ok);

        var oversizedWindowsZip = await RunCaseAsync(
            new
            {
                windowsExe = new { file = "HVR.exe", sha256 = validHash, size = 10 },
                windowsZip = new { file = "HVR-Windows-x64.zip", sha256 = validHash, size = oversizedBytes },
                linuxTar = new { file = "HVR-linux-control-plane.tar.gz", sha256 = validHash, size = 40 },
            },
            new { windows_zip = "https://cdn.example/hvr/HVR-Windows-x64.zip" },
            arch: Architecture.X64);
        Assert.False(oversizedWindowsZip.Ok);

        // Trailing newline rejections (\z instead of $) on sha256 and filenames
        var trailingNewlineHash = await RunCaseAsync(
            new
            {
                windowsExe = new { file = "HVR.exe", sha256 = validHash, size = 10 },
                windowsZip = new { file = "HVR-Windows-x64.zip", sha256 = validHash, size = 20 },
                windowsArm64Zip = new { file = "HVR-Windows-arm64.zip", sha256 = validHash + "\n", size = 30 },
                linuxTar = new { file = "HVR-linux-control-plane.tar.gz", sha256 = validHash, size = 40 },
            },
            new { windows_zip = "https://cdn.example/hvr/HVR-Windows-x64.zip" });
        Assert.False(trailingNewlineHash.Ok);

        // Filename traversal / slash / non-.zip / newline rejections
        foreach (var badFile in new[] { "../evil.zip", "sub/HVR-Windows-arm64.zip", "sub\\HVR.zip", "HVR..zip", "HVR-Windows-arm64.exe", ".zip", "HVR-Windows-arm64.zip\n", " HVR-Windows-arm64.zip" })
        {
            var badFileRes = await RunCaseAsync(
                new
                {
                    windowsExe = new { file = "HVR.exe", sha256 = validHash, size = 10 },
                    windowsZip = new { file = "HVR-Windows-x64.zip", sha256 = validHash, size = 20 },
                    windowsArm64Zip = new { file = badFile, sha256 = validHash, size = 30 },
                    linuxTar = new { file = "HVR-linux-control-plane.tar.gz", sha256 = validHash, size = 40 },
                },
                new { windows_zip = "https://cdn.example/hvr/HVR-Windows-x64.zip" });
            Assert.False(badFileRes.Ok, $"Expected rejection for filename '{badFile}'");
        }

        // Feed provides windows_arm64_zip without signed manifest.assets.windowsArm64Zip -> fail closed
        var unsignedFeedArm64 = await RunCaseAsync(
            new
            {
                windowsExe = new { file = "HVR.exe", sha256 = validHash, size = 10 },
                windowsZip = new { file = "HVR-Windows-x64.zip", sha256 = validHash, size = 20 },
                linuxTar = new { file = "HVR-linux-control-plane.tar.gz", sha256 = validHash, size = 40 },
            },
            new
            {
                windows_zip = "https://cdn.example/hvr/HVR-Windows-x64.zip",
                windows_arm64_zip = "https://evil.example/HVR-Windows-arm64.zip",
            });
        Assert.False(unsignedFeedArm64.Ok);
        Assert.Contains("windowsArm64Zip", unsignedFeedArm64.StatusMessage, StringComparison.OrdinalIgnoreCase);

        // Feed provides unsafe non-HTTPS windows_arm64_zip -> fail closed
        var insecureFeedArm64 = await RunCaseAsync(
            new
            {
                windowsExe = new { file = "HVR.exe", sha256 = validHash, size = 10 },
                windowsZip = new { file = "HVR-Windows-x64.zip", sha256 = validHash, size = 20 },
                windowsArm64Zip = new { file = "HVR-Windows-arm64.zip", sha256 = validHash, size = 30 },
                linuxTar = new { file = "HVR-linux-control-plane.tar.gz", sha256 = validHash, size = 40 },
            },
            new
            {
                windows_zip = "https://cdn.example/hvr/HVR-Windows-x64.zip",
                windows_arm64_zip = "http://cdn.example/hvr/HVR-Windows-arm64.zip",
            });
        Assert.False(insecureFeedArm64.Ok);

        // Un-derivable sibling URL (query string or trailing slash) -> fail closed on Arm64
        foreach (var badBase in new[] { "https://cdn.example/hvr/", "https://cdn.example/download?asset=win" })
        {
            var badSiblingRes = await RunCaseAsync(
                new
                {
                    windowsExe = new { file = "HVR.exe", sha256 = validHash, size = 10 },
                    windowsZip = new { file = "HVR-Windows-x64.zip", sha256 = validHash, size = 20 },
                    windowsArm64Zip = new { file = "HVR-Windows-arm64.zip", sha256 = validHash, size = 30 },
                    linuxTar = new { file = "HVR-linux-control-plane.tar.gz", sha256 = validHash, size = 40 },
                },
                new { windows_zip = badBase });
            Assert.False(badSiblingRes.Ok, $"Expected sibling failure for base URL '{badBase}'");
        }
    }
}
