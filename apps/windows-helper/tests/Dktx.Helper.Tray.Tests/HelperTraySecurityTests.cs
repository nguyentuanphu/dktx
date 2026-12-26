using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Dktx.Helper.Core;
using Dktx.Helper.Tray;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Xunit;

namespace Dktx.Helper.Tray.Tests;

[SupportedOSPlatform("windows")]
public sealed class HelperTraySecurityTests : IDisposable
{
    private readonly string _tempRoot;

    public HelperTraySecurityTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"dktx-tray-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        try
        {
            RestoreOwnerWriteAccess(_tempRoot);
            if (Directory.Exists(_tempRoot))
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
        }
        catch
        {
            // Best-effort cleanup.
        }
    }

    [Fact]
    public async Task LoopbackServer_EraseLocalData_RequiresValidPairingToken()
    {
        var dataDir = Path.Combine(_tempRoot, "hvr-data");
        Directory.CreateDirectory(dataDir);
        var protector = new TestMockProtector();
        var vault = new LocalKeyVault(Path.Combine(dataDir, "keys.vault.json"), protector);

        const string pairingToken = "pair-test-token-value-123456";
        var eraseCalls = 0;
        var consentRequests = 0;

        await using var server = new LoopbackServer(
            port: 0,
            vault: vault,
            getPairingToken: () => pairingToken,
            getOriginPolicy: () => new OriginPolicyOptions
            {
                AllowedOrigins = ["http://localhost:3410"],
                AllowLoopbackOrigins = false,
                AllowTailscaleHttpsOrigins = false,
                AllowMissingOrigin = false,
            },
            requestConsentAsync: (req, _) =>
            {
                if (req.Kind == HelperConsentKind.EraseLocalData)
                {
                    consentRequests++;
                }
                return Task.FromResult(true);
            },
            launchRdpAsync: (_, _, _) => Task.CompletedTask,
            hostKeyVerifier: _ => false,
            eraseLocalDataAsync: _ =>
            {
                eraseCalls++;
                return Task.FromResult((true, "Erased ok."));
            });

        server.Start();
        using var http = new HttpClient();
        var url = $"http://127.0.0.1:{server.ListeningPort}/api/security/erase-local-data";

        // 1. Missing pairing token -> 401 and erase handler is never called
        using (var noTokenReq = new HttpRequestMessage(HttpMethod.Post, url))
        {
            noTokenReq.Headers.TryAddWithoutValidation("Origin", "http://localhost:3410");
            using var res = await http.SendAsync(noTokenReq);
            Assert.Equal(HttpStatusCode.Unauthorized, res.StatusCode);
            Assert.Equal(0, consentRequests);
            Assert.Equal(0, eraseCalls);
        }

        // 2. Wrong pairing token -> 401 and erase handler is never called
        using (var wrongReq = new HttpRequestMessage(HttpMethod.Post, url))
        {
            wrongReq.Headers.TryAddWithoutValidation("Origin", "http://localhost:3410");
            wrongReq.Headers.TryAddWithoutValidation("X-Dktx-Pairing-Token", "wrong-token");
            using var res = await http.SendAsync(wrongReq);
            Assert.Equal(HttpStatusCode.Unauthorized, res.StatusCode);
            Assert.Equal(0, consentRequests);
            Assert.Equal(0, eraseCalls);
        }

        // 3. Valid pairing token -> consent + 200
        using (var validReq = new HttpRequestMessage(HttpMethod.Post, url))
        {
            validReq.Headers.TryAddWithoutValidation("Origin", "http://localhost:3410");
            validReq.Headers.TryAddWithoutValidation("X-Dktx-Pairing-Token", pairingToken);
            using var res = await http.SendAsync(validReq);
            Assert.Equal(HttpStatusCode.OK, res.StatusCode);
            Assert.Equal(1, consentRequests);
            Assert.Equal(1, eraseCalls);
        }
    }

    [Fact]
    public void HelperConfigStore_DoesNotCrashWhenAclBlocked_AndErasesCurrentLegacyAndServerData()
    {
        var blockedDir = Path.Combine(_tempRoot, "blocked-hvr");
        // Occupy the data-dir path with a file so ACL setup fails deterministically on startup without crashing
        File.WriteAllText(blockedDir, "blocking-non-directory");

        try
        {
            // Constructor must NOT throw even if ACL enforcement fails on startup
            var storeWithBlockedAcl = new HelperConfigStore(
                blockedDir,
                new TestMockProtector(),
                legacyDataDirectory: string.Empty,
                serverDataDirectory: Path.Combine(blockedDir, "server-data"));

            Assert.True(storeWithBlockedAcl.HasStartupAclWarning);
            Assert.False(string.IsNullOrWhiteSpace(storeWithBlockedAcl.StartupAclWarningEn));
            Assert.False(string.IsNullOrWhiteSpace(storeWithBlockedAcl.StartupAclWarningVi));

            // Removing the blocker allows Fix Permissions (EnforceUserOnlyDirectoryPermissions) to succeed and clear the warning
            File.Delete(blockedDir);
            var repaired = storeWithBlockedAcl.EnforceUserOnlyDirectoryPermissions();
            Assert.True(repaired.UserOnly, string.Join(" | ", repaired.Issues));
            Assert.False(storeWithBlockedAcl.HasStartupAclWarning);
        }
        finally
        {
            if (File.Exists(blockedDir)) File.Delete(blockedDir);
            RestoreOwnerWriteAccess(blockedDir);
        }

        // Complete local erase across current HVR-Remote, legacy dktx-helper, and server-data
        var hvrDir = Path.Combine(_tempRoot, "HVR-Remote");
        var legacyDir = Path.Combine(_tempRoot, "dktx-helper");
        var serverDataDir = Path.Combine(hvrDir, "server-data");
        Directory.CreateDirectory(legacyDir);
        File.WriteAllText(Path.Combine(legacyDir, "settings.json"), "{\"legacy\":true}");

        var store = new HelperConfigStore(hvrDir, new TestMockProtector(), legacyDir, serverDataDir);
        Directory.CreateDirectory(serverDataDir);
        var dbFile = Path.Combine(serverDataDir, "dktx.sqlite");
        var walFile = Path.Combine(serverDataDir, "dktx.sqlite-wal");
        var masterKey = Path.Combine(serverDataDir, "master.key");
        File.WriteAllText(dbFile, "sqlite-stub");
        File.WriteAllText(walFile, "wal-stub");
        File.WriteAllText(masterKey, "key-stub");

        var removed = store.EraseAllLocalData();
        Assert.True(removed >= 4);
        Assert.False(File.Exists(dbFile));
        Assert.False(File.Exists(walFile));
        Assert.False(File.Exists(masterKey));
        Assert.False(Directory.Exists(legacyDir));
    }

    [Fact]
    public async Task LocalServerManager_MigrationFailurePreservesOldFolderWithEnViWarning_AndEraseWipesWorkspaceDataWithGuards()
    {
        var wsRoot = Path.Combine(_tempRoot, "fake-workspace");
        Directory.CreateDirectory(Path.Combine(wsRoot, "apps", "server", "dist", "src"));
        Directory.CreateDirectory(Path.Combine(wsRoot, "apps", "web", "dist"));
        Directory.CreateDirectory(Path.Combine(wsRoot, "packages", "shared"));
        Directory.CreateDirectory(Path.Combine(wsRoot, "node_modules"));
        File.WriteAllText(Path.Combine(wsRoot, "apps", "server", "package.json"), "{}");
        File.WriteAllText(Path.Combine(wsRoot, "packages", "shared", "package.json"), "{}");
        File.WriteAllText(Path.Combine(wsRoot, "apps", "server", "dist", "src", "index.js"), "// stub");
        File.WriteAllText(Path.Combine(wsRoot, "apps", "web", "dist", "index.html"), "<html></html>");

        var legacyWsDataDir = Path.Combine(wsRoot, "data");
        Directory.CreateDirectory(legacyWsDataDir);
        var dbPath = Path.Combine(legacyWsDataDir, "dktx.sqlite");
        var walPath = Path.Combine(legacyWsDataDir, "dktx.sqlite-wal");
        var keyPath = Path.Combine(legacyWsDataDir, "master.key");
        var tokenPath = Path.Combine(legacyWsDataDir, "bootstrap.token");
        File.WriteAllText(dbPath, "legacy-sqlite-db");
        File.WriteAllText(walPath, "legacy-wal");
        File.WriteAllText(keyPath, "legacy-master-key");
        File.WriteAllText(tokenPath, "legacy-bootstrap-token");

        var hvrDir = Path.Combine(_tempRoot, "HVR-Remote-Mig");
        var serverDataDir = Path.Combine(hvrDir, "server-data");

        // Allocate guaranteed unused loopback port so EnsureRunningAsync reaches local migration
        int unusedPort;
        using (var probeListener = new TcpListener(IPAddress.Loopback, 0))
        {
            probeListener.Start();
            unusedPort = ((IPEndPoint)probeListener.LocalEndpoint).Port;
        }

        using (var lockStream = new FileStream(keyPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            using var serverMgr = new LocalServerManager();
            var (ok, msg) = await serverMgr.EnsureRunningAsync(unusedPort, wsRoot, serverDataDir);
            Assert.False(ok);
            Assert.False(string.IsNullOrWhiteSpace(serverMgr.LastMigrationWarningEn));
            Assert.False(string.IsNullOrWhiteSpace(serverMgr.LastMigrationWarningVi));
            Assert.Contains("untouched", msg, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("giữ nguyên", msg, StringComparison.OrdinalIgnoreCase);
            Assert.True(File.Exists(dbPath));
            Assert.True(File.Exists(keyPath));
            Assert.False(File.Exists(Path.Combine(serverDataDir, "dktx.sqlite")));
        }

        // Attach an external junction inside <workspaceRoot>\data and run HelperConfigStore.EraseAllLocalData()
        var outsideDir = Path.Combine(_tempRoot, "outside-keep");
        Directory.CreateDirectory(outsideDir);
        var outsideFile = Path.Combine(outsideDir, "keep.txt");
        File.WriteAllText(outsideFile, "MUST-SURVIVE");

        var linkedInside = Path.Combine(legacyWsDataDir, "linked-outside");
        var psi = new ProcessStartInfo
        {
            FileName = "cmd.exe",
            Arguments = $"/d /c mklink /J \"{linkedInside}\" \"{outsideDir}\"",
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        using (var p = Process.Start(psi)!)
        {
            p.WaitForExit(5000);
            Assert.Equal(0, p.ExitCode);
        }

        var store = new HelperConfigStore(hvrDir, new TestMockProtector(), legacyDataDirectory: string.Empty, serverDataDirectory: serverDataDir);
        store.SetWorkspacePath(wsRoot);
        Assert.Equal(Path.GetFullPath(legacyWsDataDir), store.GetLegacyWorkspaceServerDataDirectory());

        var removed = store.EraseAllLocalData();
        Assert.True(removed >= 4);
        Assert.False(File.Exists(dbPath));
        Assert.False(File.Exists(walPath));
        Assert.False(File.Exists(keyPath));
        Assert.False(File.Exists(tokenPath));
        Assert.False(Directory.Exists(legacyWsDataDir));
        Assert.Equal("MUST-SURVIVE", File.ReadAllText(outsideFile));
    }

    [Fact]
    public async Task LocalServerManager_DetectLocalHnmo_ProbesV2StatusAndClassicAdminPort()
    {
        var handler = new StubHnmoProbeHandler(req =>
        {
            var uri = req.RequestUri!;
            if (uri.Port == 8080 && uri.AbsolutePath == "/api/control/v2/status")
            {
                const string v2Json = """
                    {
                      "apiVersion": "v2",
                      "version": "1.0.9",
                      "adminUrl": "http://127.0.0.1:8095",
                      "websiteAdminPath": "adminpanel",
                      "healthy": true,
                      "uptimeSeconds": 100,
                      "disk": { "freeBytes": 1000, "totalBytes": 2000, "saveBytes": 100, "lowDiskWarning": false },
                      "lastBackupUtc": null,
                      "crashWatch": { "autoRestartOnCrash": true, "unacknowledgedCount": 0, "totalIncidents": 0 },
                      "updateAvailable": false,
                      "hostWindow": {
                        "maintenance": false,
                        "weekendBoost": false,
                        "scheduledRestart": { "active": false, "minutes": null, "targetUtc": null, "remainingSeconds": null }
                      },
                      "realms": [
                        { "realm": "s6", "displayName": "Season 6.3", "enabled": true, "running": true, "webReady": true, "desktopReady": true, "state": "ready", "onlineCount": 1, "connectServerPort": 44406, "adminPort": 8095 },
                        { "realm": "s9", "displayName": "Season 9", "enabled": true, "running": true, "webReady": true, "desktopReady": true, "state": "ready", "onlineCount": 1, "connectServerPort": 44506, "adminPort": 8096 },
                        { "realm": "arena", "displayName": "Arena", "enabled": true, "running": true, "webReady": true, "desktopReady": true, "state": "ready", "onlineCount": 1, "connectServerPort": 44606, "adminPort": 8097 },
                        { "realm": "classic", "displayName": "Classic 0.97d", "enabled": true, "running": true, "webReady": true, "desktopReady": true, "state": "ready", "onlineCount": 1, "connectServerPort": 44706, "adminPort": 8098 }
                      ]
                    }
                    """;
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(v2Json, System.Text.Encoding.UTF8, "application/json"),
                };
            }

            if (uri.Port == 8098)
            {
                return new HttpResponseMessage(HttpStatusCode.OK);
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var result = await LocalServerManager.DetectLocalHnmoAsync(handler);

        Assert.True(result.Found);
        Assert.Contains("http://127.0.0.1:8080", result.BridgeUrls);
        Assert.Contains("http://127.0.0.1:8098", result.AdminUrls);
        Assert.Contains(handler.RequestedPaths, p => p == "8080:/api/control/v2/status");
        Assert.Contains(handler.RequestedPaths, p => p == "8098:/");
    }

    [Fact]
    public async Task LoopbackServer_ImportSshKey_ProtectsKeyAtRestAndReturnsOnlyFingerprint()
    {
        var dataDir = Path.Combine(_tempRoot, "hvr-import-test");
        Directory.CreateDirectory(dataDir);
        var protector = new TestMockProtector();
        var vaultPath = Path.Combine(dataDir, "keys.vault.json");
        var vault = new LocalKeyVault(vaultPath, protector);
        const string pairingToken = "pair-import-test-token-123456";

        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var pemKey = rsa.ExportRSAPrivateKeyPem();

        var allowConsent = true;
        await using var server = new LoopbackServer(
            port: 0,
            vault: vault,
            getPairingToken: () => pairingToken,
            getOriginPolicy: () => new OriginPolicyOptions
            {
                AllowedOrigins = ["http://localhost:3410"],
                AllowLoopbackOrigins = false,
                AllowTailscaleHttpsOrigins = false,
                AllowMissingOrigin = false,
            },
            requestConsentAsync: (req, _) => Task.FromResult(allowConsent),
            launchRdpAsync: (_, _, _) => Task.CompletedTask,
            hostKeyVerifier: _ => false);

        server.Start();
        using var http = new HttpClient();
        var importUrl = $"http://127.0.0.1:{server.ListeningPort}/api/keys/import";

        // 1. Denied consent -> 403 and vault stays empty
        allowConsent = false;
        using (var deniedReq = new HttpRequestMessage(HttpMethod.Post, importUrl))
        {
            deniedReq.Headers.TryAddWithoutValidation("Origin", "http://localhost:3410");
            deniedReq.Headers.TryAddWithoutValidation("X-Dktx-Pairing-Token", pairingToken);
            deniedReq.Content = new StringContent(
                System.Text.Json.JsonSerializer.Serialize(new { label = "oracle-key", privateKeyContent = pemKey }),
                System.Text.Encoding.UTF8,
                "application/json");
            using var res = await http.SendAsync(deniedReq);
            Assert.Equal(HttpStatusCode.Forbidden, res.StatusCode);
            Assert.Empty(vault.ListKeys());
        }

        // 2. Approved consent -> 201 with SHA256 fingerprint only, never returns privateKey
        allowConsent = true;
        using (var okReq = new HttpRequestMessage(HttpMethod.Post, importUrl))
        {
            okReq.Headers.TryAddWithoutValidation("Origin", "http://localhost:3410");
            okReq.Headers.TryAddWithoutValidation("X-Dktx-Pairing-Token", pairingToken);
            okReq.Content = new StringContent(
                System.Text.Json.JsonSerializer.Serialize(new { label = "oracle-key", privateKeyContent = pemKey }),
                System.Text.Encoding.UTF8,
                "application/json");
            using var res = await http.SendAsync(okReq);
            Assert.Equal(HttpStatusCode.Created, res.StatusCode);
            var body = await res.Content.ReadAsStringAsync();
            Assert.Contains("SHA256:", body, StringComparison.Ordinal);
            Assert.DoesNotContain("BEGIN RSA PRIVATE KEY", body, StringComparison.Ordinal);
        }

        var diskText = await File.ReadAllTextAsync(vaultPath);
        Assert.DoesNotContain("BEGIN RSA PRIVATE KEY", diskText, StringComparison.Ordinal);
        Assert.Single(vault.ListKeys());
    }

    [Fact]
    public async Task LoopbackServer_DeleteSshKey_RequiresConsentAndRefusesWhenDenied()
    {
        var dataDir = Path.Combine(_tempRoot, "hvr-delete-consent-test");
        Directory.CreateDirectory(dataDir);
        var protector = new TestMockProtector();
        var vault = new LocalKeyVault(Path.Combine(dataDir, "keys.vault.json"), protector);
        using var rsa = RSA.Create(2048);
        var imported = vault.ImportKey("del-target-key", rsa.ExportRSAPrivateKeyPem());

        const string pairingToken = "pair-delete-test-token-123456";
        var allowDeleteConsent = false;
        HelperConsentKind? lastConsentKind = null;

        await using var server = new LoopbackServer(
            port: 0,
            vault: vault,
            getPairingToken: () => pairingToken,
            getOriginPolicy: () => new OriginPolicyOptions
            {
                AllowedOrigins = ["http://localhost:3410"],
                AllowLoopbackOrigins = false,
                AllowTailscaleHttpsOrigins = false,
                AllowMissingOrigin = false,
            },
            requestConsentAsync: (req, _) =>
            {
                lastConsentKind = req.Kind;
                return Task.FromResult(allowDeleteConsent);
            },
            launchRdpAsync: (_, _, _) => Task.CompletedTask,
            hostKeyVerifier: _ => false);

        server.Start();
        using var http = new HttpClient();
        var deleteUrl = $"http://127.0.0.1:{server.ListeningPort}/keys/delete";

        // 1. Denied consent -> 403 and key stays in vault
        using (var deniedReq = new HttpRequestMessage(HttpMethod.Post, deleteUrl))
        {
            deniedReq.Headers.TryAddWithoutValidation("Origin", "http://localhost:3410");
            deniedReq.Headers.TryAddWithoutValidation("X-Dktx-Pairing-Token", pairingToken);
            deniedReq.Content = new StringContent(
                JsonSerializer.Serialize(new { id = imported.Id }),
                Encoding.UTF8,
                "application/json");
            using var res = await http.SendAsync(deniedReq);
            Assert.Equal(HttpStatusCode.Forbidden, res.StatusCode);
            Assert.Equal(HelperConsentKind.DeleteSshKey, lastConsentKind);
            Assert.Single(vault.ListKeys());
        }

        // 2. Approved consent -> 200 and key removed from vault
        allowDeleteConsent = true;
        using (var okReq = new HttpRequestMessage(HttpMethod.Post, deleteUrl))
        {
            okReq.Headers.TryAddWithoutValidation("Origin", "http://localhost:3410");
            okReq.Headers.TryAddWithoutValidation("X-Dktx-Pairing-Token", pairingToken);
            okReq.Content = new StringContent(
                JsonSerializer.Serialize(new { id = imported.Id }),
                Encoding.UTF8,
                "application/json");
            using var res = await http.SendAsync(okReq);
            Assert.Equal(HttpStatusCode.OK, res.StatusCode);
            Assert.Empty(vault.ListKeys());
        }
    }

    [Fact]
    public async Task LoopbackServer_SshWebSocket_RequiresSignedServerTicketAndRejectsBrowserTargets()
    {
        var dataDir = Path.Combine(_tempRoot, "hvr-ssh-ticket-test");
        Directory.CreateDirectory(dataDir);
        var protector = new TestMockProtector();
        var vault = new LocalKeyVault(Path.Combine(dataDir, "keys.vault.json"), protector);
        using var rsa = RSA.Create(2048);
        var imported = vault.ImportKey("ws-test-key", rsa.ExportRSAPrivateKeyPem());

        var gen = new Ed25519KeyPairGenerator();
        gen.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
        var kp = gen.GenerateKeyPair();
        var priv = (Ed25519PrivateKeyParameters)kp.Private;
        var rawPub = ((Ed25519PublicKeyParameters)kp.Public).GetEncoded();
        var spkiDer = new byte[Ed25519Verifier.SpkiHeader.Length + 32];
        Buffer.BlockCopy(Ed25519Verifier.SpkiHeader, 0, spkiDer, 0, Ed25519Verifier.SpkiHeader.Length);
        Buffer.BlockCopy(rawPub, 0, spkiDer, Ed25519Verifier.SpkiHeader.Length, 32);
        var keyId = Convert.ToHexStringLower(SHA256.HashData(spkiDer).AsSpan(0, 8));

        const string pairingToken = "pair-ws-ticket-test-token-123456";
        HelperConsentRequest? observedConsent = null;

        await using var server = new LoopbackServer(
            port: 0,
            vault: vault,
            getPairingToken: () => pairingToken,
            getOriginPolicy: () => new OriginPolicyOptions
            {
                AllowedOrigins = ["http://localhost:3410"],
                AllowLoopbackOrigins = false,
                AllowTailscaleHttpsOrigins = false,
                AllowMissingOrigin = false,
            },
            requestConsentAsync: (req, _) =>
            {
                observedConsent = req;
                // Deny actual SSH dial after ticket verification so no real TCP connect occurs in test
                return Task.FromResult(false);
            },
            launchRdpAsync: (_, _, _) => Task.CompletedTask,
            hostKeyVerifier: _ => false,
            trustedTicketPublicKeys: new Dictionary<string, byte[]>(StringComparer.Ordinal)
            {
                [keyId] = rawPub,
            });

        server.Start();

        async Task<string> ConnectAndReadErrorAsync(object initPayload)
        {
            using var ws = new ClientWebSocket();
            ws.Options.SetRequestHeader("Origin", "http://localhost:3410");
            var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var nonce = Guid.NewGuid().ToString("N");
            var sig = PairingSecurity.ComputeWsConnectSignatureHex(pairingToken, "/ws/ssh", ts, nonce);
            var uri = new Uri($"ws://127.0.0.1:{server.ListeningPort}/ws/ssh?ts={ts}&nonce={nonce}&sig={sig}");
            await ws.ConnectAsync(uri, CancellationToken.None);
            var json = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(initPayload));
            await ws.SendAsync(json, WebSocketMessageType.Text, endOfMessage: true, CancellationToken.None);
            var buf = new byte[4096];
            var r = await ws.ReceiveAsync(buf, CancellationToken.None);
            return Encoding.UTF8.GetString(buf, 0, r.Count);
        }

        // 1. Browser supplying host/port/username/instanceId without server ticket must be rejected
        var browserTargetErr = await ConnectAndReadErrorAsync(new
        {
            instanceId = "inst-browser",
            host = "100.64.0.99",
            port = 22,
            username = "root",
            keyId = imported.Id,
        });
        Assert.Contains("must not be supplied by the browser", browserTargetErr, StringComparison.OrdinalIgnoreCase);
        Assert.Null(observedConsent);

        // 2. Signed ticket with server-chosen host passes validation and reaches tray consent with server host
        var nowSec = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var claims = new HelperSshTicketClaims
        {
            Version = 1,
            Jti = "ws-jti-1",
            KeyId = keyId,
            SubjectUserId = "u-1",
            LoginName = "operator1",
            Role = "Operator",
            InstanceId = "inst-srv-1",
            DisplayName = "server-chosen-box",
            Host = "100.64.10.77",
            Port = 2222,
            Username = "opc",
            IssuedAtUnixSeconds = nowSec,
            ExpiresAtUnixSeconds = nowSec + 60,
        };
        static string B64Url(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var payloadB64 = B64Url(JsonSerializer.SerializeToUtf8Bytes(claims));
        var msg = Encoding.UTF8.GetBytes($"{HelperSshTicketValidator.TicketSignDomain}{payloadB64}");
        var signer = new Ed25519Signer();
        signer.Init(true, priv);
        signer.BlockUpdate(msg, 0, msg.Length);
        var ticket = $"{payloadB64}.{B64Url(signer.GenerateSignature())}";

        var validErr = await ConnectAndReadErrorAsync(new
        {
            ticket,
            keyId = imported.Id,
            cols = 100,
            rows = 30,
        });
        Assert.NotNull(observedConsent);
        Assert.Equal("100.64.10.77", observedConsent!.Host);
        Assert.Equal(2222, observedConsent.Port);
        Assert.Equal("opc", observedConsent.Username);
        Assert.Equal("inst-srv-1", observedConsent.InstanceId);
        Assert.Contains("denied", validErr, StringComparison.OrdinalIgnoreCase);

        // 3. Replaying the same ticket is blocked before consent
        observedConsent = null;
        var replayErr = await ConnectAndReadErrorAsync(new
        {
            ticket,
            keyId = imported.Id,
        });
        Assert.Null(observedConsent);
        Assert.Contains("already been used", replayErr, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task LoopbackServer_AdminTunnel_RequiresSignedAdminTunnelTicketAndRejectsBrowserTargets()
    {
        var dataDir = Path.Combine(_tempRoot, "hvr-admin-tunnel-test");
        Directory.CreateDirectory(dataDir);
        var protector = new TestMockProtector();
        var vault = new LocalKeyVault(Path.Combine(dataDir, "keys.vault.json"), protector);
        using var rsa = RSA.Create(2048);
        var imported = vault.ImportKey("tunnel-test-key", rsa.ExportRSAPrivateKeyPem());

        var gen = new Ed25519KeyPairGenerator();
        gen.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
        var kp = gen.GenerateKeyPair();
        var priv = (Ed25519PrivateKeyParameters)kp.Private;
        var rawPub = ((Ed25519PublicKeyParameters)kp.Public).GetEncoded();
        var spkiDer = new byte[Ed25519Verifier.SpkiHeader.Length + 32];
        Buffer.BlockCopy(Ed25519Verifier.SpkiHeader, 0, spkiDer, 0, Ed25519Verifier.SpkiHeader.Length);
        Buffer.BlockCopy(rawPub, 0, spkiDer, Ed25519Verifier.SpkiHeader.Length, 32);
        var keyId = Convert.ToHexStringLower(SHA256.HashData(spkiDer).AsSpan(0, 8));

        const string pairingToken = "pair-admin-tunnel-test-123456";
        HelperConsentRequest? observedConsent = null;

        await using var server = new LoopbackServer(
            port: 0,
            vault: vault,
            getPairingToken: () => pairingToken,
            getOriginPolicy: () => new OriginPolicyOptions
            {
                AllowedOrigins = ["http://localhost:3410"],
                AllowLoopbackOrigins = false,
                AllowTailscaleHttpsOrigins = false,
                AllowMissingOrigin = false,
            },
            requestConsentAsync: (req, _) =>
            {
                observedConsent = req;
                return Task.FromResult(false);
            },
            launchRdpAsync: (_, _, _) => Task.CompletedTask,
            hostKeyVerifier: _ => false,
            trustedTicketPublicKeys: new Dictionary<string, byte[]>(StringComparer.Ordinal)
            {
                [keyId] = rawPub,
            });

        server.Start();
        using var http = new HttpClient();
        var tunnelUrl = $"http://127.0.0.1:{server.ListeningPort}/api/admin-tunnel";

        async Task<(HttpStatusCode Status, string Body)> PostTunnelAsync(object payload)
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, tunnelUrl);
            req.Headers.TryAddWithoutValidation("Origin", "http://localhost:3410");
            req.Headers.TryAddWithoutValidation("X-Dktx-Pairing-Token", pairingToken);
            req.Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
            using var res = await http.SendAsync(req);
            return (res.StatusCode, await res.Content.ReadAsStringAsync());
        }

        // 1. Browser supplying host/sshPort/username/remoteAdminPort directly is forbidden
        var (badStatus, badBody) = await PostTunnelAsync(new
        {
            instanceId = "inst-browser",
            host = "100.64.0.99",
            sshPort = 22,
            username = "root",
            remoteAdminPort = 8095,
            keyId = imported.Id,
        });
        Assert.Equal(HttpStatusCode.Forbidden, badStatus);
        Assert.Contains("must not be supplied by the browser", badBody, StringComparison.OrdinalIgnoreCase);
        Assert.Null(observedConsent);

        static string B64Url(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        string MakeTicket(string jti, string purpose, int? remoteAdminPort)
        {
            var nowSec = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var claims = new HelperSshTicketClaims
            {
                Version = 1,
                Jti = jti,
                KeyId = keyId,
                Purpose = purpose,
                SubjectUserId = "u-1",
                LoginName = "admin",
                Role = "Administrator",
                InstanceId = "inst-srv-tunnel",
                DisplayName = "server-hnmo-box",
                Host = "100.64.10.88",
                Port = 2222,
                Username = "ubuntu",
                RemoteAdminPort = remoteAdminPort,
                IssuedAtUnixSeconds = nowSec,
                ExpiresAtUnixSeconds = nowSec + 60,
            };
            var p = B64Url(JsonSerializer.SerializeToUtf8Bytes(claims));
            var msg = Encoding.UTF8.GetBytes($"{HelperSshTicketValidator.TicketSignDomain}{p}");
            var signer = new Ed25519Signer();
            signer.Init(true, priv);
            signer.BlockUpdate(msg, 0, msg.Length);
            return $"{p}.{B64Url(signer.GenerateSignature())}";
        }

        // 2. Plain 'ssh' ticket is rejected for admin_tunnel
        var sshOnlyTicket = MakeTicket("tunnel-jti-wrong", "ssh", null);
        var (wrongStatus, wrongBody) = await PostTunnelAsync(new { ticket = sshOnlyTicket, keyId = imported.Id });
        Assert.Equal(HttpStatusCode.Forbidden, wrongStatus);
        Assert.Contains("purpose", wrongBody, StringComparison.OrdinalIgnoreCase);
        Assert.Null(observedConsent);

        // 3. Valid 'admin_tunnel' ticket passes verification & reaches tray consent with server target
        var validTicket = MakeTicket("tunnel-jti-ok", "admin_tunnel", 8098);
        var (okStatus, okBody) = await PostTunnelAsync(new { ticket = validTicket, keyId = imported.Id });
        Assert.Equal(HttpStatusCode.Forbidden, okStatus); // denied in mock consent callback above
        Assert.NotNull(observedConsent);
        Assert.Equal(HelperConsentKind.AdminTunnel, observedConsent!.Kind);
        Assert.Equal("100.64.10.88", observedConsent.Host);
        Assert.Equal(8098, observedConsent.Port);
        Assert.Equal("ubuntu", observedConsent.Username);
        Assert.Equal("inst-srv-tunnel", observedConsent.InstanceId);
        Assert.Contains("denied", okBody, StringComparison.OrdinalIgnoreCase);

        // 4. Replay of admin_tunnel ticket is rejected before consent
        observedConsent = null;
        var (replayStatus, replayBody) = await PostTunnelAsync(new { ticket = validTicket, keyId = imported.Id });
        Assert.Equal(HttpStatusCode.Forbidden, replayStatus);
        Assert.Null(observedConsent);
        Assert.Contains("already been used", replayBody, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void HvrMainWindow_NavigationOriginGuard_AllowsConfiguredDashboardAndBlocksForeignOrigins()
    {
        var localDash = new Uri("http://localhost:3410/");
        Assert.True(HvrMainWindow.IsAllowedInAppNavigation(new Uri("http://localhost:3410/#/guide"), localDash));
        Assert.True(HvrMainWindow.IsAllowedInAppNavigation(new Uri("http://127.0.0.1:3410/api/auth/me"), localDash));
        Assert.True(HvrMainWindow.IsAllowedInAppNavigation(new Uri("about:blank"), localDash));
        Assert.True(HvrMainWindow.IsAllowedInAppNavigation(new Uri("blob:http://localhost:3410/1234-5678"), localDash));

        // Different port, scheme, foreign host, file/javascript/data schemes must NEVER navigate inside app WebView2
        Assert.False(HvrMainWindow.IsAllowedInAppNavigation(new Uri("http://127.0.0.1:8095/"), localDash));
        Assert.False(HvrMainWindow.IsAllowedInAppNavigation(new Uri("https://accounts.google.com/"), localDash));
        Assert.False(HvrMainWindow.IsAllowedInAppNavigation(new Uri("https://evil.example.org/"), localDash));
        Assert.False(HvrMainWindow.IsAllowedInAppNavigation(new Uri("file:///C:/Windows/win.ini"), localDash));
        Assert.False(HvrMainWindow.IsAllowedInAppNavigation(new Uri("javascript:alert(1)"), localDash));
        Assert.False(HvrMainWindow.IsAllowedInAppNavigation(new Uri("data:text/html,<script>alert(1)</script>"), localDash));
        Assert.False(HvrMainWindow.IsAllowedInAppNavigation(new Uri("data:text/plain;base64,SGVsbG8="), localDash));

        // Regression cases: userinfo spoofing, foreign blob:, and lookalike hosts must all fail closed
        Assert.False(HvrMainWindow.IsAllowedInAppNavigation(new Uri("http://user:pass@localhost:3410/#/"), localDash));
        Assert.False(HvrMainWindow.IsAllowedInAppNavigation(new Uri("http://admin@127.0.0.1:3410/"), localDash));
        Assert.False(HvrMainWindow.IsAllowedInAppNavigation(new Uri("blob:http://user:pass@localhost:3410/1234-5678"), localDash));
        Assert.False(HvrMainWindow.IsAllowedInAppNavigation(new Uri("blob:https://evil.example/1234-5678"), localDash));
        Assert.False(HvrMainWindow.IsAllowedInAppNavigation(new Uri("blob:http://127.0.0.1:8095/1234-5678"), localDash));
        Assert.False(HvrMainWindow.IsAllowedInAppNavigation(new Uri("blob:http://localhost.evil.com:3410/1234"), localDash));
        Assert.False(HvrMainWindow.IsAllowedInAppNavigation(new Uri("http://localhost.evil.com:3410/"), localDash));
        Assert.False(HvrMainWindow.IsAllowedInAppNavigation(new Uri("http://127.0.0.1.evil.com:3410/"), localDash));
        Assert.False(HvrMainWindow.IsAllowedInAppNavigation(new Uri("http://evillocalhost:3410/"), localDash));

        // Download guard permits dashboard-origin & same-origin blob: downloads only
        Assert.True(HvrMainWindow.IsAllowedDownloadUri("blob:http://localhost:3410/export-rdp", localDash));
        Assert.True(HvrMainWindow.IsAllowedDownloadUri("http://127.0.0.1:3410/api/instances/1/hnmo/backups/snap.zip", localDash));
        Assert.False(HvrMainWindow.IsAllowedDownloadUri("about:blank", localDash));
        Assert.False(HvrMainWindow.IsAllowedDownloadUri("data:text/plain,payload", localDash));
        Assert.False(HvrMainWindow.IsAllowedDownloadUri("blob:https://evil.example/payload", localDash));
        Assert.False(HvrMainWindow.IsAllowedDownloadUri("http://user:pass@localhost:3410/file.zip", localDash));

        var tailDash = new Uri("https://hvr-ctrl.tailnet.ts.net:8443/");
        Assert.True(HvrMainWindow.IsAllowedInAppNavigation(new Uri("https://hvr-ctrl.tailnet.ts.net:8443/#/instances/1"), tailDash));
        Assert.False(HvrMainWindow.IsAllowedInAppNavigation(new Uri("http://hvr-ctrl.tailnet.ts.net:8443/"), tailDash));
        Assert.False(HvrMainWindow.IsAllowedInAppNavigation(new Uri("https://other.tailnet.ts.net:8443/"), tailDash));
        Assert.False(HvrMainWindow.IsAllowedInAppNavigation(new Uri("https://hvr-ctrl.tailnet.ts.net.evil.com:8443/"), tailDash));
        Assert.False(HvrMainWindow.IsAllowedInAppNavigation(new Uri("https://evil-hvr-ctrl.tailnet.ts.net:8443/"), tailDash));
    }

    [Fact]
    public async Task HelperConfigStore_EraseAllLocalDataDetailed_RetriesReleasedWebViewLocksAndReportsRemainingFiles()
    {
        // Case A: asynchronous browser lock held for ~160ms on WebView2 Cookies must succeed via retry
        var transientDir = Path.Combine(_tempRoot, "HVR-WebView-Retry");
        var transientStore = new HelperConfigStore(
            transientDir,
            new TestMockProtector(),
            legacyDataDirectory: string.Empty,
            serverDataDirectory: Path.Combine(transientDir, "server-data"));
        transientStore.EnforceUserOnlyDirectoryPermissions();

        var cookiesPath = Path.Combine(transientStore.ManagedWebViewDataDirectory, "EBWebView", "Default", "Cookies");
        Directory.CreateDirectory(Path.GetDirectoryName(cookiesPath)!);
        var heldStream = new FileStream(cookiesPath, FileMode.Create, FileAccess.ReadWrite, FileShare.None);
        var releaseTask = Task.Run(async () =>
        {
            await Task.Delay(160);
            await heldStream.DisposeAsync();
        });

        var transientResult = await Task.Run(() => transientStore.EraseAllLocalDataDetailed(retryTimeoutMs: 2500, retryIntervalMs: 40));
        await releaseTask;
        Assert.Empty(transientResult.RemainingPaths);
        Assert.False(File.Exists(cookiesPath));
        Assert.False(Directory.Exists(transientStore.ManagedWebViewDataDirectory));

        // Case B: persistent lock beyond retry timeout must accurately report exact remaining files
        var lockedDir = Path.Combine(_tempRoot, "HVR-WebView-Locked");
        var lockedStore = new HelperConfigStore(
            lockedDir,
            new TestMockProtector(),
            legacyDataDirectory: string.Empty,
            serverDataDirectory: Path.Combine(lockedDir, "server-data"));
        lockedStore.EnforceUserOnlyDirectoryPermissions();

        var lockPath = Path.Combine(lockedStore.ManagedWebViewDataDirectory, "EBWebView", "Default", "Local Storage", "LOCK");
        Directory.CreateDirectory(Path.GetDirectoryName(lockPath)!);
        using (var persistentLock = new FileStream(lockPath, FileMode.Create, FileAccess.ReadWrite, FileShare.None))
        {
            var partialResult = lockedStore.EraseAllLocalDataDetailed(retryTimeoutMs: 120, retryIntervalMs: 30);
            Assert.Contains(lockPath, partialResult.RemainingPaths);
        }

        // Cleanup after releasing handle
        var cleanupResult = lockedStore.EraseAllLocalDataDetailed(retryTimeoutMs: 500, retryIntervalMs: 25);
        Assert.Empty(cleanupResult.RemainingPaths);
    }

    [Fact]
    public async Task TrayApplicationContext_ActivationPipe_EnforcesFirstPipeInstanceAndCurrentUserOnly()
    {
        var pipeScopeDir = Path.Combine(_tempRoot, "HVR-Pipe-Scope");
        Directory.CreateDirectory(pipeScopeDir);
        var pipeName = TrayApplicationContext.BuildSingleInstancePipeName(pipeScopeDir);

        await using var server = TrayApplicationContext.CreateActivationPipeServer(pipeName, pipeSecurity: null);
        Assert.ThrowsAny<Exception>(() =>
        {
            using var duplicate = TrayApplicationContext.CreateActivationPipeServer(pipeName, pipeSecurity: null);
        });

        var readTask = Task.Run(async () =>
        {
            await server.WaitForConnectionAsync();
            using var reader = new StreamReader(server, Encoding.UTF8);
            return (await reader.ReadLineAsync())?.Trim();
        });

        var signalled = await Task.Run(() => TrayApplicationContext.TrySignalExistingInstanceToShow(pipeScopeDir));
        Assert.True(signalled);
        Assert.Equal("SHOW", await readTask);
    }

    [Fact]
    public void ReadLocalSetupCode_ReadsOnlyAPlainCodeFromTheLocalDataFolder()
    {
        var dir = Path.Combine(_tempRoot, "HVR-SetupCode");
        Directory.CreateDirectory(dir);
        var file = Path.Combine(dir, "bootstrap.token");

        Assert.Null(TrayApplicationContext.ReadLocalSetupCode(dir));

        File.WriteAllText(file, "wDJhry9oJO_fHyJdXkFdCthjrH67-0YH\r\n");
        Assert.Equal("wDJhry9oJO_fHyJdXkFdCthjrH67-0YH", TrayApplicationContext.ReadLocalSetupCode(dir));

        File.WriteAllText(file, "abc'); alert(1); //xxxxxxxxxxxx");
        Assert.Null(TrayApplicationContext.ReadLocalSetupCode(dir));

        File.WriteAllText(file, "short");
        Assert.Null(TrayApplicationContext.ReadLocalSetupCode(dir));

        File.WriteAllText(file, new string('a', 600));
        Assert.Null(TrayApplicationContext.ReadLocalSetupCode(dir));
    }

    [Fact]
    public void HvrMainWindow_SetupCodeScriptAndPageLanguageParsing_AreSafe()
    {
        var script = HvrMainWindow.BuildSetupCodeScript("ab\"c'</script>");
        Assert.Contains("sessionStorage.setItem('hvr.setupCode',", script);
        Assert.Contains("\\u0022", script);
        Assert.DoesNotContain("</script>", script);

        Assert.Equal(HvrUiLanguage.Vi, HvrMainWindow.ParsePageLanguage("\"vi\""));
        Assert.Equal(HvrUiLanguage.En, HvrMainWindow.ParsePageLanguage("\"en\""));
        Assert.Null(HvrMainWindow.ParsePageLanguage("null"));
        Assert.Null(HvrMainWindow.ParsePageLanguage("\"fr\""));
        Assert.Null(HvrMainWindow.ParsePageLanguage(null));
    }

    [Fact]
    public async Task TrayApplicationContext_ActivationPipe_WorksWithTheRealUserOnlyPipeSecurity()
    {
        // The running app passes a PipeSecurity for the current user (not null). A second start must reach it.
        var pipeScopeDir = Path.Combine(_tempRoot, "HVR-Pipe-Scope-Acl");
        Directory.CreateDirectory(pipeScopeDir);
        var pipeName = TrayApplicationContext.BuildSingleInstancePipeName(pipeScopeDir);
        var pipeSecurity = TrayApplicationContext.BuildActivationPipeSecurity();
        Assert.NotNull(pipeSecurity);

        await using var server = TrayApplicationContext.CreateActivationPipeServer(pipeName, pipeSecurity);
        Assert.ThrowsAny<Exception>(() =>
        {
            using var duplicate = TrayApplicationContext.CreateActivationPipeServer(pipeName, pipeSecurity);
        });

        var acl = server.GetAccessControl().GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier));
        var currentSid = System.Security.Principal.WindowsIdentity.GetCurrent().User;
        Assert.NotEmpty(acl);
        foreach (System.IO.Pipes.PipeAccessRule rule in acl)
        {
            Assert.Equal(currentSid, rule.IdentityReference);
        }

        var readTask = Task.Run(async () =>
        {
            await server.WaitForConnectionAsync();
            using var reader = new StreamReader(server, Encoding.UTF8);
            return (await reader.ReadLineAsync())?.Trim();
        });

        var signalled = await Task.Run(() => TrayApplicationContext.TrySignalExistingInstanceToShow(pipeScopeDir));
        Assert.True(signalled);
        Assert.Equal("SHOW", await readTask);
    }

    [Fact]
    public void HelperConfigStore_ManagesWebViewDataDirectory_WithUserOnlyAclAndSingleInstancePipeName()
    {
        var hvrDir = Path.Combine(_tempRoot, "HVR-WebView-Acl");
        var serverDataDir = Path.Combine(hvrDir, "server-data");
        var store = new HelperConfigStore(hvrDir, new TestMockProtector(), legacyDataDirectory: string.Empty, serverDataDirectory: serverDataDir);

        var wvDir = store.ManagedWebViewDataDirectory;
        Assert.Equal(Path.GetFullPath(Path.Combine(hvrDir, "webview2")), wvDir);

        var aclReport = store.EnforceUserOnlyDirectoryPermissions();
        Assert.True(aclReport.UserOnly);
        Assert.True(Directory.Exists(wvDir));

        var cacheFile = Path.Combine(wvDir, "EBWebView", "test.dat");
        Directory.CreateDirectory(Path.GetDirectoryName(cacheFile)!);
        File.WriteAllText(cacheFile, "webview-cache-stub");

        var p1 = TrayApplicationContext.BuildSingleInstancePipeName(@"C:\Apps\HVR\");
        var p2 = TrayApplicationContext.BuildSingleInstancePipeName(@"c:\apps\hvr");
        var p3 = TrayApplicationContext.BuildSingleInstancePipeName(@"C:\Apps\HVR-Other");
        Assert.StartsWith("HVR.Remote.Pipe.", p1, StringComparison.Ordinal);
        Assert.Equal(p1, p2);
        Assert.NotEqual(p1, p3);

        var removed = store.EraseAllLocalData();
        Assert.True(removed >= 1);
        Assert.False(File.Exists(cacheFile));
        Assert.False(Directory.Exists(wvDir));
    }

    private sealed class StubHnmoProbeHandler(Func<HttpRequestMessage, HttpResponseMessage> responder)
        : HttpMessageHandler
    {
        public List<string> RequestedPaths { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            RequestedPaths.Add($"{request.RequestUri!.Port}:{request.RequestUri!.AbsolutePath}");
            return Task.FromResult(responder(request));
        }
    }

    private static void RestoreOwnerWriteAccess(string rootPath)
    {
        if (!Directory.Exists(rootPath)) return;
        using var identity = WindowsIdentity.GetCurrent();
        var userSid = identity.User;
        if (userSid is null) return;

        foreach (var path in new[] { rootPath }.Concat(Directory.EnumerateDirectories(rootPath, "*", SearchOption.AllDirectories)))
        {
            try
            {
                var d = new DirectoryInfo(path);
                if ((d.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                var sec = d.GetAccessControl(AccessControlSections.Access);
                sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                foreach (FileSystemAccessRule existing in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                {
                    sec.RemoveAccessRuleSpecific(existing);
                }
                sec.ResetAccessRule(new FileSystemAccessRule(
                    userSid,
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
                d.SetAccessControl(sec);
            }
            catch
            {
                // Ignore cleanup edge cases.
            }
        }
    }

    private sealed class TestMockProtector : ISecretProtector
    {
        public byte[] Protect(byte[] plaintext) => plaintext.Select(b => (byte)(b ^ 0x55)).ToArray();
        public byte[] Unprotect(byte[] protectedData) => protectedData.Select(b => (byte)(b ^ 0x55)).ToArray();
    }

    [Fact]
    public void EnsureDktxUriProtocolRegistered_SkipsNonExeAndDotnetHost()
    {
        HelperConfigStore.EnsureDktxUriProtocolRegistered(string.Empty);
        HelperConfigStore.EnsureDktxUriProtocolRegistered(@"C:\Program Files\dotnet\dotnet.exe");
    }

    [Fact]
    public void ResolveUpdateWorkspaceRoot_UpdatesRunningExeFolder_EvenWhenSettingsPointsElsewhere()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"hvr-two-folders-{Guid.NewGuid():N}");
        var runningDir = Path.Combine(tempRoot, "running-0.2.87");
        var otherDir = Path.Combine(tempRoot, "primary-0.2.0");
        var stagedDir = Path.Combine(tempRoot, "staged-0.2.103");
        var settingsDir = Path.Combine(tempRoot, "appdata");

        try
        {
            foreach (var dir in new[] { runningDir, otherDir, stagedDir })
            {
                Directory.CreateDirectory(Path.Combine(dir, "apps", "server", "dist"));
                Directory.CreateDirectory(Path.Combine(dir, "node_modules"));
                File.WriteAllText(Path.Combine(dir, "apps", "server", "package.json"), "{\"name\":\"@dktx/server\"}");
                File.WriteAllText(Path.Combine(dir, "package-lock.json"), "{\"lockfileVersion\":3}");
            }

            File.WriteAllText(Path.Combine(runningDir, "HVR.exe"), "exe-0.2.87");
            File.WriteAllText(Path.Combine(runningDir, "VERSION"), "0.2.87\n");
            File.WriteAllText(Path.Combine(otherDir, "HVR.exe"), "exe-0.2.0");
            File.WriteAllText(Path.Combine(otherDir, "VERSION"), "0.2.0\n");
            File.WriteAllText(Path.Combine(stagedDir, "HVR.exe"), "exe-0.2.103");
            File.WriteAllText(Path.Combine(stagedDir, "VERSION"), "0.2.103\n");

            // One settings.json pointing WorkspacePath to otherDir, while HVR.exe runs from runningDir
            var configStore = new HelperConfigStore(settingsDir, new TestMockProtector());
            configStore.SetWorkspacePath(otherDir);
            Assert.Equal(otherDir, configStore.GetWorkspacePath());

            var runningExe = Path.Combine(runningDir, "HVR.exe");
            var resolvedWorkspace = TrayApplicationContext.ResolveUpdateWorkspaceRoot(runningExe);
            Assert.Equal(runningDir, resolvedWorkspace);

            if (OperatingSystem.IsWindows())
            {
                var script = HvrUpdateScriptBuilder.BuildAtomicUpdaterScript(
                    int.MaxValue,
                    stagedDir,
                    runningExe,
                    resolvedWorkspace);
                // Strip Start-Process so the test does not launch the dummy exe text file
                script = script.Replace("Start-Process -FilePath $exeDst | Out-Null", string.Empty);
                var scriptPath = Path.Combine(tempRoot, "apply.ps1");
                File.WriteAllText(scriptPath, script, new System.Text.UTF8Encoding(false));

                using var proc = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                {
                    FileName = "powershell.exe",
                    Arguments = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{scriptPath}\"",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                })!;
                proc.WaitForExit(30_000);
                Assert.Equal(0, proc.ExitCode);

                Assert.Equal("exe-0.2.103", File.ReadAllText(Path.Combine(runningDir, "HVR.exe")));
                Assert.Equal("0.2.103", File.ReadAllText(Path.Combine(runningDir, "VERSION")).Trim());
                Assert.Equal("exe-0.2.0", File.ReadAllText(Path.Combine(otherDir, "HVR.exe")));
                Assert.Equal("0.2.0", File.ReadAllText(Path.Combine(otherDir, "VERSION")).Trim());
            }

            // Startup resolution: running complete folder wins over saved settings.workspacePath and corrects it
            var startupResolved = TrayApplicationContext.ResolveStartupWorkspaceRoot(configStore, runningDir);
            Assert.Equal(runningDir, startupResolved);
            Assert.Equal(runningDir, configStore.GetWorkspacePath());

            // Source checkout guard: .git beside HVR.exe is refused
            Assert.False(TrayApplicationContext.IsSourceCheckoutDirectory(runningDir));
            Directory.CreateDirectory(Path.Combine(runningDir, ".git"));
            Assert.True(TrayApplicationContext.IsSourceCheckoutDirectory(runningDir));
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                try { Directory.Delete(tempRoot, recursive: true); } catch { }
            }
        }
    }

    [Fact]
    public void ResolveStartupWorkspaceRoot_MigratesLegacyDataFromPreviousSavedFolder_WhenNewAndManagedEmpty()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"hvr-legacy-mig-{Guid.NewGuid():N}");
        var oldDir = Path.Combine(tempRoot, "old-hvr");
        var newDir = Path.Combine(tempRoot, "new-hvr");
        var appDataDir = Path.Combine(tempRoot, "appdata");

        try
        {
            Directory.CreateDirectory(Path.Combine(oldDir, "apps", "server"));
            Directory.CreateDirectory(Path.Combine(oldDir, "data"));
            File.WriteAllText(Path.Combine(oldDir, "apps", "server", "package.json"), "{\"name\":\"@dktx/server\"}");
            File.WriteAllText(Path.Combine(oldDir, "data", "dktx.sqlite"), "legacy-db-bytes");
            File.WriteAllText(Path.Combine(oldDir, "data", "master.key"), "legacy-master-key");

            Directory.CreateDirectory(Path.Combine(newDir, "apps", "server"));
            File.WriteAllText(Path.Combine(newDir, "apps", "server", "package.json"), "{\"name\":\"@dktx/server\"}");

            var configStore = new HelperConfigStore(appDataDir, new TestMockProtector());
            configStore.SetWorkspacePath(oldDir);
            var serverDataDir = Path.Combine(configStore.DataDirectory, "server-data");
            Assert.False(Directory.Exists(serverDataDir) && Directory.EnumerateFileSystemEntries(serverDataDir).Any());

            var resolved = TrayApplicationContext.ResolveStartupWorkspaceRoot(configStore, newDir);
            Assert.Equal(newDir, resolved);
            Assert.Equal(newDir, configStore.GetWorkspacePath());

            Assert.Equal("legacy-db-bytes", File.ReadAllText(Path.Combine(serverDataDir, "dktx.sqlite")));
            Assert.Equal("legacy-master-key", File.ReadAllText(Path.Combine(serverDataDir, "master.key")));
            // Old folder remains completely unchanged
            Assert.Equal("legacy-db-bytes", File.ReadAllText(Path.Combine(oldDir, "data", "dktx.sqlite")));
            Assert.Equal("legacy-master-key", File.ReadAllText(Path.Combine(oldDir, "data", "master.key")));
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                try { Directory.Delete(tempRoot, recursive: true); } catch { }
            }
        }
    }

    [Fact]
    public async Task ResolveStartupWorkspaceRoot_LockedSecondFile_DoesNotLeaveHalfCopy_AndNextStartSucceeds()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"hvr-atomic-mig-{Guid.NewGuid():N}");
        var oldDir = Path.Combine(tempRoot, "old-hvr");
        var newDir = Path.Combine(tempRoot, "new-hvr");
        var appDataDir = Path.Combine(tempRoot, "appdata");

        try
        {
            Directory.CreateDirectory(Path.Combine(oldDir, "apps", "server"));
            Directory.CreateDirectory(Path.Combine(oldDir, "data"));
            File.WriteAllText(Path.Combine(oldDir, "apps", "server", "package.json"), "{\"name\":\"@dktx/server\"}");
            File.WriteAllText(Path.Combine(oldDir, "data", "dktx.sqlite"), "legacy-db-bytes");
            var masterKeyPath = Path.Combine(oldDir, "data", "master.key");
            File.WriteAllText(masterKeyPath, "legacy-master-key");

            Directory.CreateDirectory(Path.Combine(newDir, "apps", "server"));
            File.WriteAllText(Path.Combine(newDir, "apps", "server", "package.json"), "{\"name\":\"@dktx/server\"}");

            var configStore = new HelperConfigStore(appDataDir, new TestMockProtector());
            configStore.SetWorkspacePath(oldDir);
            var serverDataDir = Path.Combine(configStore.DataDirectory, "server-data");

            // Lock the second file (master.key) as if an old HVR or antivirus holds it exclusively
            var serverStartCalled = false;
            using (var lockStream = new FileStream(masterKeyPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                var resolvedWhileLocked = TrayApplicationContext.ResolveStartupWorkspaceRoot(configStore, newDir, out var warning);
                Assert.Equal(newDir, resolvedWhileLocked);
                Assert.False(string.IsNullOrWhiteSpace(warning));
                Assert.Contains("Thử lại", warning);
                Assert.Contains("Try again", warning);
                Assert.Equal(oldDir, configStore.GetWorkspacePath());
                Assert.False(File.Exists(Path.Combine(serverDataDir, "dktx.sqlite")));
                Assert.False(File.Exists(Path.Combine(serverDataDir, "master.key")));

                var (okBlocked, blockedMsg) = await TrayApplicationContext.EnsureLocalServerIfAllowedCoreAsync(
                    warning,
                    () =>
                    {
                        serverStartCalled = true;
                        return Task.FromResult((true, "started"));
                    });
                Assert.False(okBlocked);
                Assert.False(serverStartCalled);
                Assert.Equal(warning, blockedMsg);
                Assert.False(Directory.Exists(serverDataDir) && Directory.EnumerateFileSystemEntries(serverDataDir).Any());
            }

            // Simulate a partial/stale file in server-data (e.g., leftover dktx.sqlite without master.key)
            Directory.CreateDirectory(serverDataDir);
            File.WriteAllText(Path.Combine(serverDataDir, "dktx.sqlite"), "partial-db");

            // Once unlocked, "Try again" copies everything, preserves partial file in before-migration-*, and allows server start
            var resolvedAfterUnlock = TrayApplicationContext.ResolveStartupWorkspaceRoot(configStore, newDir, out var warningAfter);
            Assert.Equal(newDir, resolvedAfterUnlock);
            Assert.Null(warningAfter);
            Assert.Equal(newDir, configStore.GetWorkspacePath());
            Assert.Equal("legacy-db-bytes", File.ReadAllText(Path.Combine(serverDataDir, "dktx.sqlite")));
            Assert.Equal("legacy-master-key", File.ReadAllText(Path.Combine(serverDataDir, "master.key")));
            var preservedDirs = Directory.GetDirectories(serverDataDir, "before-migration-*");
            Assert.Single(preservedDirs);
            Assert.Equal("partial-db", File.ReadAllText(Path.Combine(preservedDirs[0], "dktx.sqlite")));

            var (okAfter, _) = await TrayApplicationContext.EnsureLocalServerIfAllowedCoreAsync(
                warningAfter,
                () =>
                {
                    serverStartCalled = true;
                    return Task.FromResult((true, "started"));
                });
            Assert.True(okAfter);
            Assert.True(serverStartCalled);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                try { Directory.Delete(tempRoot, recursive: true); } catch { }
            }
        }
    }

    [Fact]
    public void FormatLegacyCopyFailureMessage_ClassifiesAllFourReasonsWithFilenameOnly()
    {
        var inUse = TrayApplicationContext.FormatLegacyCopyFailureMessage(
            new IOException("The process cannot access the file because it is being used by another process.", unchecked((int)0x80070020)),
            @"C:\Secret\Path\dktx.sqlite");
        Assert.Contains("dktx.sqlite", inUse);
        Assert.DoesNotContain(@"C:\Secret\Path", inUse);
        Assert.Contains("đang được chương trình khác sử dụng", inUse);
        Assert.Contains("in use", inUse);

        var diskFull = TrayApplicationContext.FormatLegacyCopyFailureMessage(
            new IOException("There is not enough space on the disk.", unchecked((int)0x80070070)),
            @"C:\Secret\Path\master.key");
        Assert.Contains("master.key", diskFull);
        Assert.DoesNotContain(@"C:\Secret\Path", diskFull);
        Assert.Contains("không đủ dung lượng", diskFull);
        Assert.Contains("not enough free disk space", diskFull);

        var noRight = TrayApplicationContext.FormatLegacyCopyFailureMessage(
            new UnauthorizedAccessException("Access to the path is denied."),
            @"C:\Secret\Path\dktx.sqlite-wal");
        Assert.Contains("dktx.sqlite-wal", noRight);
        Assert.DoesNotContain(@"C:\Secret\Path", noRight);
        Assert.Contains("thiếu quyền truy cập", noRight);
        Assert.Contains("access permission is missing", noRight);

        var other = TrayApplicationContext.FormatLegacyCopyFailureMessage(
            new InvalidOperationException("Unexpected I/O failure."),
            @"C:\Secret\Path\bootstrap.token");
        Assert.Contains("bootstrap.token", other);
        Assert.DoesNotContain(@"C:\Secret\Path", other);
        Assert.DoesNotContain("Unexpected I/O failure", other);
        Assert.Contains("Thử lại", other);
        Assert.Contains("Try again", other);
    }

    [Fact]
    public async Task EndToEnd_LegacyCopyFails_ShowsErrorPage_TryAgainStartsServerOnceWithOldKeyAndDb()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"hvr-e2e-mig-{Guid.NewGuid():N}");
        var oldDir = Path.Combine(tempRoot, "old-hvr");
        var newDir = Path.Combine(tempRoot, "new-hvr");
        var appDataDir = Path.Combine(tempRoot, "appdata");

        try
        {
            Directory.CreateDirectory(Path.Combine(oldDir, "apps", "server"));
            Directory.CreateDirectory(Path.Combine(oldDir, "data"));
            File.WriteAllText(Path.Combine(oldDir, "apps", "server", "package.json"), "{\"name\":\"@dktx/server\"}");
            File.WriteAllText(Path.Combine(oldDir, "data", "dktx.sqlite"), "old-sqlite-payload");
            var oldKeyPath = Path.Combine(oldDir, "data", "master.key");
            File.WriteAllText(oldKeyPath, "old-master-key-payload");

            Directory.CreateDirectory(Path.Combine(newDir, "apps", "server"));
            File.WriteAllText(Path.Combine(newDir, "apps", "server", "package.json"), "{\"name\":\"@dktx/server\"}");

            var configStore = new HelperConfigStore(appDataDir, new TestMockProtector());
            configStore.SetWorkspacePath(oldDir);
            var serverDataDir = Path.Combine(configStore.DataDirectory, "server-data");

            var errorPagesShown = new List<string>();
            var serverStartCount = 0;
            string? startedDbContent = null;
            string? startedKeyContent = null;

            string? pendingWarning = null;
            using (var lockHandle = new FileStream(oldKeyPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                // 1. First start: copy fails -> error page shown, server start refused (count remains 0)
                TrayApplicationContext.ResolveStartupWorkspaceRoot(configStore, newDir, out pendingWarning);
                Assert.NotNull(pendingWarning);
                errorPagesShown.Add(pendingWarning!);

                var (okFirst, _) = await TrayApplicationContext.EnsureLocalServerIfAllowedCoreAsync(
                    pendingWarning,
                    () =>
                    {
                        serverStartCount++;
                        return Task.FromResult((true, "started"));
                    });
                Assert.False(okFirst);
                Assert.Equal(0, serverStartCount);
                Assert.False(File.Exists(Path.Combine(serverDataDir, "dktx.sqlite")));

                // Clicking "Try again" while still locked shows error page again and still does not start server
                var retriedWhileLocked = await TrayApplicationContext.RetryLegacyMigrationAndStartCoreAsync(
                    () =>
                    {
                        TrayApplicationContext.ResolveStartupWorkspaceRoot(configStore, newDir, out pendingWarning);
                        return pendingWarning;
                    },
                    msg => errorPagesShown.Add(msg),
                    () =>
                    {
                        serverStartCount++;
                        return Task.CompletedTask;
                    });
                Assert.False(retriedWhileLocked);
                Assert.Equal(0, serverStartCount);
                Assert.Equal(2, errorPagesShown.Count);
            }

            // 2. Old HVR closed (unlocked); user clicks "Try again" -> copy works, server starts ONCE with OLD key + DB
            var retriedAfterUnlock = await TrayApplicationContext.RetryLegacyMigrationAndStartCoreAsync(
                () =>
                {
                    TrayApplicationContext.ResolveStartupWorkspaceRoot(configStore, newDir, out pendingWarning);
                    return pendingWarning;
                },
                msg => errorPagesShown.Add(msg),
                async () =>
                {
                    var (ok, _) = await TrayApplicationContext.EnsureLocalServerIfAllowedCoreAsync(
                        pendingWarning,
                        () =>
                        {
                            serverStartCount++;
                            startedDbContent = File.ReadAllText(Path.Combine(serverDataDir, "dktx.sqlite"));
                            startedKeyContent = File.ReadAllText(Path.Combine(serverDataDir, "master.key"));
                            return Task.FromResult((true, "started"));
                        });
                    Assert.True(ok);
                });

            Assert.True(retriedAfterUnlock);
            Assert.Equal(1, serverStartCount);
            Assert.Equal("old-sqlite-payload", startedDbContent);
            Assert.Equal("old-master-key-payload", startedKeyContent);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                try { Directory.Delete(tempRoot, recursive: true); } catch { }
            }
        }
    }
}
