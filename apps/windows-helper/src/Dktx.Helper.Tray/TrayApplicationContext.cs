using System.Collections.Concurrent;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Dktx.Helper.Core;

namespace Dktx.Helper.Tray;

/// <summary>
/// Manages the HNMO VPS Remote (HVR) Windows system tray icon, menu dialogs, silent Control Plane
/// launcher (<see cref="LocalServerManager"/>), loopback bridge, SSH/AdminPanel tunnels, RDP launches,
/// and Ed25519-verified automatic updates.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class TrayApplicationContext : ApplicationContext
{
    private readonly HelperConfigStore _config;
    private readonly LocalKeyVault _vault;
    private readonly LocalServerManager _localServer;
    private readonly HttpClient _httpClient = new() { Timeout = TimeSpan.FromMinutes(3) };
    private readonly SynchronizationContext _uiContext;
    private readonly NotifyIcon _notifyIcon;
    private readonly Icon _trayIcon;
    private readonly LoopbackServer _server;
    private readonly ConcurrentDictionary<string, byte> _activeTempRdpFiles = new(StringComparer.OrdinalIgnoreCase);

    private ManageKeysForm? _keysForm;
    private PairingSettingsForm? _pairingForm;
    private ToolStripMenuItem? _startupMenuItem;
    private int _disposed;

    public TrayApplicationContext(int? cliPortOverride = null, bool openBrowserOnReady = false)
    {
        _uiContext = SynchronizationContext.Current ?? new WindowsFormsSynchronizationContext();
        var protector = new DpapiSecretProtector();
        _config = new HelperConfigStore(HelperConfigStore.GetDefaultDataDirectory(), protector);
        _vault = new LocalKeyVault(_config.VaultFilePath, protector);
        _localServer = new LocalServerManager();

        var discoveredWorkspace = LocalServerManager.DiscoverWorkspaceRoot(_config.GetWorkspacePath());
        if (!string.IsNullOrWhiteSpace(discoveredWorkspace) && string.IsNullOrWhiteSpace(_config.GetWorkspacePath()))
        {
            _config.SetWorkspacePath(discoveredWorkspace);
        }

        var port = _config.GetEffectivePort(cliPortOverride);
        _server = new LoopbackServer(
            port,
            _vault,
            _config.GetPairingToken,
            _config.GetOriginPolicy,
            RequestConsentOnUiThreadAsync,
            LaunchRdpWithCleanupAsync,
            VerifyHostKeyOnUiThread,
            PromptSshSecretOnUiThreadAsync,
            allowLoopbackMeshForTests: false,
            log: msg => Debug.WriteLine($"[HVR] {msg}"),
            checkForUpdateAsync: CheckForUpdateInternalAsync,
            applyUpdateAsync: ApplyUpdateInternalAsync);
        _server.Start();

        _trayIcon = CreateTrayIcon();
        var menu = BuildContextMenu();
        _notifyIcon = new NotifyIcon
        {
            Icon = _trayIcon,
            Text = $"HNMO VPS Remote (HVR) v{HvrVersionInfo.CurrentVersion} — :{_server.ListeningPort}",
            ContextMenuStrip = menu,
            Visible = true,
        };
        _notifyIcon.DoubleClick += (_, _) => _ = OpenDashboardAsync(routeSuffix: null, interactiveErrors: true);

        _ = InitializeLocalBackendAsync(openBrowserOnReady);
        _ = RunBackgroundUpdateCheckLoopAsync();
    }

    /// <summary>
    /// Computes a deterministic per-install single-instance mutex name using SHA-256 (aligned with HNMO <c>TrayState.cs</c>).
    /// </summary>
    public static string BuildSingleInstanceMutexName(string? scopeDirectory = null)
    {
        var target = string.IsNullOrWhiteSpace(scopeDirectory) ? AppContext.BaseDirectory : scopeDirectory;
        var normalized = Path.GetFullPath(target)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            .ToLowerInvariant();
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalized)))[..16];
        return $"Local\\HVR.Remote.{hash}";
    }

    /// <summary>
    /// Handles a <c>dktx://</c> protocol launch URI after explicit user consent.
    /// </summary>
    public static async Task HandleProtocolUriAsync(string rawUri)
    {
        if (!UriProtocolParser.TryParse(rawUri, out var parsed, out var error) || parsed is null)
        {
            MessageBox.Show(
                error ?? "Invalid launch URI.",
                "HNMO VPS Remote (HVR) — Blocked URI",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
            return;
        }

        if (parsed.Action == DktxUriAction.Rdp && parsed.RdpRequest is not null)
        {
            var req = parsed.RdpRequest;
            var consent = TrayDialogs.ShowConsentPrompt(new HelperConsentRequest(
                HelperConsentKind.Rdp,
                "protocol link",
                string.IsNullOrWhiteSpace(req.DisplayName) ? req.Host : req.DisplayName,
                req.Host,
                req.Port,
                req.Username,
                req.InstanceId));

            if (!consent)
            {
                return;
            }

            var rdpContent = SanitizedRdpBuilder.Build(req);
            var tempPath = WriteTempRdpFile(rdpContent);
            try
            {
                await StartAndAwaitMstscCleanupAsync(tempPath, waitForExit: true, CancellationToken.None).ConfigureAwait(false);
            }
            finally
            {
                TryDeleteFile(tempPath);
            }

            return;
        }

        if (parsed.Action == DktxUriAction.Ssh && parsed.SshRequest is not null)
        {
            var config = new HelperConfigStore(HelperConfigStore.GetDefaultDataDirectory(), new DpapiSecretProtector());
            var dash = config.GetDashboardUrl();
            MessageBox.Show(
                $"Interactive SSH sessions run from your browser terminal or HVR dashboard:\r\n{dash}",
                "HNMO VPS Remote (HVR)",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
        }
    }

    private ContextMenuStrip BuildContextMenu()
    {
        var menu = new ContextMenuStrip();

        var statusItem = new ToolStripMenuItem($"HNMO VPS Remote (HVR) — 127.0.0.1:{_server.ListeningPort}")
        {
            Enabled = false,
        };
        var openDashItem = new ToolStripMenuItem("Open Web Console (Dashboard)", null, (_, _) => _ = OpenDashboardAsync(null, interactiveErrors: true));
        var openSetupItem = new ToolStripMenuItem("Open Built-In Setup && Auto-Discovery", null, (_, _) => _ = OpenDashboardAsync("/#/guide", interactiveErrors: true));
        var openHnmoItem = new ToolStripMenuItem("Open Local HNMO Admin Panel (Auto-Detect)", null, (_, _) => _ = OpenLocalHnmoAdminAsync());
        var manageKeysItem = new ToolStripMenuItem("Manage Local SSH Keys...", null, (_, _) => ShowManageKeysDialog());
        var pairingItem = new ToolStripMenuItem("Connection && Pairing Settings...", null, (_, _) => ShowPairingSettingsDialog());
        var checkUpdatesItem = new ToolStripMenuItem("Check for HVR Updates...", null, (_, _) => _ = CheckAndPromptUpdateAsync());

        _startupMenuItem = new ToolStripMenuItem("Start With Windows")
        {
            Checked = HelperConfigStore.IsStartWithWindowsEnabled(),
            CheckOnClick = true,
        };
        _startupMenuItem.Click += (_, _) =>
        {
            HelperConfigStore.SetStartWithWindowsEnabled(_startupMenuItem.Checked);
            _startupMenuItem.Checked = HelperConfigStore.IsStartWithWindowsEnabled();
        };

        var quitItem = new ToolStripMenuItem("Quit (Stop Local Server && Tray)", null, (_, _) => QuitApplication());

        menu.Items.AddRange([
            statusItem,
            new ToolStripSeparator(),
            openDashItem,
            openSetupItem,
            openHnmoItem,
            new ToolStripSeparator(),
            manageKeysItem,
            pairingItem,
            checkUpdatesItem,
            _startupMenuItem,
            new ToolStripSeparator(),
            quitItem,
        ]);
        return menu;
    }

    private async Task InitializeLocalBackendAsync(bool openBrowserOnReady)
    {
        var url = _config.GetDashboardUrl();
        if (!LocalServerManager.TryGetLocalDashboardPort(url, out var port))
        {
            if (openBrowserOnReady)
            {
                LaunchBrowserUrl(url);
            }
            return;
        }

        var (ok, msg) = await _localServer.EnsureRunningAsync(
            port,
            _config.GetWorkspacePath(),
            progress => SetTrayTooltip($"HVR — {progress}")).ConfigureAwait(false);

        SetTrayTooltip($"HNMO VPS Remote (HVR) — 127.0.0.1:{_server.ListeningPort}");

        if (ok)
        {
            var (_, bootstrapRequired) = await LocalServerManager.ProbeControlPlaneAsync(port).ConfigureAwait(false);
            if (openBrowserOnReady || bootstrapRequired)
            {
                LaunchBrowserUrl(bootstrapRequired ? $"{url.TrimEnd('/')}/#/guide" : url);
            }
            else
            {
                ShowTrayBalloon("HNMO VPS Remote (HVR)", "Local Control Plane & Helper running cleanly (zero CMD window).", ToolTipIcon.Info);
            }
        }
        else if (openBrowserOnReady)
        {
            _uiContext.Post(_ =>
            {
                MessageBox.Show(
                    $"Could not auto-start local HVR Control Plane:\r\n{msg}\r\n\r\nIf connecting to a remote VPS over Tailscale, set your https://*.ts.net Dashboard URL in Connection & Pairing Settings.",
                    "HNMO VPS Remote (HVR)",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning);
            }, null);
        }
    }

    private async Task OpenDashboardAsync(string? routeSuffix, bool interactiveErrors)
    {
        var baseUrl = _config.GetDashboardUrl().TrimEnd('/');
        if (!HelperConfigStore.IsSafeWebUrl(baseUrl))
        {
            if (interactiveErrors)
            {
                MessageBox.Show("Configured dashboard URL is invalid.", "HNMO VPS Remote (HVR)", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
            return;
        }

        if (LocalServerManager.TryGetLocalDashboardPort(baseUrl, out var localPort))
        {
            var (ok, msg) = await _localServer.EnsureRunningAsync(
                localPort,
                _config.GetWorkspacePath(),
                progress => SetTrayTooltip($"HVR — {progress}")).ConfigureAwait(false);
            SetTrayTooltip($"HNMO VPS Remote (HVR) — 127.0.0.1:{_server.ListeningPort}");

            if (!ok)
            {
                if (interactiveErrors)
                {
                    _uiContext.Post(_ =>
                    {
                        MessageBox.Show(
                            $"Control Plane is not reachable at {baseUrl}.\r\n{msg}",
                            "HNMO VPS Remote (HVR)",
                            MessageBoxButtons.OK,
                            MessageBoxIcon.Warning);
                    }, null);
                }
                return;
            }
        }

        var finalUrl = string.IsNullOrEmpty(routeSuffix) ? baseUrl : $"{baseUrl}{routeSuffix}";
        LaunchBrowserUrl(finalUrl);
    }

    private async Task OpenLocalHnmoAdminAsync()
    {
        var detected = await LocalServerManager.DetectLocalHnmoAsync().ConfigureAwait(false);
        if (!string.IsNullOrWhiteSpace(detected.AdminUrl))
        {
            LaunchBrowserUrl(detected.AdminUrl);
            return;
        }

        _uiContext.Post(_ =>
        {
            var answer = MessageBox.Show(
                "No local HNMO Admin Panel was detected on ports 8095-8097.\r\n\r\n" +
                "If HNMO runs on a remote VPS over Tailscale, use the Built-In Setup & Auto-Discovery page in HVR to scan your tailnet and connect automatically (via Tailscale or HVR SSH Tunnel).\r\n\r\n" +
                "Open Built-In Setup & Auto-Discovery now?",
                "HNMO VPS Remote (HVR)",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Information);
            if (answer == DialogResult.Yes)
            {
                _ = OpenDashboardAsync("/#/guide", interactiveErrors: true);
            }
        }, null);
    }

    private void LaunchBrowserUrl(string url)
    {
        if (!HelperConfigStore.IsSafeWebUrl(url))
        {
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            _uiContext.Post(_ =>
            {
                MessageBox.Show($"Could not open browser: {ex.Message}", "HNMO VPS Remote (HVR)", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }, null);
        }
    }

    private void SetTrayTooltip(string text)
    {
        var safeText = text.Length > 63 ? text[..63] : text;
        _uiContext.Post(_ =>
        {
            if (Volatile.Read(ref _disposed) == 0)
            {
                _notifyIcon.Text = safeText;
            }
        }, null);
    }

    private void ShowTrayBalloon(string title, string text, ToolTipIcon icon)
    {
        _uiContext.Post(_ =>
        {
            if (Volatile.Read(ref _disposed) == 0)
            {
                _notifyIcon.ShowBalloonTip(3500, title, text, icon);
            }
        }, null);
    }

    private void ShowManageKeysDialog()
    {
        if (_keysForm is not null && !_keysForm.IsDisposed)
        {
            _keysForm.Activate();
            return;
        }

        _keysForm = new ManageKeysForm(_vault);
        _keysForm.FormClosed += (_, _) => _keysForm = null;
        _keysForm.Show();
    }

    private void ShowPairingSettingsDialog()
    {
        if (_pairingForm is not null && !_pairingForm.IsDisposed)
        {
            _pairingForm.Activate();
            return;
        }

        _pairingForm = new PairingSettingsForm(_config, _server.ListeningPort);
        _pairingForm.FormClosed += (_, _) =>
        {
            _pairingForm = null;
            if (_startupMenuItem is not null)
            {
                _startupMenuItem.Checked = HelperConfigStore.IsStartWithWindowsEnabled();
            }
        };
        _pairingForm.Show();
    }

    private Task<bool> RequestConsentOnUiThreadAsync(HelperConsentRequest request, CancellationToken ct) =>
        RunOnUiThreadAsync(() => TrayDialogs.ShowConsentPrompt(request), ct);

    private Task<string?> PromptSshSecretOnUiThreadAsync(HelperSshConnectRequest request, CancellationToken ct) =>
        RunOnUiThreadAsync(
            () => TrayDialogs.ShowSecretPrompt(
                "HNMO VPS Remote (HVR) — SSH Password",
                $"Enter SSH password/passphrase for {request.Username}@{request.Host}:{request.Port}:"),
            ct);

    private bool VerifyHostKeyOnUiThread(SshHostKeyInfo hostKey)
    {
        var pinned = _config.GetPinnedHostKey(hostKey.Host, hostKey.Port);
        if (pinned is not null && string.Equals(pinned, hostKey.FingerprintSha256, StringComparison.Ordinal))
        {
            return true;
        }

        var accepted = RunOnUiThreadAsync(
            () => TrayDialogs.ShowHostKeyTrustPrompt(hostKey, pinned),
            CancellationToken.None).GetAwaiter().GetResult();

        if (accepted)
        {
            _config.PinHostKey(hostKey.Host, hostKey.Port, hostKey.FingerprintSha256);
        }

        return accepted;
    }

    private Task<T> RunOnUiThreadAsync<T>(Func<T> func, CancellationToken ct)
    {
        var tcs = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var reg = ct.Register(() => tcs.TrySetCanceled(ct));
        _uiContext.Post(_ =>
        {
            if (ct.IsCancellationRequested)
            {
                tcs.TrySetCanceled(ct);
                return;
            }

            try
            {
                tcs.TrySetResult(func());
            }
            catch (Exception ex)
            {
                tcs.TrySetException(ex);
            }
        }, null);
        return tcs.Task;
    }

    private Task LaunchRdpWithCleanupAsync(HelperRdpLaunchRequest request, string rdpContent, CancellationToken ct)
    {
        var tempPath = WriteTempRdpFile(rdpContent);
        _activeTempRdpFiles.TryAdd(tempPath, 0);

        _ = Task.Run(async () =>
        {
            try
            {
                await StartAndAwaitMstscCleanupAsync(tempPath, waitForExit: true, CancellationToken.None).ConfigureAwait(false);
            }
            finally
            {
                _activeTempRdpFiles.TryRemove(tempPath, out _);
                TryDeleteFile(tempPath);
            }
        }, CancellationToken.None);

        return Task.CompletedTask;
    }

    private static string WriteTempRdpFile(string rdpContent)
    {
        var tempPath = Path.Combine(Path.GetTempPath(), $"hvr-rdp-{Guid.NewGuid():N}.rdp");
        File.WriteAllText(tempPath, rdpContent, Encoding.UTF8);
        return tempPath;
    }

    private static async Task StartAndAwaitMstscCleanupAsync(string tempPath, bool waitForExit, CancellationToken ct)
    {
        var systemDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var mstscPath = Path.Combine(systemDir, "mstsc.exe");

        var startInfo = new ProcessStartInfo
        {
            FileName = File.Exists(mstscPath) ? mstscPath : "mstsc.exe",
            UseShellExecute = false,
        };
        startInfo.ArgumentList.Add(tempPath);

        using var proc = Process.Start(startInfo);
        if (proc is null || !waitForExit)
        {
            await Task.Delay(TimeSpan.FromSeconds(10), ct).ConfigureAwait(false);
            return;
        }

        var startedAt = DateTime.UtcNow;
        await proc.WaitForExitAsync(ct).ConfigureAwait(false);
        var elapsed = DateTime.UtcNow - startedAt;
        if (elapsed < TimeSpan.FromSeconds(5))
        {
            await Task.Delay(TimeSpan.FromSeconds(5) - elapsed, ct).ConfigureAwait(false);
        }
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
            // Ignore cleanup errors if process still holds handle.
        }
    }

    private async Task RunBackgroundUpdateCheckLoopAsync()
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(15)).ConfigureAwait(false);
            string? notifiedVersion = null;
            while (Volatile.Read(ref _disposed) == 0)
            {
                var check = await CheckForUpdateInternalAsync(CancellationToken.None).ConfigureAwait(false);
                if (check.Ok && check.ManifestVerified && check.UpdateAvailable &&
                    !string.IsNullOrWhiteSpace(check.LatestVersion) &&
                    !string.Equals(notifiedVersion, check.LatestVersion, StringComparison.Ordinal))
                {
                    notifiedVersion = check.LatestVersion;
                    ShowTrayBalloon(
                        "HNMO VPS Remote (HVR) Update Available",
                        $"Version v{check.LatestVersion} is ready (Ed25519 verified). Right-click HVR -> Check for HVR Updates to install.",
                        ToolTipIcon.Info);
                }

                await Task.Delay(TimeSpan.FromHours(6)).ConfigureAwait(false);
            }
        }
        catch
        {
            // Background checks are best-effort.
        }
    }

    private Task<HvrUpdateCheckResult> CheckForUpdateInternalAsync(CancellationToken ct) =>
        HvrUpdater.CheckForUpdateAsync(
            HvrVersionInfo.CurrentVersion,
            _httpClient,
            _config.GetUpdateFeedUrl(),
            Ed25519Verifier.PinnedHubPublicKeyPem,
            allowLoopbackForTests: false,
            ct);

    private async Task CheckAndPromptUpdateAsync()
    {
        SetTrayTooltip("HVR — Checking for updates...");
        var check = await CheckForUpdateInternalAsync(CancellationToken.None).ConfigureAwait(false);
        SetTrayTooltip($"HNMO VPS Remote (HVR) v{HvrVersionInfo.CurrentVersion} — :{_server.ListeningPort}");

        if (!check.Ok)
        {
            _uiContext.Post(_ =>
            {
                MessageBox.Show(
                    check.StatusMessage ?? "Unable to check for updates.",
                    "HNMO VPS Remote (HVR) — Updates",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning);
            }, null);
            return;
        }

        if (!check.UpdateAvailable || string.IsNullOrWhiteSpace(check.LatestVersion))
        {
            _uiContext.Post(_ =>
            {
                MessageBox.Show(
                    check.StatusMessage ?? $"You are up to date (v{check.CurrentVersion}).",
                    "HNMO VPS Remote (HVR) — Updates",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Information);
            }, null);
            return;
        }

        var notes = !string.IsNullOrWhiteSpace(check.NotesEn) ? $"\r\n\r\nNotes:\r\n{check.NotesEn}" : string.Empty;
        var approved = await RunOnUiThreadAsync(() => MessageBox.Show(
            $"A verified HVR update is ready!\r\n\r\n" +
            $"Current: v{check.CurrentVersion}\r\n" +
            $"New: v{check.LatestVersion} (Ed25519 Key: {check.KeyId})\r\n" +
            notes +
            "\r\n\r\nDownload and install v" + check.LatestVersion + " now? (Updates both HVR.exe and backend/Web UI and restarts HVR.)",
            "HNMO VPS Remote (HVR) — Update Available",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Information) == DialogResult.Yes, CancellationToken.None).ConfigureAwait(false);

        if (!approved)
        {
            return;
        }

        var (ok, message, _) = await ApplyUpdateInternalAsync("tray-menu", CancellationToken.None).ConfigureAwait(false);
        if (!ok)
        {
            _uiContext.Post(_ =>
            {
                MessageBox.Show(message, "HNMO VPS Remote (HVR) — Update Failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }, null);
        }
    }

    private async Task<(bool Ok, string Message, string? RestartVersion)> ApplyUpdateInternalAsync(
        string origin,
        CancellationToken ct)
    {
        SetTrayTooltip("HVR — Downloading verified update...");
        var check = await CheckForUpdateInternalAsync(ct).ConfigureAwait(false);
        if (!check.Ok || !check.ManifestVerified || !check.UpdateAvailable || string.IsNullOrWhiteSpace(check.LatestVersion))
        {
            SetTrayTooltip($"HNMO VPS Remote (HVR) v{HvrVersionInfo.CurrentVersion} — :{_server.ListeningPort}");
            return (false, check.StatusMessage ?? "No verified newer release available.", null);
        }

        var updatesRoot = Path.Combine(_config.DataDirectory, "updates");
        var staged = await HvrUpdater.DownloadAndStageBundleAsync(
            check,
            updatesRoot,
            _httpClient,
            allowLoopbackForTests: false,
            ct).ConfigureAwait(false);

        if (!staged.Ok || string.IsNullOrWhiteSpace(staged.StagedDirectory) || string.IsNullOrWhiteSpace(staged.StagedExePath))
        {
            SetTrayTooltip($"HNMO VPS Remote (HVR) v{HvrVersionInfo.CurrentVersion} — :{_server.ListeningPort}");
            return (false, staged.Error ?? "Failed to stage HVR update.", null);
        }

        var currentExe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(currentExe) || !currentExe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            return (false, $"Staged verified update v{check.LatestVersion} at {staged.StagedDirectory}, but current process is not running from HVR.exe (likely dotnet run).", check.LatestVersion);
        }

        var workspaceRoot = LocalServerManager.DiscoverWorkspaceRoot(_config.GetWorkspacePath());
        var scriptPath = Path.Combine(Path.GetTempPath(), $"hvr-apply-{Guid.NewGuid():N}.ps1");
        var scriptContent = BuildAtomicUpdaterScript(
            Environment.ProcessId,
            staged.StagedDirectory,
            currentExe,
            workspaceRoot);
        await File.WriteAllTextAsync(scriptPath, scriptContent, Encoding.UTF8, ct).ConfigureAwait(false);

        var psi = new ProcessStartInfo
        {
            FileName = "powershell.exe",
            Arguments = $"-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"{scriptPath}\"",
            UseShellExecute = false,
            CreateNoWindow = true,
        };

        // Stop the managed backend first so node.exe releases files inside apps/server/dist cleanly.
        _localServer.Dispose();

        if (Process.Start(psi) is null)
        {
            return (false, "Failed to start background update applier.", null);
        }

        _ = Task.Run(async () =>
        {
            await Task.Delay(350).ConfigureAwait(false);
            _uiContext.Post(_ => QuitApplication(), null);
        }, CancellationToken.None);

        return (true, $"Installing verified v{check.LatestVersion} and restarting HVR ({origin})...", check.LatestVersion);
    }

    private static string BuildAtomicUpdaterScript(
        int waitPid,
        string stagedDir,
        string targetExe,
        string? workspaceDir)
    {
        static string Q(string raw) => "'" + raw.Replace("'", "''") + "'";
        var targetWorkspace = string.IsNullOrWhiteSpace(workspaceDir) ? Path.GetDirectoryName(targetExe)! : workspaceDir;
        return $@"
$ErrorActionPreference = 'Stop'
$waitPid = {waitPid}
for ($i = 0; $i -lt 60; $i++) {{
  if (-not (Get-Process -Id $waitPid -ErrorAction SilentlyContinue)) {{ break }}
  Start-Sleep -Milliseconds 500
}}
Start-Sleep -Milliseconds 400
$staged = {Q(stagedDir)}
$exeDst = {Q(targetExe)}
$wsDst = {Q(targetWorkspace)}
Copy-Item -Path (Join-Path $staged 'HVR.exe') -Destination $exeDst -Force
$prevLock = Join-Path $wsDst 'package-lock.json'
$prevHash = if (Test-Path $prevLock) {{ (Get-FileHash -Path $prevLock -Algorithm SHA256).Hash }} else {{ '' }}
foreach ($rel in @('version.json', 'VERSION', 'package.json', 'package-lock.json', 'README.md', 'Start-Dktx-Local.cmd', 'Start-Dktx-Local.ps1', 'Deploy-To-Linux-Vps.cmd', 'Deploy-To-Linux-Vps.ps1')) {{
  $srcFile = Join-Path $staged $rel
  if (Test-Path $srcFile) {{
    Copy-Item -Path $srcFile -Destination (Join-Path $wsDst $rel) -Force
  }}
}}
foreach ($relDir in @('packages\shared\dist', 'apps\server\dist', 'apps\web\dist', 'scripts', 'docs')) {{
  $srcDir = Join-Path $staged $relDir
  if (Test-Path $srcDir) {{
    $dstDir = Join-Path $wsDst $relDir
    New-Item -ItemType Directory -Path $dstDir -Force | Out-Null
    Copy-Item -Path (Join-Path $srcDir '*') -Destination $dstDir -Recurse -Force
  }}
}}
$newHash = if (Test-Path $prevLock) {{ (Get-FileHash -Path $prevLock -Algorithm SHA256).Hash }} else {{ '' }}
if ((-not (Test-Path (Join-Path $wsDst 'node_modules')) -or ($prevHash -ne $newHash)) -and (Get-Command npm -ErrorAction SilentlyContinue)) {{
  Push-Location $wsDst
  try {{ & npm ci --omit=dev }} catch {{ }}
  Pop-Location
}}
Start-Process -FilePath $exeDst | Out-Null
Remove-Item -Path $MyInvocation.MyCommand.Path -Force -ErrorAction SilentlyContinue
";
    }

    private void QuitApplication()
    {
        ExitThread();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            try
            {
                _server.DisposeAsync().AsTask().GetAwaiter().GetResult();
            }
            catch
            {
                // Ignore server teardown errors on exit.
            }

            _localServer.Dispose();
            _httpClient.Dispose();

            foreach (var tempPath in _activeTempRdpFiles.Keys)
            {
                TryDeleteFile(tempPath);
            }

            _notifyIcon.Visible = false;
            _notifyIcon.ContextMenuStrip?.Dispose();
            _notifyIcon.Dispose();
            _trayIcon.Dispose();
            _keysForm?.Dispose();
            _pairingForm?.Dispose();
        }

        base.Dispose(disposing);
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    private static Icon CreateTrayIcon()
    {
        using var bmp = new Bitmap(32, 32);
        using (var g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Color.Transparent);
            using var bgBrush = new SolidBrush(Color.FromArgb(14, 116, 144));
            g.FillEllipse(bgBrush, 2, 2, 28, 28);
            using var borderPen = new Pen(Color.White, 2f);
            g.DrawEllipse(borderPen, 3, 3, 26, 26);
            using var textBrush = new SolidBrush(Color.White);
            using var font = new Font("Segoe UI", 10.5f, FontStyle.Bold, GraphicsUnit.Pixel);
            var sf = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center };
            g.DrawString("HV", font, textBrush, new RectangleF(2, 2, 28, 28), sf);
        }

        var hIcon = bmp.GetHicon();
        try
        {
            using var wrapped = Icon.FromHandle(hIcon);
            return (Icon)wrapped.Clone();
        }
        finally
        {
            DestroyIcon(hIcon);
        }
    }
}
