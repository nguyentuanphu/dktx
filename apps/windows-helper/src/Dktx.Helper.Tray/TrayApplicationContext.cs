using System.Collections.Concurrent;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO.Pipes;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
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
    private string? _pendingLegacyCopyWarning;
    private readonly HttpClient _httpClient = new() { Timeout = TimeSpan.FromMinutes(3) };
    private readonly SynchronizationContext _uiContext;
    private readonly NotifyIcon _notifyIcon;
    private readonly Icon _trayIcon;
    private readonly LoopbackServer _server;
    private readonly ConcurrentDictionary<string, byte> _activeTempRdpFiles = new(StringComparer.OrdinalIgnoreCase);

    private ManageKeysForm? _keysForm;
    private PairingSettingsForm? _pairingForm;
    private HvrMainWindow? _mainWindow;
    private ToolStripMenuItem? _startupMenuItem;
    private readonly CancellationTokenSource _pipeCts = new();
    private int _disposed;

    public TrayApplicationContext(int? cliPortOverride = null, bool openWindowOnReady = false)
    {
        _uiContext = SynchronizationContext.Current ?? new WindowsFormsSynchronizationContext();
        var protector = new DpapiSecretProtector();
        _config = new HelperConfigStore(HelperConfigStore.GetDefaultDataDirectory(), protector);
        _vault = new LocalKeyVault(_config.VaultFilePath, protector);
        _localServer = new LocalServerManager();

        ResolveStartupWorkspaceRoot(_config, AppContext.BaseDirectory, out _pendingLegacyCopyWarning);

        HelperConfigStore.EnsureDktxUriProtocolRegistered();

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
            applyUpdateAsync: ApplyUpdateInternalAsync,
            getFolderSecurity: () => _config.AuditDataDirectory(),
            fixFolderSecurity: () => _config.EnforceUserOnlyDirectoryPermissions(),
            eraseLocalDataAsync: ct => RunOnUiThreadAsync(EraseLocalDataInternalAsync, ct),
            resolveTicketPublicKeyAsync: ResolveServerTicketPublicKeyAsync,
            onAdminTargetUpdated: (adminUrl, bridgeUrl, serverName) =>
            {
                _config.SetPairedAdminTarget(adminUrl, bridgeUrl, serverName);
                _uiContext.Post(_ =>
                {
                    if (_mainWindow is not null && !_mainWindow.IsDisposed)
                    {
                        _mainWindow.SetPairedAdminPanelUrl(adminUrl, bridgeUrl, serverName);
                    }
                }, null);
            });
        _server.Start();

        _trayIcon = CreateTrayIcon();
        var menu = BuildContextMenu();
        _notifyIcon = new NotifyIcon
        {
            Icon = _trayIcon,
            Text = DefaultTrayTooltip(),
            ContextMenuStrip = menu,
            Visible = true,
        };
        _notifyIcon.DoubleClick += (_, _) => _ = OpenAppWindowAsync(routeSuffix: null, interactiveErrors: true);

        if (_config.HasStartupAclWarning)
        {
            ShowTrayBalloon(
                "HVR Folder Security Warning / Cảnh báo quyền thư mục",
                $"{_config.StartupAclWarningEn}\r\n{_config.StartupAclWarningVi}",
                ToolTipIcon.Warning);
        }

        if (!string.IsNullOrWhiteSpace(_pendingLegacyCopyWarning))
        {
            ShowTrayBalloon(
                "HVR Data Migration Notice / Thông báo dữ liệu HVR",
                _pendingLegacyCopyWarning,
                ToolTipIcon.Warning);
        }

        if (openWindowOnReady)
        {
            EnsureMainWindowCreated().ShowAndFocus();
        }

        _ = RunActivationPipeListenerAsync(_pipeCts.Token);
        _ = InitializeLocalBackendAsync(openWindowOnReady);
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
    /// Computes a deterministic per-install named-pipe name so duplicate non-tray launches
    /// can cleanly bring the existing HVR App Window to foreground.
    /// </summary>
    public static string BuildSingleInstancePipeName(string? scopeDirectory = null)
    {
        var target = string.IsNullOrWhiteSpace(scopeDirectory) ? AppContext.BaseDirectory : scopeDirectory;
        var normalized = Path.GetFullPath(target)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            .ToLowerInvariant();
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalized)))[..16];
        return $"HVR.Remote.Pipe.{hash}";
    }

    /// <summary>
    /// Reads the one-time setup code that our own local Control Plane wrote into its user-only data folder,
    /// so the HVR window can fill it in for a new user (they cannot see that hidden file).
    /// </summary>
    internal static string? ReadLocalSetupCode(string serverDataDirectory)
    {
        try
        {
            var path = Path.Combine(serverDataDirectory, "bootstrap.token");
            if (!File.Exists(path))
            {
                return null;
            }

            var info = new FileInfo(path);
            if (info.Length is <= 0 or > 512 || info.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                return null;
            }

            var code = File.ReadAllText(path).Trim();
            return code.Length is >= 16 and <= 256 && code.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_')
                ? code
                : null;
        }
        catch
        {
            return null;
        }
    }

    internal static PipeSecurity? BuildActivationPipeSecurity()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var userSid = identity.User;
        if (userSid is null)
        {
            return null;
        }

        var pipeSecurity = new PipeSecurity();
        pipeSecurity.AddAccessRule(new PipeAccessRule(userSid, PipeAccessRights.FullControl, AccessControlType.Allow));
        return pipeSecurity;
    }

    internal static NamedPipeServerStream CreateActivationPipeServer(
        string pipeName,
        PipeSecurity? pipeSecurity)
    {
        // .NET refuses a PipeSecurity together with PipeOptions.CurrentUserOnly, so use exactly one of them:
        // the explicit user-only ACL when we have one, otherwise CurrentUserOnly.
        const PipeOptions baseOptions = PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance;

        return pipeSecurity is not null
            ? NamedPipeServerStreamAcl.Create(
                pipeName,
                PipeDirection.In,
                1,
                PipeTransmissionMode.Byte,
                baseOptions,
                0,
                0,
                pipeSecurity)
            : new NamedPipeServerStream(
                pipeName,
                PipeDirection.In,
                1,
                PipeTransmissionMode.Byte,
                baseOptions | PipeOptions.CurrentUserOnly);
    }

    public static bool TrySignalExistingInstanceToShow(string? scopeDirectory = null)
    {
        var pipeName = BuildSingleInstancePipeName(scopeDirectory);
        for (var attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                using var client = new NamedPipeClientStream(
                    ".",
                    pipeName,
                    PipeDirection.Out,
                    PipeOptions.CurrentUserOnly);
                client.Connect(350);
                var payload = Encoding.UTF8.GetBytes("SHOW\n");
                client.Write(payload, 0, payload.Length);
                client.Flush();
                return true;
            }
            catch
            {
                if (attempt < 2)
                {
                    Thread.Sleep(40);
                }
            }
        }

        return false;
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
        var openWindowItem = new ToolStripMenuItem("Mở cửa sổ HVR / Show HVR window", null, (_, _) => _ = OpenAppWindowAsync(null, interactiveErrors: true));
        var openDashItem = new ToolStripMenuItem("Mở trong trình duyệt / Open in browser", null, (_, _) => _ = OpenDashboardAsync(null, interactiveErrors: true));
        var openSetupItem = new ToolStripMenuItem("Thiết lập / Setup", null, (_, _) => _ = OpenAppWindowAsync("/#/guide", interactiveErrors: true));
        var openHnmoItem = new ToolStripMenuItem("Mở Trang Quản Trị HNMO trên máy này / Open HNMO Admin Panel on this PC", null, (_, _) => _ = OpenLocalHnmoAdminAsync());
        var manageKeysItem = new ToolStripMenuItem("Khóa SSH… / SSH keys…", null, (_, _) => ShowManageKeysDialog());
        var pairingItem = new ToolStripMenuItem("Cài đặt kết nối… / Connection settings…", null, (_, _) => ShowPairingSettingsDialog());
        var checkUpdatesItem = new ToolStripMenuItem("Kiểm tra bản mới… / Check for updates…", null, (_, _) => _ = CheckAndPromptUpdateAsync());
        var fixAclMenuItem = new ToolStripMenuItem("Fix Folder Permissions / Sửa quyền thư mục...", null, (_, _) =>
        {
            var report = _config.EnforceUserOnlyDirectoryPermissions();
            if (report.UserOnly)
            {
                MessageBox.Show(
                    $"User-only NTFS ACL & owner enforced cleanly on:\r\n{report.DirectoryPath}\r\n\r\nĐã khôi phục quyền chỉ dành cho user hiện tại.",
                    "HNMO VPS Remote (HVR) — Folder Permissions / Quyền thư mục",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Information);
            }
            else
            {
                MessageBox.Show(
                    $"Folder permission repair failed / Sửa quyền thư mục chưa thành công:\r\n{_config.StartupAclWarningEn}\r\n{_config.StartupAclWarningVi}",
                    "HNMO VPS Remote (HVR) — Folder Security Warning",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning);
            }
        });

        _startupMenuItem = new ToolStripMenuItem("Bật cùng Windows / Start with Windows")
        {
            Checked = HelperConfigStore.IsStartWithWindowsEnabled(),
            CheckOnClick = true,
        };
        _startupMenuItem.Click += (_, _) =>
        {
            HelperConfigStore.SetStartWithWindowsEnabled(_startupMenuItem.Checked);
            _startupMenuItem.Checked = HelperConfigStore.IsStartWithWindowsEnabled();
        };

        var quitItem = new ToolStripMenuItem("Thoát HVR / Quit HVR", null, (_, _) => QuitApplication());

        menu.Items.AddRange([
            statusItem,
            new ToolStripSeparator(),
            openWindowItem,
            openDashItem,
            openSetupItem,
            openHnmoItem,
            new ToolStripSeparator(),
            manageKeysItem,
            pairingItem,
            fixAclMenuItem,
            checkUpdatesItem,
            _startupMenuItem,
            new ToolStripSeparator(),
            quitItem,
        ]);
        return menu;
    }

    private HvrMainWindow EnsureMainWindowCreated()
    {
        if (_mainWindow is not null && !_mainWindow.IsDisposed)
        {
            return _mainWindow;
        }

        _mainWindow = new HvrMainWindow(
            _config.ManagedWebViewDataDirectory,
            _trayIcon,
            LaunchBrowserUrl,
            ShowManageKeysDialog,
            ShowPairingSettingsDialog,
            () => ShowTrayBalloon(
                "HNMO VPS Remote (HVR)",
                "HVR vẫn chạy ở góc dưới bên phải. Bấm đúp vào biểu tượng để mở lại. / HVR is still running at the bottom right. Double-click its icon to open it again.",
                ToolTipIcon.Info),
            configStore: _config);
        return _mainWindow;
    }

    private async Task RunActivationPipeListenerAsync(CancellationToken ct)
    {
        var pipeName = BuildSingleInstancePipeName();
        var pipeSecurity = BuildActivationPipeSecurity();

        while (!ct.IsCancellationRequested && Volatile.Read(ref _disposed) == 0)
        {
            try
            {
                await using var server = CreateActivationPipeServer(pipeName, pipeSecurity);

                await server.WaitForConnectionAsync(ct).ConfigureAwait(false);
                using var reader = new StreamReader(server, Encoding.UTF8);
                var line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                if (string.Equals(line?.Trim(), "SHOW", StringComparison.OrdinalIgnoreCase))
                {
                    _uiContext.Post(_ => _ = OpenAppWindowAsync(routeSuffix: null, interactiveErrors: true), null);
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                await Task.Delay(250, ct).ConfigureAwait(false);
            }
        }
    }

    private async Task InitializeLocalBackendAsync(bool openWindowOnReady)
    {
        var url = _config.GetDashboardUrl();
        if (!LocalServerManager.TryGetLocalDashboardPort(url, out var port))
        {
            if (openWindowOnReady)
            {
                _uiContext.Post(_ =>
                {
                    var win = EnsureMainWindowCreated();
                    win.ShowAndFocus();
                    _ = win.NavigateToDashboardAsync(url, url);
                }, null);
            }
            return;
        }

        if (!string.IsNullOrWhiteSpace(_pendingLegacyCopyWarning))
        {
            var warningMsg = _pendingLegacyCopyWarning;
            SetTrayTooltip("HVR — Migration paused");
            _uiContext.Post(_ =>
            {
                var win = EnsureMainWindowCreated();
                win.ShowBackendErrorState(
                    "Không thể chuyển dữ liệu HVR cũ / Could not copy old HVR data",
                    warningMsg,
                    url,
                    onRetry: () => _ = RetryLegacyMigrationAndStartAsync());
                win.ShowAndFocus();
            }, null);
            return;
        }

        var (ok, msg) = await EnsureLocalServerIfAllowedAsync(
            port,
            progress =>
            {
                SetTrayTooltip($"HVR — {progress}");
                _uiContext.Post(_ =>
                {
                    if (_mainWindow is not null && !_mainWindow.IsDisposed)
                    {
                        _mainWindow.SetLoadingMessage(progress);
                    }
                }, null);
            },
            CancellationToken.None).ConfigureAwait(false);

        SetTrayTooltip(DefaultTrayTooltip());

        if (ok)
        {
            var (_, bootstrapRequired) = await LocalServerManager.ProbeControlPlaneAsync(port).ConfigureAwait(false);
            if (openWindowOnReady || bootstrapRequired)
            {
                var target = bootstrapRequired ? $"{url.TrimEnd('/')}/#/guide" : url;
                var setupCode = bootstrapRequired ? ReadLocalSetupCode(_config.ManagedServerDataDirectory) : null;
                _uiContext.Post(_ =>
                {
                    var win = EnsureMainWindowCreated();
                    win.SetPendingSetupCode(setupCode);
                    win.ShowAndFocus();
                    _ = win.NavigateToDashboardAsync(target, url);
                }, null);
            }
            else
            {
                ShowTrayBalloon("HNMO VPS Remote (HVR)", "Local Control Plane & Helper running cleanly (zero CMD window).", ToolTipIcon.Info);
            }
        }
        else
        {
            if (!string.IsNullOrWhiteSpace(_localServer.LastMigrationWarningEn))
            {
                ShowTrayBalloon(
                    "HVR Data Migration Warning / Cảnh báo chuyển dữ liệu",
                    $"{_localServer.LastMigrationWarningEn}\r\n{_localServer.LastMigrationWarningVi}",
                    ToolTipIcon.Warning);
            }

            if (openWindowOnReady)
            {
                _uiContext.Post(_ =>
                {
                    var win = EnsureMainWindowCreated();
                    win.ShowBackendErrorState(
                        "Control Plane Offline",
                        $"Could not auto-start local HVR Control Plane:\r\n{msg}\r\n\r\nIf connecting to a remote VPS over Tailscale, set your https://*.ts.net Dashboard URL in Connection & Pairing Settings.",
                        url);
                    win.ShowAndFocus();
                }, null);
            }
        }
    }

    private async Task OpenAppWindowAsync(string? routeSuffix, bool interactiveErrors)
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

        _uiContext.Post(_ =>
        {
            var win = EnsureMainWindowCreated();
            win.ShowAndFocus();
        }, null);

        if (LocalServerManager.TryGetLocalDashboardPort(baseUrl, out var localPort))
        {
            if (!string.IsNullOrWhiteSpace(_pendingLegacyCopyWarning))
            {
                var warningMsg = _pendingLegacyCopyWarning;
                _uiContext.Post(_ =>
                {
                    var win = EnsureMainWindowCreated();
                    win.ShowBackendErrorState(
                        "Không thể chuyển dữ liệu HVR cũ / Could not copy old HVR data",
                        warningMsg,
                        baseUrl,
                        onRetry: () => _ = RetryLegacyMigrationAndStartAsync());
                    if (interactiveErrors)
                    {
                        win.ShowAndFocus();
                    }
                }, null);
                return;
            }

            var (ok, msg) = await EnsureLocalServerIfAllowedAsync(
                localPort,
                progress =>
                {
                    SetTrayTooltip($"HVR — {progress}");
                    _uiContext.Post(_ =>
                    {
                        if (_mainWindow is not null && !_mainWindow.IsDisposed)
                        {
                            _mainWindow.SetLoadingMessage(progress);
                        }
                    }, null);
                },
                CancellationToken.None).ConfigureAwait(false);
            SetTrayTooltip(DefaultTrayTooltip());

            if (!ok)
            {
                if (!string.IsNullOrWhiteSpace(_localServer.LastMigrationWarningEn))
                {
                    ShowTrayBalloon(
                        "HVR Data Migration Warning / Cảnh báo chuyển dữ liệu",
                        $"{_localServer.LastMigrationWarningEn}\r\n{_localServer.LastMigrationWarningVi}",
                        ToolTipIcon.Warning);
                }

                _uiContext.Post(_ =>
                {
                    var win = EnsureMainWindowCreated();
                    win.ShowBackendErrorState(
                        "Control Plane Offline",
                        $"Control Plane is not reachable at {baseUrl}.\r\n{msg}",
                        baseUrl);
                    if (interactiveErrors)
                    {
                        win.ShowAndFocus();
                    }
                }, null);
                return;
            }
        }

        var finalUrl = string.IsNullOrEmpty(routeSuffix) ? baseUrl : $"{baseUrl}{routeSuffix}";
        _uiContext.Post(_ =>
        {
            var win = EnsureMainWindowCreated();
            win.ShowAndFocus();
            _ = win.NavigateToDashboardAsync(finalUrl, baseUrl);
        }, null);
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
                _config.ManagedServerDataDirectory,
                progress => SetTrayTooltip($"HVR — {progress}"),
                _server.ListeningPort,
                _config.GetPairingToken()).ConfigureAwait(false);
            SetTrayTooltip(DefaultTrayTooltip());

            if (!ok)
            {
                if (!string.IsNullOrWhiteSpace(_localServer.LastMigrationWarningEn))
                {
                    ShowTrayBalloon(
                        "HVR Data Migration Warning / Cảnh báo chuyển dữ liệu",
                        $"{_localServer.LastMigrationWarningEn}\r\n{_localServer.LastMigrationWarningVi}",
                        ToolTipIcon.Warning);
                }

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
                "No local HNMO Admin Panel was detected on ports 8095-8098.\r\n\r\n" +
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

    private string DefaultTrayTooltip() =>
        $"HNMO VPS Remote (HVR) v{HvrVersionInfo.CurrentVersion} — :{_server.ListeningPort}";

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

        _pairingForm = new PairingSettingsForm(_config, _server.ListeningPort, EraseLocalDataInternalAsync);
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

    private async Task<(bool Ok, string Message)> EraseLocalDataInternalAsync()
    {
        try
        {
            var win = _mainWindow;
            _mainWindow = null;
            _keysForm?.Close();
            if (win is not null)
            {
                await win.ForceCloseAndWaitForBrowserExitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(true);
            }

            _localServer.StopManagedServer();
            _vault.ClearAllKeys();
            var legacyWorkspaceDataDir = _config.GetLegacyWorkspaceServerDataDirectory();
            var eraseResult = await Task.Run(() =>
                _config.EraseAllLocalDataDetailed(retryTimeoutMs: 3000, retryIntervalMs: 100)).ConfigureAwait(true);
            if (_startupMenuItem is not null)
            {
                _startupMenuItem.Checked = false;
            }

            if (eraseResult.RemainingPaths.Count > 0)
            {
                var sample = string.Join(", ", eraseResult.RemainingPaths.Take(8));
                var more = eraseResult.RemainingPaths.Count > 8
                    ? $" (+{eraseResult.RemainingPaths.Count - 8} more)"
                    : string.Empty;
                ShowTrayBalloon(
                    "HNMO VPS Remote (HVR)",
                    $"Partial erase: removed {eraseResult.RemovedFiles} file(s), {eraseResult.RemainingPaths.Count} locked item(s) remain.",
                    ToolTipIcon.Warning);
                return (
                    false,
                    $"EN: Removed {eraseResult.RemovedFiles} local file(s), but {eraseResult.RemainingPaths.Count} item(s) remained locked (for example by WebView2/Edge): {sample}{more}. Close any open HVR/WebView2 windows and retry.\r\n" +
                    $"VI: Đã xóa {eraseResult.RemovedFiles} file, nhưng còn {eraseResult.RemainingPaths.Count} mục đang bị khóa (ví dụ WebView2/Edge): {sample}{more}. Hãy đóng hết cửa sổ và thử lại.");
            }

            ShowTrayBalloon(
                "HNMO VPS Remote (HVR)",
                $"Erased {eraseResult.RemovedFiles} local file(s) (HVR, WebView2 profile, legacy dktx-helper, workspace ./data & local server DB/master.key). / Đã xóa {eraseResult.RemovedFiles} file dữ liệu cục bộ.",
                ToolTipIcon.Info);
            var wsNote = string.IsNullOrWhiteSpace(legacyWorkspaceDataDir) ? string.Empty : $", {legacyWorkspaceDataDir}";
            return (true, $"EN: Erased {eraseResult.RemovedFiles} local file(s) across {_config.DataDirectory}, {_config.ManagedWebViewDataDirectory}, {_config.ManagedServerDataDirectory}, {_config.LegacyDataDirectory}{wsNote}.\r\nVI: Đã xóa {eraseResult.RemovedFiles} file dữ liệu cục bộ (gồm hồ sơ WebView2, thư mục cũ dktx-helper, dữ liệu workspace cũ và DB/master.key cục bộ).");
        }
        catch (Exception ex)
        {
            return (false, $"Failed to erase local HVR data / Không thể xóa dữ liệu cục bộ: {ex.Message}");
        }
    }

    private async Task<byte[]?> ResolveServerTicketPublicKeyAsync(
        string keyId,
        string? requestOrigin,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(keyId))
        {
            return null;
        }

        var pinned = _config.GetPinnedTicketPublicKey(keyId);
        if (pinned is not null)
        {
            return pinned;
        }

        // Fast-path for local Control Plane spawned/managed by HVR on this Windows user profile.
        try
        {
            var localPubPath = Path.Combine(_config.ManagedServerDataDirectory, "helper-ticket-public.json");
            if (File.Exists(localPubPath))
            {
                var info = new FileInfo(localPubPath);
                if ((info.Attributes & FileAttributes.ReparsePoint) == 0)
                {
                    var localJson = await File.ReadAllTextAsync(localPubPath, Encoding.UTF8, ct).ConfigureAwait(false);
                    using var doc = System.Text.Json.JsonDocument.Parse(localJson);
                    var fileKeyId = doc.RootElement.TryGetProperty("keyId", out var kEl) ? kEl.GetString() : null;
                    var filePem = doc.RootElement.TryGetProperty("publicKeyPem", out var pEl) ? pEl.GetString() : null;
                    if (string.Equals(fileKeyId, keyId, StringComparison.Ordinal) &&
                        !string.IsNullOrWhiteSpace(filePem) &&
                        _config.TryPinTicketPublicKey(keyId, filePem, out var localRaw))
                    {
                        return localRaw;
                    }
                }
            }
        }
        catch
        {
            // Fall back to direct Control Plane HTTP fetch below.
        }

        // Fetch strictly from the user-configured DashboardUrl (never an arbitrary browser-supplied URL).
        var dashUrl = _config.GetDashboardUrl();
        if (!Uri.TryCreate(dashUrl, UriKind.Absolute, out var dashUri))
        {
            return null;
        }

        var isLoopbackDash = TailscaleGuard.IsLoopbackHost(dashUri.Host);
        if (!isLoopbackDash && !TailscaleGuard.IsPrivateMeshHost(dashUri.Host))
        {
            return null;
        }

        var fetchBase = $"{dashUri.Scheme}://{dashUri.Authority}";
        using var noRedirectClient = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
        {
            Timeout = TimeSpan.FromSeconds(5),
        };
        using var res = await noRedirectClient.GetAsync($"{fetchBase}/api/helper-ticket-public-key", ct).ConfigureAwait(false);
        if (!res.IsSuccessStatusCode)
        {
            return null;
        }

        var body = await res.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        using var payload = System.Text.Json.JsonDocument.Parse(body);
        var remoteKeyId = payload.RootElement.TryGetProperty("keyId", out var rkEl) ? rkEl.GetString() : null;
        var remotePem = payload.RootElement.TryGetProperty("publicKeyPem", out var rpEl) ? rpEl.GetString() : null;
        if (!string.Equals(remoteKeyId, keyId, StringComparison.Ordinal) ||
            string.IsNullOrWhiteSpace(remotePem) ||
            !Ed25519Verifier.TryParseSpkiPem(remotePem, out var rawKey, out var computedKeyId) ||
            !string.Equals(computedKeyId, keyId, StringComparison.Ordinal))
        {
            return null;
        }

        if (!isLoopbackDash)
        {
            var fp = "SHA256:" + Convert.ToBase64String(SHA256.HashData(rawKey)).TrimEnd('=');
            var dashPort = dashUri.Port > 0 ? dashUri.Port : (string.Equals(dashUri.Scheme, "https", StringComparison.OrdinalIgnoreCase) ? 443 : 80);
            var approved = await RequestConsentOnUiThreadAsync(
                new HelperConsentRequest(
                    HelperConsentKind.TrustServerTicketKey,
                    requestOrigin ?? "local",
                    $"Control Plane Signing Key ({keyId})",
                    dashUri.Host,
                    dashPort,
                    fp,
                    keyId),
                ct).ConfigureAwait(false);
            if (!approved)
            {
                return null;
            }
        }

        return _config.TryPinTicketPublicKey(keyId, remotePem, out var pinnedRaw) ? pinnedRaw : null;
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

    private async Task<T> RunOnUiThreadAsync<T>(Func<Task<T>> asyncFunc, CancellationToken ct)
    {
        var tcs = new TaskCompletionSource<Task<T>>(TaskCreationOptions.RunContinuationsAsynchronously);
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
                tcs.TrySetResult(asyncFunc());
            }
            catch (Exception ex)
            {
                tcs.TrySetException(ex);
            }
        }, null);
        var innerTask = await tcs.Task.ConfigureAwait(false);
        return await innerTask.WaitAsync(ct).ConfigureAwait(false);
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
            trustedPublicKeyPem: null,
            allowLoopbackForTests: false,
            ct);

    private async Task CheckAndPromptUpdateAsync()
    {
        SetTrayTooltip("HVR — Checking for updates...");
        var check = await CheckForUpdateInternalAsync(CancellationToken.None).ConfigureAwait(false);
        SetTrayTooltip(DefaultTrayTooltip());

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

    private int _applyingUpdate;

    private async Task<(bool Ok, string Message, string? RestartVersion)> ApplyUpdateInternalAsync(
        string origin,
        CancellationToken ct)
    {
        if (Interlocked.Exchange(ref _applyingUpdate, 1) == 1)
        {
            return (false, HvrUpdater.AlreadyUpdatingMessage, null);
        }

        var keepFlag = false;
        try
        {
            var result = await ApplyUpdateCoreAsync(origin, ct).ConfigureAwait(false);
            keepFlag = result.Ok; // HVR is about to quit and restart; keep refusing further clicks.
            return result;
        }
        finally
        {
            if (!keepFlag)
            {
                Volatile.Write(ref _applyingUpdate, 0);
            }
        }
    }

    private async Task<(bool Ok, string Message, string? RestartVersion)> ApplyUpdateCoreAsync(
        string origin,
        CancellationToken ct)
    {
        SetTrayTooltip("HVR — Downloading verified update...");
        var check = await CheckForUpdateInternalAsync(ct).ConfigureAwait(false);
        if (!check.Ok || !check.ManifestVerified || !check.UpdateAvailable || string.IsNullOrWhiteSpace(check.LatestVersion))
        {
            SetTrayTooltip(DefaultTrayTooltip());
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
            SetTrayTooltip(DefaultTrayTooltip());
            return (false, staged.Error ?? "Failed to stage HVR update.", null);
        }

        var currentExe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(currentExe) || !currentExe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            return (false, $"Staged verified update v{check.LatestVersion} at {staged.StagedDirectory}, but current process is not running from HVR.exe (likely dotnet run).", check.LatestVersion);
        }

        var installDir = Path.GetDirectoryName(currentExe);
        if (IsSourceCheckoutDirectory(installDir))
        {
            SetTrayTooltip(DefaultTrayTooltip());
            return (
                false,
                "Auto-update is disabled when running from a git source folder (.git detected). Update with git or run from a packaged HVR folder. / Tự động cập nhật bị tắt khi chạy từ thư mục mã nguồn (.git). Hãy cập nhật bằng git hoặc chạy từ thư mục HVR đã đóng gói.",
                null);
        }

        var workspaceRoot = ResolveUpdateWorkspaceRoot(currentExe);
        var scriptDir = ResolveWritableApplyScriptDirectory(installDir, updatesRoot);
        var scriptPath = Path.Combine(scriptDir, $".hvr-apply-{Guid.NewGuid():N}.ps1");
        var scriptContent = HvrUpdateScriptBuilder.BuildAtomicUpdaterScript(
            Environment.ProcessId,
            staged.StagedDirectory,
            currentExe,
            workspaceRoot);
        await File.WriteAllTextAsync(scriptPath, scriptContent, Encoding.UTF8, ct).ConfigureAwait(false);

        // Note: This dynamic per-PID/per-path apply script cannot carry a static CI Authenticode signature
        // without shipping an active signing key onto endpoints; it is written strictly into the user-owned
        // install directory (never %TEMP%) only after Ed25519 manifest + SHA-256 verification succeeded.
        var psi = new ProcessStartInfo
        {
            FileName = "powershell.exe",
            Arguments = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File \"{scriptPath}\"",
            UseShellExecute = false,
            CreateNoWindow = true,
        };

        // Start the applier FIRST. If it cannot start, nothing has been stopped and the old version keeps working.
        // The applier waits for this HVR process to exit, and we stop the local backend before exiting, so
        // node.exe has released files inside apps/server/dist before anything is replaced.
        Process? applier;
        try
        {
            applier = Process.Start(psi);
        }
        catch (Exception ex)
        {
            applier = null;
            TryDeleteFile(scriptPath);
            SetTrayTooltip(DefaultTrayTooltip());
            return (false, $"Could not start the update. HVR keeps running the current version. / Không bắt đầu cập nhật được, HVR vẫn chạy bản hiện tại. ({ex.Message})", null);
        }

        if (applier is null)
        {
            TryDeleteFile(scriptPath);
            SetTrayTooltip(DefaultTrayTooltip());
            return (false, "Could not start the update. HVR keeps running the current version. / Không bắt đầu cập nhật được, HVR vẫn chạy bản hiện tại.", null);
        }

        _localServer.Dispose();

        _ = Task.Run(async () =>
        {
            await Task.Delay(350).ConfigureAwait(false);
            _uiContext.Post(_ => QuitApplication(), null);
        }, CancellationToken.None);

        return (true, $"Installing verified v{check.LatestVersion} and restarting HVR ({origin})...", check.LatestVersion);
    }

    private static string ResolveWritableApplyScriptDirectory(string? installDir, string updatesRoot)
    {
        if (!string.IsNullOrWhiteSpace(installDir) && Directory.Exists(installDir))
        {
            try
            {
                var probe = Path.Combine(installDir, $".hvr-write-probe-{Guid.NewGuid():N}");
                File.WriteAllText(probe, string.Empty);
                File.Delete(probe);
                return installDir;
            }
            catch
            {
                // Fall back to user-protected LocalAppData\HVR-Remote\updates when installDir is read-only.
            }
        }

        Directory.CreateDirectory(updatesRoot);
        return updatesRoot;
    }

    private void QuitApplication()
    {
        _mainWindow?.ForceCloseForExit();
        ExitThread();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            try
            {
                _pipeCts.Cancel();
            }
            catch
            {
                // Ignore pipe cancellation races.
            }
            _pipeCts.Dispose();
            _mainWindow?.ForceCloseForExit();
            _mainWindow?.Dispose();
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

    internal static string? ResolveStartupWorkspaceRoot(HelperConfigStore config, string? baseDirectory = null)
        => ResolveStartupWorkspaceRoot(config, baseDirectory, out _);

    internal static string? ResolveStartupWorkspaceRoot(
        HelperConfigStore config,
        string? baseDirectory,
        out string? warningMessage)
    {
        warningMessage = null;
        var previousWorkspace = config.GetWorkspacePath();
        var candidateBase = string.IsNullOrWhiteSpace(baseDirectory)
            ? AppContext.BaseDirectory
            : baseDirectory;
        var normalizedBase = Path.TrimEndingDirectorySeparator(Path.GetFullPath(candidateBase));
        string? resolvedWorkspace;
        var shouldUpdateSavedWorkspace = false;
        if (File.Exists(Path.Combine(normalizedBase, "apps", "server", "package.json")))
        {
            shouldUpdateSavedWorkspace = !string.Equals(previousWorkspace, normalizedBase, StringComparison.OrdinalIgnoreCase);
            resolvedWorkspace = normalizedBase;
        }
        else
        {
            var discovered = LocalServerManager.DiscoverWorkspaceRoot(previousWorkspace);
            if (!string.IsNullOrWhiteSpace(discovered) && string.IsNullOrWhiteSpace(previousWorkspace))
            {
                config.SetWorkspacePath(discovered);
            }

            resolvedWorkspace = discovered;
        }

        var serverDataDir = Path.Combine(config.DataDirectory, "server-data");
        if (!string.IsNullOrWhiteSpace(resolvedWorkspace))
        {
            warningMessage = CopyLegacyServerDataIfEmpty(Path.Combine(resolvedWorkspace, "data"), serverDataDir);
        }

        if (!string.IsNullOrWhiteSpace(previousWorkspace) &&
            !string.Equals(previousWorkspace, resolvedWorkspace, StringComparison.OrdinalIgnoreCase))
        {
            var prevWarning = CopyLegacyServerDataIfEmpty(Path.Combine(previousWorkspace, "data"), serverDataDir);
            if (!string.IsNullOrWhiteSpace(prevWarning))
            {
                warningMessage = prevWarning;
            }
        }

        // Only update saved workspacePath once legacy data copy succeeded (or was not needed),
        // so a failed copy due to an open old HVR can still retry on the next start.
        if (shouldUpdateSavedWorkspace && string.IsNullOrWhiteSpace(warningMessage))
        {
            config.SetWorkspacePath(normalizedBase);
        }

        return resolvedWorkspace;
    }

    internal Task<(bool Ok, string Message)> EnsureLocalServerIfAllowedAsync(
        int localPort,
        Action<string>? onProgress = null,
        CancellationToken ct = default)
    {
        return EnsureLocalServerIfAllowedCoreAsync(
            _pendingLegacyCopyWarning,
            () => _localServer.EnsureRunningAsync(
                localPort,
                _config.GetWorkspacePath(),
                _config.ManagedServerDataDirectory,
                onProgress,
                _server.ListeningPort,
                _config.GetPairingToken(),
                ct));
    }

    internal static Task<(bool Ok, string Message)> EnsureLocalServerIfAllowedCoreAsync(
        string? pendingLegacyCopyWarning,
        Func<Task<(bool Ok, string Message)>> startLocalServerAsync)
    {
        if (!string.IsNullOrWhiteSpace(pendingLegacyCopyWarning))
        {
            return Task.FromResult((false, pendingLegacyCopyWarning));
        }

        return startLocalServerAsync();
    }

    private Task RetryLegacyMigrationAndStartAsync()
    {
        return RetryLegacyMigrationAndStartCoreAsync(
            () =>
            {
                ResolveStartupWorkspaceRoot(_config, AppContext.BaseDirectory, out _pendingLegacyCopyWarning);
                return _pendingLegacyCopyWarning;
            },
            warningMsg =>
            {
                var url = _config.GetDashboardUrl();
                _uiContext.Post(_ =>
                {
                    var win = EnsureMainWindowCreated();
                    win.ShowBackendErrorState(
                        "Không thể chuyển dữ liệu HVR cũ / Could not copy old HVR data",
                        warningMsg,
                        url,
                        onRetry: () => _ = RetryLegacyMigrationAndStartAsync());
                    win.ShowAndFocus();
                }, null);
            },
            () => InitializeLocalBackendAsync(openWindowOnReady: true));
    }

    internal static async Task<bool> RetryLegacyMigrationAndStartCoreAsync(
        Func<string?> retryMigration,
        Action<string> showErrorPage,
        Func<Task> startBackendAsync)
    {
        var warning = retryMigration();
        if (!string.IsNullOrWhiteSpace(warning))
        {
            showErrorPage(warning);
            return false;
        }

        await startBackendAsync().ConfigureAwait(false);
        return true;
    }

    internal static string FormatLegacyCopyFailureMessage(Exception ex, string? fileName)
    {
        var safeFile = string.IsNullOrWhiteSpace(fileName) ? "dktx.sqlite" : Path.GetFileName(fileName);
        var hr = ex.HResult;

        // Sharing / lock violation (Windows ERROR_SHARING_VIOLATION 0x80070020 / ERROR_LOCK_VIOLATION 0x80070021)
        if (hr == unchecked((int)0x80070020) ||
            hr == unchecked((int)0x80070021))
        {
            return
                $"Không thể chép dữ liệu HVR cũ vì file đang được chương trình khác sử dụng ({safeFile}). Hãy đóng cửa sổ HVR cũ rồi bấm Thử lại.\r\n" +
                $"Could not copy previous HVR data because a file is in use ({safeFile}). Close any older HVR window and click Try again.";
        }

        // Disk full (Windows ERROR_DISK_FULL 0x80070070 / ERROR_HANDLE_DISK_FULL 0x80070027 / POSIX ENOSPC 28)
        if (hr == unchecked((int)0x80070070) ||
            hr == unchecked((int)0x80070027) ||
            hr == 28)
        {
            return
                $"Không thể chép dữ liệu HVR cũ vì ổ đĩa không đủ dung lượng trống ({safeFile}). Hãy giải phóng dung lượng rồi bấm Thử lại.\r\n" +
                $"Could not copy previous HVR data because there is not enough free disk space ({safeFile}). Free up space and click Try again.";
        }

        // Missing access rights (UnauthorizedAccessException / SecurityException / ERROR_ACCESS_DENIED 0x80070005 / POSIX EACCES 13)
        if (ex is UnauthorizedAccessException ||
            ex is System.Security.SecurityException ||
            hr == unchecked((int)0x80070005) ||
            hr == 13)
        {
            return
                $"Không thể chép dữ liệu HVR cũ vì thiếu quyền truy cập ({safeFile}). Hãy kiểm tra quyền thư mục rồi bấm Thử lại.\r\n" +
                $"Could not copy previous HVR data because access permission is missing ({safeFile}). Check folder permissions and click Try again.";
        }

        return
            $"Không thể chép dữ liệu HVR cũ ({safeFile}). Hãy kiểm tra lại thư mục rồi bấm Thử lại.\r\n" +
            $"Could not copy previous HVR data ({safeFile}). Check the folders and click Try again.";
    }

    private static string? CopyLegacyServerDataIfEmpty(string sourceDataDir, string targetServerDataDir)
    {
        if (string.IsNullOrWhiteSpace(sourceDataDir) || !Directory.Exists(sourceDataDir))
        {
            return null;
        }

        // Only skip if both database and master key are already present in the managed folder;
        // an interrupted copy that left only one file must not block recovery on the next start.
        if (File.Exists(Path.Combine(targetServerDataDir, "dktx.sqlite")) &&
            File.Exists(Path.Combine(targetServerDataDir, "master.key")))
        {
            return null;
        }

        var srcInfo = new DirectoryInfo(sourceDataDir);
        if (srcInfo.Attributes.HasFlag(FileAttributes.ReparsePoint))
        {
            return null;
        }

        var candidateFiles = new[] { "dktx.sqlite", "dktx.sqlite-wal", "dktx.sqlite-shm", "master.key", "bootstrap.token" };
        var existing = candidateFiles
            .Select(name => new { Name = name, Path = Path.Combine(sourceDataDir, name) })
            .Where(item => File.Exists(item.Path))
            .ToList();
        if (existing.Count == 0)
        {
            return null;
        }

        var stagingDir = Path.Combine(
            Path.GetDirectoryName(targetServerDataDir) ?? targetServerDataDir,
            $".migrating-{Guid.NewGuid():N}");

        string? currentFileName = existing[0].Name;
        try
        {
            // Verify none of the source database/key files are held open by an older running HVR process
            foreach (var item in existing)
            {
                currentFileName = item.Name;
                var fi = new FileInfo(item.Path);
                if (fi.Attributes.HasFlag(FileAttributes.ReparsePoint))
                {
                    return
                        $"Không thể chuyển dữ liệu HVR cũ vì có liên kết không hợp lệ ({item.Name}).\r\n" +
                        $"Could not copy previous HVR data because a symbolic link was found ({item.Name}).";
                }

                using var lockProbe = new FileStream(item.Path, FileMode.Open, FileAccess.Read, FileShare.None);
            }

            Directory.CreateDirectory(stagingDir);
            UserOnlyDirectorySecurity.EnsureUserOnlyDirectory(stagingDir);
            foreach (var item in existing)
            {
                currentFileName = item.Name;
                File.Copy(item.Path, Path.Combine(stagingDir, item.Name), overwrite: false);
            }

            UserOnlyDirectorySecurity.TryEnsureUserOnlyDirectory(targetServerDataDir, out _, out _, out _);

            // Preserve any partial/existing files (including leftover -wal/-shm) before moving migrated files in
            var existingAtTarget = candidateFiles
                .Select(name => new { Name = name, Path = Path.Combine(targetServerDataDir, name) })
                .Where(item => File.Exists(item.Path))
                .ToList();
            if (existingAtTarget.Count > 0)
            {
                var preserveDir = Path.Combine(
                    targetServerDataDir,
                    $"before-migration-{DateTime.UtcNow:yyyyMMdd-HHmmssfff}");
                Directory.CreateDirectory(preserveDir);
                UserOnlyDirectorySecurity.EnsureUserOnlyDirectory(preserveDir);
                foreach (var item in existingAtTarget)
                {
                    currentFileName = item.Name;
                    File.Move(item.Path, Path.Combine(preserveDir, item.Name), overwrite: false);
                }
            }

            // Move non-key files first, and move master.key last so target never has a key without its DB
            foreach (var item in existing.Where(x => !string.Equals(x.Name, "master.key", StringComparison.OrdinalIgnoreCase)))
            {
                currentFileName = item.Name;
                File.Move(Path.Combine(stagingDir, item.Name), Path.Combine(targetServerDataDir, item.Name), overwrite: false);
            }

            var masterKeyItem = existing.FirstOrDefault(x => string.Equals(x.Name, "master.key", StringComparison.OrdinalIgnoreCase));
            if (masterKeyItem is not null)
            {
                currentFileName = masterKeyItem.Name;
                File.Move(Path.Combine(stagingDir, masterKeyItem.Name), Path.Combine(targetServerDataDir, masterKeyItem.Name), overwrite: false);
            }

            return null;
        }
        catch (Exception ex)
        {
            return FormatLegacyCopyFailureMessage(ex, currentFileName);
        }
        finally
        {
            if (Directory.Exists(stagingDir))
            {
                try { Directory.Delete(stagingDir, recursive: true); } catch { }
            }
        }
    }

    internal static bool IsSourceCheckoutDirectory(string? directory)
    {
        if (string.IsNullOrWhiteSpace(directory))
        {
            return false;
        }

        var gitPath = Path.Combine(directory, ".git");
        return Directory.Exists(gitPath) || File.Exists(gitPath);
    }

    internal static string? ResolveUpdateWorkspaceRoot(string currentExe)
    {
        var installDir = Path.GetDirectoryName(currentExe);
        if (string.IsNullOrWhiteSpace(installDir))
        {
            return null;
        }

        return File.Exists(Path.Combine(installDir, "apps", "server", "package.json"))
            ? installDir
            : null;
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
