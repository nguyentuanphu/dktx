using System.Diagnostics;
using System.Runtime.Versioning;
using Dktx.Helper.Core;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace Dktx.Helper.Tray;

/// <summary>
/// Embedded desktop application window hosting the HVR web console inside <see cref="WebView2"/>
/// while keeping the Windows system tray icon alive on window close.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class HvrMainWindow : Form
{
    private readonly string _webViewDataDir;
    private readonly Action<string> _openExternalUrl;
    private readonly Action _openManageKeys;
    private readonly Action _openPairingSettings;
    private readonly Action _onMinimizedToTray;

    private readonly Panel _topBar;
    private readonly Label _statusLabel;
    private readonly Button _backButton;
    private readonly Button _reloadButton;
    private readonly Button _keysButton;
    private readonly Button _settingsButton;
    private readonly Button _browserButton;
    private readonly Panel _overlayPanel;
    private readonly Label _overlayTitleLabel;
    private readonly Label _overlayDetailLabel;
    private readonly Button _overlayBrowserButton;
    private readonly WebView2 _webView;

    private Uri? _configuredDashboardUri;
    private string _currentTargetUrl = HelperConfigStore.DefaultDashboardUrl;
    private CoreWebView2Environment? _webViewEnvironment;
    private TaskCompletionSource<bool>? _browserExitedTcs;
    private uint _browserProcessId;
    private bool _webViewInitialized;
    private bool _webViewUnavailable;
    private bool _allowCloseForExit;
    private bool _shownMinimizeBalloonOnce;

    public HvrMainWindow(
        string webViewDataDir,
        Icon appIcon,
        Action<string> openExternalUrl,
        Action openManageKeys,
        Action openPairingSettings,
        Action onMinimizedToTray)
    {
        _webViewDataDir = Path.GetFullPath(webViewDataDir);
        _openExternalUrl = openExternalUrl ?? throw new ArgumentNullException(nameof(openExternalUrl));
        _openManageKeys = openManageKeys ?? throw new ArgumentNullException(nameof(openManageKeys));
        _openPairingSettings = openPairingSettings ?? throw new ArgumentNullException(nameof(openPairingSettings));
        _onMinimizedToTray = onMinimizedToTray ?? throw new ArgumentNullException(nameof(onMinimizedToTray));

        Text = $"HNMO VPS Remote (HVR) v{HvrVersionInfo.CurrentVersion}";
        Icon = (Icon)appIcon.Clone();
        AutoScaleMode = AutoScaleMode.Dpi;
        StartPosition = FormStartPosition.CenterScreen;
        MinimumSize = new Size(860, 600);
        Size = new Size(1220, 800);
        BackColor = Color.FromArgb(15, 23, 42);
        ForeColor = Color.FromArgb(241, 245, 249);

        _webView = new WebView2
        {
            Dock = DockStyle.Fill,
            DefaultBackgroundColor = Color.FromArgb(15, 23, 42),
        };

        _topBar = new Panel
        {
            Dock = DockStyle.Top,
            Height = 44,
            Padding = new Padding(10, 6, 10, 6),
            BackColor = Color.FromArgb(15, 23, 42),
        };

        _statusLabel = new Label
        {
            AutoSize = false,
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleLeft,
            Font = new Font("Segoe UI", 9.5f, FontStyle.Regular),
            ForeColor = Color.FromArgb(148, 163, 184),
            Text = "Starting HVR Control Plane…",
            Padding = new Padding(8, 0, 8, 0),
        };

        var leftTools = new FlowLayoutPanel
        {
            Dock = DockStyle.Left,
            AutoSize = true,
            WrapContents = false,
            FlowDirection = FlowDirection.LeftToRight,
            Margin = Padding.Empty,
            Padding = Padding.Empty,
        };

        var rightTools = new FlowLayoutPanel
        {
            Dock = DockStyle.Right,
            AutoSize = true,
            WrapContents = false,
            FlowDirection = FlowDirection.LeftToRight,
            Margin = Padding.Empty,
            Padding = Padding.Empty,
        };

        _backButton = MakeToolbarButton("← Back");
        _backButton.Click += (_, _) =>
        {
            if (_webViewInitialized && _webView.CanGoBack)
            {
                _webView.GoBack();
            }
        };

        _reloadButton = MakeToolbarButton("↻ Reload");
        _reloadButton.Click += (_, _) =>
        {
            if (_webViewInitialized && _webView.CoreWebView2 is not null)
            {
                _webView.Reload();
            }
            else if (HelperConfigStore.IsSafeWebUrl(_currentTargetUrl))
            {
                _ = NavigateToDashboardAsync(_currentTargetUrl, _currentTargetUrl);
            }
        };

        _keysButton = MakeToolbarButton("🔑 SSH Keys");
        _keysButton.Click += (_, _) => _openManageKeys();

        _settingsButton = MakeToolbarButton("⚙ Settings");
        _settingsButton.Click += (_, _) => _openPairingSettings();

        _browserButton = MakeToolbarButton("↗ Open in Browser");
        _browserButton.Click += (_, _) =>
        {
            if (HelperConfigStore.IsSafeWebUrl(_currentTargetUrl))
            {
                _openExternalUrl(_currentTargetUrl);
            }
        };

        leftTools.Controls.Add(_backButton);
        leftTools.Controls.Add(_reloadButton);
        rightTools.Controls.Add(_keysButton);
        rightTools.Controls.Add(_settingsButton);
        rightTools.Controls.Add(_browserButton);

        _topBar.Controls.Add(_statusLabel);
        _topBar.Controls.Add(leftTools);
        _topBar.Controls.Add(rightTools);

        var contentHost = new Panel
        {
            Dock = DockStyle.Fill,
            BackColor = Color.FromArgb(15, 23, 42),
        };

        _overlayPanel = new Panel
        {
            Dock = DockStyle.Fill,
            BackColor = Color.FromArgb(15, 23, 42),
            Padding = new Padding(36),
            Visible = true,
        };

        var overlayStack = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            FlowDirection = FlowDirection.TopDown,
            WrapContents = true,
            MaximumSize = new Size(760, 0),
        };

        _overlayTitleLabel = new Label
        {
            AutoSize = true,
            MaximumSize = new Size(740, 0),
            Font = new Font("Segoe UI", 16f, FontStyle.Bold),
            ForeColor = Color.White,
            Text = "HNMO VPS Remote (HVR) — Starting…",
            Margin = new Padding(0, 0, 0, 12),
        };

        _overlayDetailLabel = new Label
        {
            AutoSize = true,
            MaximumSize = new Size(740, 0),
            Font = new Font("Segoe UI", 10.5f, FontStyle.Regular),
            ForeColor = Color.FromArgb(203, 213, 225),
            Text = "Initializing the private Control Plane & Loopback Helper silently in the background (no CMD window).\r\nĐang khởi động Control Plane & Loopback Helper an toàn ở chế độ nền...",
            Margin = new Padding(0, 0, 0, 18),
        };

        _overlayBrowserButton = MakeToolbarButton("Open in Default Browser / Mở bằng trình duyệt");
        _overlayBrowserButton.Visible = false;
        _overlayBrowserButton.Click += (_, _) =>
        {
            if (HelperConfigStore.IsSafeWebUrl(_currentTargetUrl))
            {
                _openExternalUrl(_currentTargetUrl);
            }
        };

        overlayStack.Controls.Add(_overlayTitleLabel);
        overlayStack.Controls.Add(_overlayDetailLabel);
        overlayStack.Controls.Add(_overlayBrowserButton);
        _overlayPanel.Controls.Add(overlayStack);

        contentHost.Controls.Add(_webView);
        contentHost.Controls.Add(_overlayPanel);
        _overlayPanel.BringToFront();

        Controls.Add(contentHost);
        Controls.Add(_topBar);
    }

    public void ShowAndFocus()
    {
        if (!Visible)
        {
            Show();
        }
        if (WindowState == FormWindowState.Minimized)
        {
            WindowState = FormWindowState.Normal;
        }
        Activate();
        BringToFront();
    }

    public void SetLoadingMessage(string statusText, string? detailText = null)
    {
        if (IsDisposed) return;
        _statusLabel.Text = statusText;
        if (!_webViewInitialized || _webViewUnavailable)
        {
            _overlayTitleLabel.Text = "HNMO VPS Remote (HVR)";
            _overlayDetailLabel.Text = detailText ?? statusText;
            _overlayBrowserButton.Visible = false;
            _overlayPanel.Visible = true;
            _overlayPanel.BringToFront();
        }
    }

    public void ShowBackendErrorState(string title, string message, string targetUrl)
    {
        if (IsDisposed) return;
        _currentTargetUrl = targetUrl;
        _statusLabel.Text = title;
        _overlayTitleLabel.Text = title;
        _overlayDetailLabel.Text = message;
        _overlayBrowserButton.Visible = HelperConfigStore.IsSafeWebUrl(targetUrl);
        _overlayPanel.Visible = true;
        _overlayPanel.BringToFront();
    }

    public async Task NavigateToDashboardAsync(string targetUrl, string configuredBaseUrl)
    {
        if (IsDisposed) return;
        if (!HelperConfigStore.IsSafeWebUrl(targetUrl) || !Uri.TryCreate(configuredBaseUrl, UriKind.Absolute, out var dashUri))
        {
            ShowBackendErrorState("Invalid Dashboard URL", $"Cannot open invalid dashboard URL: {targetUrl}", targetUrl);
            return;
        }

        _configuredDashboardUri = dashUri;
        _currentTargetUrl = targetUrl;
        _statusLabel.Text = $"HVR Console — {dashUri.Authority}";

        if (_webViewUnavailable)
        {
            ShowWebViewFallback();
            return;
        }

        try
        {
            await EnsureWebViewReadyAsync().ConfigureAwait(true);
            if (IsDisposed || _webView.CoreWebView2 is null)
            {
                return;
            }

            _overlayPanel.Visible = false;
            _webView.CoreWebView2.Navigate(targetUrl);
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"[HVR] WebView2 init failed: {ex.Message}");
            _webViewUnavailable = true;
            ShowWebViewFallback(ex.Message);
        }
    }

    public void ForceCloseForExit()
    {
        _allowCloseForExit = true;
        if (!IsDisposed)
        {
            try
            {
                _webView.Dispose();
            }
            catch
            {
                // Ignore WebView2 teardown races during app shutdown.
            }
            Close();
        }
    }

    public async Task ForceCloseAndWaitForBrowserExitAsync(TimeSpan timeout)
    {
        var exitTask = _browserExitedTcs?.Task;
        var browserPids = new HashSet<int>();
        if (_browserProcessId > 0)
        {
            browserPids.Add((int)_browserProcessId);
        }

        try
        {
            if (_webViewEnvironment is not null)
            {
                foreach (var info in _webViewEnvironment.GetProcessInfos())
                {
                    if (info.ProcessId > 0)
                    {
                        browserPids.Add(info.ProcessId);
                    }
                }
            }
        }
        catch
        {
            // Ignore process enumeration errors if WebView2 environment already tore down.
        }

        ForceCloseForExit();

        if (exitTask is not null && !exitTask.IsCompleted)
        {
            await Task.WhenAny(exitTask, Task.Delay(timeout)).ConfigureAwait(false);
        }

        if (browserPids.Count > 0)
        {
            var deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
            while (Environment.TickCount64 < deadline && browserPids.Count > 0)
            {
                foreach (var pid in browserPids.ToArray())
                {
                    try
                    {
                        using var proc = Process.GetProcessById(pid);
                        if (proc.HasExited)
                        {
                            browserPids.Remove(pid);
                        }
                    }
                    catch
                    {
                        // Process already exited.
                        browserPids.Remove(pid);
                    }
                }

                if (browserPids.Count > 0)
                {
                    await Task.Delay(50).ConfigureAwait(false);
                }
            }
        }
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (!_allowCloseForExit && e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            Hide();
            if (!_shownMinimizeBalloonOnce)
            {
                _shownMinimizeBalloonOnce = true;
                _onMinimizedToTray();
            }
            return;
        }

        base.OnFormClosing(e);
    }

    private async Task EnsureWebViewReadyAsync()
    {
        if (_webViewInitialized && _webView.CoreWebView2 is not null)
        {
            return;
        }

        if (!UserOnlyDirectorySecurity.TryEnsureUserOnlyDirectory(
                _webViewDataDir,
                out _,
                out var aclErrEn,
                out _))
        {
            throw new InvalidOperationException(
                string.IsNullOrWhiteSpace(aclErrEn)
                    ? "WebView2 data directory could not be locked to owner-only permissions."
                    : aclErrEn);
        }

        var exitedTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        _browserExitedTcs = exitedTcs;

        var env = await CoreWebView2Environment.CreateAsync(
            browserExecutableFolder: null,
            userDataFolder: _webViewDataDir).ConfigureAwait(true);
        _webViewEnvironment = env;
        env.BrowserProcessExited += (_, _) => exitedTcs.TrySetResult(true);

        await _webView.EnsureCoreWebView2Async(env).ConfigureAwait(true);
        var core = _webView.CoreWebView2;
        if (core is null || IsDisposed)
        {
            return;
        }
        _browserProcessId = core.BrowserProcessId;
        core.Settings.AreHostObjectsAllowed = false;
        core.Settings.IsStatusBarEnabled = false;
        core.Settings.IsGeneralAutofillEnabled = false;
        core.Settings.IsPasswordAutosaveEnabled = false;
        core.Settings.AreDefaultContextMenusEnabled = true;
        if (!core.Settings.UserAgent.Contains("DktxHvrDesktop/", StringComparison.Ordinal))
        {
            core.Settings.UserAgent = $"{core.Settings.UserAgent} DktxHvrDesktop/1";
        }
#if !DEBUG
        core.Settings.AreDevToolsEnabled = false;
#endif

        core.NavigationStarting += OnNavigationStarting;
        core.FrameNavigationStarting += OnFrameNavigationStarting;
        core.NewWindowRequested += OnNewWindowRequested;
        core.DownloadStarting += OnDownloadStarting;
        core.PermissionRequested += OnPermissionRequested;
        core.NavigationCompleted += (_, args) =>
        {
            if (IsDisposed) return;
            if (!args.IsSuccess && args.WebErrorStatus != CoreWebView2WebErrorStatus.OperationCanceled)
            {
                _statusLabel.Text = $"Waiting for Control Plane ({args.WebErrorStatus}) — {_currentTargetUrl}";
            }
            else if (_configuredDashboardUri is not null)
            {
                _statusLabel.Text = $"Connected — {_configuredDashboardUri.Authority}";
            }
        };

        _webViewInitialized = true;
    }

    private void OnNavigationStarting(object? sender, CoreWebView2NavigationStartingEventArgs e)
    {
        if (!Uri.TryCreate(e.Uri, UriKind.Absolute, out var targetUri))
        {
            e.Cancel = true;
            return;
        }

        if (IsAllowedInAppNavigation(targetUri, _configuredDashboardUri))
        {
            return;
        }

        e.Cancel = true;
        if (HelperConfigStore.IsSafeWebUrl(e.Uri))
        {
            _openExternalUrl(e.Uri);
        }
    }

    private void OnFrameNavigationStarting(object? sender, CoreWebView2NavigationStartingEventArgs e)
    {
        if (!Uri.TryCreate(e.Uri, UriKind.Absolute, out var targetUri) ||
            !IsAllowedInAppNavigation(targetUri, _configuredDashboardUri))
        {
            e.Cancel = true;
        }
    }

    private void OnNewWindowRequested(object? sender, CoreWebView2NewWindowRequestedEventArgs e)
    {
        e.Handled = true;
        if (Uri.TryCreate(e.Uri, UriKind.Absolute, out var targetUri) &&
            HelperConfigStore.IsSafeWebUrl(targetUri.AbsoluteUri))
        {
            _openExternalUrl(targetUri.AbsoluteUri);
        }
    }

    private void OnDownloadStarting(object? sender, CoreWebView2DownloadStartingEventArgs e)
    {
        if (!IsAllowedDownloadUri(e.DownloadOperation?.Uri, _configuredDashboardUri))
        {
            e.Cancel = true;
            e.Handled = true;
        }
    }

    private void OnPermissionRequested(object? sender, CoreWebView2PermissionRequestedEventArgs e)
    {
        e.State = CoreWebView2PermissionState.Deny;
        e.SavesInProfile = false;
        e.Handled = true;
    }

    private void ShowWebViewFallback(string? reason = null)
    {
        _overlayTitleLabel.Text = "Microsoft Edge WebView2 Runtime not available / Chưa có WebView2 Runtime";
        _overlayDetailLabel.Text =
            "HVR's local Control Plane & Windows Helper Tray are running normally.\r\n" +
            "Click below to open the HVR Web Console in your default browser, or install Microsoft Edge WebView2 Runtime.\r\n" +
            (string.IsNullOrWhiteSpace(reason) ? string.Empty : $"\r\nDetails: {reason}");
        _overlayBrowserButton.Visible = HelperConfigStore.IsSafeWebUrl(_currentTargetUrl);
        _overlayPanel.Visible = true;
        _overlayPanel.BringToFront();
        if (HelperConfigStore.IsSafeWebUrl(_currentTargetUrl))
        {
            _openExternalUrl(_currentTargetUrl);
        }
    }

    /// <summary>
    /// Enforces that in-app WebView2 navigation remains locked to the configured Control Plane origin
    /// (allowing localhost/127.0.0.1 loopback equivalence on matching scheme+port plus about:blank/blob:),
    /// routing any external HTTP(S) links safely out to the system browser and blocking unsafe schemes.
    /// </summary>
    internal static bool IsAllowedInAppNavigation(Uri targetUri, Uri? configuredDashboardUri)
    {
        if (targetUri is null || !targetUri.IsAbsoluteUri)
        {
            return false;
        }

        if (string.Equals(targetUri.Scheme, "about", StringComparison.OrdinalIgnoreCase) &&
            string.Equals(targetUri.AbsoluteUri, "about:blank", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (string.Equals(targetUri.Scheme, "blob", StringComparison.OrdinalIgnoreCase))
        {
            return configuredDashboardUri is not null &&
                   Uri.TryCreate(targetUri.AbsolutePath, UriKind.Absolute, out var innerUri) &&
                   IsSameAppOrigin(innerUri, configuredDashboardUri);
        }

        if (configuredDashboardUri is null)
        {
            return false;
        }

        return IsSameAppOrigin(targetUri, configuredDashboardUri);
    }

    /// <summary>
    /// Allows downloads only when initiated from the configured Control Plane origin
    /// (including same-origin <c>blob:</c> exports such as .rdp and backup archives).
    /// </summary>
    internal static bool IsAllowedDownloadUri(string? rawUri, Uri? configuredDashboardUri)
    {
        if (configuredDashboardUri is null ||
            string.IsNullOrWhiteSpace(rawUri) ||
            !Uri.TryCreate(rawUri, UriKind.Absolute, out var uri))
        {
            return false;
        }

        if (string.Equals(uri.Scheme, "about", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return IsAllowedInAppNavigation(uri, configuredDashboardUri);
    }

    private static bool IsSameAppOrigin(Uri a, Uri b)
    {
        if (!string.IsNullOrEmpty(a.UserInfo) || !string.IsNullOrEmpty(b.UserInfo))
        {
            return false;
        }

        var aHttp = string.Equals(a.Scheme, "http", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(a.Scheme, "https", StringComparison.OrdinalIgnoreCase);
        if (!aHttp || !string.Equals(a.Scheme, b.Scheme, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var portA = a.Port > 0 ? a.Port : (string.Equals(a.Scheme, "https", StringComparison.OrdinalIgnoreCase) ? 443 : 80);
        var portB = b.Port > 0 ? b.Port : (string.Equals(b.Scheme, "https", StringComparison.OrdinalIgnoreCase) ? 443 : 80);
        if (portA != portB)
        {
            return false;
        }

        if (string.Equals(a.Host, b.Host, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return TailscaleGuard.IsLoopbackHost(a.Host) && TailscaleGuard.IsLoopbackHost(b.Host);
    }

    private static Button MakeToolbarButton(string text)
    {
        return new Button
        {
            Text = text,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            MinimumSize = new Size(0, 28),
            Padding = new Padding(8, 2, 8, 2),
            Margin = new Padding(0, 2, 6, 2),
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(30, 41, 59),
            ForeColor = Color.FromArgb(226, 232, 240),
            Cursor = Cursors.Hand,
        };
    }
}
