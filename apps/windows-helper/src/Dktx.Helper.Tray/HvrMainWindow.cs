using System.Diagnostics;
using System.Globalization;
using System.Runtime.Versioning;
using Dktx.Helper.Core;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace Dktx.Helper.Tray;

public enum HvrUiLanguage
{
    En = 0,
    Vi = 1,
}

/// <summary>
/// Embedded desktop application window hosting the HVR web console inside <see cref="WebView2"/>
/// while keeping the Windows system tray icon alive on window close.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class HvrMainWindow : Form
{
    private enum StatusDisplayKind
    {
        Starting = 0,
        Navigating = 1,
        Connected = 2,
        Waiting = 3,
        Custom = 4,
    }

    private readonly string _webViewDataDir;
    private readonly Action<string> _openExternalUrl;
    private readonly Action _openManageKeys;
    private readonly Action _openPairingSettings;
    private readonly Action _onMinimizedToTray;

    private readonly FlowLayoutPanel _topBar;
    private readonly Panel _contentHost;
    private readonly Label _statusLabel;
    private readonly Button _backButton;
    private readonly Button _reloadButton;
    private readonly Button _keysButton;
    private readonly Button _settingsButton;
    private readonly Button _adminPanelButton;
    private readonly Button _browserButton;
    private readonly Button _languageButton;
    private readonly ToolTip _toolTip;
    private readonly Panel _overlayPanel;
    private readonly FlowLayoutPanel _overlayStack;
    private readonly Label _overlayTitleLabel;
    private readonly Label _overlayDetailLabel;
    private readonly Button _overlayBrowserButton;
    private readonly Button _overlayRetryButton;
    private readonly WebView2 _webView;
    private Action? _overlayRetryAction;

    private Uri? _configuredDashboardUri;
    private Uri? _pairedAdminPanelUri;
    private string? _pairedServerName;
    private bool _viewingAdminPanel;
    private string _currentTargetUrl = HelperConfigStore.DefaultDashboardUrl;
    private CoreWebView2Environment? _webViewEnvironment;
    private TaskCompletionSource<bool>? _browserExitedTcs;
    private uint _browserProcessId;
    private bool _webViewInitialized;
    private bool _webViewUnavailable;
    private bool _allowCloseForExit;
    private bool _shownMinimizeBalloonOnce;

    private HvrUiLanguage _language;
    private StatusDisplayKind _statusKind = StatusDisplayKind.Starting;
    private string _customStatusText = string.Empty;
    private string _waitingErrorStatus = string.Empty;
    private int _appliedDpi = 96;
    private Font? _toolbarButtonFont;
    private Font? _statusLabelFont;
    private Font? _overlayTitleFont;
    private Font? _overlayDetailFont;

    public HvrMainWindow(
        string webViewDataDir,
        Icon appIcon,
        Action<string> openExternalUrl,
        Action openManageKeys,
        Action openPairingSettings,
        Action onMinimizedToTray,
        HvrUiLanguage? initialLanguage = null,
        HelperConfigStore? configStore = null)
    {
        _webViewDataDir = Path.GetFullPath(webViewDataDir);
        _openExternalUrl = openExternalUrl ?? throw new ArgumentNullException(nameof(openExternalUrl));
        _openManageKeys = openManageKeys ?? throw new ArgumentNullException(nameof(openManageKeys));
        _openPairingSettings = openPairingSettings ?? throw new ArgumentNullException(nameof(openPairingSettings));
        _onMinimizedToTray = onMinimizedToTray ?? throw new ArgumentNullException(nameof(onMinimizedToTray));
        _language = initialLanguage ?? DetectDefaultLanguage();

        Text = $"HNMO VPS Remote (HVR) v{HvrVersionInfo.CurrentVersion}";
        Icon = (Icon)appIcon.Clone();
        AutoScaleMode = AutoScaleMode.Dpi;
        StartPosition = FormStartPosition.CenterScreen;
        MinimumSize = new Size(800, 600);
        Size = new Size(1220, 800);
        BackColor = Color.FromArgb(15, 23, 42);
        ForeColor = Color.FromArgb(241, 245, 249);

        _toolTip = new ToolTip
        {
            AutoPopDelay = 6000,
            InitialDelay = 350,
            ReshowDelay = 200,
        };

        _webView = new WebView2
        {
            Dock = DockStyle.Fill,
            DefaultBackgroundColor = Color.FromArgb(15, 23, 42),
        };

        // Top toolbar wraps cleanly across rows on narrow windows and auto-expands height at any DPI/font scale.
        _topBar = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = true,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            AutoScroll = false,
            Padding = new Padding(10, 8, 10, 4),
            Margin = Padding.Empty,
            BackColor = Color.FromArgb(15, 23, 42),
        };

        _statusLabel = new Label
        {
            AutoSize = true,
            UseCompatibleTextRendering = false,
            Anchor = AnchorStyles.Left,
            TextAlign = ContentAlignment.MiddleLeft,
            ForeColor = Color.FromArgb(148, 163, 184),
            Margin = new Padding(4, 0, 4, 6),
            Padding = new Padding(4, 2, 4, 2),
        };

        _backButton = MakeToolbarButton();
        _backButton.Click += (_, _) =>
        {
            if (_webViewInitialized && _webView.CanGoBack)
            {
                _webView.GoBack();
            }
        };

        _reloadButton = MakeToolbarButton();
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

        _keysButton = MakeToolbarButton();
        _keysButton.Click += (_, _) => _openManageKeys();

        _settingsButton = MakeToolbarButton();
        _settingsButton.Click += (_, _) => _openPairingSettings();

        _adminPanelButton = MakeToolbarButton();
        _adminPanelButton.Click += (_, _) => _ = ToggleAdminPanelAsync();

        _browserButton = MakeToolbarButton();
        _browserButton.Click += (_, _) =>
        {
            if (HelperConfigStore.IsSafeWebUrl(_currentTargetUrl))
            {
                _openExternalUrl(_currentTargetUrl);
            }
        };

        _languageButton = MakeToolbarButton(isAccentPill: true);
        _languageButton.Click += (_, _) =>
        {
            SetLanguage(_language == HvrUiLanguage.En ? HvrUiLanguage.Vi : HvrUiLanguage.En);
            _ = PushToolbarLanguageToPageAsync();
        };

        _topBar.Controls.Add(_backButton);
        _topBar.Controls.Add(_reloadButton);
        _topBar.Controls.Add(_keysButton);
        _topBar.Controls.Add(_settingsButton);
        _topBar.Controls.Add(_adminPanelButton);
        _topBar.Controls.Add(_browserButton);
        _topBar.Controls.Add(_languageButton);
        _topBar.Controls.Add(_statusLabel);

        _contentHost = new Panel
        {
            Dock = DockStyle.Fill,
            BackColor = Color.FromArgb(15, 23, 42),
        };

        _overlayPanel = new Panel
        {
            Dock = DockStyle.Fill,
            BackColor = Color.FromArgb(15, 23, 42),
            Padding = new Padding(36),
            AutoScroll = true,
            Visible = true,
        };

        _overlayStack = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            FlowDirection = FlowDirection.TopDown,
            WrapContents = true,
            MaximumSize = new Size(760, 0),
        };

        _overlayTitleFont = new Font("Segoe UI", 16f, FontStyle.Bold, GraphicsUnit.Point);
        _overlayTitleLabel = new Label
        {
            AutoSize = true,
            UseCompatibleTextRendering = false,
            MaximumSize = new Size(740, 0),
            Font = _overlayTitleFont,
            ForeColor = Color.White,
            Margin = new Padding(0, 0, 0, 12),
        };

        _overlayDetailFont = new Font("Segoe UI", 10.5f, FontStyle.Regular, GraphicsUnit.Point);
        _overlayDetailLabel = new Label
        {
            AutoSize = true,
            UseCompatibleTextRendering = false,
            MaximumSize = new Size(740, 0),
            Font = _overlayDetailFont,
            ForeColor = Color.FromArgb(203, 213, 225),
            Margin = new Padding(0, 0, 0, 18),
        };

        _overlayBrowserButton = MakeToolbarButton();
        _overlayBrowserButton.Visible = false;
        _overlayBrowserButton.Click += (_, _) =>
        {
            if (HelperConfigStore.IsSafeWebUrl(_currentTargetUrl))
            {
                _openExternalUrl(_currentTargetUrl);
            }
        };

        _overlayRetryButton = MakeToolbarButton();
        _overlayRetryButton.Text = "↻ Thử lại / Try again";
        _overlayRetryButton.Visible = false;
        _overlayRetryButton.Margin = new Padding(0, 0, 0, 10);
        _overlayRetryButton.Click += (_, _) =>
        {
            _overlayRetryAction?.Invoke();
        };

        _overlayStack.Controls.Add(_overlayTitleLabel);
        _overlayStack.Controls.Add(_overlayDetailLabel);
        _overlayStack.Controls.Add(_overlayRetryButton);
        _overlayStack.Controls.Add(_overlayBrowserButton);
        _overlayPanel.Controls.Add(_overlayStack);

        _contentHost.Controls.Add(_webView);
        _contentHost.Controls.Add(_overlayPanel);
        _overlayPanel.BringToFront();

        Controls.Add(_contentHost);
        Controls.Add(_topBar);

        if (configStore is not null)
        {
            var (storedAdminUrl, storedBridgeUrl, storedServerName) = configStore.GetPairedAdminTarget();
            SetPairedAdminPanelUrl(storedAdminUrl, storedBridgeUrl, storedServerName);
        }

        ApplyLocalization();
        ApplyToolbarScaleForDpi(DeviceDpi > 0 ? DeviceDpi : 96);
    }

    internal HvrUiLanguage CurrentLanguage => _language;
    internal int AppliedDpi => _appliedDpi;
    internal FlowLayoutPanel TopBarPanel => _topBar;
    internal Panel ContentHostPanel => _contentHost;
    internal Label StatusLabel => _statusLabel;
    internal IReadOnlyList<Button> ToolbarButtons =>
        [_backButton, _reloadButton, _keysButton, _settingsButton, _adminPanelButton, _browserButton, _languageButton];

    internal Uri? ConfiguredDashboardUri => _configuredDashboardUri;
    internal Uri? PairedAdminPanelUri => _pairedAdminPanelUri;
    internal string? PairedServerName => _pairedServerName;
    internal string CurrentTargetUrl => _currentTargetUrl;
    internal Button AdminPanelButton => _adminPanelButton;
    internal bool ViewingAdminPanel => _viewingAdminPanel;

    internal Panel OverlayPanel => _overlayPanel;

    internal FlowLayoutPanel OverlayStack => _overlayStack;

    internal Label OverlayTitleLabel => _overlayTitleLabel;

    internal Label OverlayDetailLabel => _overlayDetailLabel;

    internal Button OverlayBrowserButton => _overlayBrowserButton;

    public void SetLanguage(HvrUiLanguage language)
    {
        if (IsDisposed) return;
        _language = language;
        ApplyLocalization();
        ApplyToolbarScaleForDpi(_appliedDpi);
    }

    private string? _pendingSetupCode;

    /// <summary>
    /// One-time setup code read from our own local Control Plane. It is handed only to the local
    /// HVR page (loopback, same origin as the configured dashboard) and forgotten once handed over.
    /// </summary>
    public void SetPendingSetupCode(string? code)
    {
        _pendingSetupCode = string.IsNullOrWhiteSpace(code) ? null : code;
    }

    internal static string BuildSetupCodeScript(string code)
    {
        var json = System.Text.Json.JsonSerializer.Serialize(code);
        return "try{sessionStorage.setItem('hvr.setupCode'," + json + ");window.dispatchEvent(new Event('hvr-setup-code'));}catch(e){}";
    }

    internal static HvrUiLanguage? ParsePageLanguage(string? scriptResult)
    {
        var value = scriptResult?.Trim().Trim('"');
        return value switch
        {
            "vi" => HvrUiLanguage.Vi,
            "en" => HvrUiLanguage.En,
            _ => null,
        };
    }

    private bool IsLocalAppPage()
    {
        return _configuredDashboardUri is not null &&
               _webView.Source is not null &&
               TailscaleGuard.IsLoopbackHost(_webView.Source.Host) &&
               IsSameAppOrigin(_webView.Source, _configuredDashboardUri);
    }

    private async Task SyncWithLocalPageAsync()
    {
        var core = _webView.CoreWebView2;
        if (core is null || IsDisposed || !IsLocalAppPage())
        {
            return;
        }

        try
        {
            if (_pendingSetupCode is { } code)
            {
                _pendingSetupCode = null;
                await core.ExecuteScriptAsync(BuildSetupCodeScript(code)).ConfigureAwait(true);
            }

            // The toolbar follows the language chosen on the page.
            var lang = ParsePageLanguage(await core.ExecuteScriptAsync(
                "(function(){try{return localStorage.getItem('dktx.ui.lang')||'vi';}catch(e){return null;}})()").ConfigureAwait(true));
            if (lang is { } l && l != _language)
            {
                SetLanguage(l);
            }
        }
        catch
        {
            // Page sync is best-effort; the page itself still works.
        }
    }

    private void OnWebMessageReceived(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        if (IsDisposed || !IsLocalAppPage()) return;
        if (!Uri.TryCreate(e.Source, UriKind.Absolute, out var src) || _configuredDashboardUri is null ||
            !IsSameAppOrigin(src, _configuredDashboardUri))
        {
            return;
        }

        string? message;
        try { message = e.TryGetWebMessageAsString(); } catch { return; }
        var lang = message switch
        {
            "hvr-lang:vi" => HvrUiLanguage.Vi,
            "hvr-lang:en" => HvrUiLanguage.En,
            _ => (HvrUiLanguage?)null,
        };
        if (lang is { } l && l != _language)
        {
            SetLanguage(l);
        }
    }

    private async Task PushToolbarLanguageToPageAsync()
    {
        var core = _webView.CoreWebView2;
        if (core is null || IsDisposed || !IsLocalAppPage()) return;
        var code = _language == HvrUiLanguage.Vi ? "vi" : "en";
        try
        {
            await core.ExecuteScriptAsync(
                "try{window.dispatchEvent(new CustomEvent('hvr-set-lang',{detail:'" + code + "'}));}catch(e){}").ConfigureAwait(true);
        }
        catch
        {
        }
    }

    /// <summary>
    /// Applies consistent DPI scaling across toolbar fonts, padding, margins, and button minimum bounds
    /// so every EN/VI label clears top and bottom borders without clipping on real monitors or simulated DPI tests.
    /// </summary>
    internal void ApplyToolbarScaleForDpi(int targetDpi)
    {
        if (IsDisposed) return;
        var clampedDpi = Math.Clamp(targetDpi, 96, 384);
        _appliedDpi = clampedDpi;

        var hostDpi = IsHandleCreated && DeviceDpi > 0 ? DeviceDpi : 96;
        var fontMultiplier = clampedDpi / (float)hostDpi;
        var pxScale = clampedDpi / 96f;

        var oldBtnFont = _toolbarButtonFont;
        var oldStatusFont = _statusLabelFont;
        var oldOverlayTitleFont = _overlayTitleFont;
        var oldOverlayDetailFont = _overlayDetailFont;
        var newBtnFont = new Font("Segoe UI", 9.5f * fontMultiplier, FontStyle.Regular, GraphicsUnit.Point);
        var newStatusFont = new Font("Segoe UI", 9.25f * fontMultiplier, FontStyle.Regular, GraphicsUnit.Point);
        var newOverlayTitleFont = new Font("Segoe UI", 16f * fontMultiplier, FontStyle.Bold, GraphicsUnit.Point);
        var newOverlayDetailFont = new Font("Segoe UI", 10.5f * fontMultiplier, FontStyle.Regular, GraphicsUnit.Point);
        _toolbarButtonFont = newBtnFont;
        _statusLabelFont = newStatusFont;
        _overlayTitleFont = newOverlayTitleFont;
        _overlayDetailFont = newOverlayDetailFont;

        _topBar.SuspendLayout();
        try
        {
            _topBar.Padding = new Padding(
                ScalePx(10, pxScale),
                ScalePx(8, pxScale),
                ScalePx(10, pxScale),
                ScalePx(4, pxScale));

            foreach (var btn in ToolbarButtons)
            {
                btn.Font = newBtnFont;
                btn.Padding = new Padding(
                    ScalePx(11, pxScale),
                    ScalePx(5, pxScale),
                    ScalePx(11, pxScale),
                    ScalePx(5, pxScale));
                btn.Margin = new Padding(
                    0,
                    0,
                    ScalePx(8, pxScale),
                    ScalePx(6, pxScale));
                UpdateButtonMinimumBounds(btn, pxScale);
            }

            _overlayBrowserButton.Font = newBtnFont;
            _overlayBrowserButton.Padding = new Padding(
                ScalePx(12, pxScale),
                ScalePx(6, pxScale),
                ScalePx(12, pxScale),
                ScalePx(6, pxScale));
            UpdateButtonMinimumBounds(_overlayBrowserButton, pxScale);

            var overlayPad = ScalePx(36, pxScale);
            _overlayPanel.Padding = new Padding(overlayPad);
            _overlayTitleLabel.Font = newOverlayTitleFont;
            _overlayDetailLabel.Font = newOverlayDetailFont;

            _statusLabel.Font = newStatusFont;
            _statusLabel.Padding = new Padding(
                ScalePx(4, pxScale),
                ScalePx(2, pxScale),
                ScalePx(4, pxScale),
                ScalePx(2, pxScale));
            _statusLabel.Margin = new Padding(
                ScalePx(2, pxScale),
                0,
                ScalePx(4, pxScale),
                ScalePx(6, pxScale));
            _statusLabel.MinimumSize = new Size(0, _backButton.MinimumSize.Height);
        }
        finally
        {
            _topBar.ResumeLayout(performLayout: false);
        }

        RefreshToolbarLayout();

        if (!ReferenceEquals(oldBtnFont, newBtnFont))
        {
            oldBtnFont?.Dispose();
        }
        if (!ReferenceEquals(oldStatusFont, newStatusFont))
        {
            oldStatusFont?.Dispose();
        }
        if (!ReferenceEquals(oldOverlayTitleFont, newOverlayTitleFont))
        {
            oldOverlayTitleFont?.Dispose();
        }
        if (!ReferenceEquals(oldOverlayDetailFont, newOverlayDetailFont))
        {
            oldOverlayDetailFont?.Dispose();
        }
    }

    internal void RefreshToolbarLayout()
    {
        if (IsDisposed || _topBar is null || _statusLabel is null) return;
        var availWidth = Math.Max(200, ClientSize.Width > 0 ? ClientSize.Width : Size.Width);
        _topBar.MaximumSize = new Size(availWidth, 0);
        _statusLabel.MaximumSize = new Size(Math.Max(160, availWidth - _topBar.Padding.Horizontal - 8), 0);

        var overlayAvailWidth = Math.Clamp(availWidth - _overlayPanel.Padding.Horizontal - 16, 260, 1080);
        _overlayStack.MaximumSize = new Size(overlayAvailWidth, 0);
        _overlayTitleLabel.MaximumSize = new Size(overlayAvailWidth, 0);
        _overlayDetailLabel.MaximumSize = new Size(overlayAvailWidth, 0);

        _topBar.PerformLayout();
        _overlayStack.PerformLayout();
        _overlayPanel.PerformLayout();
        PerformLayout();
    }

    /// <summary>
    /// Exposes real connected status formatting for tests and UI verification
    /// without altering the in-app navigation origin allowlist.
    /// </summary>
    internal void SetConnectedStatus(string authority)
    {
        if (IsDisposed) return;
        _statusKind = StatusDisplayKind.Connected;
        ApplyStatusText(authority);
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        ApplyToolbarScaleForDpi(DeviceDpi > 0 ? DeviceDpi : _appliedDpi);
    }

    protected override void OnSizeChanged(EventArgs e)
    {
        base.OnSizeChanged(e);
        RefreshToolbarLayout();
    }

    protected override void OnDpiChanged(DpiChangedEventArgs e)
    {
        base.OnDpiChanged(e);
        ApplyToolbarScaleForDpi(e.DeviceDpiNew);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _toolbarButtonFont?.Dispose();
            _statusLabelFont?.Dispose();
            _overlayTitleFont?.Dispose();
            _overlayDetailFont?.Dispose();
            _toolTip.Dispose();
        }
        base.Dispose(disposing);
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
        _statusKind = StatusDisplayKind.Custom;
        _customStatusText = statusText;
        ApplyStatusText();
        if (!_webViewInitialized || _webViewUnavailable)
        {
            _overlayTitleLabel.Text = "HNMO VPS Remote (HVR)";
            _overlayDetailLabel.Text = detailText ?? statusText;
            _overlayBrowserButton.Visible = false;
            _overlayPanel.Visible = true;
            _overlayPanel.BringToFront();
        }
    }

    public void ShowBackendErrorState(string title, string message, string targetUrl, Action? onRetry = null)
    {
        if (IsDisposed) return;
        _currentTargetUrl = targetUrl;
        _statusKind = StatusDisplayKind.Custom;
        _customStatusText = title;
        ApplyStatusText();
        _overlayTitleLabel.Text = title;
        _overlayDetailLabel.Text = message;
        _overlayRetryAction = onRetry;
        _overlayRetryButton.Visible = onRetry is not null;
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
        _viewingAdminPanel = false;
        _currentTargetUrl = targetUrl;
        _statusKind = StatusDisplayKind.Navigating;
        ApplyLocalization();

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
        core.WebMessageReceived += OnWebMessageReceived;
        core.NavigationCompleted += (_, args) =>
        {
            if (IsDisposed) return;
            if (!args.IsSuccess && args.WebErrorStatus != CoreWebView2WebErrorStatus.OperationCanceled)
            {
                if (_viewingAdminPanel && _pairedAdminPanelUri is not null)
                {
                    ShowAdminPanelUnreachableOverlay(_pairedAdminPanelUri.Host, args.WebErrorStatus.ToString());
                    return;
                }
                _statusKind = StatusDisplayKind.Waiting;
                _waitingErrorStatus = args.WebErrorStatus.ToString();
                ApplyStatusText();
            }
            else if (_viewingAdminPanel && _pairedAdminPanelUri is not null)
            {
                if (_configuredDashboardUri is not null &&
                    _webView.Source is not null &&
                    IsSameAppOrigin(_webView.Source, _configuredDashboardUri))
                {
                    _viewingAdminPanel = false;
                    _currentTargetUrl = _configuredDashboardUri.AbsoluteUri;
                    ApplyLocalization();
                    _statusKind = StatusDisplayKind.Connected;
                    ApplyStatusText();
                }
                else
                {
                    _overlayPanel.Visible = false;
                    _statusKind = StatusDisplayKind.Connected;
                    ApplyStatusText(_pairedAdminPanelUri.Authority);
                }
            }
            else if (_configuredDashboardUri is not null)
            {
                _statusKind = StatusDisplayKind.Connected;
                ApplyStatusText();
                _ = SyncWithLocalPageAsync();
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

        if (IsAllowedInAppNavigation(targetUri, _configuredDashboardUri, _pairedAdminPanelUri))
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
            !IsAllowedInAppNavigation(targetUri, _configuredDashboardUri, _pairedAdminPanelUri))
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
        if (!IsAllowedDownloadUri(e.DownloadOperation?.Uri, _configuredDashboardUri, _pairedAdminPanelUri))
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
    internal static Uri? ResolvePairedAdminPanelUri(string? rawAdminUrl, Uri? pairedBridgeUri)
    {
        if (string.IsNullOrWhiteSpace(rawAdminUrl) ||
            !Uri.TryCreate(rawAdminUrl.Trim(), UriKind.Absolute, out var candidate))
        {
            return null;
        }

        if (!string.IsNullOrEmpty(candidate.UserInfo))
        {
            return null;
        }

        var isHttp = string.Equals(candidate.Scheme, "http", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(candidate.Scheme, "https", StringComparison.OrdinalIgnoreCase);
        if (!isHttp)
        {
            return null;
        }

        if (!TailscaleGuard.IsPrivateMeshHost(candidate.Host) &&
            !TailscaleGuard.IsLoopbackHost(candidate.Host))
        {
            return null;
        }

        if (pairedBridgeUri is not null)
        {
            var sameHost = string.Equals(candidate.Host, pairedBridgeUri.Host, StringComparison.OrdinalIgnoreCase) ||
                           (TailscaleGuard.IsLoopbackHost(candidate.Host) && TailscaleGuard.IsLoopbackHost(pairedBridgeUri.Host));
            if (!sameHost)
            {
                return null;
            }
        }

        return candidate;
    }

    internal bool SetPairedAdminPanelUrl(string? adminUrl, string? pairedBridgeUrl, string? serverName = null)
    {
        Uri? bridgeUri = null;
        if (!string.IsNullOrWhiteSpace(pairedBridgeUrl))
        {
            Uri.TryCreate(pairedBridgeUrl.Trim(), UriKind.Absolute, out bridgeUri);
        }
        _pairedAdminPanelUri = ResolvePairedAdminPanelUri(adminUrl, bridgeUri);
        _pairedServerName = _pairedAdminPanelUri is not null && !string.IsNullOrWhiteSpace(serverName)
            ? serverName.Trim()
            : null;
        if (!IsDisposed)
        {
            ApplyLocalization();
            ApplyToolbarScaleForDpi(_appliedDpi);
        }
        return _pairedAdminPanelUri is not null;
    }

    internal void ShowAdminPanelUnreachableOverlay(string? host, string? errorCode = null)
    {
        if (IsDisposed) return;
        var isVi = _language == HvrUiLanguage.Vi;
        var targetHost = string.IsNullOrWhiteSpace(host) ? "HNMO" : host;
        var title = isVi
            ? "Không kết nối được tới Trang Quản Trị HNMO"
            : "Cannot Reach HNMO Admin Panel";
        var detail = isVi
            ? $"Không thể mở Trang Quản Trị tại {targetHost}. Nếu máy chủ đang tắt truy cập từ xa qua Tailscale, hãy mở Cài đặt trong HNMO trên máy chủ đó và bật kết nối Tailscale từ xa, rồi bấm Tải lại."
            : $"Could not reach the HNMO Admin Panel at {targetHost}. If remote access (Tailscale) is turned off on that computer, open HNMO Settings on the host and turn on Tailscale remote access, then click Reload.";
        if (!string.IsNullOrWhiteSpace(errorCode))
        {
            detail += $"\r\n({errorCode})";
        }
        _overlayTitleLabel.Text = title;
        _overlayDetailLabel.Text = detail;
        _overlayBrowserButton.Visible = _pairedAdminPanelUri is not null;
        _overlayPanel.Visible = true;
        _overlayPanel.BringToFront();
        _statusKind = StatusDisplayKind.Custom;
        _customStatusText = title;
        ApplyStatusText();
    }

    internal async Task ToggleAdminPanelAsync()
    {
        if (IsDisposed) return;
        if (_viewingAdminPanel && _configuredDashboardUri is not null)
        {
            await NavigateToDashboardAsync(_configuredDashboardUri.AbsoluteUri, _configuredDashboardUri.AbsoluteUri);
            return;
        }

        if (_pairedAdminPanelUri is null)
        {
            _viewingAdminPanel = true;
            ApplyLocalization();
            var isVi = _language == HvrUiLanguage.Vi;
            _overlayTitleLabel.Text = isVi
                ? "Trang Quản Trị HNMO chưa sẵn sàng"
                : "HNMO Admin Panel Not Paired Yet";
            _overlayDetailLabel.Text = isVi
                ? "Hãy ghép nối HVR với máy chủ HNMO qua mạng riêng Tailscale trước. Trang Quản Trị dùng đăng nhập riêng và không lưu mật khẩu trên HVR."
                : "Pair HVR with an HNMO server over Tailscale first. The Admin Panel uses its own independent login and never stores passwords in HVR.";
            _overlayBrowserButton.Visible = false;
            _overlayPanel.Visible = true;
            _overlayPanel.BringToFront();
            return;
        }

        _viewingAdminPanel = true;
        _currentTargetUrl = _pairedAdminPanelUri.AbsoluteUri;
        ApplyLocalization();
        if (_webViewUnavailable)
        {
            ShowWebViewFallback();
            return;
        }
        try
        {
            await EnsureWebViewReadyAsync().ConfigureAwait(true);
            if (IsDisposed || _webView.CoreWebView2 is null) return;
            _overlayPanel.Visible = false;
            _webView.CoreWebView2.Navigate(_pairedAdminPanelUri.AbsoluteUri);
        }
        catch (Exception ex)
        {
            _webViewUnavailable = true;
            ShowAdminPanelUnreachableOverlay(_pairedAdminPanelUri.Host, ex.Message);
        }
    }

    internal static bool IsAllowedInAppNavigation(Uri targetUri, Uri? configuredDashboardUri, Uri? pairedAdminPanelUri = null)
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
            return Uri.TryCreate(targetUri.AbsolutePath, UriKind.Absolute, out var innerUri) &&
                   ((configuredDashboardUri is not null && IsSameAppOrigin(innerUri, configuredDashboardUri)) ||
                    (pairedAdminPanelUri is not null && IsSameAppOrigin(innerUri, pairedAdminPanelUri)));
        }

        if (configuredDashboardUri is not null && IsSameAppOrigin(targetUri, configuredDashboardUri))
        {
            return true;
        }

        if (pairedAdminPanelUri is not null && IsSameAppOrigin(targetUri, pairedAdminPanelUri))
        {
            return true;
        }

        return false;
    }

    /// <summary>
    /// Allows downloads only when initiated from the configured Control Plane origin
    /// (including same-origin <c>blob:</c> exports such as .rdp and backup archives).
    /// </summary>
    internal static bool IsAllowedDownloadUri(string? rawUri, Uri? configuredDashboardUri, Uri? pairedAdminPanelUri = null)
    {
        if (string.IsNullOrWhiteSpace(rawUri) ||
            !Uri.TryCreate(rawUri, UriKind.Absolute, out var uri))
        {
            return false;
        }

        if (string.Equals(uri.Scheme, "about", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return IsAllowedInAppNavigation(uri, configuredDashboardUri, pairedAdminPanelUri);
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

    private static HvrUiLanguage DetectDefaultLanguage()
    {
        return CultureInfo.CurrentUICulture.TwoLetterISOLanguageName.Equals("vi", StringComparison.OrdinalIgnoreCase)
            ? HvrUiLanguage.Vi
            : HvrUiLanguage.En;
    }

    private void ApplyLocalization()
    {
        var isVi = _language == HvrUiLanguage.Vi;
        _backButton.Text = isVi ? "← Quay lại" : "← Back";
        _reloadButton.Text = isVi ? "↻ Tải lại" : "↻ Reload";
        _keysButton.Text = isVi ? "Khóa SSH" : "SSH Keys";
        _settingsButton.Text = isVi ? "Cài đặt" : "Settings";
        _adminPanelButton.Text = _viewingAdminPanel
            ? (isVi ? "← Bảng HVR" : "← HVR Console")
            : !string.IsNullOrWhiteSpace(_pairedServerName)
                ? (isVi ? $"Quản trị ({_pairedServerName})" : $"Admin Panel ({_pairedServerName})")
                : (isVi ? "Quản trị HNMO" : "Admin Panel");
        _browserButton.Text = isVi ? "↗ Mở trình duyệt" : "↗ Open in Browser";
        _languageButton.Text = isVi ? "VI / EN" : "EN / VI";

        _toolTip.SetToolTip(_backButton, isVi ? "Quay lại trang trước" : "Navigate back");
        _toolTip.SetToolTip(_reloadButton, isVi ? "Tải lại giao diện HVR" : "Reload HVR console");
        _toolTip.SetToolTip(_keysButton, isVi ? "Quản lý khóa SSH lưu cục bộ (Windows DPAPI)" : "Manage local DPAPI-protected SSH keys");
        _toolTip.SetToolTip(_settingsButton, isVi ? "Pairing Token, Origins & cài đặt kết nối" : "Pairing Token, Origins & connection settings");
        _toolTip.SetToolTip(_adminPanelButton, isVi ? "Mở Trang Quản Trị HNMO ngay trong cửa sổ HVR (không lưu mật khẩu)" : "Open paired HNMO Admin Panel inside HVR (no stored password)");
        _toolTip.SetToolTip(_browserButton, isVi ? "Mở bảng điều khiển trong trình duyệt mặc định" : "Open console in your default browser");
        _toolTip.SetToolTip(_languageButton, isVi ? "Chuyển ngôn ngữ thanh công cụ (VI / EN)" : "Switch toolbar language (EN / VI)");

        _overlayBrowserButton.Text = isVi
            ? "Mở bằng trình duyệt mặc định"
            : "Open in Default Browser";

        if (!_webViewInitialized || _webViewUnavailable)
        {
            _overlayTitleLabel.Text = isVi
                ? "HNMO VPS Remote (HVR) — Đang khởi động…"
                : "HNMO VPS Remote (HVR) — Starting…";
            _overlayDetailLabel.Text = isVi
                ? "Đang khởi động Control Plane & Loopback Helper an toàn ở chế độ nền (không mở cửa sổ CMD)."
                : "Initializing the private Control Plane & Loopback Helper silently in the background (no CMD window).";
        }

        ApplyStatusText();
    }

    private void ApplyStatusText(string? explicitAuthority = null)
    {
        var isVi = _language == HvrUiLanguage.Vi;
        var authority = explicitAuthority ?? _configuredDashboardUri?.Authority ?? "localhost:3410";

        _statusLabel.Text = _statusKind switch
        {
            StatusDisplayKind.Starting => isVi
                ? "Đang khởi động Control Plane HVR…"
                : "Starting HVR Control Plane…",
            StatusDisplayKind.Navigating => isVi
                ? $"Bảng điều khiển HVR — {authority}"
                : $"HVR Console — {authority}",
            StatusDisplayKind.Connected => isVi
                ? $"Đã kết nối — {authority}"
                : $"Connected — {authority}",
            StatusDisplayKind.Waiting => isVi
                ? $"Đang chờ Control Plane ({_waitingErrorStatus}) — {_currentTargetUrl}"
                : $"Waiting for Control Plane ({_waitingErrorStatus}) — {_currentTargetUrl}",
            StatusDisplayKind.Custom => _customStatusText,
            _ => _statusLabel.Text,
        };
    }

    private static int ScalePx(int basePx, float scale)
    {
        return Math.Max(1, (int)Math.Ceiling(basePx * scale));
    }

    private static void UpdateButtonMinimumBounds(Button btn, float pxScale)
    {
        var textSize = TextRenderer.MeasureText(
            btn.Text,
            btn.Font,
            new Size(int.MaxValue, int.MaxValue),
            TextFormatFlags.SingleLine | TextFormatFlags.NoClipping);
        var minWidth = textSize.Width + btn.Padding.Horizontal + ScalePx(8, pxScale);
        var minHeight = Math.Max(ScalePx(30, pxScale), textSize.Height + btn.Padding.Vertical + ScalePx(6, pxScale));
        btn.MinimumSize = new Size(minWidth, minHeight);
    }

    private static Button MakeToolbarButton(bool isAccentPill = false)
    {
        var btn = new Button
        {
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            FlatStyle = FlatStyle.Flat,
            UseCompatibleTextRendering = false,
            Anchor = AnchorStyles.Left,
            BackColor = isAccentPill ? Color.FromArgb(23, 37, 84) : Color.FromArgb(30, 41, 59),
            ForeColor = Color.FromArgb(241, 245, 249),
            Cursor = Cursors.Hand,
        };
        btn.FlatAppearance.BorderSize = 1;
        btn.FlatAppearance.BorderColor = isAccentPill
            ? Color.FromArgb(59, 130, 246)
            : Color.FromArgb(51, 65, 85);
        btn.FlatAppearance.MouseOverBackColor = Color.FromArgb(51, 65, 85);
        btn.FlatAppearance.MouseDownBackColor = Color.FromArgb(71, 85, 105);
        return btn;
    }
}
