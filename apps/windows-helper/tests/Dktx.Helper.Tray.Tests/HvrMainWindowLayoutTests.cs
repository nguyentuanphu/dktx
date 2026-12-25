using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.Versioning;
using System.Windows.Forms;
using Xunit;

namespace Dktx.Helper.Tray.Tests;

[SupportedOSPlatform("windows")]
public sealed class HvrMainWindowLayoutTests : IDisposable
{
    private readonly string _tempWebViewDir;

    public HvrMainWindowLayoutTests()
    {
        _tempWebViewDir = Path.Combine(Path.GetTempPath(), $"dktx-win-layout-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempWebViewDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempWebViewDir))
            {
                Directory.Delete(_tempWebViewDir, recursive: true);
            }
        }
        catch
        {
            // Best-effort cleanup.
        }
    }

    [Theory]
    [InlineData(HvrUiLanguage.En, 96, 800, 600, true)]
    [InlineData(HvrUiLanguage.Vi, 96, 800, 600, true)]
    [InlineData(HvrUiLanguage.En, 96, 1220, 800, false)]
    [InlineData(HvrUiLanguage.Vi, 96, 1220, 800, false)]
    [InlineData(HvrUiLanguage.En, 96, 1920, 1080, false)]
    [InlineData(HvrUiLanguage.Vi, 96, 1920, 1080, false)]
    [InlineData(HvrUiLanguage.En, 144, 800, 600, true)]
    [InlineData(HvrUiLanguage.Vi, 144, 800, 600, true)]
    [InlineData(HvrUiLanguage.En, 144, 1220, 800, true)]
    [InlineData(HvrUiLanguage.Vi, 144, 1220, 800, true)]
    [InlineData(HvrUiLanguage.En, 144, 1920, 1080, false)]
    [InlineData(HvrUiLanguage.Vi, 144, 1920, 1080, false)]
    [InlineData(HvrUiLanguage.En, 192, 800, 600, true)]
    [InlineData(HvrUiLanguage.Vi, 192, 800, 600, true)]
    [InlineData(HvrUiLanguage.En, 192, 1220, 800, true)]
    [InlineData(HvrUiLanguage.Vi, 192, 1220, 800, true)]
    [InlineData(HvrUiLanguage.En, 192, 1920, 1080, false)]
    [InlineData(HvrUiLanguage.Vi, 192, 1920, 1080, false)]
    public void Toolbar_AllButtonsStayVisible_Unclipped_AndWrapCleanlyAcrossDpiAndSizes(
        HvrUiLanguage lang,
        int targetDpi,
        int width,
        int height,
        bool expectMultiRowWrap)
    {
        Exception? uiError = null;
        var thread = new Thread(() =>
        {
            try
            {
                using var icon = new Icon(SystemIcons.Application, 32, 32);
                using var win = new HvrMainWindow(
                    _tempWebViewDir,
                    icon,
                    _ => { },
                    () => { },
                    () => { },
                    () => { },
                    initialLanguage: lang);

                win.ShowInTaskbar = false;
                win.StartPosition = FormStartPosition.Manual;
                win.Location = new Point(-32000, -32000);
                win.Size = new Size(width, height);
                win.Show();
                win.SetConnectedStatus("localhost:3410");
                win.ApplyToolbarScaleForDpi(targetDpi);
                win.RefreshToolbarLayout();

                Assert.Equal(lang, win.CurrentLanguage);
                Assert.Equal(targetDpi, win.AppliedDpi);
                Assert.Equal(7, win.ToolbarButtons.Count);

                var topBar = win.TopBarPanel;
                Assert.False(topBar.AutoScroll);
                Assert.False(topBar.HorizontalScroll.Visible);
                Assert.True(topBar.WrapContents);
                Assert.True(win.ContentHostPanel.Top >= topBar.Bottom,
                    $"ContentHost Top ({win.ContentHostPanel.Top}) overlapped TopBar Bottom ({topBar.Bottom}).");

                var distinctRowYs = new HashSet<int>();
                foreach (var btn in win.ToolbarButtons)
                {
                    Assert.True(btn.Visible, $"Button '{btn.Text}' was hidden.");
                    Assert.True(btn.Left >= 0, $"Button '{btn.Text}' left clipped: {btn.Left}");
                    Assert.True(btn.Top >= 0, $"Button '{btn.Text}' top clipped: {btn.Top}");
                    Assert.True(btn.Right <= topBar.ClientSize.Width,
                        $"Button '{btn.Text}' right edge ({btn.Right}) exceeded topBar width ({topBar.ClientSize.Width}).");
                    Assert.True(btn.Bottom <= topBar.ClientSize.Height,
                        $"Button '{btn.Text}' bottom ({btn.Bottom}) clipped below topBar height ({topBar.ClientSize.Height}).");

                    var pref = btn.GetPreferredSize(Size.Empty);
                    Assert.True(btn.Width >= pref.Width,
                        $"Button '{btn.Text}' width ({btn.Width}) < preferred ({pref.Width}).");
                    Assert.True(btn.Height >= pref.Height,
                        $"Button '{btn.Text}' height ({btn.Height}) < preferred ({pref.Height}).");

                    var textMeasured = TextRenderer.MeasureText(
                        btn.Text,
                        btn.Font,
                        new Size(int.MaxValue, int.MaxValue),
                        TextFormatFlags.SingleLine | TextFormatFlags.NoClipping);
                    Assert.True(textMeasured.Width + btn.Padding.Horizontal <= btn.ClientSize.Width,
                        $"Button '{btn.Text}' text width ({textMeasured.Width}+{btn.Padding.Horizontal}) clipped in ({btn.ClientSize.Width}).");
                    Assert.True(textMeasured.Height + btn.Padding.Vertical <= btn.ClientSize.Height,
                        $"Button '{btn.Text}' text height ({textMeasured.Height}+{btn.Padding.Vertical}) clipped in ({btn.ClientSize.Height}).");

                    distinctRowYs.Add(btn.Top);
                }

                // Also verify status label is visible and within topBar bounds (and wraps cleanly below buttons on narrow screens)
                var status = win.StatusLabel;
                Assert.True(status.Visible);
                Assert.True(status.Right <= topBar.ClientSize.Width,
                    $"StatusLabel right ({status.Right}) exceeded topBar width ({topBar.ClientSize.Width}).");
                Assert.True(status.Bottom <= topBar.ClientSize.Height,
                    $"StatusLabel bottom ({status.Bottom}) exceeded topBar height ({topBar.ClientSize.Height}).");
                distinctRowYs.Add(status.Top);

                if (expectMultiRowWrap)
                {
                    Assert.True(distinctRowYs.Count >= 2,
                        $"Expected narrow/scaled toolbar ({width}x{height} @ {targetDpi} DPI, {lang}) to wrap onto >= 2 rows, got {distinctRowYs.Count}.");
                }

                var shotDir = Environment.GetEnvironmentVariable("DKTX_TOOLBAR_SCREENSHOT_DIR");
                if (!string.IsNullOrWhiteSpace(shotDir) &&
                    (targetDpi == 96 || targetDpi == 144) &&
                    (width == 800 || width == 1220))
                {
                    Directory.CreateDirectory(shotDir);
                    Application.DoEvents();
                    using var fullBmp = new Bitmap(win.Width, win.Height);
                    win.DrawToBitmap(fullBmp, new Rectangle(0, 0, win.Width, win.Height));
                    var cropHeight = Math.Min(win.Height, 260);
                    using var cropBmp = fullBmp.Clone(new Rectangle(0, 0, win.Width, cropHeight), PixelFormat.Format32bppArgb);
                    var scaleName = targetDpi == 96 ? "100" : "150";
                    var sizeName = width == 800 ? "narrow" : "wide";
                    var langName = lang == HvrUiLanguage.Vi ? "vi" : "en";
                    cropBmp.Save(Path.Combine(shotDir, $"hvr-toolbar-{scaleName}-{sizeName}-{langName}.png"), ImageFormat.Png);
                }

                win.ForceCloseForExit();
            }
            catch (Exception ex)
            {
                uiError = ex;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();

        if (uiError is not null)
        {
            throw new Exception($"UI layout assertion failed for ({lang}, {targetDpi} DPI, {width}x{height}): {uiError.Message}", uiError);
        }
    }

    [Fact]
    public void LanguageButton_TogglesAllToolbarButtonsAndStatusBetweenEnAndVi()
    {
        Exception? uiError = null;
        var thread = new Thread(() =>
        {
            try
            {
                using var icon = new Icon(SystemIcons.Application, 32, 32);
                using var win = new HvrMainWindow(
                    _tempWebViewDir,
                    icon,
                    _ => { },
                    () => { },
                    () => { },
                    () => { },
                    initialLanguage: HvrUiLanguage.En);

                win.ShowInTaskbar = false;
                win.StartPosition = FormStartPosition.Manual;
                win.Location = new Point(-32000, -32000);
                win.Show();
                win.SetConnectedStatus("localhost:3410");
                win.RefreshToolbarLayout();

                Assert.Contains("Connected", win.StatusLabel.Text, StringComparison.Ordinal);
                Assert.Contains(win.ToolbarButtons, b => b.Text == "SSH Keys");

                // Click EN / VI button
                win.ToolbarButtons[^1].PerformClick();
                Assert.Equal(HvrUiLanguage.Vi, win.CurrentLanguage);
                Assert.Contains("Đã kết nối", win.StatusLabel.Text, StringComparison.Ordinal);
                Assert.Contains(win.ToolbarButtons, b => b.Text == "Khóa SSH");
                Assert.Contains(win.ToolbarButtons, b => b.Text == "Cài đặt");

                // Nit: SetConnectedStatus must only update status text, never widen navigation allowlist
                var beforeUri = win.ConfiguredDashboardUri;
                win.SetConnectedStatus("evil.example:9443");
                Assert.Equal(beforeUri, win.ConfiguredDashboardUri);
                Assert.False(HvrMainWindow.IsAllowedInAppNavigation(new Uri("http://evil.example:9443/"), win.ConfiguredDashboardUri));
                win.ForceCloseForExit();
            }
            catch (Exception ex)
            {
                uiError = ex;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();

        if (uiError is not null)
        {
            throw new Exception(uiError.Message, uiError);
        }
    }

    [Fact]
    public void Overlay_WrapsDynamicallyFor800And1220Windows_AndSurvivesSequentialDpiChanges()
    {
        Exception? uiError = null;
        var thread = new Thread(() =>
        {
            try
            {
                using var icon = new Icon(SystemIcons.Application, 32, 32);
                using var win = new HvrMainWindow(
                    _tempWebViewDir,
                    icon,
                    _ => { },
                    () => { },
                    () => { },
                    () => { },
                    initialLanguage: HvrUiLanguage.Vi);

                win.ShowInTaskbar = false;
                win.StartPosition = FormStartPosition.Manual;
                win.Location = new Point(-32000, -32000);
                win.Size = new Size(800, 600);
                win.Show();
                Assert.True(win.OverlayPanel.AutoScroll);
                win.ShowBackendErrorState(
                    "Máy chủ điều khiển đang khởi động hoặc gặp lỗi",
                    "Nếu cửa sổ chưa phản hồi sau khi cài đặt WebView2 Runtime, hãy dùng nút Mở trên trình duyệt để tiếp tục cấu hình tài khoản Oracle và liên kết máy chủ game.",
                    "http://localhost:3410");
                win.ApplyToolbarScaleForDpi(96);

                Assert.True(win.OverlayBrowserButton.Visible);
                Assert.True(win.OverlayStack.Right <= win.OverlayPanel.ClientSize.Width,
                    $"800px OverlayStack.Right ({win.OverlayStack.Right}) overflowed OverlayPanel.ClientSize.Width ({win.OverlayPanel.ClientSize.Width}).");
                Assert.True(win.OverlayTitleLabel.MaximumSize.Width <= win.ClientSize.Width - 64);

                // Wider window should expand overlay width beyond legacy 760px ceiling while staying clamped cleanly.
                win.Size = new Size(1220, 800);
                win.RefreshToolbarLayout();
                Assert.True(win.OverlayTitleLabel.MaximumSize.Width >= 900,
                    $"Expected wide 1220px overlay wrap width >= 900, got {win.OverlayTitleLabel.MaximumSize.Width}.");
                Assert.True(win.OverlayStack.Right <= win.OverlayPanel.ClientSize.Width);

                // Sequential DPI transitions (including 144 and 192 DPI with Open-in-Browser overlay visible) must rotate/dispose fonts cleanly without clipping.
                foreach (var nextDpi in new[] { 144, 192, 96, 144, 96 })
                {
                    win.Size = new Size(800, 600);
                    win.ApplyToolbarScaleForDpi(nextDpi);
                    Application.DoEvents();
                    Assert.True(win.OverlayStack.Right <= win.OverlayPanel.ClientSize.Width,
                        $"OverlayStack.Right ({win.OverlayStack.Right}) overflowed OverlayPanel.ClientSize.Width ({win.OverlayPanel.ClientSize.Width}) at {nextDpi} DPI.");
                    Assert.True(win.OverlayTitleLabel.Font.Size > 0);
                    Assert.True(win.OverlayDetailLabel.Font.Size > 0);
                    Assert.True(win.StatusLabel.Font.Size > 0);
                    foreach (var btn in win.ToolbarButtons)
                    {
                        Assert.True(btn.Font.Size > 0);
                    }
                }

                win.ForceCloseForExit();
            }
            catch (Exception ex)
            {
                uiError = ex;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();

        if (uiError is not null)
        {
            throw new Exception(uiError.Message, uiError);
        }
    }

    [Fact]
    public void ResolvePairedAdminPanelUri_AllowsPairedPrivateAddress_AndRejectsPublicOrMismatchedHost()
    {
        var pairedBridge = new Uri("http://100.64.0.10:8080");

        var valid = HvrMainWindow.ResolvePairedAdminPanelUri("http://100.64.0.10:8080/adminpanel/", pairedBridge);
        Assert.NotNull(valid);
        Assert.Equal("100.64.0.10", valid!.Host);

        Assert.Null(HvrMainWindow.ResolvePairedAdminPanelUri("https://evil.example/adminpanel/", pairedBridge));
        Assert.Null(HvrMainWindow.ResolvePairedAdminPanelUri("http://100.64.0.99:8080/adminpanel/", pairedBridge));
        Assert.Null(HvrMainWindow.ResolvePairedAdminPanelUri("http://user:pass@100.64.0.10:8080/adminpanel/", pairedBridge));

        var dashboardUri = new Uri("http://127.0.0.1:3410/");
        Assert.True(HvrMainWindow.IsAllowedInAppNavigation(valid, dashboardUri, valid));
        Assert.False(HvrMainWindow.IsAllowedInAppNavigation(new Uri("https://evil.example/"), dashboardUri, valid));
        Assert.True(HvrMainWindow.IsAllowedDownloadUri("http://100.64.0.10:8080/adminpanel/export.zip", dashboardUri, valid));
        Assert.False(HvrMainWindow.IsAllowedDownloadUri("https://evil.example/payload.exe", dashboardUri, valid));
    }

    [Fact]
    public void ShowAdminPanelUnreachableOverlay_ShowsClearMessage_WhileKeepingMenuVisible()
    {
        Exception? uiError = null;
        var thread = new Thread(() =>
        {
            try
            {
                using var icon = new Icon(SystemIcons.Application, 32, 32);
                using var win = new HvrMainWindow(
                    _tempWebViewDir,
                    icon,
                    _ => { },
                    () => { },
                    () => { },
                    () => { },
                    initialLanguage: HvrUiLanguage.En);

                win.ShowInTaskbar = false;
                win.StartPosition = FormStartPosition.Manual;
                win.Location = new Point(-32000, -32000);
                win.Size = new Size(1024, 700);
                win.Show();

                Assert.True(win.SetPairedAdminPanelUrl("http://100.64.0.10:8080/adminpanel/", "http://100.64.0.10:8080"));
                win.ShowAdminPanelUnreachableOverlay("100.64.0.10", "ConnectionAborted");

                Assert.True(win.TopBarPanel.Visible);
                Assert.True(win.OverlayPanel.Visible);
                Assert.Contains("Cannot Reach HNMO Admin Panel", win.OverlayTitleLabel.Text);
                Assert.Contains("100.64.0.10", win.OverlayDetailLabel.Text);
                Assert.Contains("Tailscale", win.OverlayDetailLabel.Text);

                win.ForceCloseForExit();
            }
            catch (Exception ex)
            {
                uiError = ex;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();

        if (uiError is not null)
        {
            throw new Exception(uiError.Message, uiError);
        }
    }

    [Fact]
    public void StoredPairingInConfigStore_LoadsAutomaticallyAndOpensWhenAdminButtonClicked()
    {
        var store = new HelperConfigStore(_tempWebViewDir, new DpapiSecretProtector());
        store.SetPairedAdminTarget(
            "http://100.64.0.10:8080/adminpanel/",
            "http://100.64.0.10:8080",
            "Singapore Win");

        Exception? uiError = null;
        var thread = new Thread(() =>
        {
            try
            {
                using var icon = new Icon(SystemIcons.Application, 32, 32);
                // Construct from stored config ONLY — never call SetPairedAdminPanelUrl directly!
                using var win = new HvrMainWindow(
                    _tempWebViewDir,
                    icon,
                    _ => { },
                    () => { },
                    () => { },
                    () => { },
                    initialLanguage: HvrUiLanguage.En,
                    configStore: store);

                win.ShowInTaskbar = false;
                win.StartPosition = FormStartPosition.Manual;
                win.Location = new Point(-32000, -32000);
                win.Size = new Size(1024, 700);
                win.Show();

                Assert.Contains("Singapore Win", win.AdminPanelButton.Text);
                win.AdminPanelButton.PerformClick();
                Application.DoEvents();

                Assert.True(win.ViewingAdminPanel);
                Assert.Equal("http://100.64.0.10:8080/adminpanel/", win.CurrentTargetUrl);

                win.ForceCloseForExit();
            }
            catch (Exception ex)
            {
                uiError = ex;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();

        if (uiError is not null)
        {
            throw new Exception(uiError.Message, uiError);
        }
    }
}
