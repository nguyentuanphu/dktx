using System.Collections.Concurrent;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Dktx.Helper.Core;

namespace Dktx.Helper.Tray;

/// <summary>
/// Manages the Windows system tray icon, menu dialogs, loopback bridge server,
/// interactive user consent prompts, and sanitized <c>mstsc.exe</c> RDP launches.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class TrayApplicationContext : ApplicationContext
{
    private readonly HelperConfigStore _config;
    private readonly LocalKeyVault _vault;
    private readonly SynchronizationContext _uiContext;
    private readonly NotifyIcon _notifyIcon;
    private readonly Icon _trayIcon;
    private readonly LoopbackServer _server;
    private readonly ConcurrentDictionary<string, byte> _activeTempRdpFiles = new(StringComparer.OrdinalIgnoreCase);

    private ManageKeysForm? _keysForm;
    private PairingSettingsForm? _pairingForm;
    private int _disposed;

    public TrayApplicationContext(int? cliPortOverride = null)
    {
        _uiContext = SynchronizationContext.Current ?? new WindowsFormsSynchronizationContext();
        var protector = new DpapiSecretProtector();
        _config = new HelperConfigStore(HelperConfigStore.GetDefaultDataDirectory(), protector);
        _vault = new LocalKeyVault(_config.VaultFilePath, protector);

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
            log: msg => Debug.WriteLine($"[dktx-helper] {msg}"));
        _server.Start();

        _trayIcon = CreateTrayIcon();
        var menu = BuildContextMenu();
        _notifyIcon = new NotifyIcon
        {
            Icon = _trayIcon,
            Text = $"dktx Helper (127.0.0.1:{_server.ListeningPort})",
            ContextMenuStrip = menu,
            Visible = true,
        };
        _notifyIcon.DoubleClick += (_, _) => ShowPairingSettingsDialog();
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
        return $"Local\\Dktx.Helper.{hash}";
    }

    /// <summary>
    /// Handles a <c>dktx://</c> protocol launch URI after explicit user consent.
    /// </summary>
    public static async Task HandleProtocolUriAsync(string rawUri)
    {
        if (!UriProtocolParser.TryParse(rawUri, out var parsed, out var error) || parsed is null)
        {
            MessageBox.Show(
                error ?? "Invalid dktx:// URI.",
                "dktx Helper — Blocked URI",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
            return;
        }

        if (parsed.Action == DktxUriAction.Rdp && parsed.RdpRequest is not null)
        {
            var req = parsed.RdpRequest;
            var consent = TrayDialogs.ShowConsentPrompt(new HelperConsentRequest(
                HelperConsentKind.Rdp,
                "dktx:// protocol link",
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
            var ssh = parsed.SshRequest;
            MessageBox.Show(
                $"SSH target validated: {ssh.Username}@{ssh.Host}:{ssh.Port}\r\nOpen the dktx Web Dashboard to start an interactive SSH terminal session via the local helper.",
                "dktx Helper — SSH Link",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
        }
    }

    private ContextMenuStrip BuildContextMenu()
    {
        var menu = new ContextMenuStrip();

        var statusItem = new ToolStripMenuItem($"dktx Helper — 127.0.0.1:{_server.ListeningPort}")
        {
            Enabled = false,
        };
        var openDashItem = new ToolStripMenuItem("Open Dashboard", null, (_, _) => OpenDashboard());
        var manageKeysItem = new ToolStripMenuItem("Manage Local SSH Keys...", null, (_, _) => ShowManageKeysDialog());
        var pairingItem = new ToolStripMenuItem("Pairing Token && Origins...", null, (_, _) => ShowPairingSettingsDialog());
        var quitItem = new ToolStripMenuItem("Quit", null, (_, _) => QuitApplication());

        menu.Items.AddRange([
            statusItem,
            new ToolStripSeparator(),
            openDashItem,
            manageKeysItem,
            pairingItem,
            new ToolStripSeparator(),
            quitItem,
        ]);
        return menu;
    }

    private void OpenDashboard()
    {
        var url = _config.GetDashboardUrl();
        if (!HelperConfigStore.IsSafeWebUrl(url))
        {
            MessageBox.Show("Configured dashboard URL is invalid.", "dktx Helper", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Could not open browser: {ex.Message}", "dktx Helper", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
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
        _pairingForm.FormClosed += (_, _) => _pairingForm = null;
        _pairingForm.Show();
    }

    private Task<bool> RequestConsentOnUiThreadAsync(HelperConsentRequest request, CancellationToken ct) =>
        RunOnUiThreadAsync(() => TrayDialogs.ShowConsentPrompt(request), ct);

    private Task<string?> PromptSshSecretOnUiThreadAsync(HelperSshConnectRequest request, CancellationToken ct) =>
        RunOnUiThreadAsync(
            () => TrayDialogs.ShowSecretPrompt(
                "dktx Helper — SSH Password",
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
        var tempPath = Path.Combine(Path.GetTempPath(), $"dktx-rdp-{Guid.NewGuid():N}.rdp");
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
            // Give mstsc time to finish reading the temp .rdp file if it handed off to an existing process.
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
            using var bgBrush = new SolidBrush(Color.FromArgb(16, 124, 168));
            g.FillEllipse(bgBrush, 2, 2, 28, 28);
            using var borderPen = new Pen(Color.White, 2f);
            g.DrawEllipse(borderPen, 3, 3, 26, 26);
            using var textBrush = new SolidBrush(Color.White);
            using var font = new Font("Segoe UI", 11f, FontStyle.Bold, GraphicsUnit.Pixel);
            var sf = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center };
            g.DrawString("DK", font, textBrush, new RectangleF(2, 2, 28, 28), sf);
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
