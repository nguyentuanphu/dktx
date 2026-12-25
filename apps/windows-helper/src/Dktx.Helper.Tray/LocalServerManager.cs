using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Http;
using System.Runtime.Versioning;
using System.Text.Json;

namespace Dktx.Helper.Tray;

public sealed record LocalHnmoDetection(
    bool Found,
    string? AdminUrl,
    string? BridgeUrl,
    IReadOnlyList<string> AdminUrls,
    IReadOnlyList<string> BridgeUrls);

/// <summary>
/// Manages launching and monitoring the local HVR Control Plane backend (<c>apps/server</c>)
/// completely headless (zero CMD console windows) and probes local HNMO endpoints.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class LocalServerManager : IDisposable
{
    private static readonly int[] HnmoAdminPorts = [8095, 8096, 8097, 8098];
    private static readonly int[] HnmoBridgePorts = [8080];
    private readonly SemaphoreSlim _startLock = new(1, 1);
    private readonly ConcurrentQueue<string> _recentLogs = new();
    private Process? _managedProcess;
    private int _disposed;

    public bool IsManagingChildProcess =>
        _managedProcess is not null && !SafeHasExited(_managedProcess);

    public string? LastMigrationWarningEn { get; private set; }

    public string? LastMigrationWarningVi { get; private set; }

    public IReadOnlyList<string> GetRecentLogs() => [.. _recentLogs];

    /// <summary>
    /// Searches upward from <see cref="AppContext.BaseDirectory"/>, <see cref="Environment.CurrentDirectory"/>,
    /// and any saved workspace folder to locate the project root containing <c>apps/server</c>.
    /// </summary>
    public static string? DiscoverWorkspaceRoot(string? preferredPath = null)
    {
        var seeds = new List<string>();
        if (!string.IsNullOrWhiteSpace(preferredPath))
        {
            seeds.Add(preferredPath);
        }

        seeds.Add(Environment.CurrentDirectory);
        seeds.Add(AppContext.BaseDirectory);

        foreach (var seed in seeds)
        {
            var found = WalkUpForWorkspace(seed);
            if (found is not null)
            {
                return found;
            }
        }

        return null;
    }

    public static bool TryGetLocalDashboardPort(string dashboardUrl, out int port)
    {
        port = HelperConfigStore.DefaultLocalControlPlanePort;
        if (!Uri.TryCreate(dashboardUrl, UriKind.Absolute, out var uri))
        {
            return false;
        }

        if (!string.Equals(uri.Host, "localhost", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(uri.Host, "127.0.0.1", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        port = uri.Port > 0 ? uri.Port : (string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase) ? 443 : 80);
        return true;
    }

    /// <summary>
    /// Checks whether the Control Plane is already responding cleanly on <c>127.0.0.1:&lt;port&gt;/api/health</c>,
    /// returning both health and whether first-run admin bootstrap is still required.
    /// </summary>
    public static async Task<(bool Healthy, bool BootstrapRequired)> ProbeControlPlaneAsync(
        int port,
        CancellationToken ct = default)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromMilliseconds(750) };
        try
        {
            using var healthRes = await http.GetAsync($"http://127.0.0.1:{port}/api/health", ct).ConfigureAwait(false);
            if (!healthRes.IsSuccessStatusCode)
            {
                return (false, false);
            }

            var bootstrapRequired = false;
            try
            {
                using var meRes = await http.GetAsync($"http://127.0.0.1:{port}/api/auth/me", ct).ConfigureAwait(false);
                var body = await meRes.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                using var doc = JsonDocument.Parse(body);
                if (doc.RootElement.TryGetProperty("bootstrapRequired", out var prop) &&
                    prop.ValueKind == JsonValueKind.True)
                {
                    bootstrapRequired = true;
                }
            }
            catch
            {
                // Ignore auth probe issues if health passed.
            }

            return (true, bootstrapRequired);
        }
        catch
        {
            return (false, false);
        }
    }

    /// <summary>
    /// Ensures the local Control Plane server is running for <paramref name="localPort"/>,
    /// building if needed and launching <c>node apps/server/dist/src/index.js</c> with no visible window.
    /// </summary>
    public Task<(bool Ok, string Message)> EnsureRunningAsync(
        int localPort,
        string? preferredWorkspacePath,
        Action<string>? onProgress = null,
        CancellationToken ct = default) =>
        EnsureRunningAsync(
            localPort,
            preferredWorkspacePath,
            serverDataDirectory: null,
            onProgress,
            helperBridgePort: null,
            helperPairingToken: null,
            ct);

    public Task<(bool Ok, string Message)> EnsureRunningAsync(
        int localPort,
        string? preferredWorkspacePath,
        string? serverDataDirectory,
        Action<string>? onProgress = null,
        int? helperBridgePort = null,
        string? helperPairingToken = null,
        CancellationToken ct = default) =>
        EnsureRunningInternalAsync(
            localPort,
            preferredWorkspacePath,
            serverDataDirectory,
            onProgress,
            helperBridgePort,
            helperPairingToken,
            ct);

    private async Task<(bool Ok, string Message)> EnsureRunningInternalAsync(
        int localPort,
        string? preferredWorkspacePath,
        string? serverDataDirectory,
        Action<string>? onProgress,
        int? helperBridgePort,
        string? helperPairingToken,
        CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        var (alreadyHealthy, _) = await ProbeControlPlaneAsync(localPort, ct).ConfigureAwait(false);
        if (alreadyHealthy)
        {
            return (true, $"Control plane is healthy on http://localhost:{localPort}.");
        }

        await _startLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var (recheckHealthy, _) = await ProbeControlPlaneAsync(localPort, ct).ConfigureAwait(false);
            if (recheckHealthy)
            {
                return (true, $"Control plane is healthy on http://localhost:{localPort}.");
            }

            var workspaceRoot = DiscoverWorkspaceRoot(preferredWorkspacePath);
            if (workspaceRoot is null)
            {
                return (false, "Could not locate workspace folder containing apps/server. Set Workspace Folder in HVR Settings if connecting locally.");
            }

            if (string.IsNullOrWhiteSpace(FindNodeExecutable()))
            {
                return (false, "Node.js 24+ was not found on PATH. Install Node.js 24+ to run the Control Plane locally.");
            }

            var nodeModules = Path.Combine(workspaceRoot, "node_modules");
            var serverEntry = Path.Combine(workspaceRoot, "apps", "server", "dist", "src", "index.js");
            var webEntry = Path.Combine(workspaceRoot, "apps", "web", "dist", "index.html");

            if (!Directory.Exists(nodeModules))
            {
                var prebuilt = File.Exists(serverEntry) && File.Exists(webEntry);
                onProgress?.Invoke(prebuilt
                    ? "Installing runtime packages (first-time setup)..."
                    : "Installing dependencies (first-time setup)...");
                var ciArgs = prebuilt ? "ci --omit=dev --no-audit --no-fund" : "ci --no-audit --no-fund";
                var (okCi, ciErr) = await RunHiddenCommandAsync("npm", ciArgs, workspaceRoot, ct).ConfigureAwait(false);
                if (!okCi)
                {
                    return (false, $"npm {ciArgs} failed: {ciErr}");
                }
            }

            if (!File.Exists(serverEntry) || !File.Exists(webEntry))
            {
                onProgress?.Invoke("Building web UI & Control Plane...");
                var (okBuild, buildErr) = await RunHiddenCommandAsync("npm", "run build", workspaceRoot, ct).ConfigureAwait(false);
                if (!okBuild)
                {
                    return (false, $"npm run build failed: {buildErr}");
                }
            }

            if (!File.Exists(serverEntry))
            {
                return (false, $"Server entry point not found at {serverEntry}.");
            }

            onProgress?.Invoke($"Starting HVR backend on port {localPort}...");
            LastMigrationWarningEn = null;
            LastMigrationWarningVi = null;
            var effectiveServerDataDir = !string.IsNullOrWhiteSpace(serverDataDirectory)
                ? Path.GetFullPath(serverDataDirectory)
                : Path.Combine(HelperConfigStore.GetDefaultDataDirectory(), "server-data");

            var legacyWorkspaceDataDir = Path.Combine(workspaceRoot, "data");
            var migration = Dktx.Helper.Core.UserOnlyDirectorySecurity.MigrateLegacyServerDataIfNeeded(
                legacyWorkspaceDataDir,
                effectiveServerDataDir);
            if (migration.Failed)
            {
                LastMigrationWarningEn = migration.WarningEn;
                LastMigrationWarningVi = migration.WarningVi;
                return (false, $"{migration.WarningEn}\r\n{migration.WarningVi}");
            }

            Dktx.Helper.Core.UserOnlyDirectorySecurity.TryEnsureUserOnlyDirectory(
                effectiveServerDataDir,
                out _,
                out _,
                out _);

            var psi = new ProcessStartInfo
            {
                FileName = FindNodeExecutable()!,
                WorkingDirectory = workspaceRoot,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            psi.ArgumentList.Add(serverEntry);
            psi.Environment["HOST"] = "127.0.0.1";
            psi.Environment["PORT"] = localPort.ToString();
            psi.Environment["DKTX_DATA_DIR"] = effectiveServerDataDir;
            psi.Environment["DKTX_DB_PATH"] = Path.Combine(effectiveServerDataDir, "dktx.sqlite");
            psi.Environment["DKTX_MASTER_KEY_PATH"] = Path.Combine(effectiveServerDataDir, "master.key");
            psi.Environment["DKTX_SETUP_TOKEN_PATH"] = Path.Combine(effectiveServerDataDir, "bootstrap.token");
            psi.Environment["DKTX_RP_ID"] = "localhost";
            psi.Environment["DKTX_RP_ORIGIN"] = $"http://localhost:{localPort}";
            psi.Environment["DKTX_COOKIE_SECURE"] = "false";
            if (helperBridgePort is >= 1 and <= 65535 && !string.IsNullOrWhiteSpace(helperPairingToken))
            {
                psi.Environment["DKTX_LOCAL_HELPER_PORT"] = helperBridgePort.Value.ToString();
                psi.Environment["DKTX_LOCAL_HELPER_TOKEN"] = helperPairingToken.Trim();
            }

            var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
            proc.OutputDataReceived += (_, e) => RecordLogLine(e.Data);
            proc.ErrorDataReceived += (_, e) => RecordLogLine(e.Data);

            if (!proc.Start())
            {
                proc.Dispose();
                return (false, "Failed to launch Node.js Control Plane process.");
            }

            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();
            _managedProcess = proc;

            for (var i = 0; i < 80; i++)
            {
                if (proc.HasExited)
                {
                    return (false, $"Local Control Plane exited unexpectedly (code {proc.ExitCode}).");
                }

                var (ready, _) = await ProbeControlPlaneAsync(localPort, ct).ConfigureAwait(false);
                if (ready)
                {
                    return (true, $"Started HVR Control Plane on http://localhost:{localPort}.");
                }

                await Task.Delay(300, ct).ConfigureAwait(false);
            }

            return (false, $"Timed out waiting for http://127.0.0.1:{localPort}/api/health.");
        }
        finally
        {
            _startLock.Release();
        }
    }

    /// <summary>
    /// Scans local loopback ports for running HNMO Bridge (8080 via <c>/api/control/v2/status</c>)
    /// and AdminPanel (dynamically discovered realm <c>adminPort</c>s plus fallback 8095-8098 including Classic +3).
    /// </summary>
    public static Task<LocalHnmoDetection> DetectLocalHnmoAsync(CancellationToken ct = default) =>
        DetectLocalHnmoAsync(httpHandler: null, ct);

    public static async Task<LocalHnmoDetection> DetectLocalHnmoAsync(
        HttpMessageHandler? httpHandler,
        CancellationToken ct = default)
    {
        using var http = new HttpClient(
            httpHandler ?? new HttpClientHandler { AllowAutoRedirect = false },
            disposeHandler: httpHandler is null)
        {
            Timeout = TimeSpan.FromMilliseconds(500),
        };

        var bridgeUrls = new List<string>();
        var discoveredAdminPorts = new List<int>();
        var seenAdminPorts = new HashSet<int>();

        foreach (var port in HnmoBridgePorts)
        {
            var baseUrl = $"http://127.0.0.1:{port}";
            try
            {
                using var v2Res = await http.GetAsync($"{baseUrl}/api/control/v2/status", ct).ConfigureAwait(false);
                var v2Code = (int)v2Res.StatusCode;
                if (v2Code == 200 || v2Code == 401 || v2Code == 403)
                {
                    bridgeUrls.Add(baseUrl);
                    if (v2Code == 200)
                    {
                        var body = await v2Res.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                        ExtractDynamicAdminPorts(body, discoveredAdminPorts, seenAdminPorts);
                    }
                    continue;
                }

                if (v2Code == 404)
                {
                    using var v1Res = await http.GetAsync($"{baseUrl}/api/control/status", ct).ConfigureAwait(false);
                    var v1Code = (int)v1Res.StatusCode;
                    if (v1Code == 200 || v1Code == 401 || v1Code == 403)
                    {
                        bridgeUrls.Add(baseUrl);
                    }
                }
            }
            catch
            {
                // Port not listening locally.
            }
        }

        foreach (var fallbackPort in HnmoAdminPorts)
        {
            if (seenAdminPorts.Add(fallbackPort))
            {
                discoveredAdminPorts.Add(fallbackPort);
            }
        }

        var adminUrls = new List<string>();
        foreach (var port in discoveredAdminPorts)
        {
            var url = $"http://127.0.0.1:{port}";
            try
            {
                using var res = await http.GetAsync(url, ct).ConfigureAwait(false);
                var statusCode = (int)res.StatusCode;
                if (statusCode is >= 200 and < 500)
                {
                    adminUrls.Add(url);
                }
            }
            catch
            {
                // Port not listening locally.
            }
        }

        return new LocalHnmoDetection(
            Found: adminUrls.Count > 0 || bridgeUrls.Count > 0,
            AdminUrl: adminUrls.FirstOrDefault(),
            BridgeUrl: bridgeUrls.FirstOrDefault(),
            AdminUrls: adminUrls,
            BridgeUrls: bridgeUrls);
    }

    private static void ExtractDynamicAdminPorts(
        string jsonBody,
        List<int> targetPorts,
        HashSet<int> seenPorts)
    {
        if (string.IsNullOrWhiteSpace(jsonBody))
        {
            return;
        }

        try
        {
            using var doc = JsonDocument.Parse(jsonBody);
            if (doc.RootElement.TryGetProperty("adminUrl", out var adminUrlEl) &&
                adminUrlEl.ValueKind == JsonValueKind.String &&
                Uri.TryCreate(adminUrlEl.GetString(), UriKind.Absolute, out var parsedAdmin) &&
                parsedAdmin.IsLoopback &&
                parsedAdmin.Port is > 0 and <= 65535 &&
                seenPorts.Add(parsedAdmin.Port))
            {
                targetPorts.Add(parsedAdmin.Port);
            }

            if (doc.RootElement.TryGetProperty("realms", out var realmsEl) &&
                realmsEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var realm in realmsEl.EnumerateArray())
                {
                    if (realm.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }
                    var enabled = !realm.TryGetProperty("enabled", out var enEl) || enEl.ValueKind != JsonValueKind.False;
                    if (enabled &&
                        realm.TryGetProperty("adminPort", out var portEl) &&
                        portEl.ValueKind == JsonValueKind.Number &&
                        portEl.TryGetInt32(out var port) &&
                        port is > 0 and <= 65535 &&
                        seenPorts.Add(port))
                    {
                        targetPorts.Add(port);
                    }
                }
            }
        }
        catch
        {
            // Malformed or partial JSON payload — fall back to static ports safely.
        }
    }

    private static string? WalkUpForWorkspace(string startPath)
    {
        try
        {
            var dir = new DirectoryInfo(Path.GetFullPath(startPath));
            for (var depth = 0; depth < 8 && dir is not null; depth++)
            {
                var serverPkg = Path.Combine(dir.FullName, "apps", "server", "package.json");
                var sharedPkg = Path.Combine(dir.FullName, "packages", "shared", "package.json");
                if (File.Exists(serverPkg) && File.Exists(sharedPkg))
                {
                    return dir.FullName;
                }

                dir = dir.Parent;
            }
        }
        catch
        {
            // Ignore unreadable paths.
        }

        return null;
    }

    private static string? FindNodeExecutable()
    {
        var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        foreach (var segment in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            var candidate = Path.Combine(segment.Trim(), "node.exe");
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        var defaultPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "nodejs", "node.exe");
        return File.Exists(defaultPath) ? defaultPath : null;
    }

    private async Task<(bool Ok, string ErrorSummary)> RunHiddenCommandAsync(
        string command,
        string arguments,
        string workingDirectory,
        CancellationToken ct)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "cmd.exe",
            Arguments = $"/d /s /c {command} {arguments}",
            WorkingDirectory = workingDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };

        using var proc = new Process { StartInfo = psi };
        proc.OutputDataReceived += (_, e) => RecordLogLine(e.Data);
        proc.ErrorDataReceived += (_, e) => RecordLogLine(e.Data);

        if (!proc.Start())
        {
            return (false, $"Unable to start {command} {arguments}.");
        }

        proc.BeginOutputReadLine();
        proc.BeginErrorReadLine();
        await proc.WaitForExitAsync(ct).ConfigureAwait(false);
        return proc.ExitCode == 0
            ? (true, string.Empty)
            : (false, string.Join(" | ", GetRecentLogs().TakeLast(3)));
    }

    private void RecordLogLine(string? line)
    {
        if (string.IsNullOrWhiteSpace(line))
        {
            return;
        }

        _recentLogs.Enqueue(line.Trim());
        while (_recentLogs.Count > 50)
        {
            _recentLogs.TryDequeue(out _);
        }
    }

    private static bool SafeHasExited(Process proc)
    {
        try { return proc.HasExited; } catch { return true; }
    }

    public void StopManagedServer()
    {
        var proc = Interlocked.Exchange(ref _managedProcess, null);
        if (proc is null)
        {
            return;
        }

        try
        {
            if (!proc.HasExited)
            {
                proc.Kill(entireProcessTree: true);
                proc.WaitForExit(4000);
            }
        }
        catch
        {
            // Ignore teardown races.
        }
        finally
        {
            proc.Dispose();
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        StopManagedServer();
        _startLock.Dispose();
    }
}
