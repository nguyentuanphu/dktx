using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Dktx.Helper.Core;
using Microsoft.Win32;

namespace Dktx.Helper.Tray;

/// <summary>
/// Persists HNMO VPS Remote (HVR) configuration, allowed browser origins, pinned SSH host keys,
/// workspace path, and the DPAPI-protected pairing token in the current user's local app data folder.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class HelperConfigStore
{
    public const int DefaultPort = 47390;
    public const int DefaultLocalControlPlanePort = 3410;
    public const string DefaultDashboardUrl = "http://localhost:3410";
    private const string StartupRunRegistryKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string StartupValueName = "HNMO_VPS_Remote_HVR";

    private static readonly string[] DefaultAllowedOrigins =
    [
        "http://localhost:3410",
        "http://127.0.0.1:3410",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ];

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
    };

    private readonly string _settingsPath;
    private readonly string _knownHostsPath;
    private readonly ISecretProtector _protector;
    private readonly string? _legacyWorkspaceDataDirOverride;
    private readonly Lock _sync = new();

    private StoredSettings _settings = new();
    private Dictionary<string, string> _knownHosts = new(StringComparer.OrdinalIgnoreCase);

    public HelperConfigStore(
        string dataDirectory,
        ISecretProtector protector,
        string? legacyDataDirectory = null,
        string? serverDataDirectory = null,
        string? legacyWorkspaceDataDirectory = null)
    {
        if (string.IsNullOrWhiteSpace(dataDirectory))
        {
            throw new ArgumentException("Data directory is required.", nameof(dataDirectory));
        }

        DataDirectory = Path.GetFullPath(dataDirectory);
        LegacyDataDirectory = legacyDataDirectory is not null
            ? (string.IsNullOrWhiteSpace(legacyDataDirectory) ? string.Empty : Path.GetFullPath(legacyDataDirectory))
            : GetDefaultLegacyDataDirectory();
        ManagedServerDataDirectory = !string.IsNullOrWhiteSpace(serverDataDirectory)
            ? Path.GetFullPath(serverDataDirectory)
            : Path.Combine(DataDirectory, "server-data");
        _legacyWorkspaceDataDirOverride = legacyWorkspaceDataDirectory is not null
            ? (string.IsNullOrWhiteSpace(legacyWorkspaceDataDirectory) ? string.Empty : Path.GetFullPath(legacyWorkspaceDataDirectory))
            : null;

        MigrateLegacyDataDirectoryIfNeeded(DataDirectory, LegacyDataDirectory);

        var aclOk = UserOnlyDirectorySecurity.TryEnsureUserOnlyDirectory(
            DataDirectory,
            out var aclReport,
            out var errEn,
            out var errVi);
        StartupFolderSecurityReport = aclReport;
        if (!aclOk)
        {
            StartupAclWarningEn = errEn;
            StartupAclWarningVi = errVi;
        }

        _settingsPath = Path.Combine(DataDirectory, "settings.json");
        _knownHostsPath = Path.Combine(DataDirectory, "known-hosts.json");
        VaultFilePath = Path.Combine(DataDirectory, "keys.vault.json");
        _protector = protector ?? throw new ArgumentNullException(nameof(protector));

        LoadSettingsLocked();
        LoadKnownHostsLocked();
    }

    public string DataDirectory { get; }

    public string LegacyDataDirectory { get; }

    public string ManagedServerDataDirectory { get; }

    public string ManagedWebViewDataDirectory => Path.Combine(DataDirectory, "webview2");

    public string VaultFilePath { get; }

    public string? GetLegacyWorkspaceServerDataDirectory()
    {
        lock (_sync)
        {
            return ResolveLegacyWorkspaceServerDataDirectoryLocked();
        }
    }

    private string? ResolveLegacyWorkspaceServerDataDirectoryLocked()
    {
        if (_legacyWorkspaceDataDirOverride is not null)
        {
            return string.IsNullOrWhiteSpace(_legacyWorkspaceDataDirOverride)
                ? null
                : _legacyWorkspaceDataDirOverride;
        }

        if (string.IsNullOrWhiteSpace(_settings.WorkspacePath))
        {
            return null;
        }

        try
        {
            return Path.GetFullPath(Path.Combine(_settings.WorkspacePath, "data"));
        }
        catch
        {
            return null;
        }
    }

    public FolderSecurityReport? StartupFolderSecurityReport { get; private set; }

    public string? StartupAclWarningEn { get; private set; }

    public string? StartupAclWarningVi { get; private set; }

    public bool HasStartupAclWarning => !string.IsNullOrEmpty(StartupAclWarningEn);

    private static string ResolveLocalAppDataRoot()
    {
        var envOverride = Environment.GetEnvironmentVariable("HVR_LOCAL_APPDATA_DIR")
            ?? Environment.GetEnvironmentVariable("LOCALAPPDATA");
        if (!string.IsNullOrWhiteSpace(envOverride))
        {
            return envOverride.Trim();
        }
        return Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
    }

    public static string GetDefaultDataDirectory()
    {
        return Path.Combine(ResolveLocalAppDataRoot(), "HVR-Remote");
    }

    public static string GetDefaultLegacyDataDirectory()
    {
        return Path.Combine(ResolveLocalAppDataRoot(), "dktx-helper");
    }

    private static void MigrateLegacyDataDirectoryIfNeeded(string targetDir, string legacyDir)
    {
        if (Directory.Exists(targetDir) || string.IsNullOrWhiteSpace(legacyDir) || !Directory.Exists(legacyDir))
        {
            return;
        }

        try
        {
            Directory.CreateDirectory(targetDir);
            foreach (var fileName in new[] { "settings.json", "known-hosts.json", "keys.vault.json" })
            {
                var src = Path.Combine(legacyDir, fileName);
                var dst = Path.Combine(targetDir, fileName);
                if (File.Exists(src) && !File.Exists(dst))
                {
                    File.Copy(src, dst);
                }
            }
        }
        catch
        {
            // Non-fatal fallback: fresh defaults will be initialized.
        }
    }

    public int GetEffectivePort(int? cliPortOverride = null)
    {
        if (cliPortOverride is >= 1 and <= 65535)
        {
            return cliPortOverride.Value;
        }

        var envRaw = Environment.GetEnvironmentVariable("DKTX_HELPER_PORT");
        if (int.TryParse(envRaw, out var envPort) && envPort is >= 1 and <= 65535)
        {
            return envPort;
        }

        lock (_sync)
        {
            return _settings.Port is >= 1 and <= 65535 ? _settings.Port : DefaultPort;
        }
    }

    public string GetDashboardUrl()
    {
        lock (_sync)
        {
            return IsSafeWebUrl(_settings.DashboardUrl) ? _settings.DashboardUrl! : DefaultDashboardUrl;
        }
    }

    public string GetUpdateFeedUrl()
    {
        var envFeed = Environment.GetEnvironmentVariable("HVR_UPDATE_URL");
        if (!string.IsNullOrWhiteSpace(envFeed) && HvrUpdater.IsSafeRemoteUrl(envFeed, allowLoopbackForTests: false))
        {
            return envFeed.Trim();
        }

        lock (_sync)
        {
            return HvrUpdater.IsSafeRemoteUrl(_settings.UpdateFeedUrl, allowLoopbackForTests: false)
                ? _settings.UpdateFeedUrl!.Trim()
                : HvrUpdater.DefaultFeedUrl;
        }
    }

    public string? GetWorkspacePath()
    {
        lock (_sync)
        {
            return _settings.WorkspacePath;
        }
    }

    public void SetWorkspacePath(string? workspacePath)
    {
        lock (_sync)
        {
            _settings = _settings with { WorkspacePath = string.IsNullOrWhiteSpace(workspacePath) ? null : workspacePath.Trim() };
            SaveSettingsLocked();
        }
    }

    public OriginPolicyOptions GetOriginPolicy()
    {
        lock (_sync)
        {
            return new OriginPolicyOptions
            {
                AllowedOrigins = [.. _settings.AllowedOrigins],
                AllowLoopbackOrigins = true,
                AllowTailscaleHttpsOrigins = _settings.AllowTailscaleHttpsOrigins,
                AllowMissingOrigin = false,
            };
        }
    }

    public (string DashboardUrl, IReadOnlyList<string> AllowedOrigins, bool AllowTailscaleHttpsOrigins, string? WorkspacePath) GetSettingsSnapshot()
    {
        lock (_sync)
        {
            var url = IsSafeWebUrl(_settings.DashboardUrl) ? _settings.DashboardUrl! : DefaultDashboardUrl;
            return (url, _settings.AllowedOrigins.ToList().AsReadOnly(), _settings.AllowTailscaleHttpsOrigins, _settings.WorkspacePath);
        }
    }

    public (string? AdminUrl, string? BridgeUrl, string? ServerName) GetPairedAdminTarget()
    {
        lock (_sync)
        {
            return (_settings.PairedAdminUrl, _settings.PairedBridgeUrl, _settings.PairedServerName);
        }
    }

    public void SetPairedAdminTarget(string? adminUrl, string? bridgeUrl, string? serverName)
    {
        lock (_sync)
        {
            var cleanAdmin = IsSafeWebUrl(adminUrl) ? adminUrl!.Trim() : null;
            var cleanBridge = IsSafeWebUrl(bridgeUrl) ? bridgeUrl!.Trim() : null;
            var cleanName = string.IsNullOrWhiteSpace(serverName) ? null : serverName.Trim();
            _settings = _settings with
            {
                PairedAdminUrl = cleanAdmin,
                PairedBridgeUrl = cleanBridge,
                PairedServerName = cleanAdmin is null ? null : cleanName,
            };
            SaveSettingsLocked();
        }
    }

    public void UpdateOriginAndDashboardSettings(
        string dashboardUrl,
        IEnumerable<string> allowedOrigins,
        bool allowTailscaleHttpsOrigins,
        string? workspacePath = null)
    {
        if (!IsSafeWebUrl(dashboardUrl))
        {
            throw new ArgumentException("Dashboard URL must be a valid http:// or https:// URL.", nameof(dashboardUrl));
        }

        var normalizedOrigins = new List<string>();
        foreach (var raw in allowedOrigins)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            if (!PairingSecurity.TryNormalizeOrigin(raw, out var normalized, out _))
            {
                throw new ArgumentException($"Invalid origin '{raw}'. Expected format http://host[:port] or https://host[:port].", nameof(allowedOrigins));
            }

            if (!normalizedOrigins.Contains(normalized, StringComparer.OrdinalIgnoreCase))
            {
                normalizedOrigins.Add(normalized);
            }
        }

        lock (_sync)
        {
            _settings = _settings with
            {
                DashboardUrl = dashboardUrl.Trim(),
                AllowedOrigins = normalizedOrigins,
                AllowTailscaleHttpsOrigins = allowTailscaleHttpsOrigins,
                WorkspacePath = workspacePath is null ? _settings.WorkspacePath : (string.IsNullOrWhiteSpace(workspacePath) ? null : workspacePath.Trim()),
            };
            SaveSettingsLocked();
        }
    }

    public static bool IsStartWithWindowsEnabled()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(StartupRunRegistryKey, writable: false);
            return key?.GetValue(StartupValueName) is string raw && !string.IsNullOrWhiteSpace(raw);
        }
        catch
        {
            return false;
        }
    }

    public static void SetStartWithWindowsEnabled(bool enabled)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(StartupRunRegistryKey, writable: true)
                ?? Registry.CurrentUser.CreateSubKey(StartupRunRegistryKey, writable: true);
            if (key is null)
            {
                return;
            }

            if (enabled)
            {
                var exePath = Environment.ProcessPath;
                if (!string.IsNullOrWhiteSpace(exePath))
                {
                    key.SetValue(StartupValueName, $"\"{exePath}\" --tray-only");
                }
            }
            else
            {
                key.DeleteValue(StartupValueName, throwOnMissingValue: false);
            }
        }
        catch
        {
            // Ignore registry errors under restricted profiles.
        }
    }

    /// <summary>
    /// Registers the <c>dktx://</c> custom URI protocol under <c>HKCU\Software\Classes\dktx</c>
    /// (current user only, no admin required) when running from a persistent <c>.exe</c> path
    /// so browser fallback links can launch <c>HVR.exe</c> directly.
    /// </summary>
    public static void EnsureDktxUriProtocolRegistered(string? exePathOverride = null)
    {
        try
        {
            var exePath = string.IsNullOrWhiteSpace(exePathOverride)
                ? Environment.ProcessPath
                : exePathOverride;
            if (string.IsNullOrWhiteSpace(exePath) ||
                !exePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(Path.GetFileName(exePath), "dotnet.exe", StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            using var root = Registry.CurrentUser.CreateSubKey(@"Software\Classes\dktx", writable: true);
            if (root is null) return;
            root.SetValue(null, "URL:HNMO VPS Remote (HVR) Protocol");
            root.SetValue("URL Protocol", string.Empty);

            using var iconKey = root.CreateSubKey("DefaultIcon", writable: true);
            iconKey?.SetValue(null, $"\"{exePath}\",0");

            using var cmdKey = root.CreateSubKey(@"shell\open\command", writable: true);
            cmdKey?.SetValue(null, $"\"{exePath}\" \"%1\"");
        }
        catch
        {
            // Ignore registry errors under restricted profiles.
        }
    }

    public string GetPairingToken()
    {
        lock (_sync)
        {
            if (!string.IsNullOrWhiteSpace(_settings.ProtectedPairingTokenBase64))
            {
                try
                {
                    var encrypted = Convert.FromBase64String(_settings.ProtectedPairingTokenBase64);
                    var plaintext = _protector.Unprotect(encrypted);
                    try
                    {
                        var token = Encoding.UTF8.GetString(plaintext);
                        if (token.Length >= PairingSecurity.MinimumTokenLength)
                        {
                            return token;
                        }
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(plaintext);
                    }
                }
                catch
                {
                    // Regenerate if protected blob cannot be unwrapped.
                }
            }

            return RotatePairingTokenLocked();
        }
    }

    public string RotatePairingToken()
    {
        lock (_sync)
        {
            return RotatePairingTokenLocked();
        }
    }

    public byte[]? GetPinnedTicketPublicKey(string keyId)
    {
        if (string.IsNullOrWhiteSpace(keyId))
        {
            return null;
        }

        lock (_sync)
        {
            if (!_settings.PinnedTicketKeys.TryGetValue(keyId.Trim(), out var pem))
            {
                return null;
            }

            if (Ed25519Verifier.TryParseSpkiPem(pem, out var rawKey, out var parsedKeyId) &&
                string.Equals(parsedKeyId, keyId.Trim(), StringComparison.Ordinal))
            {
                return rawKey;
            }

            return null;
        }
    }

    public bool TryPinTicketPublicKey(string expectedKeyId, string spkiPublicKeyPem, out byte[] rawKey)
    {
        rawKey = [];
        if (string.IsNullOrWhiteSpace(expectedKeyId) ||
            !Ed25519Verifier.TryParseSpkiPem(spkiPublicKeyPem, out rawKey, out var computedKeyId) ||
            !string.Equals(computedKeyId, expectedKeyId.Trim(), StringComparison.Ordinal))
        {
            rawKey = [];
            return false;
        }

        lock (_sync)
        {
            var nextMap = new Dictionary<string, string>(_settings.PinnedTicketKeys, StringComparer.Ordinal)
            {
                [computedKeyId] = spkiPublicKeyPem.Trim(),
            };
            _settings = _settings with { PinnedTicketKeys = nextMap };
            SaveSettingsLocked();
        }

        return true;
    }

    public FolderSecurityReport AuditDataDirectory() =>
        UserOnlyDirectorySecurity.AuditDirectory(DataDirectory);

    public FolderSecurityReport EnforceUserOnlyDirectoryPermissions()
    {
        var ok = UserOnlyDirectorySecurity.TryEnsureUserOnlyDirectory(
            DataDirectory,
            out var report,
            out var errEn,
            out var errVi);
        var issues = new List<string>(report.Issues);
        var combinedUserOnly = report.UserOnly;
        var combinedOk = ok;
        var finalErrEn = errEn;
        var finalErrVi = errVi;

        if (!string.IsNullOrWhiteSpace(ManagedServerDataDirectory) &&
            !string.Equals(ManagedServerDataDirectory, DataDirectory, StringComparison.OrdinalIgnoreCase))
        {
            var srvOk = UserOnlyDirectorySecurity.TryEnsureUserOnlyDirectory(
                ManagedServerDataDirectory,
                out var srvReport,
                out var srvErrEn,
                out var srvErrVi);
            combinedOk &= srvOk;
            combinedUserOnly &= srvReport.UserOnly;
            if (!srvOk)
            {
                issues.AddRange(srvReport.Issues);
                finalErrEn ??= srvErrEn;
                finalErrVi ??= srvErrVi;
            }
        }

        var wvOk = UserOnlyDirectorySecurity.TryEnsureUserOnlyDirectory(
            ManagedWebViewDataDirectory,
            out var wvReport,
            out var wvErrEn,
            out var wvErrVi);
        combinedOk &= wvOk;
        combinedUserOnly &= wvReport.UserOnly;
        if (!wvOk)
        {
            issues.AddRange(wvReport.Issues);
            finalErrEn ??= wvErrEn;
            finalErrVi ??= wvErrVi;
        }

        var combinedReport = new FolderSecurityReport(
            combinedOk,
            report.DirectoryPath,
            report.Exists,
            combinedUserOnly,
            combinedOk ? report.Summary : (finalErrEn ?? report.Summary),
            issues);
        StartupFolderSecurityReport = combinedReport;
        StartupAclWarningEn = combinedOk ? null : finalErrEn;
        StartupAclWarningVi = combinedOk ? null : finalErrVi;
        return combinedReport;
    }

    public int EraseAllLocalData() => EraseAllLocalDataDetailed().RemovedFiles;

    internal sealed record EraseLocalDataResult(int RemovedFiles, IReadOnlyList<string> RemainingPaths);

    /// <summary>
    /// Securely wipes all HVR local data directories, retrying briefly so asynchronous
    /// Chromium/WebView2 helper processes release file locks (e.g., Cookies / Local Storage),
    /// and returns any paths that remained locked after retries finish.
    /// </summary>
    internal EraseLocalDataResult EraseAllLocalDataDetailed(
        int retryTimeoutMs = 2500,
        int retryIntervalMs = 100)
    {
        lock (_sync)
        {
            var legacyWorkspaceDataDir = ResolveLegacyWorkspaceServerDataDirectoryLocked();

            _knownHosts.Clear();
            _settings = new StoredSettings();
            SetStartWithWindowsEnabled(false);

            var removed = 0;
            var candidateSpecs = new (string? Path, bool DeleteEmptyRoot)[]
            {
                (ManagedServerDataDirectory, true),
                (ManagedWebViewDataDirectory, true),
                (DataDirectory, false),
                (LegacyDataDirectory, true),
                (legacyWorkspaceDataDir, true),
            };

            var normalizedCandidates = new List<(string FullPath, bool DeleteEmptyRoot)>();
            var seenRoots = new HashSet<string>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
            foreach (var (rawPath, deleteEmptyRoot) in candidateSpecs)
            {
                if (string.IsNullOrWhiteSpace(rawPath))
                {
                    continue;
                }

                var fullPath = Path.GetFullPath(rawPath)
                    .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                if (seenRoots.Add(fullPath))
                {
                    normalizedCandidates.Add((fullPath, deleteEmptyRoot));
                }
            }

            List<string> CollectRemainingFiles()
            {
                var remaining = new HashSet<string>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
                var enumOpts = new EnumerationOptions
                {
                    IgnoreInaccessible = true,
                    RecurseSubdirectories = true,
                    AttributesToSkip = 0,
                };
                foreach (var (fullPath, _) in normalizedCandidates)
                {
                    if (!Directory.Exists(fullPath))
                    {
                        continue;
                    }

                    var rootInfo = new DirectoryInfo(fullPath);
                    if (UserOnlyDirectorySecurity.IsReparsePointOrSymlink(rootInfo))
                    {
                        remaining.Add(fullPath);
                        continue;
                    }

                    try
                    {
                        foreach (var file in rootInfo.EnumerateFiles("*", enumOpts))
                        {
                            remaining.Add(file.FullName);
                        }
                    }
                    catch
                    {
                        remaining.Add(fullPath);
                    }
                }

                return remaining.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToList();
            }

            var deadlineTick = Environment.TickCount64 + Math.Max(0, retryTimeoutMs);
            List<string> remainingPaths;
            while (true)
            {
                foreach (var (fullPath, deleteEmptyRoot) in normalizedCandidates)
                {
                    if (!Directory.Exists(fullPath))
                    {
                        continue;
                    }

                    removed += UserOnlyDirectorySecurity.EraseLocalDataDirectory(fullPath);

                    if (deleteEmptyRoot && Directory.Exists(fullPath))
                    {
                        var dirInfo = new DirectoryInfo(fullPath);
                        if (!UserOnlyDirectorySecurity.IsReparsePointOrSymlink(dirInfo))
                        {
                            try
                            {
                                Directory.Delete(fullPath, recursive: false);
                            }
                            catch
                            {
                                // Ignore if OS holds directory handle or locked files remain.
                            }
                        }
                    }
                }

                remainingPaths = CollectRemainingFiles();
                if (remainingPaths.Count == 0 || Environment.TickCount64 >= deadlineTick)
                {
                    break;
                }

                Thread.Sleep(Math.Clamp(retryIntervalMs, 10, 500));
            }

            return new EraseLocalDataResult(removed, remainingPaths);
        }
    }

    public string? GetPinnedHostKey(string host, int port)
    {
        var key = $"{host.Trim().ToLowerInvariant()}:{port}";
        lock (_sync)
        {
            return _knownHosts.TryGetValue(key, out var fp) ? fp : null;
        }
    }

    public void PinHostKey(string host, int port, string fingerprintSha256)
    {
        var key = $"{host.Trim().ToLowerInvariant()}:{port}";
        lock (_sync)
        {
            _knownHosts[key] = fingerprintSha256;
            SaveKnownHostsLocked();
        }
    }

    public static bool IsSafeWebUrl(string? rawUrl)
    {
        if (string.IsNullOrWhiteSpace(rawUrl))
        {
            return false;
        }

        return Uri.TryCreate(rawUrl.Trim(), UriKind.Absolute, out var uri) &&
               (string.Equals(uri.Scheme, "http", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase)) &&
               string.IsNullOrEmpty(uri.UserInfo);
    }

    private string RotatePairingTokenLocked()
    {
        var token = PairingSecurity.GeneratePairingToken();
        var tokenBytes = Encoding.UTF8.GetBytes(token);
        try
        {
            var encrypted = _protector.Protect(tokenBytes);
            _settings = _settings with
            {
                ProtectedPairingTokenBase64 = Convert.ToBase64String(encrypted),
            };
            try
            {
                SaveSettingsLocked();
            }
            catch
            {
                // Startup tolerance: if data directory permissions block writes initially, keep in-memory token cleanly.
            }
            return token;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(tokenBytes);
        }
    }

    private void LoadSettingsLocked()
    {
        if (!File.Exists(_settingsPath))
        {
            _settings = new StoredSettings();
            RotatePairingTokenLocked();
            return;
        }

        try
        {
            var json = File.ReadAllText(_settingsPath, Encoding.UTF8);
            var parsed = JsonSerializer.Deserialize<StoredSettings>(json, JsonOptions);
            _settings = parsed ?? new StoredSettings();

            var needsSave = false;

            // Upgrade legacy port 5173 defaults automatically so Open Dashboard always hits Control Plane :3410.
            if (string.Equals(_settings.DashboardUrl?.TrimEnd('/'), "http://127.0.0.1:5173", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(_settings.DashboardUrl?.TrimEnd('/'), "http://localhost:5173", StringComparison.OrdinalIgnoreCase) ||
                string.IsNullOrWhiteSpace(_settings.DashboardUrl))
            {
                _settings = _settings with { DashboardUrl = DefaultDashboardUrl };
                needsSave = true;
            }

            var updatedOrigins = new List<string>(_settings.AllowedOrigins);
            foreach (var origin in DefaultAllowedOrigins)
            {
                if (!updatedOrigins.Contains(origin, StringComparer.OrdinalIgnoreCase))
                {
                    updatedOrigins.Add(origin);
                    needsSave = true;
                }
            }

            if (!_settings.AllowTailscaleHttpsOrigins)
            {
                _settings = _settings with { AllowTailscaleHttpsOrigins = true };
                needsSave = true;
            }

            if (updatedOrigins.Count != _settings.AllowedOrigins.Count)
            {
                _settings = _settings with { AllowedOrigins = updatedOrigins };
            }

            if (string.IsNullOrWhiteSpace(_settings.ProtectedPairingTokenBase64))
            {
                RotatePairingTokenLocked();
                needsSave = false;
            }

            if (needsSave)
            {
                SaveSettingsLocked();
            }
        }
        catch
        {
            _settings = new StoredSettings();
            RotatePairingTokenLocked();
        }
    }

    private void SaveSettingsLocked()
    {
        var json = JsonSerializer.Serialize(_settings, JsonOptions);
        WriteFileAtomic(_settingsPath, json);
    }

    private void LoadKnownHostsLocked()
    {
        _knownHosts.Clear();
        if (!File.Exists(_knownHostsPath))
        {
            return;
        }

        try
        {
            var json = File.ReadAllText(_knownHostsPath, Encoding.UTF8);
            var loaded = JsonSerializer.Deserialize<Dictionary<string, string>>(json, JsonOptions);
            if (loaded is not null)
            {
                foreach (var kv in loaded)
                {
                    _knownHosts[kv.Key] = kv.Value;
                }
            }
        }
        catch
        {
            _knownHosts.Clear();
        }
    }

    private void SaveKnownHostsLocked()
    {
        var json = JsonSerializer.Serialize(_knownHosts, JsonOptions);
        WriteFileAtomic(_knownHostsPath, json);
    }

    private static void WriteFileAtomic(string destinationPath, string content)
    {
        var dir = Path.GetDirectoryName(destinationPath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var tempPath = $"{destinationPath}.{Guid.NewGuid():N}.tmp";
        File.WriteAllText(tempPath, content, Encoding.UTF8);
        File.Move(tempPath, destinationPath, overwrite: true);
    }

    private sealed record StoredSettings
    {
        [JsonPropertyName("port")]
        public int Port { get; init; } = DefaultPort;

        [JsonPropertyName("dashboardUrl")]
        public string? DashboardUrl { get; init; } = DefaultDashboardUrl;

        [JsonPropertyName("allowedOrigins")]
        public List<string> AllowedOrigins { get; init; } = [.. DefaultAllowedOrigins];

        [JsonPropertyName("allowTailscaleHttpsOrigins")]
        public bool AllowTailscaleHttpsOrigins { get; init; } = true;

        [JsonPropertyName("workspacePath")]
        public string? WorkspacePath { get; init; }

        [JsonPropertyName("updateFeedUrl")]
        public string? UpdateFeedUrl { get; init; }

        [JsonPropertyName("protectedPairingTokenBase64")]
        public string? ProtectedPairingTokenBase64 { get; init; }

        [JsonPropertyName("pinnedTicketKeys")]
        public Dictionary<string, string> PinnedTicketKeys { get; init; } = new(StringComparer.Ordinal);

        [JsonPropertyName("pairedAdminUrl")]
        public string? PairedAdminUrl { get; init; }

        [JsonPropertyName("pairedBridgeUrl")]
        public string? PairedBridgeUrl { get; init; }

        [JsonPropertyName("pairedServerName")]
        public string? PairedServerName { get; init; }
    }
}
