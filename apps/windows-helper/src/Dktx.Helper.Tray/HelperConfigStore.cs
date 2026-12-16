using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Dktx.Helper.Core;

namespace Dktx.Helper.Tray;

/// <summary>
/// Persists helper configuration, allowed browser origins, pinned SSH host keys,
/// and the DPAPI-protected pairing token in the current user's local app data folder.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class HelperConfigStore
{
    public const int DefaultPort = 47390;
    public const string DefaultDashboardUrl = "http://127.0.0.1:5173";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
    };

    private readonly string _settingsPath;
    private readonly string _knownHostsPath;
    private readonly ISecretProtector _protector;
    private readonly Lock _sync = new();

    private StoredSettings _settings = new();
    private Dictionary<string, string> _knownHosts = new(StringComparer.OrdinalIgnoreCase);

    public HelperConfigStore(string dataDirectory, ISecretProtector protector)
    {
        if (string.IsNullOrWhiteSpace(dataDirectory))
        {
            throw new ArgumentException("Data directory is required.", nameof(dataDirectory));
        }

        DataDirectory = Path.GetFullPath(dataDirectory);
        Directory.CreateDirectory(DataDirectory);
        _settingsPath = Path.Combine(DataDirectory, "settings.json");
        _knownHostsPath = Path.Combine(DataDirectory, "known-hosts.json");
        VaultFilePath = Path.Combine(DataDirectory, "keys.vault.json");
        _protector = protector ?? throw new ArgumentNullException(nameof(protector));

        LoadSettingsLocked();
        LoadKnownHostsLocked();
    }

    public string DataDirectory { get; }

    public string VaultFilePath { get; }

    public static string GetDefaultDataDirectory()
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return Path.Combine(localAppData, "dktx-helper");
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

    public (string DashboardUrl, IReadOnlyList<string> AllowedOrigins, bool AllowTailscaleHttpsOrigins) GetSettingsSnapshot()
    {
        lock (_sync)
        {
            var url = IsSafeWebUrl(_settings.DashboardUrl) ? _settings.DashboardUrl! : DefaultDashboardUrl;
            return (url, _settings.AllowedOrigins.ToList().AsReadOnly(), _settings.AllowTailscaleHttpsOrigins);
        }
    }

    public void UpdateOriginAndDashboardSettings(
        string dashboardUrl,
        IEnumerable<string> allowedOrigins,
        bool allowTailscaleHttpsOrigins)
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
            };
            SaveSettingsLocked();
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
            SaveSettingsLocked();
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
            if (string.IsNullOrWhiteSpace(_settings.ProtectedPairingTokenBase64))
            {
                RotatePairingTokenLocked();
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
        public List<string> AllowedOrigins { get; init; } =
        [
            "http://localhost:5173",
            "http://127.0.0.1:5173",
        ];

        [JsonPropertyName("allowTailscaleHttpsOrigins")]
        public bool AllowTailscaleHttpsOrigins { get; init; }

        [JsonPropertyName("protectedPairingTokenBase64")]
        public string? ProtectedPairingTokenBase64 { get; init; }
    }
}
