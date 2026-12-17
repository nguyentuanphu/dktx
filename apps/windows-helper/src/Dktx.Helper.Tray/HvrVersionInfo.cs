using System.Reflection;
using System.Text.Json;

namespace Dktx.Helper.Tray;

internal static class HvrVersionInfo
{
    public static string CurrentVersion { get; } = ResolveVersion();

    private static string ResolveVersion()
    {
        var envOverride = Environment.GetEnvironmentVariable("HVR_APP_VERSION");
        if (!string.IsNullOrWhiteSpace(envOverride))
        {
            return envOverride.Trim();
        }

        var attr = typeof(HvrVersionInfo).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?
            .InformationalVersion;

        if (!string.IsNullOrWhiteSpace(attr))
        {
            var clean = attr.Split('+')[0].Trim();
            if (!string.IsNullOrWhiteSpace(clean) && clean != "1.0.0")
            {
                return clean;
            }
        }

        try
        {
            var versionJson = Path.Combine(AppContext.BaseDirectory, "version.json");
            if (File.Exists(versionJson))
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(versionJson));
                if (doc.RootElement.TryGetProperty("version", out var v) &&
                    v.ValueKind == JsonValueKind.String &&
                    !string.IsNullOrWhiteSpace(v.GetString()))
                {
                    return v.GetString()!.Trim();
                }
            }
        }
        catch
        {
            // Ignore malformed version.json and fall back to default.
        }

        return attr?.Split('+')[0].Trim() ?? "0.2.0";
    }
}
