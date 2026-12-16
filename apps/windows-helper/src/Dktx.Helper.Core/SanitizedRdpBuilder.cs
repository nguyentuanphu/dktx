using System.Text;

namespace Dktx.Helper.Core;

/// <summary>
/// Builds minimal, injection-safe Windows <c>.rdp</c> connection files targeting private mesh hosts.
/// Never embeds plaintext passwords and rejects control/newline injection characters.
/// </summary>
public static class SanitizedRdpBuilder
{
    private const int MaxFieldLength = 128;

    /// <summary>
    /// Validates an <see cref="HelperRdpLaunchRequest"/> and returns a sanitized copy if valid.
    /// </summary>
    public static bool TryValidate(
        HelperRdpLaunchRequest? request,
        out HelperRdpLaunchRequest? sanitized,
        out string? error,
        bool allowLoopback = false)
    {
        sanitized = null;
        if (request is null)
        {
            error = "RDP launch request is required.";
            return false;
        }

        var endpoint = TailscaleGuard.ValidateEndpoint(request.Host, request.Port, allowLoopback);
        if (!endpoint.Valid || endpoint.NormalizedHost is null)
        {
            error = endpoint.Reason ?? "Invalid RDP target host or port.";
            return false;
        }

        // Prevent host:port colon smuggling in RDP full address field.
        if (endpoint.NormalizedHost.Contains(':', StringComparison.Ordinal))
        {
            error = "RDP host must be an IPv4 private mesh address or *.ts.net MagicDNS hostname.";
            return false;
        }

        if (!TrySanitizeTextField(request.Username, "username", required: true, allowBackslash: true, out var username, out error))
        {
            return false;
        }

        if (!TrySanitizeTextField(request.InstanceId, "instanceId", required: false, allowBackslash: false, out var instanceId, out error))
        {
            return false;
        }

        if (!TrySanitizeTextField(request.DisplayName, "displayName", required: false, allowBackslash: false, out var displayName, out error))
        {
            return false;
        }

        sanitized = new HelperRdpLaunchRequest
        {
            InstanceId = instanceId,
            DisplayName = displayName,
            Host = endpoint.NormalizedHost,
            Port = endpoint.Port,
            Username = username,
            FullScreen = request.FullScreen,
        };
        error = null;
        return true;
    }

    /// <summary>
    /// Attempts to generate a minimal safe <c>.rdp</c> file payload without any embedded passwords.
    /// </summary>
    public static bool TryBuild(
        HelperRdpLaunchRequest? request,
        out string? rdpContent,
        out string? error,
        bool allowLoopback = false)
    {
        rdpContent = null;
        if (!TryValidate(request, out var clean, out error, allowLoopback) || clean is null)
        {
            return false;
        }

        var screenMode = clean.FullScreen ? 2 : 1;
        var sb = new StringBuilder(512);
        sb.Append("full address:s:").Append(clean.Host).Append(':').Append(clean.Port).Append("\r\n");
        sb.Append("username:s:").Append(clean.Username).Append("\r\n");
        sb.Append("screen mode id:i:").Append(screenMode).Append("\r\n");
        sb.Append("use multimon:i:0\r\n");
        sb.Append("session bpp:i:32\r\n");
        sb.Append("compression:i:1\r\n");
        sb.Append("keyboardhook:i:2\r\n");
        sb.Append("audiocapturemode:i:0\r\n");
        sb.Append("videoplaybackmode:i:1\r\n");
        sb.Append("connection type:i:7\r\n");
        sb.Append("networkautodetect:i:1\r\n");
        sb.Append("bandwidthautodetect:i:1\r\n");
        sb.Append("displayconnectionbar:i:1\r\n");
        sb.Append("enablecredsspsupport:i:1\r\n");
        sb.Append("authentication level:i:2\r\n");
        sb.Append("prompt for credentials:i:1\r\n");
        sb.Append("redirectclipboard:i:1\r\n");
        sb.Append("redirectprinters:i:0\r\n");
        sb.Append("redirectcomports:i:0\r\n");
        sb.Append("redirectsmartcards:i:0\r\n");
        sb.Append("drivestoredirect:s:\r\n");

        rdpContent = sb.ToString();
        error = null;
        return true;
    }

    /// <summary>
    /// Validates and builds a minimal safe <c>.rdp</c> file, throwing <see cref="ArgumentException"/> on invalid input.
    /// </summary>
    public static string Build(HelperRdpLaunchRequest request, bool allowLoopback = false)
    {
        if (!TryBuild(request, out var content, out var error, allowLoopback) || content is null)
        {
            throw new ArgumentException(error ?? "Invalid RDP launch request.", nameof(request));
        }

        return content;
    }

    private static bool TrySanitizeTextField(
        string? rawValue,
        string fieldName,
        bool required,
        bool allowBackslash,
        out string sanitized,
        out string? error)
    {
        sanitized = string.Empty;
        if (rawValue is not null)
        {
            foreach (var ch in rawValue)
            {
                if (char.IsControl(ch) || ch is '\r' or '\n' or '\0')
                {
                    error = $"RDP {fieldName} contains disallowed control or newline characters.";
                    return false;
                }
            }
        }

        if (string.IsNullOrWhiteSpace(rawValue))
        {
            if (required)
            {
                error = $"RDP {fieldName} is required.";
                return false;
            }

            error = null;
            return true;
        }

        var trimmed = rawValue.Trim();
        if (trimmed.Length > MaxFieldLength)
        {
            error = $"RDP {fieldName} exceeds maximum length of {MaxFieldLength} characters.";
            return false;
        }

        foreach (var ch in trimmed)
        {
            if (char.IsControl(ch) || ch is '\r' or '\n' or '\0')
            {
                error = $"RDP {fieldName} contains disallowed control or newline characters.";
                return false;
            }

            if (ch is ':' or ';' or '"' or '<' or '>' or '|')
            {
                error = $"RDP {fieldName} contains disallowed character '{ch}'.";
                return false;
            }

            if (!allowBackslash && ch is '\\' or '/')
            {
                error = $"RDP {fieldName} contains disallowed path separator '{ch}'.";
                return false;
            }
        }

        sanitized = trimmed;
        error = null;
        return true;
    }
}
