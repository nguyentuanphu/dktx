namespace Dktx.Helper.Core;

/// <summary>
/// Supported actions for <c>dktx://</c> protocol links.
/// </summary>
public enum DktxUriAction
{
    Rdp,
    Ssh,
}

/// <summary>
/// Validated parse output from a <c>dktx://rdp?...</c> or <c>dktx://ssh?...</c> protocol URI.
/// </summary>
public sealed record ParsedDktxUri(
    DktxUriAction Action,
    HelperRdpLaunchRequest? RdpRequest,
    HelperSshConnectRequest? SshRequest);

/// <summary>
/// Securely parses and validates <c>dktx://rdp?...</c> and <c>dktx://ssh?...</c> protocol handler URIs.
/// Rejects public internet hosts, control characters, path traversal, and malformed bounds.
/// </summary>
public static class UriProtocolParser
{
    private const int MaxUriLength = 4096;
    private const int MinCols = 20;
    private const int MaxCols = 500;
    private const int MinRows = 5;
    private const int MaxRows = 200;

    /// <summary>
    /// Attempts to parse and validate a <c>dktx://</c> protocol URI.
    /// </summary>
    public static bool TryParse(
        string? rawUri,
        out ParsedDktxUri? parsed,
        out string? error,
        bool allowLoopback = false)
    {
        parsed = null;
        if (string.IsNullOrWhiteSpace(rawUri))
        {
            error = "URI is required.";
            return false;
        }

        foreach (var ch in rawUri)
        {
            if (char.IsControl(ch) || ch is '\r' or '\n' or '\0')
            {
                error = "URI contains disallowed control characters.";
                return false;
            }
        }

        var trimmed = rawUri.Trim();
        if (trimmed.Length > MaxUriLength)
        {
            error = $"URI exceeds maximum allowed length of {MaxUriLength} characters.";
            return false;
        }

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
        {
            error = "Invalid URI syntax.";
            return false;
        }

        if (!string.Equals(uri.Scheme, "dktx", StringComparison.OrdinalIgnoreCase))
        {
            error = "Unsupported URI scheme; expected dktx://.";
            return false;
        }

        if (!string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Fragment))
        {
            error = "URI userinfo and fragments are forbidden.";
            return false;
        }

        if (!string.IsNullOrEmpty(uri.AbsolutePath) && uri.AbsolutePath != "/")
        {
            error = "URI must not contain path segments.";
            return false;
        }

        if (!TryParseQuery(uri.Query, out var query, out error))
        {
            return false;
        }

        var action = uri.Host.ToLowerInvariant();
        return action switch
        {
            "rdp" => TryBuildRdp(query, allowLoopback, out parsed, out error),
            "ssh" => TryBuildSsh(query, allowLoopback, out parsed, out error),
            _ => Fail($"Unsupported dktx:// action '{uri.Host}'. Expected 'rdp' or 'ssh'.", out parsed, out error),
        };
    }

    /// <summary>
    /// Parses and validates a <c>dktx://</c> protocol URI, throwing <see cref="ArgumentException"/> on failure.
    /// </summary>
    public static ParsedDktxUri Parse(string rawUri, bool allowLoopback = false)
    {
        if (!TryParse(rawUri, out var parsed, out var error, allowLoopback) || parsed is null)
        {
            throw new ArgumentException(error ?? "Invalid dktx:// URI.", nameof(rawUri));
        }

        return parsed;
    }

    private static bool TryBuildRdp(
        Dictionary<string, string> query,
        bool allowLoopback,
        out ParsedDktxUri? parsed,
        out string? error)
    {
        parsed = null;
        var port = 3389;
        if (query.TryGetValue("port", out var rawPort) && !string.IsNullOrEmpty(rawPort))
        {
            if (!int.TryParse(rawPort, out port) || port is < 1 or > 65535)
            {
                error = "RDP port must be an integer between 1 and 65535.";
                return false;
            }
        }

        var fullScreen = false;
        if (query.TryGetValue("fullScreen", out var rawFs) && !string.IsNullOrEmpty(rawFs))
        {
            if (!TryParseBoolean(rawFs, out fullScreen))
            {
                error = "RDP fullScreen parameter must be true/false or 1/0.";
                return false;
            }
        }

        var req = new HelperRdpLaunchRequest
        {
            InstanceId = query.GetValueOrDefault("instanceId", string.Empty),
            DisplayName = query.GetValueOrDefault("displayName", string.Empty),
            Host = query.GetValueOrDefault("host", string.Empty),
            Port = port,
            Username = query.GetValueOrDefault("username", string.Empty),
            FullScreen = fullScreen,
        };

        if (!SanitizedRdpBuilder.TryValidate(req, out var sanitized, out error, allowLoopback) || sanitized is null)
        {
            return false;
        }

        parsed = new ParsedDktxUri(DktxUriAction.Rdp, sanitized, null);
        error = null;
        return true;
    }

    private static bool TryBuildSsh(
        Dictionary<string, string> query,
        bool allowLoopback,
        out ParsedDktxUri? parsed,
        out string? error)
    {
        parsed = null;
        var port = 22;
        if (query.TryGetValue("port", out var rawPort) && !string.IsNullOrEmpty(rawPort))
        {
            if (!int.TryParse(rawPort, out port) || port is < 1 or > 65535)
            {
                error = "SSH port must be an integer between 1 and 65535.";
                return false;
            }
        }

        var cols = 120;
        if (query.TryGetValue("cols", out var rawCols) && !string.IsNullOrEmpty(rawCols))
        {
            if (!int.TryParse(rawCols, out cols) || cols < MinCols || cols > MaxCols)
            {
                error = $"SSH cols must be between {MinCols} and {MaxCols}.";
                return false;
            }
        }

        var rows = 36;
        if (query.TryGetValue("rows", out var rawRows) && !string.IsNullOrEmpty(rawRows))
        {
            if (!int.TryParse(rawRows, out rows) || rows < MinRows || rows > MaxRows)
            {
                error = $"SSH rows must be between {MinRows} and {MaxRows}.";
                return false;
            }
        }

        var host = query.GetValueOrDefault("host", string.Empty);
        var endpoint = TailscaleGuard.ValidateEndpoint(host, port, allowLoopback);
        if (!endpoint.Valid || endpoint.NormalizedHost is null)
        {
            error = endpoint.Reason ?? "Invalid SSH target host or port.";
            return false;
        }

        var username = query.GetValueOrDefault("username", string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(username) || username.Length > 128 || ContainsDisallowedTextChars(username))
        {
            error = "SSH username is missing or contains invalid characters.";
            return false;
        }

        var instanceId = query.GetValueOrDefault("instanceId", string.Empty).Trim();
        var displayName = query.GetValueOrDefault("displayName", string.Empty).Trim();
        var keyId = query.TryGetValue("keyId", out var rawKeyId) && !string.IsNullOrWhiteSpace(rawKeyId)
            ? rawKeyId.Trim()
            : null;

        if (instanceId.Length > 128 || ContainsDisallowedTextChars(instanceId) ||
            displayName.Length > 128 || ContainsDisallowedTextChars(displayName) ||
            (keyId is not null && (keyId.Length > 128 || ContainsDisallowedTextChars(keyId))))
        {
            error = "SSH metadata fields exceed length limits or contain disallowed characters.";
            return false;
        }

        var req = new HelperSshConnectRequest
        {
            InstanceId = instanceId,
            DisplayName = displayName,
            Host = endpoint.NormalizedHost,
            Port = endpoint.Port,
            Username = username,
            KeyId = keyId,
            Cols = cols,
            Rows = rows,
        };

        parsed = new ParsedDktxUri(DktxUriAction.Ssh, null, req);
        error = null;
        return true;
    }

    private static bool TryParseQuery(string rawQuery, out Dictionary<string, string> query, out string? error)
    {
        query = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        error = null;
        if (string.IsNullOrEmpty(rawQuery))
        {
            return true;
        }

        var span = rawQuery.StartsWith('?') ? rawQuery[1..] : rawQuery;
        if (span.Length == 0)
        {
            return true;
        }

        foreach (var pair in span.Split('&'))
        {
            if (pair.Length == 0)
            {
                continue;
            }

            var eqIndex = pair.IndexOf('=');
            var rawKey = eqIndex >= 0 ? pair[..eqIndex] : pair;
            var rawVal = eqIndex >= 0 ? pair[(eqIndex + 1)..] : string.Empty;

            string key;
            string val;
            try
            {
                key = Uri.UnescapeDataString(rawKey.Replace('+', ' '));
                val = Uri.UnescapeDataString(rawVal.Replace('+', ' '));
            }
            catch (UriFormatException)
            {
                error = "URI query contains invalid percent-encoding.";
                return false;
            }

            if (string.IsNullOrWhiteSpace(key))
            {
                error = "URI query parameter key cannot be empty.";
                return false;
            }

            if (ContainsControlChars(key) || ContainsControlChars(val))
            {
                error = $"URI query parameter '{key}' contains disallowed control characters.";
                return false;
            }

            if (!query.TryAdd(key, val))
            {
                error = $"Duplicate URI query parameter '{key}'.";
                return false;
            }
        }

        return true;
    }

    private static bool TryParseBoolean(string raw, out bool result)
    {
        if (bool.TryParse(raw, out result))
        {
            return true;
        }

        if (raw == "1")
        {
            result = true;
            return true;
        }

        if (raw == "0")
        {
            result = false;
            return true;
        }

        return false;
    }

    private static bool ContainsControlChars(string value)
    {
        foreach (var ch in value)
        {
            if (char.IsControl(ch) || ch is '\r' or '\n' or '\0')
            {
                return true;
            }
        }

        return false;
    }

    private static bool ContainsDisallowedTextChars(string value)
    {
        foreach (var ch in value)
        {
            if (char.IsControl(ch) || ch is '\r' or '\n' or '\0' or ';' or '"' or '<' or '>' or '|')
            {
                return true;
            }
        }

        return false;
    }

    private static bool Fail(string message, out ParsedDktxUri? parsed, out string? error)
    {
        parsed = null;
        error = message;
        return false;
    }
}
