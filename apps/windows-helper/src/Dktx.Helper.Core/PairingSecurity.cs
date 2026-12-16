using System.Security.Cryptography;
using System.Text;

namespace Dktx.Helper.Core;

/// <summary>
/// Strict browser <c>Origin</c> allowlist configuration for the loopback helper server.
/// </summary>
public sealed record OriginPolicyOptions
{
    public IReadOnlyCollection<string>? AllowedOrigins { get; init; }

    public bool AllowLoopbackOrigins { get; init; } = true;

    public bool AllowTailscaleHttpsOrigins { get; init; }

    public bool AllowMissingOrigin { get; init; }
}

/// <summary>
/// Pairing token generation, constant-time bearer/HMAC-SHA256 verification, and strict browser Origin validation.
/// </summary>
public static class PairingSecurity
{
    public const int MinimumTokenLength = 16;
    public const int DefaultMaxClockSkewSeconds = 300;

    /// <summary>
    /// Generates a cryptographically random URL-safe pairing token (256-bit default entropy).
    /// </summary>
    public static string GeneratePairingToken(int numBytes = 32)
    {
        if (numBytes < 16)
        {
            throw new ArgumentOutOfRangeException(nameof(numBytes), "Pairing token must use at least 16 random bytes.");
        }

        Span<byte> random = numBytes <= 128 ? stackalloc byte[numBytes] : new byte[numBytes];
        RandomNumberGenerator.Fill(random);
        return Convert.ToBase64String(random)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }

    /// <summary>
    /// Extracts a bearer pairing token from <c>X-Dktx-Pairing-Token</c> or <c>Authorization: Bearer ...</c>.
    /// </summary>
    public static string? ExtractBearerToken(string? authorizationHeader, string? customTokenHeader)
    {
        if (!string.IsNullOrWhiteSpace(customTokenHeader))
        {
            return customTokenHeader.Trim();
        }

        if (string.IsNullOrWhiteSpace(authorizationHeader))
        {
            return null;
        }

        var trimmed = authorizationHeader.Trim();
        const string prefix = "Bearer ";
        if (trimmed.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && trimmed.Length > prefix.Length)
        {
            var token = trimmed[prefix.Length..].Trim();
            return token.Length > 0 ? token : null;
        }

        return null;
    }

    /// <summary>
    /// Verifies a bearer pairing token using fixed-length SHA-256 digests and constant-time comparison.
    /// </summary>
    public static bool VerifyBearerToken(string? providedToken, string? expectedToken)
    {
        if (string.IsNullOrWhiteSpace(providedToken) || string.IsNullOrWhiteSpace(expectedToken))
        {
            return false;
        }

        var cleanExpected = expectedToken.Trim();
        if (cleanExpected.Length < MinimumTokenLength)
        {
            return false;
        }

        var cleanProvided = providedToken.Trim();
        var providedDigest = SHA256.HashData(Encoding.UTF8.GetBytes(cleanProvided));
        var expectedDigest = SHA256.HashData(Encoding.UTF8.GetBytes(cleanExpected));
        return CryptographicOperations.FixedTimeEquals(providedDigest, expectedDigest);
    }

    /// <summary>
    /// Computes the lowercase hexadecimal SHA-256 digest of a request body.
    /// </summary>
    public static string ComputeBodySha256Hex(ReadOnlySpan<byte> body)
    {
        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(body, hash);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    /// <summary>
    /// Computes an HMAC-SHA256 request signature over timestamp, HTTP method, path+query, and body SHA-256.
    /// </summary>
    public static string ComputeHmacSignatureHex(
        string pairingToken,
        string method,
        string pathAndQuery,
        long timestampUnixSeconds,
        ReadOnlySpan<byte> body)
    {
        if (string.IsNullOrWhiteSpace(pairingToken) || pairingToken.Trim().Length < MinimumTokenLength)
        {
            throw new ArgumentException($"Pairing token must be at least {MinimumTokenLength} characters.", nameof(pairingToken));
        }

        var bodyHex = ComputeBodySha256Hex(body);
        var canonical = $"{timestampUnixSeconds}\n{method.Trim().ToUpperInvariant()}\n{pathAndQuery}\n{bodyHex}";
        var keyBytes = Encoding.UTF8.GetBytes(pairingToken.Trim());
        var msgBytes = Encoding.UTF8.GetBytes(canonical);
        try
        {
            Span<byte> mac = stackalloc byte[32];
            HMACSHA256.HashData(keyBytes, msgBytes, mac);
            return Convert.ToHexString(mac).ToLowerInvariant();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyBytes);
        }
    }

    /// <summary>
    /// Verifies an HMAC-SHA256 request signature with replay window enforcement and constant-time comparison.
    /// </summary>
    public static bool VerifyHmacSignature(
        string? providedHexSignature,
        string? pairingToken,
        string method,
        string pathAndQuery,
        long timestampUnixSeconds,
        ReadOnlySpan<byte> body,
        DateTimeOffset? nowUtc = null,
        int maxClockSkewSeconds = DefaultMaxClockSkewSeconds)
    {
        if (string.IsNullOrWhiteSpace(providedHexSignature) ||
            string.IsNullOrWhiteSpace(pairingToken) ||
            pairingToken.Trim().Length < MinimumTokenLength ||
            maxClockSkewSeconds < 0)
        {
            return false;
        }

        var nowUnix = (nowUtc ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds();
        if (Math.Abs(nowUnix - timestampUnixSeconds) > maxClockSkewSeconds)
        {
            return false;
        }

        byte[] providedBytes;
        try
        {
            providedBytes = Convert.FromHexString(providedHexSignature.Trim());
        }
        catch (FormatException)
        {
            return false;
        }

        if (providedBytes.Length != 32)
        {
            return false;
        }

        var expectedHex = ComputeHmacSignatureHex(pairingToken, method, pathAndQuery, timestampUnixSeconds, body);
        var expectedBytes = Convert.FromHexString(expectedHex);
        return CryptographicOperations.FixedTimeEquals(providedBytes, expectedBytes);
    }

    /// <summary>
    /// Computes an HMAC-SHA256 WebSocket connect signature so browser WebSockets do not pass raw static tokens in URLs.
    /// </summary>
    public static string ComputeWsConnectSignatureHex(
        string pairingToken,
        string path,
        long timestampUnixSeconds,
        string nonce)
    {
        if (string.IsNullOrWhiteSpace(pairingToken) || pairingToken.Trim().Length < MinimumTokenLength)
        {
            throw new ArgumentException($"Pairing token must be at least {MinimumTokenLength} characters.", nameof(pairingToken));
        }

        if (string.IsNullOrWhiteSpace(nonce))
        {
            throw new ArgumentException("Nonce is required.", nameof(nonce));
        }

        var canonical = $"{timestampUnixSeconds}\nWS\n{path}\n{nonce.Trim()}";
        var keyBytes = Encoding.UTF8.GetBytes(pairingToken.Trim());
        var msgBytes = Encoding.UTF8.GetBytes(canonical);
        try
        {
            Span<byte> mac = stackalloc byte[32];
            HMACSHA256.HashData(keyBytes, msgBytes, mac);
            return Convert.ToHexString(mac).ToLowerInvariant();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyBytes);
        }
    }

    /// <summary>
    /// Verifies a signed WebSocket connect token (<c>ts</c>, <c>nonce</c>, <c>sig</c>).
    /// </summary>
    public static bool VerifyWsConnectSignature(
        string? providedHexSignature,
        string? pairingToken,
        string path,
        long timestampUnixSeconds,
        string? nonce,
        DateTimeOffset? nowUtc = null,
        int maxClockSkewSeconds = DefaultMaxClockSkewSeconds)
    {
        if (string.IsNullOrWhiteSpace(providedHexSignature) ||
            string.IsNullOrWhiteSpace(pairingToken) ||
            pairingToken.Trim().Length < MinimumTokenLength ||
            string.IsNullOrWhiteSpace(nonce) ||
            maxClockSkewSeconds < 0)
        {
            return false;
        }

        var nowUnix = (nowUtc ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds();
        if (Math.Abs(nowUnix - timestampUnixSeconds) > maxClockSkewSeconds)
        {
            return false;
        }

        byte[] providedBytes;
        try
        {
            providedBytes = Convert.FromHexString(providedHexSignature.Trim());
        }
        catch (FormatException)
        {
            return false;
        }

        if (providedBytes.Length != 32)
        {
            return false;
        }

        var expectedHex = ComputeWsConnectSignatureHex(pairingToken, path, timestampUnixSeconds, nonce);
        var expectedBytes = Convert.FromHexString(expectedHex);
        return CryptographicOperations.FixedTimeEquals(providedBytes, expectedBytes);
    }

    /// <summary>
    /// Checks whether a browser <c>Origin</c> header strictly satisfies the configured allowlist policy.
    /// Rejects <c>"null"</c>, userinfo, paths/queries, non-HTTP(S) schemes, and unapproved public origins.
    /// </summary>
    public static bool IsOriginAllowed(string? origin, OriginPolicyOptions? policy = null)
    {
        policy ??= new OriginPolicyOptions();

        if (string.IsNullOrWhiteSpace(origin))
        {
            return policy.AllowMissingOrigin;
        }

        var trimmed = origin.Trim();
        if (string.Equals(trimmed, "null", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!TryNormalizeOrigin(trimmed, out var normalizedOrigin, out var uri) || uri is null)
        {
            return false;
        }

        if (policy.AllowedOrigins is not null)
        {
            foreach (var candidate in policy.AllowedOrigins)
            {
                if (TryNormalizeOrigin(candidate, out var normalizedCandidate, out _) &&
                    string.Equals(normalizedOrigin, normalizedCandidate, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        if (policy.AllowLoopbackOrigins && TailscaleGuard.IsLoopbackHost(uri.Host))
        {
            return true;
        }

        if (policy.AllowTailscaleHttpsOrigins &&
            string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase) &&
            TailscaleGuard.IsTailscaleHost(uri.Host))
        {
            return true;
        }

        return false;
    }

    /// <summary>
    /// Normalizes a strict HTTP/HTTPS origin (<c>scheme://host[:port]</c>) with no userinfo, path, query, or fragment.
    /// </summary>
    public static bool TryNormalizeOrigin(string? rawOrigin, out string normalizedOrigin, out Uri? uri)
    {
        normalizedOrigin = string.Empty;
        uri = null;
        if (string.IsNullOrWhiteSpace(rawOrigin))
        {
            return false;
        }

        foreach (var ch in rawOrigin)
        {
            if (char.IsControl(ch))
            {
                return false;
            }
        }

        var trimmed = rawOrigin.Trim();
        foreach (var ch in trimmed)
        {
            if (char.IsControl(ch) || char.IsWhiteSpace(ch))
            {
                return false;
            }
        }

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var parsed))
        {
            return false;
        }

        var isHttp = string.Equals(parsed.Scheme, "http", StringComparison.OrdinalIgnoreCase);
        var isHttps = string.Equals(parsed.Scheme, "https", StringComparison.OrdinalIgnoreCase);
        if (!isHttp && !isHttps)
        {
            return false;
        }

        if (!string.IsNullOrEmpty(parsed.UserInfo) ||
            !string.IsNullOrEmpty(parsed.Query) ||
            !string.IsNullOrEmpty(parsed.Fragment) ||
            parsed.AbsolutePath != "/")
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(parsed.Host))
        {
            return false;
        }

        var scheme = parsed.Scheme.ToLowerInvariant();
        var host = parsed.Host.ToLowerInvariant();
        normalizedOrigin = $"{scheme}://{host}:{parsed.Port}";
        uri = parsed;
        return true;
    }
}
