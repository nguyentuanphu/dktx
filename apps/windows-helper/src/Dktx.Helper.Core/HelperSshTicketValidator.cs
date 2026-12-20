using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Dktx.Helper.Core;

/// <summary>
/// Parsed &amp; verified server-signed claims for Windows Helper SSH ("Path A") sessions.
/// Targets (<c>Host</c>, <c>Port</c>, <c>Username</c>, <c>InstanceId</c>) come strictly from the Control Plane server.
/// </summary>
public sealed record HelperSshTicketClaims
{
    [JsonPropertyName("v")]
    public int Version { get; init; }

    [JsonPropertyName("jti")]
    public string Jti { get; init; } = string.Empty;

    [JsonPropertyName("keyId")]
    public string KeyId { get; init; } = string.Empty;

    [JsonPropertyName("purpose")]
    public string? Purpose { get; init; }

    [JsonPropertyName("sub")]
    public string SubjectUserId { get; init; } = string.Empty;

    [JsonPropertyName("loginName")]
    public string LoginName { get; init; } = string.Empty;

    [JsonPropertyName("role")]
    public string Role { get; init; } = string.Empty;

    [JsonPropertyName("instanceId")]
    public string InstanceId { get; init; } = string.Empty;

    [JsonPropertyName("displayName")]
    public string DisplayName { get; init; } = string.Empty;

    [JsonPropertyName("host")]
    public string Host { get; init; } = string.Empty;

    [JsonPropertyName("port")]
    public int Port { get; init; }

    [JsonPropertyName("username")]
    public string Username { get; init; } = string.Empty;

    [JsonPropertyName("remoteAdminPort")]
    public int? RemoteAdminPort { get; init; }

    [JsonPropertyName("iat")]
    public long IssuedAtUnixSeconds { get; init; }

    [JsonPropertyName("exp")]
    public long ExpiresAtUnixSeconds { get; init; }
}

public sealed record HelperSshTicketValidationResult(
    bool Valid,
    HelperSshTicketClaims? Claims,
    string? Error);

/// <summary>
/// Validates Ed25519-signed Helper SSH tickets issued by the Control Plane after server-side 2FA step-up,
/// enforces short TTL, private-mesh endpoint policy, and single-use <c>jti</c> replay protection.
/// </summary>
public sealed class HelperSshTicketValidator
{
    public const string TicketSignDomain = "HNMO-HVR-HELPER-SSH-V1\n";
    public const long MaxTicketLifetimeSeconds = 120;
    public const long MaxClockSkewSeconds = 60;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
    };

    private readonly ConcurrentDictionary<string, long> _consumedJtis = new(StringComparer.Ordinal);
    private readonly Func<DateTimeOffset> _nowUtc;

    public HelperSshTicketValidator(Func<DateTimeOffset>? nowUtc = null)
    {
        _nowUtc = nowUtc ?? (() => DateTimeOffset.UtcNow);
    }

    public async Task<HelperSshTicketValidationResult> ValidateAndConsumeAsync(
        string? rawTicket,
        Func<string, CancellationToken, Task<byte[]?>> resolveTrustedPublicKeyAsync,
        bool allowLoopback = false,
        CancellationToken ct = default,
        string expectedPurpose = "ssh")
    {
        ArgumentNullException.ThrowIfNull(resolveTrustedPublicKeyAsync);

        if (string.IsNullOrWhiteSpace(rawTicket))
        {
            return Fail("A server-issued signed SSH ticket is required.");
        }

        var trimmed = rawTicket.Trim();
        var dotIndex = trimmed.IndexOf('.');
        if (dotIndex <= 0 || dotIndex >= trimmed.Length - 1 || trimmed.IndexOf('.', dotIndex + 1) != -1)
        {
            return Fail("Malformed Helper SSH ticket format.");
        }

        var payloadB64 = trimmed[..dotIndex];
        var sigB64 = trimmed[(dotIndex + 1)..];

        if (!TryFromBase64Url(payloadB64, out var payloadBytes) ||
            !TryFromBase64Url(sigB64, out var sigBytes) ||
            sigBytes.Length != 64)
        {
            return Fail("Malformed Helper SSH ticket encoding.");
        }

        HelperSshTicketClaims? claims;
        try
        {
            claims = JsonSerializer.Deserialize<HelperSshTicketClaims>(payloadBytes, JsonOptions);
        }
        catch (JsonException)
        {
            return Fail("Malformed Helper SSH ticket claims JSON.");
        }

        if (claims is null ||
            claims.Version != 1 ||
            string.IsNullOrWhiteSpace(claims.Jti) ||
            string.IsNullOrWhiteSpace(claims.KeyId) ||
            string.IsNullOrWhiteSpace(claims.SubjectUserId) ||
            string.IsNullOrWhiteSpace(claims.InstanceId) ||
            string.IsNullOrWhiteSpace(claims.Host) ||
            string.IsNullOrWhiteSpace(claims.Username))
        {
            return Fail("Helper SSH ticket is missing required server claims.");
        }

        if (!string.Equals(claims.Role, "Operator", StringComparison.Ordinal) &&
            !string.Equals(claims.Role, "Administrator", StringComparison.Ordinal))
        {
            return Fail("Helper SSH ticket role is not permitted for SSH access.");
        }

        var actualPurpose = string.IsNullOrWhiteSpace(claims.Purpose) ? "ssh" : claims.Purpose.Trim();
        if (!string.Equals(actualPurpose, expectedPurpose, StringComparison.Ordinal))
        {
            return Fail($"Helper ticket purpose '{actualPurpose}' is not permitted for '{expectedPurpose}'.");
        }

        if (string.Equals(actualPurpose, "admin_tunnel", StringComparison.Ordinal) &&
            (claims.RemoteAdminPort is null || claims.RemoteAdminPort < 1 || claims.RemoteAdminPort > 65535))
        {
            return Fail("Admin tunnel ticket is missing a valid server-chosen remoteAdminPort.");
        }

        var nowUnix = _nowUtc().ToUnixTimeSeconds();
        if (claims.IssuedAtUnixSeconds > nowUnix + MaxClockSkewSeconds)
        {
            return Fail("Helper SSH ticket issued-at timestamp is invalid.");
        }

        if (claims.ExpiresAtUnixSeconds < claims.IssuedAtUnixSeconds ||
            claims.ExpiresAtUnixSeconds - claims.IssuedAtUnixSeconds > MaxTicketLifetimeSeconds)
        {
            return Fail("Helper SSH ticket lifetime exceeds maximum allowed TTL.");
        }

        if (nowUnix > claims.ExpiresAtUnixSeconds)
        {
            return Fail("Helper SSH ticket has expired; complete 2FA step-up again.");
        }

        var trustedRawPublicKey = await resolveTrustedPublicKeyAsync(claims.KeyId.Trim(), ct).ConfigureAwait(false);
        if (trustedRawPublicKey is null || trustedRawPublicKey.Length != 32)
        {
            return Fail($"Control Plane SSH ticket signing key '{claims.KeyId}' is not trusted by this HVR Helper.");
        }

        var signedMessage = Encoding.UTF8.GetBytes($"{TicketSignDomain}{payloadB64}");
        if (!Ed25519Verifier.Verify(trustedRawPublicKey, signedMessage, sigBytes))
        {
            return Fail("Helper SSH ticket Ed25519 signature verification failed.");
        }

        var endpoint = TailscaleGuard.ValidateEndpoint(claims.Host, claims.Port, allowLoopback);
        if (!endpoint.Valid || endpoint.NormalizedHost is null)
        {
            return Fail(endpoint.Reason ?? "Signed ticket target failed private-mesh policy.");
        }

        PurgeExpiredJtis(nowUnix);
        if (!_consumedJtis.TryAdd(claims.Jti.Trim(), claims.ExpiresAtUnixSeconds))
        {
            return Fail("Helper SSH ticket has already been used.");
        }

        var normalizedClaims = claims with
        {
            Jti = claims.Jti.Trim(),
            KeyId = claims.KeyId.Trim(),
            Host = endpoint.NormalizedHost,
            Port = endpoint.Port,
            Username = claims.Username.Trim(),
            DisplayName = string.IsNullOrWhiteSpace(claims.DisplayName)
                ? endpoint.NormalizedHost
                : claims.DisplayName.Trim(),
        };

        return new HelperSshTicketValidationResult(true, normalizedClaims, null);
    }

    private void PurgeExpiredJtis(long nowUnix)
    {
        foreach (var entry in _consumedJtis)
        {
            if (entry.Value < nowUnix - MaxClockSkewSeconds)
            {
                _consumedJtis.TryRemove(entry.Key, out _);
            }
        }
    }

    private static HelperSshTicketValidationResult Fail(string reason) =>
        new(false, null, reason);

    internal static bool TryFromBase64Url(string input, out byte[] bytes)
    {
        bytes = [];
        if (string.IsNullOrWhiteSpace(input))
        {
            return false;
        }

        var padded = input.Replace('-', '+').Replace('_', '/');
        var mod = padded.Length % 4;
        if (mod == 2) padded += "==";
        else if (mod == 3) padded += "=";
        else if (mod == 1) return false;

        try
        {
            bytes = Convert.FromBase64String(padded);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
