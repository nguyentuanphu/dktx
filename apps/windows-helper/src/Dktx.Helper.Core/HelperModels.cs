using System.Text.Json.Serialization;

namespace Dktx.Helper.Core;

/// <summary>
/// Metadata for a locally stored SSH private key (matches shared <c>HelperKeyMetadata</c>).
/// Never exposes private key material.
/// </summary>
public sealed record HelperKeyMetadata
{
    [JsonPropertyName("id")]
    public required string Id { get; init; }

    [JsonPropertyName("label")]
    public required string Label { get; init; }

    [JsonPropertyName("algorithm")]
    public required string Algorithm { get; init; }

    [JsonPropertyName("fingerprintSha256")]
    public required string FingerprintSha256 { get; init; }

    [JsonPropertyName("createdAt")]
    public required string CreatedAt { get; init; }
}

/// <summary>
/// Request payload to launch Windows Remote Desktop (<c>mstsc.exe</c>) against a private mesh target.
/// Matches shared <c>HelperRdpLaunchRequest</c>.
/// </summary>
public sealed record HelperRdpLaunchRequest
{
    [JsonPropertyName("instanceId")]
    public string InstanceId { get; init; } = string.Empty;

    [JsonPropertyName("displayName")]
    public string DisplayName { get; init; } = string.Empty;

    [JsonPropertyName("host")]
    public string Host { get; init; } = string.Empty;

    [JsonPropertyName("port")]
    public int Port { get; init; } = 3389;

    [JsonPropertyName("username")]
    public string Username { get; init; } = string.Empty;

    [JsonPropertyName("fullScreen")]
    public bool FullScreen { get; init; }
}

/// <summary>
/// Request payload to open an SSH PTY bridge session against a private mesh target.
/// Matches shared <c>HelperSshConnectRequest</c>.
/// </summary>
public sealed record HelperSshConnectRequest
{
    [JsonPropertyName("instanceId")]
    public string InstanceId { get; init; } = string.Empty;

    [JsonPropertyName("displayName")]
    public string DisplayName { get; init; } = string.Empty;

    [JsonPropertyName("host")]
    public string Host { get; init; } = string.Empty;

    [JsonPropertyName("port")]
    public int Port { get; init; } = 22;

    [JsonPropertyName("username")]
    public string Username { get; init; } = string.Empty;

    [JsonPropertyName("keyId")]
    public string? KeyId { get; init; }

    [JsonPropertyName("cols")]
    public int? Cols { get; init; } = 120;

    [JsonPropertyName("rows")]
    public int? Rows { get; init; } = 36;
}

/// <summary>
/// Request payload to open an SSH local port-forward tunnel from <c>127.0.0.1</c>
/// to a remote VPS's loopback-bound HNMO AdminPanel (default port 8095).
/// </summary>
public sealed record HelperAdminTunnelRequest
{
    [JsonPropertyName("instanceId")]
    public string InstanceId { get; init; } = string.Empty;

    [JsonPropertyName("displayName")]
    public string DisplayName { get; init; } = string.Empty;

    [JsonPropertyName("host")]
    public string Host { get; init; } = string.Empty;

    [JsonPropertyName("sshPort")]
    public int SshPort { get; init; } = 22;

    [JsonPropertyName("username")]
    public string Username { get; init; } = string.Empty;

    [JsonPropertyName("keyId")]
    public string? KeyId { get; init; }

    [JsonPropertyName("remoteAdminPort")]
    public int RemoteAdminPort { get; init; } = 8095;

    [JsonPropertyName("ticket")]
    public string? Ticket { get; init; }
}
