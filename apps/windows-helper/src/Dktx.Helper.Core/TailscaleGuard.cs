using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace Dktx.Helper.Core;

/// <summary>
/// Result of validating a target mesh host and port.
/// </summary>
public sealed record EndpointValidationResult(
    bool Valid,
    string? NormalizedHost,
    int Port,
    string? Reason = null);

/// <summary>
/// Private mesh / Tailscale host and endpoint guard matching HNMO <c>TailscaleHelper.cs</c>
/// and shared <c>tailscale.ts</c> semantics. Blocks public internet IPs and hostnames by default.
/// </summary>
public static class TailscaleGuard
{
    private const string MagicDnsSuffix = ".ts.net";

    /// <summary>
    /// Checks whether an <see cref="IPAddress"/> belongs to the Tailscale CGNAT range <c>100.64.0.0/10</c>
    /// (<c>100.64.0.0</c> - <c>100.127.255.255</c>). Mirrors HNMO <c>TailscaleHelper.IsTailscaleIpv4</c>.
    /// </summary>
    public static bool IsTailscaleIpv4(IPAddress? address)
    {
        if (address is null)
        {
            return false;
        }

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        var bytes = address.GetAddressBytes();
        return bytes[0] == 100 && (bytes[1] & 0xC0) == 64;
    }

    /// <summary>
    /// Checks whether a string represents a Tailscale CGNAT IPv4 literal (<c>100.64.0.0/10</c>).
    /// </summary>
    public static bool IsTailscaleIpv4(string? address)
    {
        var normalized = StripBrackets(address);
        return normalized is not null && TryParseStrictIpv4(normalized, out var ip) && IsTailscaleIpv4(ip);
    }

    /// <summary>
    /// Checks whether an <see cref="IPAddress"/> is an RFC1918 private IPv4 address
    /// (<c>10.0.0.0/8</c>, <c>172.16.0.0/12</c>, or <c>192.168.0.0/16</c>).
    /// </summary>
    public static bool IsRfc1918Ipv4(IPAddress? address)
    {
        if (address is null)
        {
            return false;
        }

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        var bytes = address.GetAddressBytes();
        if (bytes[0] == 10)
        {
            return true;
        }

        if (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31)
        {
            return true;
        }

        return bytes[0] == 192 && bytes[1] == 168;
    }

    /// <summary>
    /// Checks whether a string represents an RFC1918 private IPv4 literal (e.g. WireGuard tunnel).
    /// </summary>
    public static bool IsRfc1918Ipv4(string? address)
    {
        var normalized = StripBrackets(address);
        return normalized is not null && TryParseStrictIpv4(normalized, out var ip) && IsRfc1918Ipv4(ip);
    }

    /// <summary>
    /// Checks whether a host string targets loopback (<c>localhost</c>, <c>127.0.0.1</c>, or <c>::1</c>).
    /// </summary>
    public static bool IsLoopbackHost(string? host)
    {
        var normalized = StripBrackets(host);
        if (normalized is null)
        {
            return false;
        }

        if (string.Equals(normalized, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (TryParseStrictIpv4(normalized, out var ipv4) && ipv4 is not null)
        {
            var bytes = ipv4.GetAddressBytes();
            return bytes[0] == 127 && bytes[1] == 0 && bytes[2] == 0 && bytes[3] == 1;
        }

        return IPAddress.TryParse(normalized, out var ip) && ip.Equals(IPAddress.IPv6Loopback);
    }

    /// <summary>
    /// Checks whether a host string is a valid Tailscale host (<c>100.64.0.0/10</c> or <c>*.ts.net</c>).
    /// Mirrors HNMO <c>TailscaleHelper.IsTailscaleHost</c>.
    /// </summary>
    public static bool IsTailscaleHost(string? host)
    {
        var normalized = StripBrackets(host);
        if (normalized is null || normalized.Length > 253)
        {
            return false;
        }

        if (ContainsDisallowedHostChars(normalized))
        {
            return false;
        }

        if (TryParseStrictIpv4(normalized, out var ipv4))
        {
            return IsTailscaleIpv4(ipv4);
        }

        if (normalized.Contains(':', StringComparison.Ordinal))
        {
            return IPAddress.TryParse(normalized, out var ipv6) && IsTailscaleIpv4(ipv6);
        }

        if (!normalized.EndsWith(MagicDnsSuffix, StringComparison.OrdinalIgnoreCase) ||
            normalized.Length <= MagicDnsSuffix.Length)
        {
            return false;
        }

        var prefix = normalized[..^MagicDnsSuffix.Length];
        return IsValidDnsLabelSequence(prefix);
    }

    /// <summary>
    /// Checks whether a host is safe for private-network management traffic
    /// (Tailscale <c>100.64.0.0/10</c>, MagicDNS <c>*.ts.net</c>, or WireGuard RFC1918 IP).
    /// Blocks public internet IPs and public domains unless loopback is explicitly permitted.
    /// </summary>
    public static bool IsPrivateMeshHost(string? host, bool allowLoopback = false)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }

        if (allowLoopback && IsLoopbackHost(host))
        {
            return true;
        }

        return IsTailscaleHost(host) || IsRfc1918Ipv4(host);
    }

    /// <summary>
    /// Validates a private mesh target host and TCP port.
    /// </summary>
    public static EndpointValidationResult ValidateEndpoint(string? host, int port, bool allowLoopback = false)
    {
        if (port is < 1 or > 65535)
        {
            return new EndpointValidationResult(false, null, port, "Port must be between 1 and 65535.");
        }

        var normalized = StripBrackets(host);
        if (normalized is null || ContainsDisallowedHostChars(normalized))
        {
            return new EndpointValidationResult(false, null, port, "Target host is empty or contains invalid characters.");
        }

        if (!IsPrivateMeshHost(normalized, allowLoopback))
        {
            return new EndpointValidationResult(
                false,
                null,
                port,
                "Target host must be a Tailscale address (100.64.0.0/10 or *.ts.net) or RFC1918 WireGuard private IP. Public internet targets are blocked.");
        }

        return new EndpointValidationResult(true, normalized, port);
    }

    /// <summary>
    /// Attempts to detect a local Tailscale CGNAT IPv4 address from active network interfaces.
    /// </summary>
    public static string? DetectLocalTailscaleIpv4()
    {
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up)
                {
                    continue;
                }

                foreach (var unicast in ni.GetIPProperties().UnicastAddresses)
                {
                    if (IsTailscaleIpv4(unicast.Address))
                    {
                        return unicast.Address.ToString();
                    }
                }
            }
        }
        catch
        {
            // Ignore interface enumeration failures in restricted sandboxes.
        }

        return null;
    }

    private static string? StripBrackets(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        foreach (var ch in value)
        {
            if (char.IsControl(ch))
            {
                return null;
            }
        }

        var trimmed = value.Trim();
        if (trimmed.StartsWith('[') && trimmed.EndsWith(']') && trimmed.Length >= 2)
        {
            trimmed = trimmed[1..^1];
        }

        return trimmed.Length == 0 ? null : trimmed;
    }

    private static bool ContainsDisallowedHostChars(string value)
    {
        foreach (var ch in value)
        {
            if (char.IsControl(ch) || char.IsWhiteSpace(ch) || ch is '/' or '\\' or '?' or '#' or '@')
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryParseStrictIpv4(string value, out IPAddress? address)
    {
        address = null;
        var candidate = value;
        if (candidate.StartsWith("::ffff:", StringComparison.OrdinalIgnoreCase))
        {
            candidate = candidate[7..];
        }

        var parts = candidate.Split('.');
        if (parts.Length != 4)
        {
            return false;
        }

        Span<byte> octets = stackalloc byte[4];
        for (var i = 0; i < 4; i++)
        {
            var part = parts[i];
            if (part.Length is 0 or > 3)
            {
                return false;
            }

            if (part.Length > 1 && part[0] == '0')
            {
                return false;
            }

            foreach (var ch in part)
            {
                if (ch is < '0' or > '9')
                {
                    return false;
                }
            }

            if (!byte.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out octets[i]))
            {
                return false;
            }
        }

        address = new IPAddress(octets);
        return true;
    }

    private static bool IsValidDnsLabelSequence(string prefix)
    {
        if (string.IsNullOrEmpty(prefix))
        {
            return false;
        }

        var labels = prefix.Split('.');
        foreach (var label in labels)
        {
            if (label.Length is 0 or > 63)
            {
                return false;
            }

            if (label[0] == '-' || label[^1] == '-')
            {
                return false;
            }

            foreach (var ch in label)
            {
                var isValid = (ch is >= 'a' and <= 'z') ||
                              (ch is >= 'A' and <= 'Z') ||
                              (ch is >= '0' and <= '9') ||
                              ch == '-';
                if (!isValid)
                {
                    return false;
                }
            }
        }

        return true;
    }
}
