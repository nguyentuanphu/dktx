using System.Net;
using Dktx.Helper.Core;
using Xunit;

namespace Dktx.Helper.Core.Tests;

public sealed class TailscaleGuardTests
{
    [Theory]
    [InlineData("100.64.0.0", true)]
    [InlineData("100.64.0.1", true)]
    [InlineData("100.100.50.25", true)]
    [InlineData("100.127.255.255", true)]
    [InlineData("::ffff:100.64.12.34", true)]
    [InlineData("[::ffff:100.127.0.1]", true)]
    [InlineData("100.63.255.255", false)]
    [InlineData("100.128.0.0", false)]
    [InlineData("100.64", false)]
    [InlineData("0100.064.0.1", false)]
    [InlineData("8.8.8.8", false)]
    [InlineData("192.168.1.1", false)]
    [InlineData("127.0.0.1", false)]
    [InlineData(null, false)]
    [InlineData("", false)]
    public void IsTailscaleIpv4_String_EnforcesCgnatRange(string? input, bool expected)
    {
        Assert.Equal(expected, TailscaleGuard.IsTailscaleIpv4(input));
    }

    [Fact]
    public void IsTailscaleIpv4_IPAddress_HandlesIpv4MappedIpv6()
    {
        var mapped = IPAddress.Parse("100.88.1.2").MapToIPv6();
        Assert.True(TailscaleGuard.IsTailscaleIpv4(mapped));
        Assert.False(TailscaleGuard.IsTailscaleIpv4(IPAddress.Parse("100.63.255.255")));
        Assert.False(TailscaleGuard.IsTailscaleIpv4(IPAddress.IPv6Loopback));
        Assert.False(TailscaleGuard.IsTailscaleIpv4((IPAddress?)null));
    }

    [Theory]
    [InlineData("win-host.tail1234.ts.net", true)]
    [InlineData("DB-01.MAGIC.TS.NET", true)]
    [InlineData("100.64.10.20", true)]
    [InlineData(".ts.net", false)]
    [InlineData("bad..ts.net", false)]
    [InlineData("-bad.ts.net", false)]
    [InlineData("bad-.ts.net", false)]
    [InlineData("bad/path.ts.net", false)]
    [InlineData("bad\\path.ts.net", false)]
    [InlineData("bad host.ts.net", false)]
    [InlineData("host.ts.net.evil.com", false)]
    [InlineData("example.com", false)]
    [InlineData("1.1.1.1", false)]
    public void IsTailscaleHost_ValidatesMagicDnsAndCgnatOnly(string host, bool expected)
    {
        Assert.Equal(expected, TailscaleGuard.IsTailscaleHost(host));
    }

    [Theory]
    [InlineData("10.0.0.1", true)]
    [InlineData("10.255.255.254", true)]
    [InlineData("172.16.0.1", true)]
    [InlineData("172.31.255.254", true)]
    [InlineData("192.168.0.1", true)]
    [InlineData("192.168.255.254", true)]
    [InlineData("172.15.255.255", false)]
    [InlineData("172.32.0.0", false)]
    [InlineData("192.169.0.0", false)]
    [InlineData("11.0.0.0", false)]
    [InlineData("203.0.113.34", false)]
    public void IsRfc1918Ipv4_MatchesPrivateRangesOnly(string ip, bool expected)
    {
        Assert.Equal(expected, TailscaleGuard.IsRfc1918Ipv4(ip));
    }

    [Theory]
    [InlineData("100.64.10.5", false, true)]
    [InlineData("node-a.tailnet.ts.net", false, true)]
    [InlineData("10.10.0.5", false, true)]
    [InlineData("172.20.1.5", false, true)]
    [InlineData("192.168.50.10", false, true)]
    [InlineData("8.8.8.8", false, false)]
    [InlineData("198.51.100.42", false, false)]
    [InlineData("public.example.org", false, false)]
    [InlineData("127.0.0.1", false, false)]
    [InlineData("localhost", false, false)]
    [InlineData("::1", false, false)]
    [InlineData("127.0.0.1", true, true)]
    [InlineData("localhost", true, true)]
    [InlineData("[::1]", true, true)]
    [InlineData("8.8.8.8", true, false)]
    public void IsPrivateMeshHost_BlocksPublicIpsAndRespectsLoopbackFlag(
        string host,
        bool allowLoopback,
        bool expected)
    {
        Assert.Equal(expected, TailscaleGuard.IsPrivateMeshHost(host, allowLoopback));
    }

    [Theory]
    [InlineData("100.64.1.2", 22, true)]
    [InlineData("box.tail.ts.net", 3389, true)]
    [InlineData("100.64.1.2", 0, false)]
    [InlineData("100.64.1.2", -1, false)]
    [InlineData("100.64.1.2", 65536, false)]
    [InlineData("8.8.8.8", 3389, false)]
    [InlineData("box.tail.ts.net\r\n", 3389, false)]
    public void ValidateEndpoint_ChecksHostAndPortRange(string host, int port, bool expectedValid)
    {
        var result = TailscaleGuard.ValidateEndpoint(host, port);
        Assert.Equal(expectedValid, result.Valid);
    }
}
