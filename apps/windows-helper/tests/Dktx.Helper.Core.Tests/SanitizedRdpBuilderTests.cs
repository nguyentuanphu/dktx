using Dktx.Helper.Core;
using Xunit;

namespace Dktx.Helper.Core.Tests;

public sealed class SanitizedRdpBuilderTests
{
    [Fact]
    public void Build_GeneratesMinimalSafeRdpWithoutPlaintextPasswords()
    {
        var req = new HelperRdpLaunchRequest
        {
            InstanceId = "vm-win-01",
            DisplayName = "Windows Build Host",
            Host = "100.64.15.8",
            Port = 3389,
            Username = "CORP\\Administrator",
            FullScreen = true,
        };

        var rdp = SanitizedRdpBuilder.Build(req);

        Assert.Contains("full address:s:100.64.15.8:3389\r\n", rdp, StringComparison.Ordinal);
        Assert.Contains("username:s:CORP\\Administrator\r\n", rdp, StringComparison.Ordinal);
        Assert.Contains("screen mode id:i:2\r\n", rdp, StringComparison.Ordinal);
        Assert.Contains("prompt for credentials:i:1\r\n", rdp, StringComparison.Ordinal);
        Assert.Contains("enablecredsspsupport:i:1\r\n", rdp, StringComparison.Ordinal);
        Assert.Contains("redirectprinters:i:0\r\n", rdp, StringComparison.Ordinal);
        Assert.Contains("drivestoredirect:s:\r\n", rdp, StringComparison.Ordinal);
        Assert.DoesNotContain("password", rdp, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Build_SupportsMagicDnsAndRfc1918WindowedMode()
    {
        var req = new HelperRdpLaunchRequest
        {
            Host = "winbox.tailnet99.ts.net",
            Port = 13389,
            Username = "admin@corp.internal",
            FullScreen = false,
        };

        var rdp = SanitizedRdpBuilder.Build(req);
        Assert.Contains("full address:s:winbox.tailnet99.ts.net:13389\r\n", rdp, StringComparison.Ordinal);
        Assert.Contains("screen mode id:i:1\r\n", rdp, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("8.8.8.8")]
    [InlineData("198.51.100.12")]
    [InlineData("public-rdp.example.com")]
    [InlineData("127.0.0.1")]
    public void TryBuild_RejectsNonPrivateMeshHosts(string host)
    {
        var req = new HelperRdpLaunchRequest
        {
            Host = host,
            Port = 3389,
            Username = "Administrator",
        };

        var ok = SanitizedRdpBuilder.TryBuild(req, out var content, out var error);
        Assert.False(ok);
        Assert.Null(content);
        Assert.NotNull(error);
    }

    [Theory]
    [InlineData("admin\r\npassword 51:b:deadbeef")]
    [InlineData("admin\nevil:s:1")]
    [InlineData("admin\0hidden")]
    [InlineData("admin\tcontrol")]
    [InlineData("admin:port")]
    [InlineData("admin;cmd")]
    [InlineData("")]
    public void TryBuild_RejectsInjectionInUsername(string username)
    {
        var req = new HelperRdpLaunchRequest
        {
            Host = "100.64.2.10",
            Port = 3389,
            Username = username,
        };

        var ok = SanitizedRdpBuilder.TryBuild(req, out _, out var error);
        Assert.False(ok);
        Assert.NotNull(error);
    }

    [Theory]
    [InlineData("100.64.2.10\r\nredirectdrives:i:1", "Administrator", "ok", "ok", 3389)]
    [InlineData("100.64.2.10", "Administrator", "id\nline", "ok", 3389)]
    [InlineData("100.64.2.10", "Administrator", "ok", "name\r\nline", 3389)]
    [InlineData("100.64.2.10", "Administrator", "ok", "ok", 0)]
    [InlineData("100.64.2.10", "Administrator", "ok", "ok", 70000)]
    public void TryBuild_RejectsInjectionInOtherFieldsAndInvalidPorts(
        string host,
        string username,
        string instanceId,
        string displayName,
        int port)
    {
        var req = new HelperRdpLaunchRequest
        {
            InstanceId = instanceId,
            DisplayName = displayName,
            Host = host,
            Port = port,
            Username = username,
        };

        Assert.False(SanitizedRdpBuilder.TryBuild(req, out _, out _));
    }
}
