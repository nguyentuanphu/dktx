using Dktx.Helper.Core;
using Xunit;

namespace Dktx.Helper.Core.Tests;

public sealed class UriProtocolParserTests
{
    [Fact]
    public void Parse_ValidRdpUri_ExtractsValidatedFields()
    {
        var uri = "dktx://rdp?instanceId=oci-win-1&displayName=Windows%20Game%20Host&host=100.64.22.10&port=3389&username=Administrator&fullScreen=true";
        var parsed = UriProtocolParser.Parse(uri);

        Assert.Equal(DktxUriAction.Rdp, parsed.Action);
        Assert.NotNull(parsed.RdpRequest);
        Assert.Null(parsed.SshRequest);
        Assert.Equal("oci-win-1", parsed.RdpRequest!.InstanceId);
        Assert.Equal("Windows Game Host", parsed.RdpRequest.DisplayName);
        Assert.Equal("100.64.22.10", parsed.RdpRequest.Host);
        Assert.Equal(3389, parsed.RdpRequest.Port);
        Assert.Equal("Administrator", parsed.RdpRequest.Username);
        Assert.True(parsed.RdpRequest.FullScreen);
    }

    [Fact]
    public void Parse_ValidSshUri_AppliesDefaultsAndExtractsFields()
    {
        var uri = "dktx://ssh?instanceId=oci-lin-1&displayName=Edge%20Node&host=edge.tail123.ts.net&username=ubuntu&keyId=key-abc";
        var parsed = UriProtocolParser.Parse(uri);

        Assert.Equal(DktxUriAction.Ssh, parsed.Action);
        Assert.NotNull(parsed.SshRequest);
        Assert.Null(parsed.RdpRequest);
        Assert.Equal("edge.tail123.ts.net", parsed.SshRequest!.Host);
        Assert.Equal(22, parsed.SshRequest.Port);
        Assert.Equal("ubuntu", parsed.SshRequest.Username);
        Assert.Equal("key-abc", parsed.SshRequest.KeyId);
        Assert.Equal(120, parsed.SshRequest.Cols);
        Assert.Equal(36, parsed.SshRequest.Rows);
    }

    [Theory]
    [InlineData("http://rdp?host=100.64.1.1&username=admin")]
    [InlineData("dktx://exec?host=100.64.1.1&username=admin")]
    [InlineData("dktx://rdp?host=8.8.8.8&username=Administrator")]
    [InlineData("dktx://ssh?host=evil.example.com&username=ubuntu")]
    [InlineData("dktx://rdp?host=127.0.0.1&username=Administrator")]
    [InlineData("dktx://rdp/../../evil?host=100.64.1.1&username=Administrator")]
    [InlineData("dktx://user@rdp?host=100.64.1.1&username=Administrator")]
    [InlineData("dktx://rdp?host=100.64.1.1&username=Administrator#frag")]
    [InlineData("dktx://rdp?host=100.64.1.1&username=admin%0d%0apassword%2051:b:1234")]
    [InlineData("dktx://rdp?host=100.64.1.1&port=99999&username=Administrator")]
    [InlineData("dktx://ssh?host=100.64.1.1&username=ubuntu&cols=1000")]
    [InlineData("dktx://ssh?host=100.64.1.1&username=ubuntu&host=100.64.1.2")]
    [InlineData("dktx://rdp?host=100.64.1.1&username=admin&fullScreen=maybe")]
    [InlineData("")]
    public void TryParse_RejectsMalformedOrUnsafeUris(string rawUri)
    {
        var ok = UriProtocolParser.TryParse(rawUri, out var parsed, out var error);
        Assert.False(ok);
        Assert.Null(parsed);
        Assert.NotNull(error);
    }
}
