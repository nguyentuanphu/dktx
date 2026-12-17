using Dktx.Helper.Core;
using Xunit;

namespace Dktx.Helper.Core.Tests;

public sealed class SshSessionBridgeTests
{
    [Fact]
    public async Task OpenAsync_BlocksPublicInternetIpBeforeDialing()
    {
        var req = new HelperSshConnectRequest
        {
            Host = "8.8.8.8",
            Port = 22,
            Username = "ubuntu",
        };

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            SshSessionBridge.OpenAsync(req, ephemeralPasswordOrPassphrase: "ephemeral-secret"));
    }

    [Fact]
    public async Task OpenAsync_RejectsMissingCredentialsAndUnknownKeyId()
    {
        var tempVaultFile = Path.Combine(Path.GetTempPath(), $"dktx-ssh-test-{Guid.NewGuid():N}.json");
        var vault = new LocalKeyVault(tempVaultFile, new IdentityProtector());

        var noAuthReq = new HelperSshConnectRequest
        {
            Host = "100.64.5.5",
            Port = 22,
            Username = "ubuntu",
        };
        await Assert.ThrowsAsync<InvalidOperationException>(() => SshSessionBridge.OpenAsync(noAuthReq, vault));

        var missingKeyReq = new HelperSshConnectRequest
        {
            Host = "100.64.5.5",
            Port = 22,
            Username = "ubuntu",
            KeyId = "non-existent-key",
        };
        await Assert.ThrowsAsync<KeyNotFoundException>(() => SshSessionBridge.OpenAsync(missingKeyReq, vault));
    }

    [Fact]
    public async Task OpenLocalPortForwardAsync_BlocksPublicIpAndInvalidRemotePorts()
    {
        var badIp = new HelperAdminTunnelRequest
        {
            Host = "8.8.8.8",
            SshPort = 22,
            Username = "ubuntu",
            RemoteAdminPort = 8095,
        };
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            SshSessionBridge.OpenLocalPortForwardAsync(badIp, ephemeralPasswordOrPassphrase: "ephemeral-secret"));

        var badPort = new HelperAdminTunnelRequest
        {
            Host = "100.64.5.5",
            SshPort = 22,
            Username = "ubuntu",
            RemoteAdminPort = 70000,
        };
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            SshSessionBridge.OpenLocalPortForwardAsync(badPort, ephemeralPasswordOrPassphrase: "ephemeral-secret"));
    }

    private sealed class IdentityProtector : ISecretProtector
    {
        public byte[] Protect(byte[] plaintext) => [.. plaintext];
        public byte[] Unprotect(byte[] protectedData) => [.. protectedData];
    }
}
