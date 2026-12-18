using Dktx.Helper.Core;
using Xunit;

namespace Dktx.Helper.Core.Tests;

public sealed class UserOnlyDirectorySecurityTests : IDisposable
{
    private readonly string _tempDir;

    public UserOnlyDirectorySecurityTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"dktx-dirsec-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public void AuditAclGrants_PassesStrictCurrentUserOnlyAndRejectsBroadOrInheritedGrants()
    {
        var currentUser = "WORKSTATION\\owner";
        var currentSid = "S-1-5-21-1000-2000-3000-1001";

        var strictReport = UserOnlyDirectorySecurity.AuditAclGrants(
            @"AppData\Local\HVR-Remote",
            [
                new AclGrantEntry(currentUser, "FullControl", IsInherited: false, IsDeny: false),
            ],
            currentUser,
            currentSid,
            exists: true);

        Assert.True(strictReport.UserOnly);
        Assert.True(strictReport.Ok);
        Assert.Empty(strictReport.Issues);

        var broadReport = UserOnlyDirectorySecurity.AuditAclGrants(
            @"Shared\HVR-Remote",
            [
                new AclGrantEntry(currentUser, "FullControl", IsInherited: false, IsDeny: false),
                new AclGrantEntry("BUILTIN\\Users", "ReadAndExecute", IsInherited: true, IsDeny: false),
                new AclGrantEntry("Everyone", "Read", IsInherited: false, IsDeny: false),
                new AclGrantEntry("BUILTIN\\Administrators", "FullControl", IsInherited: false, IsDeny: false),
                new AclGrantEntry("WORKSTATION\\other", "Modify", IsInherited: false, IsDeny: false),
            ],
            currentUser,
            currentSid,
            exists: true);

        Assert.False(broadReport.UserOnly);
        Assert.False(broadReport.Ok);
        Assert.Contains(broadReport.Issues, i => i.Contains("Inherited rule", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(broadReport.Issues, i => i.Contains("BUILTIN\\Users", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(broadReport.Issues, i => i.Contains("Everyone", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(broadReport.Issues, i => i.Contains("BUILTIN\\Administrators", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(broadReport.Issues, i => i.Contains("other", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void EnsureUserOnlyDirectory_Audit_And_EraseLocalDataDirectory_Roundtrip()
    {
        var vaultDir = Path.Combine(_tempDir, "HVR-Remote");
        UserOnlyDirectorySecurity.EnsureUserOnlyDirectory(vaultDir);

        var configFile = Path.Combine(vaultDir, "helper-config.json");
        var subDir = Path.Combine(vaultDir, "cache");
        Directory.CreateDirectory(subDir);
        File.WriteAllText(configFile, "{\"secret\":\"demo\"}");
        File.WriteAllText(Path.Combine(subDir, "session.bin"), "token-bytes");

        UserOnlyDirectorySecurity.EnsureUserOnlyDirectory(vaultDir);
        var audit = UserOnlyDirectorySecurity.AuditDirectory(vaultDir);

        Assert.True(audit.Exists);
        Assert.True(audit.UserOnly, string.Join(" | ", audit.Issues));
        Assert.Empty(audit.Issues);

        var removed = UserOnlyDirectorySecurity.EraseLocalDataDirectory(vaultDir);
        Assert.True(removed >= 2);
        Assert.False(File.Exists(configFile));
        Assert.False(Directory.Exists(subDir));
    }
}
