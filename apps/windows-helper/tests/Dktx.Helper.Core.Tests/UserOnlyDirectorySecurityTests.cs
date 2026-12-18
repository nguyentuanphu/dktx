using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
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

    [Fact]
    public void AuditAclGrants_RejectsWrongDirectoryOwner()
    {
        var currentUser = "WORKSTATION\\owner";
        var currentSid = "S-1-5-21-1000-2000-3000-1001";

        var wrongOwnerReport = UserOnlyDirectorySecurity.AuditAclGrants(
            @"AppData\Local\HVR-Remote",
            [
                new AclGrantEntry(currentUser, "FullControl", IsInherited: false, IsDeny: false),
            ],
            currentUser,
            currentSid,
            exists: true,
            ownerAccount: "BUILTIN\\Administrators",
            ownerSid: "S-1-5-32-544");

        Assert.False(wrongOwnerReport.UserOnly);
        Assert.False(wrongOwnerReport.Ok);
        Assert.Contains(wrongOwnerReport.Issues, i => i.Contains("Directory owner", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void EraseLocalDataDirectory_UnlinksJunctionsAndSymlinksWithoutTouchingTargets()
    {
        var outsideDir = Path.Combine(_tempDir, "outside-precious");
        var outsideFile = Path.Combine(outsideDir, "keep.txt");
        Directory.CreateDirectory(outsideDir);
        File.WriteAllText(outsideFile, "MUST-SURVIVE");

        var vaultDir = Path.Combine(_tempDir, "HVR-Vault");
        Directory.CreateDirectory(vaultDir);
        var innerFile = Path.Combine(vaultDir, "settings.json");
        File.WriteAllText(innerFile, "{\"local\":true}");

        var linkedSubDir = Path.Combine(vaultDir, "linked-outside");
        CreateDirectoryLinkSafe(linkedSubDir, outsideDir);

        string? linkedFile = null;
        if (!OperatingSystem.IsWindows())
        {
            linkedFile = Path.Combine(vaultDir, "linked-file.txt");
            File.CreateSymbolicLink(linkedFile, outsideFile);
        }

        var removed = UserOnlyDirectorySecurity.EraseLocalDataDirectory(vaultDir);
        Assert.True(removed >= 1);
        Assert.False(File.Exists(innerFile));
        Assert.False(Directory.Exists(linkedSubDir));
        if (linkedFile is not null)
        {
            Assert.False(File.Exists(linkedFile));
        }

        Assert.True(Directory.Exists(outsideDir));
        Assert.True(File.Exists(outsideFile));
        Assert.Equal("MUST-SURVIVE", File.ReadAllText(outsideFile));
    }

    [Fact]
    public void AuditAndTryEnsure_DetectsMissingWriteDacWithoutCrashing()
    {
        var lockedDir = Path.Combine(_tempDir, "locked-folder");
        Directory.CreateDirectory(lockedDir);

        if (OperatingSystem.IsWindows())
        {
            TestMissingWriteDacOnWindows(lockedDir);
            return;
        }

        try
        {
            // Non-owner-only permissions on POSIX should fail AuditDirectory cleanly
            File.SetUnixFileMode(
                lockedDir,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
                UnixFileMode.GroupRead | UnixFileMode.OtherRead);
            var badAudit = UserOnlyDirectorySecurity.AuditDirectory(lockedDir);
            Assert.False(badAudit.UserOnly);

            var ok = UserOnlyDirectorySecurity.TryEnsureUserOnlyDirectory(lockedDir, out var repaired, out var errEn, out var errVi);
            Assert.True(ok, $"{errEn} {errVi}");
            Assert.True(repaired.UserOnly);
        }
        finally
        {
            File.SetUnixFileMode(
                lockedDir,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void TestMissingWriteDacOnWindows(string lockedDir)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var userSid = identity.User!;
        var dirInfo = new DirectoryInfo(lockedDir);
        try
        {
            // Strip ChangePermissions (WRITE_DAC) so ACL is Modify-only without WRITE_DAC
            var modOnly = dirInfo.GetAccessControl();
            modOnly.SetOwner(userSid);
            modOnly.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (FileSystemAccessRule rule in modOnly.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                modOnly.RemoveAccessRuleSpecific(rule);
            }
            modOnly.ResetAccessRule(new FileSystemAccessRule(
                userSid,
                FileSystemRights.Modify,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            dirInfo.SetAccessControl(modOnly);

            var auditNoDac = UserOnlyDirectorySecurity.AuditDirectory(lockedDir);
            Assert.False(auditNoDac.UserOnly);
            Assert.Contains(auditNoDac.Issues, i => i.Contains("WRITE_DAC", StringComparison.OrdinalIgnoreCase));

            // Repairing as owner works without needing WRITE_OWNER, and blocked/junction paths return EN/VI errors without throwing
            Assert.True(UserOnlyDirectorySecurity.TryEnsureUserOnlyDirectory(lockedDir, out var fixedReport, out _, out _));
            Assert.True(fixedReport.UserOnly);

            var junctionBlocked = Path.Combine(lockedDir, "junction-blocked");
            CreateDirectoryLinkSafe(junctionBlocked, Path.GetTempPath().TrimEnd('\\'));
            try
            {
                var tryOk = UserOnlyDirectorySecurity.TryEnsureUserOnlyDirectory(junctionBlocked, out var blockedReport, out var errEn, out var errVi);
                Assert.False(tryOk);
                Assert.False(blockedReport.UserOnly);
                Assert.False(string.IsNullOrWhiteSpace(errEn));
                Assert.False(string.IsNullOrWhiteSpace(errVi));
            }
            finally
            {
                if (Directory.Exists(junctionBlocked))
                {
                    Directory.Delete(junctionBlocked, recursive: false);
                }
            }
        }
        finally
        {
            // Owner implicitly holds WRITE_DAC to restore full permissions for temp dir cleanup.
            try
            {
                var restore = new DirectorySecurity();
                restore.SetOwner(userSid);
                restore.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                restore.ResetAccessRule(new FileSystemAccessRule(
                    userSid,
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
                dirInfo.SetAccessControl(restore);
            }
            catch
            {
                // Ignore cleanup edge cases on restricted runners.
            }
        }
    }

    private static void CreateDirectoryLinkSafe(string linkPath, string targetPath)
    {
        if (OperatingSystem.IsWindows())
        {
            // Directory junctions do not require admin/Developer Mode on Windows.
            var psi = new ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = $"/d /c mklink /J \"{linkPath}\" \"{targetPath}\"",
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            using var p = Process.Start(psi)!;
            p.WaitForExit(5000);
            Assert.Equal(0, p.ExitCode);
            return;
        }

        Directory.CreateSymbolicLink(linkPath, targetPath);
    }

    [Fact]
    public void MigrateLegacyServerDataIfNeeded_MigratesAllServerFilesOnFirstStartAndIsIdempotent()
    {
        var wsRoot = Path.Combine(_tempDir, "legacy-ws");
        var legacyDataDir = Path.Combine(wsRoot, "data");
        var serverDataDir = Path.Combine(_tempDir, "HVR-Remote", "server-data");
        Directory.CreateDirectory(legacyDataDir);

        File.WriteAllText(Path.Combine(legacyDataDir, "dktx.sqlite"), "sqlite-main-bytes");
        File.WriteAllText(Path.Combine(legacyDataDir, "dktx.sqlite-wal"), "wal-bytes");
        File.WriteAllText(Path.Combine(legacyDataDir, "dktx.sqlite-shm"), "shm-bytes");
        File.WriteAllText(Path.Combine(legacyDataDir, "master.key"), "master-key-bytes");
        File.WriteAllText(Path.Combine(legacyDataDir, "bootstrap.token"), "bootstrap-token-bytes");

        var firstRun = UserOnlyDirectorySecurity.MigrateLegacyServerDataIfNeeded(legacyDataDir, serverDataDir);
        Assert.True(firstRun.Migrated, $"{firstRun.WarningEn} | {firstRun.WarningVi}");
        Assert.False(firstRun.Failed);
        Assert.Equal(5, firstRun.MigratedFileCount);
        Assert.Null(firstRun.WarningEn);
        Assert.Null(firstRun.WarningVi);

        Assert.Equal("sqlite-main-bytes", File.ReadAllText(Path.Combine(serverDataDir, "dktx.sqlite")));
        Assert.Equal("wal-bytes", File.ReadAllText(Path.Combine(serverDataDir, "dktx.sqlite-wal")));
        Assert.Equal("shm-bytes", File.ReadAllText(Path.Combine(serverDataDir, "dktx.sqlite-shm")));
        Assert.Equal("master-key-bytes", File.ReadAllText(Path.Combine(serverDataDir, "master.key")));
        Assert.Equal("bootstrap-token-bytes", File.ReadAllText(Path.Combine(serverDataDir, "bootstrap.token")));
        Assert.False(Directory.Exists(legacyDataDir));

        // Second start: even if an unexpected legacy file appears, existing initialized server-data is never overwritten
        Directory.CreateDirectory(legacyDataDir);
        File.WriteAllText(Path.Combine(legacyDataDir, "dktx.sqlite"), "stale-overwrite-attempt");
        var secondRun = UserOnlyDirectorySecurity.MigrateLegacyServerDataIfNeeded(legacyDataDir, serverDataDir);
        Assert.False(secondRun.Migrated);
        Assert.False(secondRun.Failed);
        Assert.Equal("sqlite-main-bytes", File.ReadAllText(Path.Combine(serverDataDir, "dktx.sqlite")));
    }

    [Fact]
    public void MigrateLegacyServerDataIfNeeded_WhenLockedOrSymlink_KeepsOldFolderAndReturnsEnViWarnings()
    {
        var wsRoot = Path.Combine(_tempDir, "fail-ws");
        var legacyDataDir = Path.Combine(wsRoot, "data");
        var serverDataDir = Path.Combine(_tempDir, "HVR-Remote-Fail", "server-data");
        Directory.CreateDirectory(legacyDataDir);

        var dbPath = Path.Combine(legacyDataDir, "dktx.sqlite");
        var keyPath = Path.Combine(legacyDataDir, "master.key");
        File.WriteAllText(dbPath, "sqlite-existing");
        File.WriteAllText(keyPath, "master-existing");

        // Hold exclusive read/write lock on master.key after dktx.sqlite succeeds to force partial-stage rollback
        using (var exclusiveLock = new FileStream(keyPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            var blocked = UserOnlyDirectorySecurity.MigrateLegacyServerDataIfNeeded(legacyDataDir, serverDataDir);
            Assert.False(blocked.Migrated);
            Assert.True(blocked.Failed);
            Assert.False(string.IsNullOrWhiteSpace(blocked.WarningEn));
            Assert.False(string.IsNullOrWhiteSpace(blocked.WarningVi));
            Assert.Contains("untouched", blocked.WarningEn, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("giữ nguyên", blocked.WarningVi, StringComparison.OrdinalIgnoreCase);

            // Both legacy files remain and destination contains zero partial/stale files
            Assert.True(File.Exists(dbPath));
            Assert.True(File.Exists(keyPath));
            Assert.False(File.Exists(Path.Combine(serverDataDir, "dktx.sqlite")));
            Assert.False(File.Exists(Path.Combine(serverDataDir, "master.key")));
            if (Directory.Exists(serverDataDir))
            {
                Assert.Empty(Directory.GetFiles(serverDataDir, ".migrate-*"));
            }
        }

        // Symlink / junction guard refuses symlinked legacy data folder without copying target data
        var outsideDir = Path.Combine(_tempDir, "outside-legacy-target");
        Directory.CreateDirectory(outsideDir);
        File.WriteAllText(Path.Combine(outsideDir, "master.key"), "outside-secret");

        var linkedLegacyDir = Path.Combine(_tempDir, "linked-ws", "data");
        Directory.CreateDirectory(Path.GetDirectoryName(linkedLegacyDir)!);
        CreateDirectoryLinkSafe(linkedLegacyDir, outsideDir);

        var symlinkTargetDir = Path.Combine(_tempDir, "HVR-Remote-Symlink", "server-data");
        var symlinkBlocked = UserOnlyDirectorySecurity.MigrateLegacyServerDataIfNeeded(linkedLegacyDir, symlinkTargetDir);
        Assert.False(symlinkBlocked.Migrated);
        Assert.True(symlinkBlocked.Failed);
        Assert.False(string.IsNullOrWhiteSpace(symlinkBlocked.WarningEn));
        Assert.False(string.IsNullOrWhiteSpace(symlinkBlocked.WarningVi));
        Assert.False(File.Exists(Path.Combine(symlinkTargetDir, "master.key")));
        Assert.Equal("outside-secret", File.ReadAllText(Path.Combine(outsideDir, "master.key")));

        // Clean up junction safely without touching outsideDir
        UserOnlyDirectorySecurity.EraseLocalDataDirectory(linkedLegacyDir);
        Assert.True(File.Exists(Path.Combine(outsideDir, "master.key")));
    }
}
