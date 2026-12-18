using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Dktx.Helper.Core;

public sealed record AclGrantEntry(
    string Identity,
    string Rights,
    bool IsInherited,
    bool IsDeny);

public sealed record FolderSecurityReport(
    bool Ok,
    string DirectoryPath,
    bool Exists,
    bool UserOnly,
    string Summary,
    IReadOnlyList<string> Issues);

public sealed record LegacyServerDataMigrationResult(
    bool Migrated,
    bool Failed,
    int MigratedFileCount,
    string? WarningEn,
    string? WarningVi);

/// <summary>
/// Enforces and audits user-only filesystem permissions for HVR.exe's local app data folder,
/// plus clean deletion of persisted local state.
/// </summary>
public static class UserOnlyDirectorySecurity
{
    private static readonly HashSet<string> BroadPrincipals = new(StringComparer.OrdinalIgnoreCase)
    {
        "Everyone",
        "Users",
        "BUILTIN\\Users",
        "Authenticated Users",
        "NT AUTHORITY\\Authenticated Users",
        "Guests",
        "BUILTIN\\Guests",
        "Interactive",
        "NT AUTHORITY\\Interactive",
        "All Application Packages",
        "APPLICATION PACKAGE AUTHORITY\\ALL APPLICATION PACKAGES",
        "Administrators",
        "BUILTIN\\Administrators",
    };

    /// <summary>
    /// Pure cross-platform evaluator confirming ACE entries allow access strictly to the current user
    /// (with no broad groups, inherited non-user rules, or other local accounts).
    /// </summary>
    public static FolderSecurityReport AuditAclGrants(
        string directoryPath,
        IReadOnlyList<AclGrantEntry> grants,
        string? currentUserAccount,
        string? currentUserSid = null,
        bool exists = true,
        string? ownerAccount = null,
        string? ownerSid = null)
    {
        var issues = new List<string>();
        var sawCurrentUserAllow = false;
        var cleanAccount = currentUserAccount?.Trim() ?? string.Empty;
        var shortAccount = cleanAccount.Contains('\\')
            ? cleanAccount.Split('\\').Last()
            : cleanAccount;

        if (!string.IsNullOrWhiteSpace(ownerSid) || !string.IsNullOrWhiteSpace(ownerAccount))
        {
            var ownerMatchesSid = !string.IsNullOrWhiteSpace(currentUserSid) &&
                                  !string.IsNullOrWhiteSpace(ownerSid) &&
                                  string.Equals(ownerSid.Trim(), currentUserSid.Trim(), StringComparison.OrdinalIgnoreCase);
            var cleanOwner = ownerAccount?.Trim() ?? string.Empty;
            var shortOwner = cleanOwner.Contains('\\') ? cleanOwner.Split('\\').Last() : cleanOwner;
            var ownerMatchesName = !string.IsNullOrWhiteSpace(cleanAccount) &&
                                   !string.IsNullOrWhiteSpace(cleanOwner) &&
                                   (string.Equals(cleanOwner, cleanAccount, StringComparison.OrdinalIgnoreCase) ||
                                    (!string.IsNullOrWhiteSpace(shortAccount) &&
                                     string.Equals(shortOwner, shortAccount, StringComparison.OrdinalIgnoreCase)));
            if (!ownerMatchesSid && !ownerMatchesName)
            {
                var displayOwner = !string.IsNullOrWhiteSpace(cleanOwner) ? cleanOwner : ownerSid!;
                issues.Add($"Directory owner '{displayOwner}' is not the current user ('{cleanAccount}'). / Chủ sở hữu thư mục không phải user hiện tại.");
            }
        }

        foreach (var grant in grants)
        {
            var identity = grant.Identity?.Trim() ?? string.Empty;
            var shortId = identity.Contains('\\') ? identity.Split('\\').Last() : identity;

            if (grant.IsDeny)
            {
                issues.Add($"Explicit deny rule present for '{identity}'.");
                continue;
            }

            if (grant.IsInherited)
            {
                issues.Add($"Inherited rule present from parent directory for '{identity}'.");
            }

            if (BroadPrincipals.Contains(identity) || BroadPrincipals.Contains(shortId))
            {
                issues.Add($"Group '{identity}' holds access ({grant.Rights}); folder must be strictly user-only.");
                continue;
            }

            var matchesSid = !string.IsNullOrWhiteSpace(currentUserSid) &&
                             string.Equals(identity, currentUserSid.Trim(), StringComparison.OrdinalIgnoreCase);
            var matchesAccount = !string.IsNullOrWhiteSpace(cleanAccount) &&
                                 (string.Equals(identity, cleanAccount, StringComparison.OrdinalIgnoreCase) ||
                                  (!string.IsNullOrWhiteSpace(shortAccount) &&
                                   string.Equals(shortId, shortAccount, StringComparison.OrdinalIgnoreCase)));

            if (matchesSid || matchesAccount)
            {
                sawCurrentUserAllow = true;
            }
            else
            {
                issues.Add($"Non-owner account '{identity}' holds ACL grant ({grant.Rights}).");
            }
        }

        if (!sawCurrentUserAllow)
        {
            issues.Add("Current Windows user does not have an explicit allow grant.");
        }

        var userOnly = exists && issues.Count == 0;
        var summary = grants.Count == 0
            ? "No ACL entries verified"
            : string.Join("; ", grants.Select(g => $"{g.Identity}:({g.Rights})"));

        return new FolderSecurityReport(
            Ok: userOnly,
            DirectoryPath: directoryPath,
            Exists: exists,
            UserOnly: userOnly,
            Summary: summary,
            Issues: issues);
    }

    public static readonly string[] LegacyServerDataFileNames =
    [
        "dktx.sqlite",
        "dktx.sqlite-wal",
        "dktx.sqlite-shm",
        "master.key",
        "bootstrap.token",
    ];

    public static bool IsReparsePointOrSymlink(FileSystemInfo info)
    {
        if (info.LinkTarget is not null)
        {
            return true;
        }

        // On Windows, a non-existent FileSystemInfo returns Attributes == (FileAttributes)(-1),
        // which has the ReparsePoint bit set.
        if (!info.Exists)
        {
            return false;
        }

        var attrs = info.Attributes;
        return attrs != (FileAttributes)(-1) && (attrs & FileAttributes.ReparsePoint) != 0;
    }

    public static void EnsurePathContainedUnderRoot(string rootFullPath, string targetFullPath)
    {
        var normalizedRoot = rootFullPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var normalizedTarget = Path.GetFullPath(targetFullPath);
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (string.Equals(normalizedTarget, normalizedRoot, comparison))
        {
            return;
        }
        if (!normalizedTarget.StartsWith(normalizedRoot + Path.DirectorySeparatorChar, comparison))
        {
            throw new UnauthorizedAccessException($"Refusing path outside local data folder: '{normalizedTarget}'.");
        }
    }

    /// <summary>
    /// On first start against a managed user-local <paramref name="targetServerDataDir"/>, migrates
    /// legacy workspace server state (<c>dktx.sqlite</c>, <c>-wal</c>, <c>-shm</c>, <c>master.key</c>,
    /// <c>bootstrap.token</c>) atomically and cleans up migrated legacy files.
    /// If migration fails, the old folder is kept untouched and an EN/VI warning is returned.
    /// </summary>
    public static LegacyServerDataMigrationResult MigrateLegacyServerDataIfNeeded(
        string? legacyServerDataDir,
        string targetServerDataDir)
    {
        if (string.IsNullOrWhiteSpace(legacyServerDataDir) || string.IsNullOrWhiteSpace(targetServerDataDir))
        {
            return new LegacyServerDataMigrationResult(false, false, 0, null, null);
        }

        var srcRoot = Path.GetFullPath(legacyServerDataDir)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var dstRoot = Path.GetFullPath(targetServerDataDir)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (string.Equals(srcRoot, dstRoot, comparison))
        {
            return new LegacyServerDataMigrationResult(false, false, 0, null, null);
        }

        var srcDirInfo = new DirectoryInfo(srcRoot);
        if (IsReparsePointOrSymlink(srcDirInfo))
        {
            return new LegacyServerDataMigrationResult(
                false,
                true,
                0,
                $"Refused to migrate legacy server data because '{srcRoot}' is a symbolic link or junction. The old folder was kept untouched.",
                $"Từ chối chuyển dữ liệu server cũ vì '{srcRoot}' là symlink hoặc junction. Thư mục cũ vẫn được giữ nguyên.");
        }

        if (!srcDirInfo.Exists)
        {
            return new LegacyServerDataMigrationResult(false, false, 0, null, null);
        }

        var filesToMigrate = new List<(string FileName, string SrcPath)>();
        foreach (var fileName in LegacyServerDataFileNames)
        {
            var srcPath = Path.GetFullPath(Path.Combine(srcRoot, fileName));
            EnsurePathContainedUnderRoot(srcRoot, srcPath);
            var fi = new FileInfo(srcPath);
            if (IsReparsePointOrSymlink(fi))
            {
                return new LegacyServerDataMigrationResult(
                    false,
                    true,
                    0,
                    $"Refused to migrate legacy server file '{srcPath}' because it is a symbolic link. The old folder '{srcRoot}' was kept untouched.",
                    $"Từ chối chuyển file dữ liệu server cũ '{srcPath}' vì là symbolic link. Thư mục cũ '{srcRoot}' vẫn được giữ nguyên.");
            }

            if (fi.Exists)
            {
                filesToMigrate.Add((fileName, srcPath));
            }
        }

        if (filesToMigrate.Count == 0)
        {
            return new LegacyServerDataMigrationResult(false, false, 0, null, null);
        }

        if (File.Exists(dstRoot))
        {
            return new LegacyServerDataMigrationResult(
                false,
                true,
                0,
                $"Could not migrate legacy server data from '{srcRoot}' because destination '{dstRoot}' is occupied by a file. The old folder was kept untouched.",
                $"Không thể chuyển dữ liệu server cũ từ '{srcRoot}' vì đường dẫn đích '{dstRoot}' đang là file. Thư mục cũ vẫn được giữ nguyên.");
        }

        var dstDirInfo = new DirectoryInfo(dstRoot);
        if (IsReparsePointOrSymlink(dstDirInfo))
        {
            return new LegacyServerDataMigrationResult(
                false,
                true,
                0,
                $"Refused to migrate legacy server data because destination '{dstRoot}' is a symbolic link or junction. The old folder '{srcRoot}' was kept untouched.",
                $"Từ chối chuyển dữ liệu server cũ vì thư mục đích '{dstRoot}' là symlink hoặc junction. Thư mục cũ '{srcRoot}' vẫn được giữ nguyên.");
        }

        if (File.Exists(Path.Combine(dstRoot, "dktx.sqlite")) ||
            File.Exists(Path.Combine(dstRoot, "master.key")))
        {
            return new LegacyServerDataMigrationResult(false, false, 0, null, null);
        }

        var stagedTemps = new List<(string TempPath, string DstPath)>();
        var movedDestinations = new List<string>();
        var batchId = Guid.NewGuid().ToString("N");

        try
        {
            EnsureUserOnlyDirectory(dstRoot);

            foreach (var (fileName, srcPath) in filesToMigrate)
            {
                EnsurePathContainedUnderRoot(srcRoot, srcPath);
                var tmpPath = Path.GetFullPath(Path.Combine(dstRoot, $".migrate-{batchId}-{fileName}"));
                var dstPath = Path.GetFullPath(Path.Combine(dstRoot, fileName));
                EnsurePathContainedUnderRoot(dstRoot, tmpPath);
                EnsurePathContainedUnderRoot(dstRoot, dstPath);

                using (var srcStream = new FileStream(srcPath, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (var dstStream = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    srcStream.CopyTo(dstStream);
                    dstStream.Flush(true);
                }

                if (!OperatingSystem.IsWindows())
                {
                    File.SetUnixFileMode(tmpPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                }

                stagedTemps.Add((tmpPath, dstPath));
            }

            foreach (var (tmpPath, dstPath) in stagedTemps)
            {
                EnsurePathContainedUnderRoot(dstRoot, tmpPath);
                EnsurePathContainedUnderRoot(dstRoot, dstPath);
                File.Move(tmpPath, dstPath, overwrite: false);
                movedDestinations.Add(dstPath);
            }

            EnsureUserOnlyDirectory(dstRoot);
        }
        catch (Exception ex)
        {
            foreach (var moved in movedDestinations)
            {
                try
                {
                    if (File.Exists(moved)) WipeAndDeleteFile(moved);
                }
                catch
                {
                    // Best-effort rollback of staged destinations.
                }
            }

            foreach (var (tmpPath, _) in stagedTemps)
            {
                try
                {
                    if (File.Exists(tmpPath)) File.Delete(tmpPath);
                }
                catch
                {
                    // Best-effort cleanup of temp staged files.
                }
            }

            return new LegacyServerDataMigrationResult(
                false,
                true,
                0,
                $"Failed to migrate legacy server data from '{srcRoot}' to '{dstRoot}': {ex.Message}. Your existing folder '{srcRoot}' was kept untouched.",
                $"Không thể chuyển dữ liệu server cũ từ '{srcRoot}' sang '{dstRoot}': {ex.Message}. Thư mục dữ liệu cũ '{srcRoot}' vẫn được giữ nguyên.");
        }

        foreach (var (_, srcPath) in filesToMigrate)
        {
            try
            {
                EnsurePathContainedUnderRoot(srcRoot, srcPath);
                var fi = new FileInfo(srcPath);
                if (fi.Exists && !IsReparsePointOrSymlink(fi))
                {
                    WipeAndDeleteFile(srcPath);
                }
            }
            catch
            {
                // Ignore cleanup failure on legacy copies once target commit succeeded.
            }
        }

        try
        {
            var remainingCheck = new DirectoryInfo(srcRoot);
            if (remainingCheck.Exists &&
                !IsReparsePointOrSymlink(remainingCheck) &&
                !Directory.EnumerateFileSystemEntries(srcRoot).Any())
            {
                Directory.Delete(srcRoot, recursive: false);
            }
        }
        catch
        {
            // Keep folder if unrelated entries or handle lock prevent removing empty directory.
        }

        return new LegacyServerDataMigrationResult(true, false, filesToMigrate.Count, null, null);
    }

    /// <summary>
    /// Non-throwing wrapper around <see cref="EnsureUserOnlyDirectory"/> + <see cref="AuditDirectory"/>
    /// so Helper startup never crashes if folder ACLs/WRITE_DAC cannot be modified immediately.
    /// </summary>
    public static bool TryEnsureUserOnlyDirectory(
        string directoryPath,
        out FolderSecurityReport report,
        out string? errorEn,
        out string? errorVi)
    {
        try
        {
            EnsureUserOnlyDirectory(directoryPath);
            report = AuditDirectory(directoryPath);
            if (!report.UserOnly)
            {
                var detail = report.Issues.Count > 0 ? string.Join(" | ", report.Issues) : report.Summary;
                errorEn = $"Folder '{report.DirectoryPath}' is not strictly user-only: {detail}. Use 'Fix Permissions'.";
                errorVi = $"Thư mục '{report.DirectoryPath}' chưa khóa quyền chỉ cho user hiện tại: {detail}. Hãy bấm 'Sửa quyền ACL'.";
                return false;
            }
            errorEn = null;
            errorVi = null;
            return true;
        }
        catch (Exception ex)
        {
            try
            {
                report = AuditDirectory(directoryPath);
            }
            catch
            {
                report = new FolderSecurityReport(
                    Ok: false,
                    DirectoryPath: Path.GetFullPath(directoryPath),
                    Exists: Directory.Exists(directoryPath),
                    UserOnly: false,
                    Summary: ex.Message,
                    Issues: [ex.Message]);
            }
            errorEn = $"Failed to enforce user-only permissions on '{report.DirectoryPath}': {ex.Message}. Click 'Fix Permissions'.";
            errorVi = $"Không thể áp quyền chỉ dành cho user hiện tại trên '{report.DirectoryPath}': {ex.Message}. Hãy bấm 'Sửa quyền ACL'.";
            return false;
        }
    }

    /// <summary>
    /// Ensures <paramref name="directoryPath"/> exists with user-only permissions and owner
    /// (inheritance stripped + current Windows user owner &amp; SID on Windows; POSIX 0700 elsewhere).
    /// Never follows symbolic links or NTFS junctions.
    /// </summary>
    public static void EnsureUserOnlyDirectory(string directoryPath)
    {
        if (string.IsNullOrWhiteSpace(directoryPath))
        {
            throw new ArgumentException("Directory path is required.", nameof(directoryPath));
        }

        var fullPath = Path.GetFullPath(directoryPath);
        if (Directory.Exists(fullPath))
        {
            var existingDir = new DirectoryInfo(fullPath);
            if (IsReparsePointOrSymlink(existingDir))
            {
                throw new IOException($"Refusing to modify ACL on symbolic link or junction '{fullPath}'.");
            }
        }
        else if (File.Exists(fullPath))
        {
            throw new IOException($"Expected a directory at '{fullPath}', found a file.");
        }
        else
        {
            Directory.CreateDirectory(fullPath);
        }

        if (OperatingSystem.IsWindows())
        {
            ApplyWindowsUserOnlyAcl(fullPath);
            var opts = new EnumerationOptions { IgnoreInaccessible = false, RecurseSubdirectories = false, AttributesToSkip = 0 };
            foreach (var file in new DirectoryInfo(fullPath).EnumerateFiles("*", opts))
            {
                EnsurePathContainedUnderRoot(fullPath, file.FullName);
                if (!IsReparsePointOrSymlink(file))
                {
                    ApplyWindowsUserOnlyFileAcl(file.FullName);
                }
            }
            return;
        }

        File.SetUnixFileMode(
            fullPath,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    /// <summary>
    /// Audits an app-data folder for user-only permissions and ownership cleanly across Windows NTFS and POSIX.
    /// </summary>
    public static FolderSecurityReport AuditDirectory(string directoryPath)
    {
        var fullPath = Path.GetFullPath(directoryPath);
        var dirInfo = new DirectoryInfo(fullPath);
        if (!dirInfo.Exists)
        {
            return new FolderSecurityReport(
                Ok: false,
                DirectoryPath: fullPath,
                Exists: false,
                UserOnly: false,
                Summary: "App data folder does not exist yet / Thư mục dữ liệu chưa tồn tại",
                Issues: ["Folder has not been created yet. / Thư mục chưa được tạo."]);
        }

        if (IsReparsePointOrSymlink(dirInfo))
        {
            return new FolderSecurityReport(
                Ok: false,
                DirectoryPath: fullPath,
                Exists: true,
                UserOnly: false,
                Summary: "Symbolic link or junction detected",
                Issues: ["Data folder must not be a symbolic link or junction. / Thư mục dữ liệu không được là symlink hoặc junction."]);
        }

        if (OperatingSystem.IsWindows())
        {
            return AuditWindowsDirectory(fullPath);
        }

        try
        {
            var mode = File.GetUnixFileMode(fullPath);
            var disallowed =
                UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
                UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
            var issues = new List<string>();
            if ((mode & disallowed) != 0)
            {
                issues.Add($"POSIX mode '{mode}' allows group or world access (expected user-only 0700).");
            }

            return new FolderSecurityReport(
                Ok: issues.Count == 0,
                DirectoryPath: fullPath,
                Exists: true,
                UserOnly: issues.Count == 0,
                Summary: $"POSIX mode {mode}",
                Issues: issues);
        }
        catch (Exception ex)
        {
            return new FolderSecurityReport(
                Ok: false,
                DirectoryPath: fullPath,
                Exists: true,
                UserOnly: false,
                Summary: "Permission check failed",
                Issues: [ex.Message]);
        }
    }

    /// <summary>
    /// Overwrites regular files with zeros and deletes persisted files inside <paramref name="directoryPath"/>.
    /// Symbolic links and junctions are unlinked directly without descending into or zero-filling targets.
    /// </summary>
    public static int EraseLocalDataDirectory(string directoryPath)
    {
        if (string.IsNullOrWhiteSpace(directoryPath))
        {
            return 0;
        }

        var fullPath = Path.GetFullPath(directoryPath);
        var rootInfo = new DirectoryInfo(fullPath);
        if (!rootInfo.Exists)
        {
            return 0;
        }

        if (IsReparsePointOrSymlink(rootInfo))
        {
            Directory.Delete(fullPath, recursive: false);
            return 0;
        }

        return EraseDirectoryContentsSafe(fullPath, fullPath);
    }

    private static int EraseDirectoryContentsSafe(string rootFullPath, string currentDirPath)
    {
        var deleted = 0;
        var opts = new EnumerationOptions
        {
            IgnoreInaccessible = false,
            RecurseSubdirectories = false,
            AttributesToSkip = 0,
        };
        var currentDir = new DirectoryInfo(currentDirPath);

        foreach (var file in currentDir.EnumerateFiles("*", opts))
        {
            EnsurePathContainedUnderRoot(rootFullPath, file.FullName);
            try
            {
                if (IsReparsePointOrSymlink(file))
                {
                    File.Delete(file.FullName);
                    continue;
                }

                WipeAndDeleteFile(file.FullName);
                deleted++;
            }
            catch
            {
                // Continue wiping remaining artifacts cleanly.
            }
        }

        foreach (var subDir in currentDir.EnumerateDirectories("*", opts))
        {
            EnsurePathContainedUnderRoot(rootFullPath, subDir.FullName);
            try
            {
                if (IsReparsePointOrSymlink(subDir))
                {
                    // Remove only the junction/symlink itself — never follow into target directories.
                    Directory.Delete(subDir.FullName, recursive: false);
                    continue;
                }

                deleted += EraseDirectoryContentsSafe(rootFullPath, subDir.FullName);
                Directory.Delete(subDir.FullName, recursive: false);
            }
            catch
            {
                // Ignore locked temp artifacts.
            }
        }

        return deleted;
    }

    private static void WipeAndDeleteFile(string filePath)
    {
        var info = new FileInfo(filePath);
        if (IsReparsePointOrSymlink(info))
        {
            File.Delete(filePath);
            return;
        }

        try
        {
            if (info.Exists && info.Length is > 0 and <= 8 * 1024 * 1024)
            {
                using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Write, FileShare.None);
                var zero = new byte[Math.Min((int)info.Length, 4096)];
                var remaining = info.Length;
                while (remaining > 0)
                {
                    var chunk = (int)Math.Min(zero.Length, remaining);
                    fs.Write(zero, 0, chunk);
                    remaining -= chunk;
                }
                fs.Flush(true);
            }
        }
        catch
        {
            // Fall through to File.Delete even if zero-fill fails.
        }

        File.SetAttributes(filePath, FileAttributes.Normal);
        File.Delete(filePath);
    }

    [SupportedOSPlatform("windows")]
    private static void ApplyWindowsUserOnlyAcl(string directoryPath)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var userSid = identity.User
            ?? throw new InvalidOperationException("Unable to determine current Windows user SID.");

        var dirInfo = new DirectoryInfo(directoryPath);
        if (IsReparsePointOrSymlink(dirInfo))
        {
            throw new IOException($"Refusing to apply ACL to symbolic link or junction '{directoryPath}'.");
        }

        var security = dirInfo.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
        var currentOwner = security.GetOwner(typeof(SecurityIdentifier));
        var needOwnerChange = !userSid.Equals(currentOwner);
        var aclToWrite = needOwnerChange
            ? security
            : dirInfo.GetAccessControl(AccessControlSections.Access);

        if (needOwnerChange)
        {
            aclToWrite.SetOwner(userSid);
        }

        aclToWrite.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (FileSystemAccessRule existing in aclToWrite.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            aclToWrite.RemoveAccessRuleSpecific(existing);
        }

        aclToWrite.ResetAccessRule(new FileSystemAccessRule(
            userSid,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        dirInfo.SetAccessControl(aclToWrite);
    }

    [SupportedOSPlatform("windows")]
    private static void ApplyWindowsUserOnlyFileAcl(string filePath)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var userSid = identity.User;
        if (userSid is null)
        {
            return;
        }

        var fileInfo = new FileInfo(filePath);
        if (IsReparsePointOrSymlink(fileInfo))
        {
            return;
        }

        var security = fileInfo.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
        var currentOwner = security.GetOwner(typeof(SecurityIdentifier));
        var needOwnerChange = !userSid.Equals(currentOwner);
        var aclToWrite = needOwnerChange
            ? security
            : fileInfo.GetAccessControl(AccessControlSections.Access);

        if (needOwnerChange)
        {
            aclToWrite.SetOwner(userSid);
        }

        aclToWrite.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (FileSystemAccessRule existing in aclToWrite.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            aclToWrite.RemoveAccessRuleSpecific(existing);
        }

        aclToWrite.ResetAccessRule(new FileSystemAccessRule(
            userSid,
            FileSystemRights.FullControl,
            AccessControlType.Allow));
        fileInfo.SetAccessControl(aclToWrite);
    }

    [SupportedOSPlatform("windows")]
    private static FolderSecurityReport AuditWindowsDirectory(string directoryPath)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var currentUserSid = identity.User?.Value;
        var currentUserName = identity.Name;

        var dirInfo = new DirectoryInfo(directoryPath);
        FileSystemSecurity security;
        try
        {
            security = dirInfo.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PrivilegeNotHeldException)
        {
            return new FolderSecurityReport(
                Ok: false,
                DirectoryPath: directoryPath,
                Exists: true,
                UserOnly: false,
                Summary: "Missing ACL read/write permission (READ_CONTROL/WRITE_DAC)",
                Issues: [$"Cannot read or modify folder ACL/owner: {ex.Message} / Thiếu quyền đọc hoặc chỉnh ACL thư mục."]);
        }

        var ownerRef = security.GetOwner(typeof(SecurityIdentifier));
        var ownerSid = ownerRef?.Value;
        string? ownerAccount = null;
        if (ownerRef is not null)
        {
            try
            {
                ownerAccount = ownerRef.Translate(typeof(NTAccount)).Value;
            }
            catch
            {
                ownerAccount = ownerSid;
            }
        }

        var rules = security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier));
        var grants = new List<AclGrantEntry>();

        foreach (FileSystemAccessRule rule in rules)
        {
            string principalName;
            try
            {
                principalName = rule.IdentityReference.Translate(typeof(NTAccount)).Value;
            }
            catch
            {
                principalName = rule.IdentityReference.Value;
            }

            if (!string.IsNullOrEmpty(currentUserSid) &&
                string.Equals(rule.IdentityReference.Value, currentUserSid, StringComparison.OrdinalIgnoreCase))
            {
                principalName = string.IsNullOrWhiteSpace(currentUserName) ? rule.IdentityReference.Value : currentUserName;
            }

            grants.Add(new AclGrantEntry(
                Identity: principalName,
                Rights: rule.FileSystemRights.ToString(),
                IsInherited: rule.IsInherited,
                IsDeny: rule.AccessControlType == AccessControlType.Deny));
        }

        var report = AuditAclGrants(
            directoryPath,
            grants,
            currentUserAccount: currentUserName,
            currentUserSid: currentUserSid,
            exists: true,
            ownerAccount: ownerAccount,
            ownerSid: ownerSid);

        if (!report.UserOnly)
        {
            return report;
        }

        // Also verify caller actually holds WRITE_DAC by reading/checking current access rights on the ACL.
        var hasWriteDac = false;
        foreach (FileSystemAccessRule rule in rules)
        {
            if (rule.AccessControlType == AccessControlType.Allow &&
                !string.IsNullOrEmpty(currentUserSid) &&
                string.Equals(rule.IdentityReference.Value, currentUserSid, StringComparison.OrdinalIgnoreCase) &&
                (rule.FileSystemRights & FileSystemRights.ChangePermissions) == FileSystemRights.ChangePermissions)
            {
                hasWriteDac = true;
                break;
            }
        }

        if (!hasWriteDac)
        {
            var mergedIssues = report.Issues.Concat(["Current user lacks ChangePermissions (WRITE_DAC) on data folder. / User hiện tại thiếu quyền WRITE_DAC trên thư mục."]).ToArray();
            return report with { Ok = false, UserOnly = false, Issues = mergedIssues };
        }

        return report;
    }
}
