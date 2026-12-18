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
        bool exists = true)
    {
        var issues = new List<string>();
        var sawCurrentUserAllow = false;
        var cleanAccount = currentUserAccount?.Trim() ?? string.Empty;
        var shortAccount = cleanAccount.Contains('\\')
            ? cleanAccount.Split('\\').Last()
            : cleanAccount;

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

    /// <summary>
    /// Ensures <paramref name="directoryPath"/> exists with user-only permissions
    /// (inheritance stripped + strictly current Windows user on Windows; POSIX 0700 elsewhere).
    /// </summary>
    public static void EnsureUserOnlyDirectory(string directoryPath)
    {
        if (string.IsNullOrWhiteSpace(directoryPath))
        {
            throw new ArgumentException("Directory path is required.", nameof(directoryPath));
        }

        var fullPath = Path.GetFullPath(directoryPath);
        Directory.CreateDirectory(fullPath);

        if (OperatingSystem.IsWindows())
        {
            ApplyWindowsUserOnlyAcl(fullPath);
            foreach (var file in Directory.EnumerateFiles(fullPath))
            {
                ApplyWindowsUserOnlyFileAcl(file);
            }
            return;
        }

        try
        {
            File.SetUnixFileMode(
                fullPath,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        catch
        {
            // Best-effort under restricted runtimes.
        }
    }

    /// <summary>
    /// Audits an app-data folder for user-only permissions cleanly across Windows NTFS and POSIX.
    /// </summary>
    public static FolderSecurityReport AuditDirectory(string directoryPath)
    {
        var fullPath = Path.GetFullPath(directoryPath);
        if (!Directory.Exists(fullPath))
        {
            return new FolderSecurityReport(
                Ok: false,
                DirectoryPath: fullPath,
                Exists: false,
                UserOnly: false,
                Summary: "App data folder does not exist yet",
                Issues: ["Folder has not been created yet."]);
        }

        if (OperatingSystem.IsWindows())
        {
            return AuditWindowsDirectory(fullPath);
        }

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

    /// <summary>
    /// Overwrites sensitive files with zeros and deletes persisted files inside <paramref name="directoryPath"/>.
    /// Returns the number of removed files.
    /// </summary>
    public static int EraseLocalDataDirectory(string directoryPath)
    {
        if (string.IsNullOrWhiteSpace(directoryPath))
        {
            return 0;
        }

        var fullPath = Path.GetFullPath(directoryPath);
        if (!Directory.Exists(fullPath))
        {
            return 0;
        }

        var deleted = 0;
        foreach (var file in Directory.EnumerateFiles(fullPath, "*", SearchOption.TopDirectoryOnly))
        {
            try
            {
                WipeAndDeleteFile(file);
                deleted++;
            }
            catch
            {
                // Continue wiping remaining artifacts cleanly.
            }
        }

        foreach (var subDir in Directory.EnumerateDirectories(fullPath, "*", SearchOption.TopDirectoryOnly))
        {
            try
            {
                foreach (var nestedFile in Directory.EnumerateFiles(subDir, "*", SearchOption.AllDirectories))
                {
                    try
                    {
                        WipeAndDeleteFile(nestedFile);
                        deleted++;
                    }
                    catch
                    {
                        // Ignore locked temp artifacts.
                    }
                }
                Directory.Delete(subDir, recursive: true);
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
        try
        {
            var info = new FileInfo(filePath);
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
        var security = dirInfo.GetAccessControl();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (FileSystemAccessRule existing in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            security.RemoveAccessRuleSpecific(existing);
        }

        security.ResetAccessRule(new FileSystemAccessRule(
            userSid,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        dirInfo.SetAccessControl(security);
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
        var security = fileInfo.GetAccessControl();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (FileSystemAccessRule existing in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            security.RemoveAccessRuleSpecific(existing);
        }

        security.ResetAccessRule(new FileSystemAccessRule(
            userSid,
            FileSystemRights.FullControl,
            AccessControlType.Allow));
        fileInfo.SetAccessControl(security);
    }

    [SupportedOSPlatform("windows")]
    private static FolderSecurityReport AuditWindowsDirectory(string directoryPath)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var currentUserSid = identity.User?.Value;
        var currentUserName = identity.Name;

        var dirInfo = new DirectoryInfo(directoryPath);
        var security = dirInfo.GetAccessControl();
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

            // Use SID match for the current user even if Translate returns DOMAIN\user vs user.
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

        return AuditAclGrants(
            directoryPath,
            grants,
            currentUserAccount: currentUserName,
            currentUserSid: currentUserSid,
            exists: true);
    }
}
