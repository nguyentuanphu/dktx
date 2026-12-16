using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Dktx.Helper.Core;

namespace Dktx.Helper.Tray;

/// <summary>
/// Encrypts and decrypts local helper secrets using Windows DPAPI scoped to the current user.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class DpapiSecretProtector : ISecretProtector
{
    private static readonly byte[] ScopeEntropy = Encoding.UTF8.GetBytes("dktx.windows-helper.dpapi.v1");

    public byte[] Protect(byte[] plaintext)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        return ProtectedData.Protect(plaintext, ScopeEntropy, DataProtectionScope.CurrentUser);
    }

    public byte[] Unprotect(byte[] protectedData)
    {
        ArgumentNullException.ThrowIfNull(protectedData);
        return ProtectedData.Unprotect(protectedData, ScopeEntropy, DataProtectionScope.CurrentUser);
    }
}
