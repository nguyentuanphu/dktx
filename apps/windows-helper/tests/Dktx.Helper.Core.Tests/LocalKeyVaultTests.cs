using System.Reflection;
using System.Security.Cryptography;
using Dktx.Helper.Core;
using Xunit;

namespace Dktx.Helper.Core.Tests;

public sealed class LocalKeyVaultTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _vaultPath;

    public LocalKeyVaultTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"dktx-vault-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        _vaultPath = Path.Combine(_tempDir, "keys.vault.json");
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public void ImportListDelete_StoresEncryptedKeyAndNeverExposesPrivateBytes()
    {
        using var rsa = RSA.Create(2048);
        var privateKeyPem = rsa.ExportRSAPrivateKeyPem();

        var protector = new MockXorSecretProtector();
        var vault = new LocalKeyVault(_vaultPath, protector);

        var meta = vault.ImportKey("OCI Lab Key", privateKeyPem);

        Assert.False(string.IsNullOrWhiteSpace(meta.Id));
        Assert.Equal("OCI Lab Key", meta.Label);
        Assert.Equal("ssh-rsa", meta.Algorithm);
        Assert.StartsWith("SHA256:", meta.FingerprintSha256, StringComparison.Ordinal);

        // Verify vault file on disk does not contain plaintext PEM material.
        var diskText = File.ReadAllText(_vaultPath);
        Assert.DoesNotContain("BEGIN RSA PRIVATE KEY", diskText, StringComparison.Ordinal);
        Assert.DoesNotContain(Convert.ToBase64String(rsa.ExportRSAPrivateKey())[..24], diskText, StringComparison.Ordinal);

        // Reload vault from disk and verify metadata persists.
        var reloaded = new LocalKeyVault(_vaultPath, protector);
        var listed = reloaded.ListKeys();
        Assert.Single(listed);
        Assert.Equal(meta.Id, listed[0].Id);
        Assert.Equal(meta.FingerprintSha256, listed[0].FingerprintSha256);

        // Verify internal UsePrivateKey passes expected key bytes and zeros its buffer afterwards.
        byte[]? capturedBufferRef = null;
        var verifiedLen = reloaded.UsePrivateKey(meta.Id, (bytes, pass) =>
        {
            capturedBufferRef = bytes;
            Assert.Null(pass);
            return bytes.Length;
        });
        Assert.True(verifiedLen > 100);
        Assert.NotNull(capturedBufferRef);
        Assert.All(capturedBufferRef!, b => Assert.Equal(0, b));

        Assert.True(reloaded.DeleteKey(meta.Id));
        Assert.Empty(reloaded.ListKeys());
        Assert.False(reloaded.DeleteKey(meta.Id));
    }

    [Fact]
    public void ImportKey_EncryptedPkcs8_RequiresCorrectPassphrase()
    {
        using var rsa = RSA.Create(2048);
        var runtimePassphrase = $"pass-{Guid.NewGuid():N}";
        var encryptedPem = rsa.ExportEncryptedPkcs8PrivateKeyPem(
            runtimePassphrase,
            new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000));

        var vault = new LocalKeyVault(_vaultPath, new MockXorSecretProtector());

        Assert.ThrowsAny<Exception>(() => vault.ImportKey("Encrypted Key", encryptedPem, "wrong-pass"));

        var meta = vault.ImportKey("Encrypted Key", encryptedPem, runtimePassphrase);
        Assert.Equal("ssh-rsa", meta.Algorithm);
        Assert.True(vault.ContainsKey(meta.Id));
    }

    [Fact]
    public void PublicApi_NeverExposesPrivateKeyExportMethod()
    {
        var publicMethods = typeof(LocalKeyVault)
            .GetMethods(BindingFlags.Public | BindingFlags.Instance)
            .Select(m => m.Name)
            .ToArray();

        Assert.DoesNotContain(publicMethods, n => n.Contains("Export", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(publicMethods, n => n.Contains("PrivateKey", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void ClearAllKeys_RemovesKeysAndWipesVaultFile()
    {
        using var rsa = RSA.Create(2048);
        var vault = new LocalKeyVault(_vaultPath, new MockXorSecretProtector());
        vault.ImportKey("Disposablessh", rsa.ExportRSAPrivateKeyPem());

        Assert.Single(vault.ListKeys());
        Assert.True(File.Exists(_vaultPath));

        vault.ClearAllKeys();

        Assert.Empty(vault.ListKeys());
        Assert.False(File.Exists(_vaultPath));
    }

    private sealed class MockXorSecretProtector : ISecretProtector
    {
        private static readonly byte[] Mask = [0x5A, 0xA5, 0x3C, 0xC3, 0x91, 0x19, 0x7E, 0xE7];

        public byte[] Protect(byte[] plaintext)
        {
            var output = new byte[plaintext.Length + 4];
            output[0] = (byte)'M';
            output[1] = (byte)'O';
            output[2] = (byte)'C';
            output[3] = (byte)'K';
            for (var i = 0; i < plaintext.Length; i++)
            {
                output[i + 4] = (byte)(plaintext[i] ^ Mask[i % Mask.Length]);
            }

            return output;
        }

        public byte[] Unprotect(byte[] protectedData)
        {
            if (protectedData.Length < 4 ||
                protectedData[0] != (byte)'M' ||
                protectedData[1] != (byte)'O' ||
                protectedData[2] != (byte)'C' ||
                protectedData[3] != (byte)'K')
            {
                throw new InvalidOperationException("Invalid mock ciphertext.");
            }

            var output = new byte[protectedData.Length - 4];
            for (var i = 0; i < output.Length; i++)
            {
                output[i] = (byte)(protectedData[i + 4] ^ Mask[i % Mask.Length]);
            }

            return output;
        }
    }
}
