using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Renci.SshNet;

namespace Dktx.Helper.Core;

/// <summary>
/// Platform abstraction for encrypting and decrypting local secret material at rest.
/// Implemented via Windows DPAPI in <c>Dktx.Helper.Tray</c> and mock protectors in cross-platform tests.
/// </summary>
public interface ISecretProtector
{
    byte[] Protect(byte[] plaintext);

    byte[] Unprotect(byte[] protectedData);
}

/// <summary>
/// Stores encrypted SSH private keys locally and exposes only non-secret <see cref="HelperKeyMetadata"/>.
/// Private key bytes are never exported by any public method.
/// </summary>
public sealed class LocalKeyVault
{
    private const int MaxLabelLength = 128;
    private const int MaxPrivateKeyChars = 65536;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
    };

    private readonly string _vaultFilePath;
    private readonly ISecretProtector _protector;
    private readonly Lock _sync = new();
    private readonly List<VaultRecord> _records = [];

    public LocalKeyVault(string vaultFilePath, ISecretProtector protector)
    {
        if (string.IsNullOrWhiteSpace(vaultFilePath))
        {
            throw new ArgumentException("Vault file path is required.", nameof(vaultFilePath));
        }

        _vaultFilePath = Path.GetFullPath(vaultFilePath);
        _protector = protector ?? throw new ArgumentNullException(nameof(protector));
        LoadLocked();
    }

    /// <summary>
    /// Validates an OpenSSH/PEM private key, computes its SHA-256 fingerprint, protects the secret material,
    /// and returns public <see cref="HelperKeyMetadata"/> without exposing the private key.
    /// </summary>
    public HelperKeyMetadata ImportKey(string label, string privateKeyContent, string? passphrase = null)
    {
        var cleanLabel = ValidateLabel(label);
        if (string.IsNullOrWhiteSpace(privateKeyContent) || privateKeyContent.Length > MaxPrivateKeyChars)
        {
            throw new ArgumentException("Private key content is empty or exceeds maximum allowed size.", nameof(privateKeyContent));
        }

        var normalizedKeyText = privateKeyContent.Trim();
        var rawKeyBytes = Encoding.UTF8.GetBytes(normalizedKeyText);
        byte[]? payloadBytes = null;
        byte[]? protectedBytes = null;
        try
        {
            string algorithm;
            string fingerprint;
            using (var ms = new MemoryStream(rawKeyBytes, writable: false))
            using (var keyFile = string.IsNullOrEmpty(passphrase)
                       ? new PrivateKeyFile(ms)
                       : new PrivateKeyFile(ms, passphrase))
            {
                var algorithms = keyFile.HostKeyAlgorithms;
                var primary = algorithms.FirstOrDefault()
                    ?? throw new InvalidOperationException("Imported private key has no supported SSH host key algorithm.");

                algorithm = algorithms.Any(a => string.Equals(a.Name, "ssh-rsa", StringComparison.Ordinal))
                    ? "ssh-rsa"
                    : primary.Name;

                var digest = SHA256.HashData(primary.Data);
                fingerprint = "SHA256:" + Convert.ToBase64String(digest).TrimEnd('=');
            }

            var payload = new SecretEnvelope(
                Convert.ToBase64String(rawKeyBytes),
                string.IsNullOrEmpty(passphrase) ? null : passphrase);
            payloadBytes = JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions);
            protectedBytes = _protector.Protect(payloadBytes);

            var metadata = new HelperKeyMetadata
            {
                Id = Guid.NewGuid().ToString("N"),
                Label = cleanLabel,
                Algorithm = algorithm,
                FingerprintSha256 = fingerprint,
                CreatedAt = DateTimeOffset.UtcNow.ToString("O"),
            };

            var record = new VaultRecord(metadata, Convert.ToBase64String(protectedBytes));
            lock (_sync)
            {
                _records.Add(record);
                SaveLocked();
            }

            return metadata;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rawKeyBytes);
            if (payloadBytes is not null)
            {
                CryptographicOperations.ZeroMemory(payloadBytes);
            }
        }
    }

    /// <summary>
    /// Lists non-secret metadata for all locally stored SSH keys.
    /// </summary>
    public IReadOnlyList<HelperKeyMetadata> ListKeys()
    {
        lock (_sync)
        {
            return _records
                .Select(r => r.Metadata with { })
                .ToList()
                .AsReadOnly();
        }
    }

    /// <summary>
    /// Gets metadata for a single stored key by identifier, or <c>null</c> if not found.
    /// </summary>
    public HelperKeyMetadata? GetKeyMetadata(string? id)
    {
        if (string.IsNullOrWhiteSpace(id))
        {
            return null;
        }

        lock (_sync)
        {
            var match = _records.FirstOrDefault(r => string.Equals(r.Metadata.Id, id.Trim(), StringComparison.Ordinal));
            return match is null ? null : match.Metadata with { };
        }
    }

    /// <summary>
    /// Checks whether a key identifier exists in the local vault.
    /// </summary>
    public bool ContainsKey(string? id) => GetKeyMetadata(id) is not null;

    /// <summary>
    /// Deletes a stored key from the local vault.
    /// </summary>
    public bool DeleteKey(string? id)
    {
        if (string.IsNullOrWhiteSpace(id))
        {
            return false;
        }

        lock (_sync)
        {
            var index = _records.FindIndex(r => string.Equals(r.Metadata.Id, id.Trim(), StringComparison.Ordinal));
            if (index < 0)
            {
                return false;
            }

            _records.RemoveAt(index);
            SaveLocked();
            return true;
        }
    }

    /// <summary>
    /// Clears all stored SSH keys in memory and wipes the encrypted vault file from disk.
    /// </summary>
    public void ClearAllKeys()
    {
        lock (_sync)
        {
            _records.Clear();
            try
            {
                if (File.Exists(_vaultFilePath))
                {
                    var dir = Path.GetDirectoryName(_vaultFilePath);
                    File.WriteAllText(_vaultFilePath, string.Empty, Encoding.UTF8);
                    File.Delete(_vaultFilePath);
                    if (!string.IsNullOrEmpty(dir))
                    {
                        foreach (var tmp in Directory.EnumerateFiles(dir, $"{Path.GetFileName(_vaultFilePath)}.*.tmp"))
                        {
                            File.Delete(tmp);
                        }
                    }
                }
            }
            catch
            {
                // Best-effort file cleanup when folder wipe follows immediately.
            }
        }
    }

    /// <summary>
    /// Temporarily unprotects a key in memory for internal SSH authentication and zeros decrypted buffers immediately.
    /// Intentionally <c>internal</c> so private keys are never exported outside <c>Dktx.Helper.Core</c>.
    /// </summary>
    internal TResult UsePrivateKey<TResult>(string keyId, Func<byte[], string?, TResult> consumer)
    {
        if (string.IsNullOrWhiteSpace(keyId))
        {
            throw new ArgumentException("Key ID is required.", nameof(keyId));
        }

        ArgumentNullException.ThrowIfNull(consumer);

        string protectedBase64;
        lock (_sync)
        {
            var record = _records.FirstOrDefault(r => string.Equals(r.Metadata.Id, keyId.Trim(), StringComparison.Ordinal))
                ?? throw new KeyNotFoundException($"SSH key '{keyId}' was not found in the local vault.");
            protectedBase64 = record.ProtectedPayloadBase64;
        }

        var protectedBytes = Convert.FromBase64String(protectedBase64);
        byte[]? decryptedPayload = null;
        byte[]? rawPrivateKeyBytes = null;
        try
        {
            decryptedPayload = _protector.Unprotect(protectedBytes);
            var envelope = JsonSerializer.Deserialize<SecretEnvelope>(decryptedPayload, JsonOptions)
                ?? throw new InvalidOperationException("Stored SSH key payload is invalid.");

            rawPrivateKeyBytes = Convert.FromBase64String(envelope.PrivateKeyBase64);
            return consumer(rawPrivateKeyBytes, envelope.Passphrase);
        }
        finally
        {
            if (decryptedPayload is not null)
            {
                CryptographicOperations.ZeroMemory(decryptedPayload);
            }

            if (rawPrivateKeyBytes is not null)
            {
                CryptographicOperations.ZeroMemory(rawPrivateKeyBytes);
            }
        }
    }

    private static string ValidateLabel(string label)
    {
        if (string.IsNullOrWhiteSpace(label))
        {
            throw new ArgumentException("Key label is required.", nameof(label));
        }

        var trimmed = label.Trim();
        if (trimmed.Length > MaxLabelLength)
        {
            throw new ArgumentException($"Key label exceeds maximum length of {MaxLabelLength} characters.", nameof(label));
        }

        foreach (var ch in trimmed)
        {
            if (char.IsControl(ch))
            {
                throw new ArgumentException("Key label contains disallowed control characters.", nameof(label));
            }
        }

        return trimmed;
    }

    private void LoadLocked()
    {
        _records.Clear();
        if (!File.Exists(_vaultFilePath))
        {
            return;
        }

        var json = File.ReadAllText(_vaultFilePath, Encoding.UTF8);
        if (string.IsNullOrWhiteSpace(json))
        {
            return;
        }

        var doc = JsonSerializer.Deserialize<VaultDocument>(json, JsonOptions);
        if (doc?.Records is null)
        {
            return;
        }

        foreach (var record in doc.Records)
        {
            if (record.Metadata is not null && !string.IsNullOrWhiteSpace(record.ProtectedPayloadBase64))
            {
                _records.Add(record);
            }
        }
    }

    private void SaveLocked()
    {
        var dir = Path.GetDirectoryName(_vaultFilePath);
        if (!string.IsNullOrEmpty(dir))
        {
            UserOnlyDirectorySecurity.EnsureUserOnlyDirectory(dir);
        }

        var doc = new VaultDocument(1, [.. _records]);
        var json = JsonSerializer.Serialize(doc, JsonOptions);
        var tempPath = $"{_vaultFilePath}.{Guid.NewGuid():N}.tmp";
        File.WriteAllText(tempPath, json, Encoding.UTF8);
        File.Move(tempPath, _vaultFilePath, overwrite: true);
    }

    private sealed record SecretEnvelope(
        [property: JsonPropertyName("privateKeyBase64")] string PrivateKeyBase64,
        [property: JsonPropertyName("passphrase")] string? Passphrase);

    private sealed record VaultRecord(
        [property: JsonPropertyName("metadata")] HelperKeyMetadata Metadata,
        [property: JsonPropertyName("protectedPayloadBase64")] string ProtectedPayloadBase64);

    private sealed record VaultDocument(
        [property: JsonPropertyName("version")] int Version,
        [property: JsonPropertyName("records")] List<VaultRecord> Records);
}
