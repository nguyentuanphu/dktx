using System.Security.Cryptography;
using System.Text;
using Renci.SshNet;

namespace Dktx.Helper.Core;

/// <summary>
/// Server host key fingerprint details surfaced during SSH handshake verification.
/// </summary>
public sealed record SshHostKeyInfo(
    string Host,
    int Port,
    string Algorithm,
    string FingerprintSha256,
    int KeyLength);

/// <summary>
/// Callback invoked during SSH handshake to verify the remote host key fingerprint (known-hosts / TOFU prompt).
/// </summary>
public delegate bool HostKeyVerificationCallback(SshHostKeyInfo hostKey);

/// <summary>
/// Opens and bridges an interactive SSH PTY session using <c>SSH.NET</c> directly from the Windows Helper
/// over private mesh targets, using keys from <see cref="LocalKeyVault"/> or an ephemeral passphrase.
/// </summary>
public sealed class SshSessionBridge : IAsyncDisposable, IDisposable
{
    private const int MinCols = 20;
    private const int MaxCols = 500;
    private const int MinRows = 5;
    private const int MaxRows = 200;

    private readonly SshClient _client;
    private readonly ShellStream _shell;
    private readonly IDisposable _authMethod;
    private readonly PrivateKeyFile? _keyFile;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private int _disposed;

    private SshSessionBridge(
        SshClient client,
        ShellStream shell,
        IDisposable authMethod,
        PrivateKeyFile? keyFile)
    {
        _client = client;
        _shell = shell;
        _authMethod = authMethod;
        _keyFile = keyFile;
    }

    public bool IsConnected => Volatile.Read(ref _disposed) == 0 && _client.IsConnected;

    /// <summary>
    /// Validates the private mesh target and opens an authenticated SSH PTY shell session.
    /// Requires a <paramref name="hostKeyVerifier"/> callback so host keys are never blindly trusted.
    /// </summary>
    public static async Task<SshSessionBridge> OpenAsync(
        HelperSshConnectRequest request,
        LocalKeyVault? vault = null,
        string? ephemeralPasswordOrPassphrase = null,
        HostKeyVerificationCallback? hostKeyVerifier = null,
        bool allowLoopback = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var endpoint = TailscaleGuard.ValidateEndpoint(request.Host, request.Port, allowLoopback);
        if (!endpoint.Valid || endpoint.NormalizedHost is null)
        {
            throw new InvalidOperationException(endpoint.Reason ?? "SSH target host is not on an allowed private mesh.");
        }

        if (string.IsNullOrWhiteSpace(request.Username) || request.Username.Trim().Length > 128)
        {
            throw new ArgumentException("SSH username is required.", nameof(request));
        }

        var username = request.Username.Trim();
        foreach (var ch in username)
        {
            if (char.IsControl(ch))
            {
                throw new ArgumentException("SSH username contains disallowed control characters.", nameof(request));
            }
        }

        var cols = (uint)Math.Clamp(request.Cols ?? 120, MinCols, MaxCols);
        var rows = (uint)Math.Clamp(request.Rows ?? 36, MinRows, MaxRows);

        PrivateKeyFile? keyFile = null;
        AuthenticationMethod authMethod;
        byte[]? passwordBytes = null;

        try
        {
            if (!string.IsNullOrWhiteSpace(request.KeyId))
            {
                if (vault is null)
                {
                    throw new InvalidOperationException("LocalKeyVault is required when authenticating with keyId.");
                }

                keyFile = vault.UsePrivateKey(request.KeyId, (rawKeyBytes, storedPassphrase) =>
                {
                    using var ms = new MemoryStream(rawKeyBytes, writable: false);
                    var passphrase = !string.IsNullOrEmpty(ephemeralPasswordOrPassphrase)
                        ? ephemeralPasswordOrPassphrase
                        : storedPassphrase;
                    return string.IsNullOrEmpty(passphrase)
                        ? new PrivateKeyFile(ms)
                        : new PrivateKeyFile(ms, passphrase);
                });

                authMethod = new PrivateKeyAuthenticationMethod(username, keyFile);
            }
            else if (!string.IsNullOrEmpty(ephemeralPasswordOrPassphrase))
            {
                passwordBytes = Encoding.UTF8.GetBytes(ephemeralPasswordOrPassphrase);
                authMethod = new PasswordAuthenticationMethod(username, passwordBytes);
            }
            else
            {
                throw new InvalidOperationException("Either a local vault keyId or an ephemeral password/passphrase is required.");
            }
        }
        catch
        {
            keyFile?.Dispose();
            if (passwordBytes is not null)
            {
                CryptographicOperations.ZeroMemory(passwordBytes);
            }

            throw;
        }
        finally
        {
            if (passwordBytes is not null)
            {
                CryptographicOperations.ZeroMemory(passwordBytes);
            }
        }

        var connInfo = new ConnectionInfo(endpoint.NormalizedHost, endpoint.Port, username, authMethod)
        {
            Timeout = TimeSpan.FromSeconds(15),
            RetryAttempts = 1,
        };

        var client = new SshClient(connInfo);
        client.HostKeyReceived += (_, e) =>
        {
            if (hostKeyVerifier is null)
            {
                e.CanTrust = false;
                return;
            }

            var sha256 = !string.IsNullOrWhiteSpace(e.FingerPrintSHA256)
                ? e.FingerPrintSHA256
                : "SHA256:" + Convert.ToBase64String(SHA256.HashData(e.HostKey)).TrimEnd('=');

            e.CanTrust = hostKeyVerifier(new SshHostKeyInfo(
                endpoint.NormalizedHost,
                endpoint.Port,
                e.HostKeyName,
                sha256,
                e.KeyLength));
        };

        ShellStream? shell = null;
        try
        {
            await client.ConnectAsync(cancellationToken).ConfigureAwait(false);
            shell = client.CreateShellStream("xterm-256color", cols, rows, 0, 0, 8192);
            return new SshSessionBridge(client, shell, authMethod, keyFile);
        }
        catch
        {
            shell?.Dispose();
            client.Dispose();
            authMethod.Dispose();
            keyFile?.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Streams PTY output bytes cleanly to the provided callback until EOF, disconnect, or cancellation.
    /// </summary>
    public async Task PumpOutputAsync(
        Func<ReadOnlyMemory<byte>, CancellationToken, Task> onOutput,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(onOutput);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        var buffer = new byte[4096];
        while (!cancellationToken.IsCancellationRequested && _client.IsConnected)
        {
            var bytesRead = await _shell.ReadAsync(buffer.AsMemory(), cancellationToken).ConfigureAwait(false);
            if (bytesRead <= 0)
            {
                break;
            }

            await onOutput(buffer.AsMemory(0, bytesRead), cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Writes raw PTY input bytes to the SSH shell stream cleanly without interleaving concurrent writes.
    /// </summary>
    public async Task SendInputAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (data.IsEmpty)
        {
            return;
        }

        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await _shell.WriteAsync(data, cancellationToken).ConfigureAwait(false);
            await _shell.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    /// <summary>
    /// Resizes the remote PTY window cleanly within safe bounds.
    /// </summary>
    public void Resize(int cols, int rows)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        var safeCols = (uint)Math.Clamp(cols, MinCols, MaxCols);
        var safeRows = (uint)Math.Clamp(rows, MinRows, MaxRows);
        _shell.ChangeWindowSize(safeCols, safeRows, 0, 0);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try { _shell.Dispose(); } catch { /* ignore cleanup errors */ }
        try { if (_client.IsConnected) { _client.Disconnect(); } } catch { /* ignore */ }
        try { _client.Dispose(); } catch { /* ignore */ }
        try { _authMethod.Dispose(); } catch { /* ignore */ }
        try { _keyFile?.Dispose(); } catch { /* ignore */ }
        _writeLock.Dispose();
    }

    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }
}
