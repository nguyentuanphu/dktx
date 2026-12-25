using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Dktx.Helper.Core;

namespace Dktx.Helper.Tray;

public enum HelperConsentKind
{
    Rdp,
    Ssh,
    ImportSshKey,
    DeleteSshKey,
    TrustServerTicketKey,
    AdminTunnel,
    SelfUpdate,
    EraseLocalData,
}

public sealed record HelperConsentRequest(
    HelperConsentKind Kind,
    string Origin,
    string DisplayName,
    string Host,
    int Port,
    string Username,
    string InstanceId);

/// <summary>
/// Loopback-only (<c>127.0.0.1</c>) HTTP + WebSocket helper bridge handling
/// <c>/health</c>, <c>/keys</c>, <c>/rdp</c>, <c>/ws/ssh</c>, and <c>/api/*</c> aliases.
/// Enforces browser <c>Origin</c> allowlists, pairing token / HMAC verification,
/// <see cref="TailscaleGuard"/> private-mesh rules, and interactive user consent.
/// </summary>
public sealed class LoopbackServer : IAsyncDisposable
{
    private const int MaxHeaderBytes = 16 * 1024;
    private const int MaxBodyBytes = 64 * 1024;
    private const string WsGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    private const string WsSubprotocolPrefix = "dktx-hmac.";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
    };

    private readonly int _port;
    private readonly LocalKeyVault _vault;
    private readonly Func<string> _getPairingToken;
    private readonly Func<OriginPolicyOptions> _getOriginPolicy;
    private readonly Func<HelperConsentRequest, CancellationToken, Task<bool>> _requestConsentAsync;
    private readonly Func<HelperRdpLaunchRequest, string, CancellationToken, Task> _launchRdpAsync;
    private readonly Func<HelperSshConnectRequest, CancellationToken, Task<string?>>? _promptSshSecretAsync;
    private readonly HostKeyVerificationCallback _hostKeyVerifier;
    private readonly Func<CancellationToken, Task<HvrUpdateCheckResult>>? _checkForUpdateAsync;
    private readonly Func<string, CancellationToken, Task<(bool Ok, string Message, string? RestartVersion)>>? _applyUpdateAsync;
    private readonly Func<FolderSecurityReport>? _getFolderSecurity;
    private readonly Func<FolderSecurityReport>? _fixFolderSecurity;
    private readonly Func<CancellationToken, Task<(bool Ok, string Message)>>? _eraseLocalDataAsync;
    private readonly Func<string, string?, CancellationToken, Task<byte[]?>>? _resolveTicketPublicKeyAsync;
    private readonly IReadOnlyDictionary<string, byte[]>? _trustedTicketPublicKeys;
    private readonly Action<string?, string?, string?>? _onAdminTargetUpdated;
    private readonly HelperSshTicketValidator _ticketValidator = new();
    private readonly bool _allowLoopbackMeshForTests;
    private readonly Action<string>? _log;
    private readonly ConcurrentDictionary<string, SshPortForwardTunnel> _activeAdminTunnels = new(StringComparer.OrdinalIgnoreCase);

    private TcpListener? _listener;
    private CancellationTokenSource? _cts;
    private Task? _acceptLoopTask;

    public LoopbackServer(
        int port,
        LocalKeyVault vault,
        Func<string> getPairingToken,
        Func<OriginPolicyOptions> getOriginPolicy,
        Func<HelperConsentRequest, CancellationToken, Task<bool>> requestConsentAsync,
        Func<HelperRdpLaunchRequest, string, CancellationToken, Task> launchRdpAsync,
        HostKeyVerificationCallback hostKeyVerifier,
        Func<HelperSshConnectRequest, CancellationToken, Task<string?>>? promptSshSecretAsync = null,
        bool allowLoopbackMeshForTests = false,
        Action<string>? log = null,
        Func<CancellationToken, Task<HvrUpdateCheckResult>>? checkForUpdateAsync = null,
        Func<string, CancellationToken, Task<(bool Ok, string Message, string? RestartVersion)>>? applyUpdateAsync = null,
        Func<FolderSecurityReport>? getFolderSecurity = null,
        Func<FolderSecurityReport>? fixFolderSecurity = null,
        Func<CancellationToken, Task<(bool Ok, string Message)>>? eraseLocalDataAsync = null,
        Func<string, string?, CancellationToken, Task<byte[]?>>? resolveTicketPublicKeyAsync = null,
        IReadOnlyDictionary<string, byte[]>? trustedTicketPublicKeys = null,
        Action<string?, string?, string?>? onAdminTargetUpdated = null)
    {
        if (port is < 0 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(port), "Port must be between 0 and 65535.");
        }

        _port = port;
        _vault = vault ?? throw new ArgumentNullException(nameof(vault));
        _getPairingToken = getPairingToken ?? throw new ArgumentNullException(nameof(getPairingToken));
        _getOriginPolicy = getOriginPolicy ?? throw new ArgumentNullException(nameof(getOriginPolicy));
        _requestConsentAsync = requestConsentAsync ?? throw new ArgumentNullException(nameof(requestConsentAsync));
        _launchRdpAsync = launchRdpAsync ?? throw new ArgumentNullException(nameof(launchRdpAsync));
        _hostKeyVerifier = hostKeyVerifier ?? throw new ArgumentNullException(nameof(hostKeyVerifier));
        _promptSshSecretAsync = promptSshSecretAsync;
        _allowLoopbackMeshForTests = allowLoopbackMeshForTests;
        _log = log;
        _checkForUpdateAsync = checkForUpdateAsync;
        _applyUpdateAsync = applyUpdateAsync;
        _getFolderSecurity = getFolderSecurity;
        _fixFolderSecurity = fixFolderSecurity;
        _eraseLocalDataAsync = eraseLocalDataAsync;
        _resolveTicketPublicKeyAsync = resolveTicketPublicKeyAsync;
        _trustedTicketPublicKeys = trustedTicketPublicKeys;
        _onAdminTargetUpdated = onAdminTargetUpdated;
    }

    public int ListeningPort { get; private set; }

    public void Start()
    {
        if (_listener is not null)
        {
            return;
        }

        // Bind strictly to 127.0.0.1 loopback only.
        _listener = new TcpListener(IPAddress.Loopback, _port);
        _listener.Start();
        ListeningPort = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _cts = new CancellationTokenSource();
        _acceptLoopTask = Task.Run(() => AcceptLoopAsync(_cts.Token));
        _log?.Invoke($"Loopback server listening on http://127.0.0.1:{ListeningPort}");
    }

    public async ValueTask DisposeAsync()
    {
        if (_cts is not null)
        {
            await _cts.CancelAsync().ConfigureAwait(false);
        }

        try
        {
            _listener?.Stop();
        }
        catch
        {
            // Ignore shutdown races.
        }

        if (_acceptLoopTask is not null)
        {
            try
            {
                await _acceptLoopTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Expected on shutdown.
            }
            catch
            {
                // Ignore background loop teardown exceptions.
            }
        }

        _cts?.Dispose();
        _cts = null;
        _listener = null;

        foreach (var kv in _activeAdminTunnels)
        {
            if (_activeAdminTunnels.TryRemove(kv.Key, out var tunnel))
            {
                tunnel.Dispose();
            }
        }
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        var listener = _listener;
        if (listener is null)
        {
            return;
        }

        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (SocketException)
            {
                break;
            }

            _ = Task.Run(() => HandleClientAsync(client, ct), ct);
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        using var tcp = client;
        tcp.NoDelay = true;
        await using var netStream = tcp.GetStream();

        try
        {
            var req = await ReadHttpRequestAsync(netStream, ct).ConfigureAwait(false);
            if (req is null)
            {
                return;
            }

            var originPolicy = _getOriginPolicy();
            var origin = req.Headers.GetValueOrDefault("Origin");

            if (string.Equals(req.Method, "OPTIONS", StringComparison.OrdinalIgnoreCase))
            {
                if (!PairingSecurity.IsOriginAllowed(origin, originPolicy with { AllowMissingOrigin = false }))
                {
                    await WriteJsonAsync(netStream, 403, new { error = "Origin not allowed." }, null, ct).ConfigureAwait(false);
                    return;
                }

                await WritePreflightAsync(netStream, origin!, ct).ConfigureAwait(false);
                return;
            }

            var path = req.Path;
            if (string.Equals(req.Method, "GET", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(path, "/health", StringComparison.OrdinalIgnoreCase))
            {
                if (!string.IsNullOrWhiteSpace(origin) && !PairingSecurity.IsOriginAllowed(origin, originPolicy))
                {
                    await WriteJsonAsync(netStream, 403, new { error = "Origin not allowed." }, null, ct).ConfigureAwait(false);
                    return;
                }

                var corsOrigin = !string.IsNullOrWhiteSpace(origin) ? origin.Trim() : null;
                await WriteJsonAsync(netStream, 200, new
                {
                    ok = true,
                    status = "ready",
                    service = "dktx-windows-helper",
                    product = "HNMO VPS Remote (HVR)",
                    version = HvrVersionInfo.CurrentVersion,
                    port = ListeningPort,
                    deviceName = Environment.MachineName,
                    tailscaleIp = TailscaleGuard.DetectLocalTailscaleIpv4(),
                    requiresPairing = true,
                }, corsOrigin, ct).ConfigureAwait(false);
                return;
            }

            // All other endpoints strictly enforce browser Origin allowlist and pairing credentials.
            if (!PairingSecurity.IsOriginAllowed(origin, originPolicy))
            {
                await WriteJsonAsync(netStream, 403, new { error = "Browser Origin rejected by helper allowlist." }, null, ct).ConfigureAwait(false);
                return;
            }

            var allowedOrigin = !string.IsNullOrWhiteSpace(origin) ? origin.Trim() : null;
            var auth = AuthenticateRequest(req);
            if (!auth.Authenticated)
            {
                await WriteJsonAsync(
                    netStream,
                    401,
                    new { error = "Invalid or missing pairing token.", requiresPairing = true },
                    allowedOrigin,
                    ct).ConfigureAwait(false);
                return;
            }

            if (string.Equals(req.Method, "GET", StringComparison.OrdinalIgnoreCase) &&
                (string.Equals(path, "/keys", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(path, "/api/keys", StringComparison.OrdinalIgnoreCase)))
            {
                await WriteJsonAsync(netStream, 200, new { keys = _vault.ListKeys() }, allowedOrigin, ct).ConfigureAwait(false);
                return;
            }

            if (string.Equals(req.Method, "POST", StringComparison.OrdinalIgnoreCase) &&
                (string.Equals(path, "/keys/import", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(path, "/api/keys/import", StringComparison.OrdinalIgnoreCase)))
            {
                await HandleImportKeyAsync(netStream, req, allowedOrigin, ct).ConfigureAwait(false);
                return;
            }

            if (string.Equals(req.Method, "POST", StringComparison.OrdinalIgnoreCase) &&
                (string.Equals(path, "/keys/delete", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(path, "/api/keys/delete", StringComparison.OrdinalIgnoreCase)))
            {
                await HandleDeleteKeyAsync(netStream, req, allowedOrigin, ct).ConfigureAwait(false);
                return;
            }

            if (string.Equals(req.Method, "GET", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(path, "/api/status", StringComparison.OrdinalIgnoreCase))
            {
                await WriteJsonAsync(netStream, 200, new
                {
                    ok = true,
                    version = HvrVersionInfo.CurrentVersion,
                    deviceName = Environment.MachineName,
                    tailscaleIp = TailscaleGuard.DetectLocalTailscaleIpv4(),
                    keys = _vault.ListKeys(),
                }, allowedOrigin, ct).ConfigureAwait(false);
                return;
            }

            if (string.Equals(req.Method, "POST", StringComparison.OrdinalIgnoreCase) &&
                (string.Equals(path, "/rdp", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(path, "/api/rdp/launch", StringComparison.OrdinalIgnoreCase)))
            {
                await HandleRdpAsync(netStream, req, allowedOrigin, ct).ConfigureAwait(false);
                return;
            }

            if (string.Equals(req.Method, "POST", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(path, "/api/probe", StringComparison.OrdinalIgnoreCase))
            {
                await HandleProbeAsync(netStream, req, allowedOrigin, ct).ConfigureAwait(false);
                return;
            }

            if (string.Equals(req.Method, "GET", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(path, "/api/local-hnmo", StringComparison.OrdinalIgnoreCase))
            {
                var detected = await LocalServerManager.DetectLocalHnmoAsync(ct).ConfigureAwait(false);
                await WriteJsonAsync(netStream, 200, detected, allowedOrigin, ct).ConfigureAwait(false);
                return;
            }

            if (string.Equals(req.Method, "POST", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(path, "/api/admin-tunnel", StringComparison.OrdinalIgnoreCase))
            {
                await HandleAdminTunnelAsync(netStream, req, allowedOrigin, ct).ConfigureAwait(false);
                return;
            }

            if (string.Equals(req.Method, "POST", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(path, "/api/admin-panel-target", StringComparison.OrdinalIgnoreCase))
            {
                var bodyText = req.Body is { Length: > 0 } ? Encoding.UTF8.GetString(req.Body) : "{}";
                using var doc = JsonDocument.Parse(bodyText);
                var root = doc.RootElement;
                var adminUrl = root.TryGetProperty("adminUrl", out var a) && a.ValueKind == JsonValueKind.String ? a.GetString() : null;
                var bridgeUrl = root.TryGetProperty("bridgeUrl", out var b) && b.ValueKind == JsonValueKind.String ? b.GetString() : null;
                var serverName = root.TryGetProperty("serverName", out var s) && s.ValueKind == JsonValueKind.String ? s.GetString() : null;
                _onAdminTargetUpdated?.Invoke(adminUrl, bridgeUrl, serverName);
                await WriteJsonAsync(netStream, 200, new { ok = true }, allowedOrigin, ct).ConfigureAwait(false);
                return;
            }

            if (string.Equals(req.Method, "GET", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(path, "/api/update/check", StringComparison.OrdinalIgnoreCase))
            {
                if (_checkForUpdateAsync is null)
                {
                    await WriteJsonAsync(netStream, 501, new { error = "Update checker not configured." }, allowedOrigin, ct).ConfigureAwait(false);
                    return;
                }

                var update = await _checkForUpdateAsync(ct).ConfigureAwait(false);
                await WriteJsonAsync(netStream, 200, update, allowedOrigin, ct).ConfigureAwait(false);
                return;
            }

            if (string.Equals(req.Method, "POST", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(path, "/api/update/apply", StringComparison.OrdinalIgnoreCase))
            {
                if (_applyUpdateAsync is null)
                {
                    await WriteJsonAsync(netStream, 501, new { error = "Self-updater not configured." }, allowedOrigin, ct).ConfigureAwait(false);
                    return;
                }

                var consent = await _requestConsentAsync(
                    new HelperConsentRequest(
                        HelperConsentKind.SelfUpdate,
                        allowedOrigin ?? "local",
                        "HNMO VPS Remote (HVR)",
                        "127.0.0.1",
                        ListeningPort,
                        Environment.UserName,
                        "hvr-self-update"),
                    ct).ConfigureAwait(false);

                if (!consent)
                {
                    await WriteJsonAsync(netStream, 403, new { error = "User cancelled HVR update." }, allowedOrigin, ct).ConfigureAwait(false);
                    return;
                }

                var result = await _applyUpdateAsync(allowedOrigin ?? "local", ct).ConfigureAwait(false);
                await WriteJsonAsync(
                    netStream,
                    result.Ok ? 200 : 400,
                    new { ok = result.Ok, message = result.Message, restartVersion = result.RestartVersion },
                    allowedOrigin,
                    ct).ConfigureAwait(false);
                return;
            }

            if (string.Equals(req.Method, "GET", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(path, "/api/security/folder-status", StringComparison.OrdinalIgnoreCase))
            {
                if (_getFolderSecurity is null)
                {
                    await WriteJsonAsync(netStream, 501, new { error = "Folder security audit not configured." }, allowedOrigin, ct).ConfigureAwait(false);
                    return;
                }

                await WriteJsonAsync(netStream, 200, _getFolderSecurity(), allowedOrigin, ct).ConfigureAwait(false);
                return;
            }

            if (string.Equals(req.Method, "POST", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(path, "/api/security/folder-permissions", StringComparison.OrdinalIgnoreCase))
            {
                if (_fixFolderSecurity is null)
                {
                    await WriteJsonAsync(netStream, 501, new { error = "Folder security repair not configured." }, allowedOrigin, ct).ConfigureAwait(false);
                    return;
                }

                await WriteJsonAsync(netStream, 200, _fixFolderSecurity(), allowedOrigin, ct).ConfigureAwait(false);
                return;
            }

            if (string.Equals(req.Method, "POST", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(path, "/api/security/erase-local-data", StringComparison.OrdinalIgnoreCase))
            {
                if (_eraseLocalDataAsync is null)
                {
                    await WriteJsonAsync(netStream, 501, new { error = "Local data erase handler not configured." }, allowedOrigin, ct).ConfigureAwait(false);
                    return;
                }

                var consent = await _requestConsentAsync(
                    new HelperConsentRequest(
                        HelperConsentKind.EraseLocalData,
                        allowedOrigin ?? "local",
                        "HVR Local App Data Vault & Settings",
                        "127.0.0.1",
                        ListeningPort,
                        Environment.UserName,
                        "hvr-erase-local-data"),
                    ct).ConfigureAwait(false);

                if (!consent)
                {
                    await WriteJsonAsync(netStream, 403, new { error = "User cancelled erasing local HVR data." }, allowedOrigin, ct).ConfigureAwait(false);
                    return;
                }

                var result = await _eraseLocalDataAsync(ct).ConfigureAwait(false);
                await WriteJsonAsync(
                    netStream,
                    result.Ok ? 200 : 500,
                    new { ok = result.Ok, message = result.Message },
                    allowedOrigin,
                    ct).ConfigureAwait(false);
                return;
            }

            if (string.Equals(req.Method, "GET", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(path, "/ws/ssh", StringComparison.OrdinalIgnoreCase))
            {
                await HandleSshWebSocketAsync(netStream, req, allowedOrigin, auth.SelectedSubprotocol, ct).ConfigureAwait(false);
                return;
            }

            await WriteJsonAsync(netStream, 404, new { error = "Endpoint not found." }, allowedOrigin, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _log?.Invoke($"Loopback client error: {ex.Message}");
        }
    }

    private (bool Authenticated, string? SelectedSubprotocol) AuthenticateRequest(ParsedHttpRequest req)
    {
        var expectedToken = _getPairingToken();

        var bearer = PairingSecurity.ExtractBearerToken(
            req.Headers.GetValueOrDefault("Authorization"),
            req.Headers.GetValueOrDefault("X-Dktx-Pairing-Token"));
        if (PairingSecurity.VerifyBearerToken(bearer, expectedToken))
        {
            return (true, null);
        }

        if (req.Headers.TryGetValue("X-Dktx-Timestamp", out var tsHeader) &&
            req.Headers.TryGetValue("X-Dktx-Signature", out var sigHeader) &&
            long.TryParse(tsHeader, out var tsUnix) &&
            PairingSecurity.VerifyHmacSignature(sigHeader, expectedToken, req.Method, req.RawTarget, tsUnix, req.Body))
        {
            return (true, null);
        }

        if (string.Equals(req.Path, "/ws/ssh", StringComparison.OrdinalIgnoreCase))
        {
            if (req.Headers.TryGetValue("Sec-WebSocket-Protocol", out var wsProtoHeader))
            {
                foreach (var item in wsProtoHeader.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
                {
                    if (TryVerifyWsSubprotocol(item, expectedToken, req.Path))
                    {
                        return (true, item);
                    }
                }
            }

            if (req.Query.TryGetValue("ts", out var rawTs) &&
                req.Query.TryGetValue("nonce", out var nonce) &&
                req.Query.TryGetValue("sig", out var sig) &&
                long.TryParse(rawTs, out var wsTs) &&
                PairingSecurity.VerifyWsConnectSignature(sig, expectedToken, req.Path, wsTs, nonce))
            {
                return (true, null);
            }
        }

        return (false, null);
    }

    private static bool TryVerifyWsSubprotocol(string item, string expectedToken, string path)
    {
        if (!item.StartsWith(WsSubprotocolPrefix, StringComparison.Ordinal))
        {
            return false;
        }

        var parts = item[WsSubprotocolPrefix.Length..].Split('.');
        if (parts.Length != 3)
        {
            return false;
        }

        return long.TryParse(parts[0], out var ts) &&
               PairingSecurity.VerifyWsConnectSignature(parts[2], expectedToken, path, ts, parts[1]);
    }

    private async Task HandleRdpAsync(
        Stream stream,
        ParsedHttpRequest req,
        string? allowedOrigin,
        CancellationToken ct)
    {
        HelperRdpLaunchRequest? payload;
        try
        {
            payload = JsonSerializer.Deserialize<HelperRdpLaunchRequest>(req.Body, JsonOptions);
        }
        catch (JsonException)
        {
            await WriteJsonAsync(stream, 400, new { error = "Invalid JSON payload." }, allowedOrigin, ct).ConfigureAwait(false);
            return;
        }

        if (!SanitizedRdpBuilder.TryValidate(payload, out var clean, out var err, _allowLoopbackMeshForTests) || clean is null)
        {
            await WriteJsonAsync(stream, 400, new { error = err ?? "Invalid RDP request." }, allowedOrigin, ct).ConfigureAwait(false);
            return;
        }

        var rdpContent = SanitizedRdpBuilder.Build(clean, _allowLoopbackMeshForTests);
        var consent = await _requestConsentAsync(
            new HelperConsentRequest(
                HelperConsentKind.Rdp,
                allowedOrigin ?? "local",
                string.IsNullOrWhiteSpace(clean.DisplayName) ? clean.Host : clean.DisplayName,
                clean.Host,
                clean.Port,
                clean.Username,
                clean.InstanceId),
            ct).ConfigureAwait(false);

        if (!consent)
        {
            await WriteJsonAsync(stream, 403, new { error = "User denied RDP launch." }, allowedOrigin, ct).ConfigureAwait(false);
            return;
        }

        await _launchRdpAsync(clean, rdpContent, ct).ConfigureAwait(false);
        await WriteJsonAsync(stream, 200, new { ok = true, message = "RDP launched via local Windows Helper." }, allowedOrigin, ct).ConfigureAwait(false);
    }

    private async Task HandleImportKeyAsync(
        Stream stream,
        ParsedHttpRequest req,
        string? allowedOrigin,
        CancellationToken ct)
    {
        ImportKeyPayload? payload;
        try
        {
            payload = JsonSerializer.Deserialize<ImportKeyPayload>(req.Body, JsonOptions);
        }
        catch (JsonException)
        {
            await WriteJsonAsync(stream, 400, new { error = "Invalid JSON payload." }, allowedOrigin, ct).ConfigureAwait(false);
            return;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(req.Body);
        }

        if (payload is null || string.IsNullOrWhiteSpace(payload.Label) || string.IsNullOrWhiteSpace(payload.PrivateKeyContent))
        {
            await WriteJsonAsync(stream, 400, new { error = "label and privateKeyContent are required." }, allowedOrigin, ct).ConfigureAwait(false);
            return;
        }

        var cleanLabel = payload.Label.Trim();
        var consent = await _requestConsentAsync(
            new HelperConsentRequest(
                HelperConsentKind.ImportSshKey,
                allowedOrigin ?? "local",
                cleanLabel,
                "127.0.0.1",
                ListeningPort,
                Environment.UserName,
                "hvr-dpapi-vault"),
            ct).ConfigureAwait(false);

        if (!consent)
        {
            await WriteJsonAsync(stream, 403, new { error = "User denied saving SSH key to Windows Helper DPAPI vault." }, allowedOrigin, ct).ConfigureAwait(false);
            return;
        }

        try
        {
            var meta = _vault.ImportKey(cleanLabel, payload.PrivateKeyContent, payload.Passphrase);
            await WriteJsonAsync(stream, 201, new { ok = true, key = meta }, allowedOrigin, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            await WriteJsonAsync(stream, 400, new { error = ex.Message }, allowedOrigin, ct).ConfigureAwait(false);
        }
    }

    private async Task HandleDeleteKeyAsync(
        Stream stream,
        ParsedHttpRequest req,
        string? allowedOrigin,
        CancellationToken ct)
    {
        DeleteKeyPayload? payload;
        try
        {
            payload = JsonSerializer.Deserialize<DeleteKeyPayload>(req.Body, JsonOptions);
        }
        catch (JsonException)
        {
            await WriteJsonAsync(stream, 400, new { error = "Invalid JSON payload." }, allowedOrigin, ct).ConfigureAwait(false);
            return;
        }

        if (payload is null || string.IsNullOrWhiteSpace(payload.Id))
        {
            await WriteJsonAsync(stream, 400, new { error = "Key id is required." }, allowedOrigin, ct).ConfigureAwait(false);
            return;
        }

        var cleanId = payload.Id.Trim();
        var keyMeta = _vault.ListKeys().FirstOrDefault(k => string.Equals(k.Id, cleanId, StringComparison.Ordinal));
        if (keyMeta is null)
        {
            await WriteJsonAsync(stream, 404, new { ok = false, error = "SSH key was not found in local vault." }, allowedOrigin, ct).ConfigureAwait(false);
            return;
        }

        var consent = await _requestConsentAsync(
            new HelperConsentRequest(
                HelperConsentKind.DeleteSshKey,
                allowedOrigin ?? "local",
                $"{keyMeta.Label} ({keyMeta.FingerprintSha256})",
                "127.0.0.1",
                ListeningPort,
                Environment.UserName,
                keyMeta.Id),
            ct).ConfigureAwait(false);

        if (!consent)
        {
            await WriteJsonAsync(stream, 403, new { ok = false, error = "User denied deleting local SSH key." }, allowedOrigin, ct).ConfigureAwait(false);
            return;
        }

        var deleted = _vault.DeleteKey(keyMeta.Id);
        await WriteJsonAsync(stream, deleted ? 200 : 404, new { ok = deleted }, allowedOrigin, ct).ConfigureAwait(false);
    }

    private async Task HandleProbeAsync(
        Stream stream,
        ParsedHttpRequest req,
        string? allowedOrigin,
        CancellationToken ct)
    {
        ProbePayload? probe;
        try
        {
            probe = JsonSerializer.Deserialize<ProbePayload>(req.Body, JsonOptions);
        }
        catch (JsonException)
        {
            await WriteJsonAsync(stream, 400, new { error = "Invalid JSON payload." }, allowedOrigin, ct).ConfigureAwait(false);
            return;
        }

        if (probe is null)
        {
            await WriteJsonAsync(stream, 400, new { error = "Probe target is required." }, allowedOrigin, ct).ConfigureAwait(false);
            return;
        }

        var endpoint = TailscaleGuard.ValidateEndpoint(probe.Host, probe.Port, _allowLoopbackMeshForTests);
        if (!endpoint.Valid || endpoint.NormalizedHost is null)
        {
            await WriteJsonAsync(stream, 400, new { error = endpoint.Reason ?? "Invalid probe host." }, allowedOrigin, ct).ConfigureAwait(false);
            return;
        }

        var sw = Stopwatch.StartNew();
        try
        {
            using var tcp = new TcpClient();
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(2));
            await tcp.ConnectAsync(endpoint.NormalizedHost, endpoint.Port, timeoutCts.Token).ConfigureAwait(false);
            sw.Stop();
            await WriteJsonAsync(stream, 200, new { reachable = true, latencyMs = sw.ElapsedMilliseconds }, allowedOrigin, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            sw.Stop();
            await WriteJsonAsync(stream, 200, new { reachable = false, latencyMs = sw.ElapsedMilliseconds, error = ex.Message }, allowedOrigin, ct).ConfigureAwait(false);
        }
    }

    private async Task HandleAdminTunnelAsync(
        Stream stream,
        ParsedHttpRequest req,
        string? allowedOrigin,
        CancellationToken ct)
    {
        AdminTunnelPayload? payload;
        try
        {
            payload = JsonSerializer.Deserialize<AdminTunnelPayload>(req.Body, JsonOptions);
        }
        catch (JsonException)
        {
            await WriteJsonAsync(stream, 400, new { error = "Invalid JSON payload." }, allowedOrigin, ct).ConfigureAwait(false);
            return;
        }

        if (payload is null)
        {
            await WriteJsonAsync(stream, 400, new { error = "Admin tunnel request payload is required." }, allowedOrigin, ct).ConfigureAwait(false);
            return;
        }

        if (!string.IsNullOrWhiteSpace(payload.Host) ||
            payload.SshPort.HasValue ||
            !string.IsNullOrWhiteSpace(payload.Username) ||
            !string.IsNullOrWhiteSpace(payload.InstanceId) ||
            !string.IsNullOrWhiteSpace(payload.DisplayName) ||
            payload.RemoteAdminPort.HasValue)
        {
            await WriteJsonAsync(
                stream,
                403,
                new { error = "Admin tunnel target fields (host/sshPort/username/instanceId/remoteAdminPort) must not be supplied by the browser; use a server-signed admin-tunnel ticket." },
                allowedOrigin,
                ct).ConfigureAwait(false);
            return;
        }

        var ticketValidation = await _ticketValidator.ValidateAndConsumeAsync(
            payload.Ticket,
            (keyId, token) => ResolveTicketPublicKeyAsync(keyId, allowedOrigin, token),
            _allowLoopbackMeshForTests,
            ct,
            expectedPurpose: "admin_tunnel").ConfigureAwait(false);

        if (!ticketValidation.Valid || ticketValidation.Claims is null)
        {
            await WriteJsonAsync(stream, 403, new { error = ticketValidation.Error ?? "Invalid server admin tunnel ticket." }, allowedOrigin, ct).ConfigureAwait(false);
            return;
        }

        var claims = ticketValidation.Claims;
        var remoteAdminPort = claims.RemoteAdminPort ?? 8095;
        var endpoint = TailscaleGuard.ValidateEndpoint(claims.Host, claims.Port, _allowLoopbackMeshForTests);
        if (!endpoint.Valid || endpoint.NormalizedHost is null)
        {
            await WriteJsonAsync(stream, 400, new { error = endpoint.Reason ?? "Invalid SSH tunnel host." }, allowedOrigin, ct).ConfigureAwait(false);
            return;
        }

        if (string.IsNullOrWhiteSpace(claims.Username))
        {
            await WriteJsonAsync(stream, 400, new { error = "SSH username is required." }, allowedOrigin, ct).ConfigureAwait(false);
            return;
        }

        var tunnelKey = $"{endpoint.NormalizedHost}:{endpoint.Port}:{remoteAdminPort}";
        if (_activeAdminTunnels.TryGetValue(tunnelKey, out var existing))
        {
            if (existing.IsConnected)
            {
                await WriteJsonAsync(
                    stream,
                    200,
                    new { ok = true, localUrl = existing.LocalUrl, localPort = existing.LocalPort, remoteAdminPort, reused = true },
                    allowedOrigin,
                    ct).ConfigureAwait(false);
                return;
            }

            _activeAdminTunnels.TryRemove(tunnelKey, out _);
            existing.Dispose();
        }

        var connectReq = new HelperAdminTunnelRequest
        {
            InstanceId = claims.InstanceId,
            DisplayName = string.IsNullOrWhiteSpace(claims.DisplayName) ? endpoint.NormalizedHost : claims.DisplayName,
            Host = endpoint.NormalizedHost,
            SshPort = endpoint.Port,
            Username = claims.Username,
            KeyId = string.IsNullOrWhiteSpace(payload.KeyId) ? null : payload.KeyId.Trim(),
            RemoteAdminPort = remoteAdminPort,
            Ticket = payload.Ticket,
        };

        var consent = await _requestConsentAsync(
            new HelperConsentRequest(
                HelperConsentKind.AdminTunnel,
                allowedOrigin ?? "local",
                connectReq.DisplayName,
                connectReq.Host,
                remoteAdminPort,
                connectReq.Username,
                connectReq.InstanceId),
            ct).ConfigureAwait(false);

        if (!consent)
        {
            await WriteJsonAsync(stream, 403, new { error = "User denied HNMO Admin Panel tunnel." }, allowedOrigin, ct).ConfigureAwait(false);
            return;
        }

        var secret = payload.Password;
        if (string.IsNullOrWhiteSpace(connectReq.KeyId) && string.IsNullOrEmpty(secret) && _promptSshSecretAsync is not null)
        {
            secret = await _promptSshSecretAsync(
                new HelperSshConnectRequest
                {
                    InstanceId = connectReq.InstanceId,
                    DisplayName = connectReq.DisplayName,
                    Host = connectReq.Host,
                    Port = connectReq.SshPort,
                    Username = connectReq.Username,
                },
                ct).ConfigureAwait(false);

            if (string.IsNullOrEmpty(secret))
            {
                await WriteJsonAsync(stream, 401, new { error = "SSH authentication prompt cancelled." }, allowedOrigin, ct).ConfigureAwait(false);
                return;
            }
        }

        try
        {
            var tunnel = await SshSessionBridge.OpenLocalPortForwardAsync(
                connectReq,
                _vault,
                secret,
                _hostKeyVerifier,
                _allowLoopbackMeshForTests,
                ct).ConfigureAwait(false);

            _activeAdminTunnels[tunnelKey] = tunnel;
            await WriteJsonAsync(
                stream,
                200,
                new { ok = true, localUrl = tunnel.LocalUrl, localPort = tunnel.LocalPort, remoteAdminPort, reused = false },
                allowedOrigin,
                ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            await WriteJsonAsync(stream, 502, new { error = $"Failed to open SSH tunnel: {ex.Message}" }, allowedOrigin, ct).ConfigureAwait(false);
        }
    }

    private async Task HandleSshWebSocketAsync(
        Stream stream,
        ParsedHttpRequest req,
        string? allowedOrigin,
        string? selectedSubprotocol,
        CancellationToken ct)
    {
        if (!req.Headers.TryGetValue("Upgrade", out var upgrade) ||
            !string.Equals(upgrade, "websocket", StringComparison.OrdinalIgnoreCase) ||
            !req.Headers.TryGetValue("Sec-WebSocket-Key", out var wsKey) ||
            string.IsNullOrWhiteSpace(wsKey))
        {
            await WriteJsonAsync(stream, 400, new { error = "Expected WebSocket upgrade headers." }, allowedOrigin, ct).ConfigureAwait(false);
            return;
        }

        var acceptKey = Convert.ToBase64String(SHA1.HashData(Encoding.ASCII.GetBytes(wsKey.Trim() + WsGuid)));
        var sb = new StringBuilder();
        sb.Append("HTTP/1.1 101 Switching Protocols\r\n");
        sb.Append("Upgrade: websocket\r\n");
        sb.Append("Connection: Upgrade\r\n");
        sb.Append("Sec-WebSocket-Accept: ").Append(acceptKey).Append("\r\n");
        if (!string.IsNullOrEmpty(selectedSubprotocol))
        {
            sb.Append("Sec-WebSocket-Protocol: ").Append(selectedSubprotocol).Append("\r\n");
        }
        if (!string.IsNullOrEmpty(allowedOrigin))
        {
            sb.Append("Access-Control-Allow-Origin: ").Append(allowedOrigin).Append("\r\n");
            sb.Append("Vary: Origin\r\n");
        }
        sb.Append("\r\n");

        var handshakeBytes = Encoding.ASCII.GetBytes(sb.ToString());
        await stream.WriteAsync(handshakeBytes, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);

        var wsStream = req.RemainingPrefix.Length > 0
            ? new PrefixedStream(req.RemainingPrefix, stream)
            : stream;

        using var ws = WebSocket.CreateFromStream(wsStream, isServer: true, subProtocol: selectedSubprotocol, keepAliveInterval: TimeSpan.FromSeconds(30));

        if (req.Query.ContainsKey("host") ||
            req.Query.ContainsKey("port") ||
            req.Query.ContainsKey("username") ||
            req.Query.ContainsKey("instanceId"))
        {
            await CloseWsWithErrorAsync(
                ws,
                "SSH target fields (host/port/username/instanceId) must not be supplied in URL query parameters; use a server-signed SSH ticket.",
                ct).ConfigureAwait(false);
            return;
        }

        string? rawTicket = req.Query.TryGetValue("ticket", out var qTicket) && !string.IsNullOrWhiteSpace(qTicket)
            ? qTicket.Trim()
            : null;
        string? selectedKeyId = req.Query.TryGetValue("keyId", out var qKey) && !string.IsNullOrWhiteSpace(qKey)
            ? qKey.Trim()
            : null;
        int cols = req.Query.TryGetValue("cols", out var rawCols) && int.TryParse(rawCols, out var qc) ? qc : 120;
        int rows = req.Query.TryGetValue("rows", out var rawRows) && int.TryParse(rawRows, out var qr) ? qr : 36;
        string? ephemeralSecret = null;

        var initFrame = await ReadFirstTextMessageAsync(ws, ct).ConfigureAwait(false);
        if (initFrame is null)
        {
            await CloseWsWithErrorAsync(ws, "Expected initial SSH connect JSON message with server ticket.", ct).ConfigureAwait(false);
            return;
        }

        try
        {
            var initPayload = JsonSerializer.Deserialize<SshWsInitMessage>(initFrame, JsonOptions);
            if (initPayload is null)
            {
                await CloseWsWithErrorAsync(ws, "Invalid SSH connect payload.", ct).ConfigureAwait(false);
                return;
            }

            if (!string.IsNullOrWhiteSpace(initPayload.Host) ||
                initPayload.Port.HasValue ||
                !string.IsNullOrWhiteSpace(initPayload.Username) ||
                !string.IsNullOrWhiteSpace(initPayload.InstanceId) ||
                !string.IsNullOrWhiteSpace(initPayload.DisplayName))
            {
                await CloseWsWithErrorAsync(
                    ws,
                    "SSH target fields (host/port/username/instanceId) must not be supplied by the browser; use a server-signed SSH ticket.",
                    ct).ConfigureAwait(false);
                return;
            }

            if (!string.IsNullOrWhiteSpace(initPayload.Ticket))
            {
                rawTicket = initPayload.Ticket.Trim();
            }

            if (!string.IsNullOrWhiteSpace(initPayload.KeyId))
            {
                selectedKeyId = initPayload.KeyId.Trim();
            }

            if (initPayload.Cols.HasValue)
            {
                cols = initPayload.Cols.Value;
            }

            if (initPayload.Rows.HasValue)
            {
                rows = initPayload.Rows.Value;
            }

            ephemeralSecret = initPayload.Password;
        }
        catch (JsonException)
        {
            await CloseWsWithErrorAsync(ws, "Malformed SSH connect JSON message.", ct).ConfigureAwait(false);
            return;
        }

        var ticketValidation = await _ticketValidator.ValidateAndConsumeAsync(
            rawTicket,
            (keyId, token) => ResolveTicketPublicKeyAsync(keyId, allowedOrigin, token),
            _allowLoopbackMeshForTests,
            ct).ConfigureAwait(false);

        if (!ticketValidation.Valid || ticketValidation.Claims is null)
        {
            await CloseWsWithErrorAsync(ws, ticketValidation.Error ?? "Invalid server SSH ticket.", ct).ConfigureAwait(false);
            return;
        }

        var claims = ticketValidation.Claims;
        var connectReq = new HelperSshConnectRequest
        {
            InstanceId = claims.InstanceId,
            DisplayName = claims.DisplayName,
            Host = claims.Host,
            Port = claims.Port,
            Username = claims.Username,
            KeyId = selectedKeyId,
            Cols = cols,
            Rows = rows,
        };

        var endpoint = TailscaleGuard.ValidateEndpoint(connectReq.Host, connectReq.Port, _allowLoopbackMeshForTests);
        if (!endpoint.Valid || endpoint.NormalizedHost is null)
        {
            await CloseWsWithErrorAsync(ws, endpoint.Reason ?? "Invalid SSH target host.", ct).ConfigureAwait(false);
            return;
        }

        if (string.IsNullOrWhiteSpace(connectReq.Username))
        {
            await CloseWsWithErrorAsync(ws, "SSH username is required.", ct).ConfigureAwait(false);
            return;
        }

        if (!string.IsNullOrWhiteSpace(connectReq.KeyId) && !_vault.ContainsKey(connectReq.KeyId))
        {
            await CloseWsWithErrorAsync(ws, $"SSH key '{connectReq.KeyId}' was not found in local vault.", ct).ConfigureAwait(false);
            return;
        }

        var consent = await _requestConsentAsync(
            new HelperConsentRequest(
                HelperConsentKind.Ssh,
                allowedOrigin ?? "local",
                string.IsNullOrWhiteSpace(connectReq.DisplayName) ? endpoint.NormalizedHost : connectReq.DisplayName,
                endpoint.NormalizedHost,
                endpoint.Port,
                connectReq.Username.Trim(),
                connectReq.InstanceId),
            ct).ConfigureAwait(false);

        if (!consent)
        {
            await CloseWsWithErrorAsync(ws, "User denied SSH connection.", ct).ConfigureAwait(false);
            return;
        }

        if (string.IsNullOrWhiteSpace(connectReq.KeyId) && string.IsNullOrEmpty(ephemeralSecret) && _promptSshSecretAsync is not null)
        {
            ephemeralSecret = await _promptSshSecretAsync(connectReq, ct).ConfigureAwait(false);
            if (string.IsNullOrEmpty(ephemeralSecret))
            {
                await CloseWsWithErrorAsync(ws, "SSH password prompt cancelled.", ct).ConfigureAwait(false);
                return;
            }
        }

        await using var bridge = await SshSessionBridge.OpenAsync(
            connectReq,
            _vault,
            ephemeralSecret,
            _hostKeyVerifier,
            _allowLoopbackMeshForTests,
            ct).ConfigureAwait(false);

        using var sessionCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var pumpOut = Task.Run(async () =>
        {
            await bridge.PumpOutputAsync(async (chunk, token) =>
            {
                if (ws.State == WebSocketState.Open)
                {
                    await ws.SendAsync(chunk, WebSocketMessageType.Binary, endOfMessage: true, token).ConfigureAwait(false);
                }
            }, sessionCts.Token).ConfigureAwait(false);
        }, sessionCts.Token);

        var pumpIn = Task.Run(async () =>
        {
            var buf = new byte[4096];
            while (!sessionCts.Token.IsCancellationRequested && ws.State == WebSocketState.Open)
            {
                var result = await ws.ReceiveAsync(buf.AsMemory(), sessionCts.Token).ConfigureAwait(false);
                if (result.MessageType == WebSocketMessageType.Close)
                {
                    break;
                }

                if (result.MessageType == WebSocketMessageType.Binary)
                {
                    await bridge.SendInputAsync(buf.AsMemory(0, result.Count), sessionCts.Token).ConfigureAwait(false);
                    continue;
                }

                var msgBytes = await ReadRemainingTextBytesAsync(ws, buf, result, sessionCts.Token).ConfigureAwait(false);
                var text = Encoding.UTF8.GetString(msgBytes);
                if (!await TryHandleSshControlTextAsync(text, bridge, sessionCts.Token).ConfigureAwait(false))
                {
                    await bridge.SendInputAsync(msgBytes, sessionCts.Token).ConfigureAwait(false);
                }
            }
        }, sessionCts.Token);

        await Task.WhenAny(pumpOut, pumpIn).ConfigureAwait(false);
        await sessionCts.CancelAsync().ConfigureAwait(false);
        try { await Task.WhenAll(pumpOut, pumpIn).ConfigureAwait(false); } catch { /* ignore shutdown */ }

        if (ws.State is WebSocketState.Open or WebSocketState.CloseReceived)
        {
            await ws.CloseAsync(WebSocketCloseStatus.NormalClosure, "SSH session closed", CancellationToken.None).ConfigureAwait(false);
        }
    }

    private static async Task<bool> TryHandleSshControlTextAsync(string text, SshSessionBridge bridge, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(text) || text[0] != '{')
        {
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(text);
            var root = doc.RootElement;
            if (!root.TryGetProperty("type", out var typeProp) || typeProp.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            var type = typeProp.GetString();
            if (string.Equals(type, "resize", StringComparison.OrdinalIgnoreCase))
            {
                var cols = root.TryGetProperty("cols", out var c) && c.TryGetInt32(out var ci) ? ci : 120;
                var rows = root.TryGetProperty("rows", out var r) && r.TryGetInt32(out var ri) ? ri : 36;
                bridge.Resize(cols, rows);
                return true;
            }

            if (string.Equals(type, "input", StringComparison.OrdinalIgnoreCase) &&
                root.TryGetProperty("data", out var dataProp) &&
                dataProp.ValueKind == JsonValueKind.String)
            {
                var raw = Encoding.UTF8.GetBytes(dataProp.GetString() ?? string.Empty);
                await bridge.SendInputAsync(raw, ct).ConfigureAwait(false);
                return true;
            }
        }
        catch (JsonException)
        {
            return false;
        }

        return false;
    }

    private Task<byte[]?> ResolveTicketPublicKeyAsync(
        string keyId,
        string? allowedOrigin,
        CancellationToken ct)
    {
        if (_trustedTicketPublicKeys is not null &&
            _trustedTicketPublicKeys.TryGetValue(keyId, out var preConfigured) &&
            preConfigured.Length == 32)
        {
            return Task.FromResult<byte[]?>(preConfigured);
        }

        if (_resolveTicketPublicKeyAsync is not null)
        {
            return _resolveTicketPublicKeyAsync(keyId, allowedOrigin, ct);
        }

        return Task.FromResult<byte[]?>(null);
    }

    private static async Task<string?> ReadFirstTextMessageAsync(WebSocket ws, CancellationToken ct)
    {
        var buf = new byte[8192];
        var result = await ws.ReceiveAsync(buf.AsMemory(), ct).ConfigureAwait(false);
        if (result.MessageType != WebSocketMessageType.Text)
        {
            return null;
        }

        var bytes = await ReadRemainingTextBytesAsync(ws, buf, result, ct).ConfigureAwait(false);
        return Encoding.UTF8.GetString(bytes);
    }

    private static async Task<byte[]> ReadRemainingTextBytesAsync(
        WebSocket ws,
        byte[] firstChunk,
        ValueWebSocketReceiveResult firstResult,
        CancellationToken ct)
    {
        using var ms = new MemoryStream();
        ms.Write(firstChunk, 0, firstResult.Count);
        var current = firstResult;
        while (!current.EndOfMessage)
        {
            current = await ws.ReceiveAsync(firstChunk.AsMemory(), ct).ConfigureAwait(false);
            ms.Write(firstChunk, 0, current.Count);
            if (ms.Length > MaxBodyBytes)
            {
                throw new InvalidOperationException("WebSocket message exceeded maximum size.");
            }
        }

        return ms.ToArray();
    }

    private static async Task CloseWsWithErrorAsync(WebSocket ws, string message, CancellationToken ct)
    {
        if (ws.State == WebSocketState.Open)
        {
            var errJson = JsonSerializer.SerializeToUtf8Bytes(new { type = "error", message });
            await ws.SendAsync(errJson, WebSocketMessageType.Text, endOfMessage: true, ct).ConfigureAwait(false);
            await ws.CloseAsync(WebSocketCloseStatus.PolicyViolation, message[..Math.Min(message.Length, 100)], ct).ConfigureAwait(false);
        }
    }

    private static async Task<ParsedHttpRequest?> ReadHttpRequestAsync(Stream stream, CancellationToken ct)
    {
        using var headerBuffer = new MemoryStream();
        var chunk = new byte[4096];
        var headerEndIndex = -1;

        while (headerEndIndex < 0)
        {
            var read = await stream.ReadAsync(chunk.AsMemory(), ct).ConfigureAwait(false);
            if (read <= 0)
            {
                return null;
            }

            headerBuffer.Write(chunk, 0, read);
            if (headerBuffer.Length > MaxHeaderBytes)
            {
                return null;
            }

            headerEndIndex = IndexOfHeaderEnd(headerBuffer.GetBuffer(), (int)headerBuffer.Length);
        }

        var fullBuffer = headerBuffer.GetBuffer();
        var totalLen = (int)headerBuffer.Length;
        var headerText = Encoding.ASCII.GetString(fullBuffer, 0, headerEndIndex);
        var leftoverStart = headerEndIndex + 4;
        var leftoverLen = totalLen - leftoverStart;

        var lines = headerText.Split("\r\n");
        if (lines.Length == 0)
        {
            return null;
        }

        var reqLineParts = lines[0].Split(' ', 3);
        if (reqLineParts.Length < 2)
        {
            return null;
        }

        var method = reqLineParts[0].Trim().ToUpperInvariant();
        var rawTarget = reqLineParts[1].Trim();
        var qIdx = rawTarget.IndexOf('?');
        var path = qIdx >= 0 ? rawTarget[..qIdx] : rawTarget;
        var rawQuery = qIdx >= 0 ? rawTarget[(qIdx + 1)..] : string.Empty;

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 1; i < lines.Length; i++)
        {
            var colon = lines[i].IndexOf(':');
            if (colon <= 0)
            {
                continue;
            }

            var name = lines[i][..colon].Trim();
            var value = lines[i][(colon + 1)..].Trim();
            headers[name] = value;
        }

        var contentLength = 0;
        if (headers.TryGetValue("Content-Length", out var rawLen) && int.TryParse(rawLen, out var parsedLen))
        {
            if (parsedLen < 0 || parsedLen > MaxBodyBytes)
            {
                return null;
            }

            contentLength = parsedLen;
        }

        byte[] body;
        byte[] remainingPrefix;
        if (contentLength > 0)
        {
            body = new byte[contentLength];
            var copied = Math.Min(contentLength, leftoverLen);
            if (copied > 0)
            {
                Buffer.BlockCopy(fullBuffer, leftoverStart, body, 0, copied);
            }

            var offset = copied;
            while (offset < contentLength)
            {
                var n = await stream.ReadAsync(body.AsMemory(offset, contentLength - offset), ct).ConfigureAwait(false);
                if (n <= 0)
                {
                    return null;
                }

                offset += n;
            }

            var extra = leftoverLen - copied;
            remainingPrefix = extra > 0 ? fullBuffer.AsSpan(leftoverStart + copied, extra).ToArray() : [];
        }
        else
        {
            body = [];
            remainingPrefix = leftoverLen > 0 ? fullBuffer.AsSpan(leftoverStart, leftoverLen).ToArray() : [];
        }

        return new ParsedHttpRequest(method, rawTarget, path, ParseQuery(rawQuery), headers, body, remainingPrefix);
    }

    private static int IndexOfHeaderEnd(byte[] buf, int len)
    {
        for (var i = 0; i <= len - 4; i++)
        {
            if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n')
            {
                return i;
            }
        }

        return -1;
    }

    private static Dictionary<string, string> ParseQuery(string rawQuery)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrEmpty(rawQuery))
        {
            return dict;
        }

        foreach (var pair in rawQuery.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = pair.IndexOf('=');
            var key = Uri.UnescapeDataString((eq >= 0 ? pair[..eq] : pair).Replace('+', ' '));
            var val = Uri.UnescapeDataString((eq >= 0 ? pair[(eq + 1)..] : string.Empty).Replace('+', ' '));
            if (!string.IsNullOrWhiteSpace(key))
            {
                dict[key] = val;
            }
        }

        return dict;
    }

    private static async Task WritePreflightAsync(Stream stream, string origin, CancellationToken ct)
    {
        var sb = new StringBuilder();
        sb.Append("HTTP/1.1 204 No Content\r\n");
        sb.Append("Access-Control-Allow-Origin: ").Append(origin).Append("\r\n");
        sb.Append("Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n");
        sb.Append("Access-Control-Allow-Headers: Authorization, Content-Type, X-Dktx-Pairing-Token, X-Dktx-Timestamp, X-Dktx-Signature\r\n");
        sb.Append("Access-Control-Max-Age: 300\r\n");
        sb.Append("Vary: Origin\r\n");
        sb.Append("Connection: close\r\n\r\n");
        await stream.WriteAsync(Encoding.ASCII.GetBytes(sb.ToString()), ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    private static async Task WriteJsonAsync(
        Stream stream,
        int statusCode,
        object payload,
        string? allowedOrigin,
        CancellationToken ct)
    {
        var body = JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions);
        var reason = statusCode switch
        {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            _ => "Error",
        };

        var sb = new StringBuilder();
        sb.Append("HTTP/1.1 ").Append(statusCode).Append(' ').Append(reason).Append("\r\n");
        sb.Append("Content-Type: application/json; charset=utf-8\r\n");
        sb.Append("Content-Length: ").Append(body.Length).Append("\r\n");
        sb.Append("Cache-Control: no-store\r\n");
        if (!string.IsNullOrEmpty(allowedOrigin))
        {
            sb.Append("Access-Control-Allow-Origin: ").Append(allowedOrigin).Append("\r\n");
            sb.Append("Vary: Origin\r\n");
        }
        sb.Append("Connection: close\r\n\r\n");

        var headerBytes = Encoding.ASCII.GetBytes(sb.ToString());
        await stream.WriteAsync(headerBytes, ct).ConfigureAwait(false);
        await stream.WriteAsync(body, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    private sealed record ParsedHttpRequest(
        string Method,
        string RawTarget,
        string Path,
        Dictionary<string, string> Query,
        Dictionary<string, string> Headers,
        byte[] Body,
        byte[] RemainingPrefix);

    private sealed record ProbePayload(
        [property: JsonPropertyName("host")] string Host,
        [property: JsonPropertyName("port")] int Port);

    private sealed record ImportKeyPayload(
        [property: JsonPropertyName("label")] string Label,
        [property: JsonPropertyName("privateKeyContent")] string PrivateKeyContent,
        [property: JsonPropertyName("passphrase")] string? Passphrase);

    private sealed record DeleteKeyPayload(
        [property: JsonPropertyName("id")] string Id);

    private sealed record AdminTunnelPayload(
        [property: JsonPropertyName("ticket")] string? Ticket,
        [property: JsonPropertyName("instanceId")] string? InstanceId,
        [property: JsonPropertyName("displayName")] string? DisplayName,
        [property: JsonPropertyName("host")] string? Host,
        [property: JsonPropertyName("sshPort")] int? SshPort,
        [property: JsonPropertyName("username")] string? Username,
        [property: JsonPropertyName("keyId")] string? KeyId,
        [property: JsonPropertyName("remoteAdminPort")] int? RemoteAdminPort,
        [property: JsonPropertyName("password")] string? Password);

    private sealed record SshWsInitMessage(
        [property: JsonPropertyName("ticket")] string? Ticket,
        [property: JsonPropertyName("instanceId")] string? InstanceId,
        [property: JsonPropertyName("displayName")] string? DisplayName,
        [property: JsonPropertyName("host")] string? Host,
        [property: JsonPropertyName("port")] int? Port,
        [property: JsonPropertyName("username")] string? Username,
        [property: JsonPropertyName("keyId")] string? KeyId,
        [property: JsonPropertyName("cols")] int? Cols,
        [property: JsonPropertyName("rows")] int? Rows,
        [property: JsonPropertyName("password")] string? Password);

    private sealed class PrefixedStream(byte[] prefix, Stream inner) : Stream
    {
        private int _offset;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => inner.CanWrite;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() => inner.Flush();
        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_offset < prefix.Length)
            {
                var copy = Math.Min(count, prefix.Length - _offset);
                Buffer.BlockCopy(prefix, _offset, buffer, offset, copy);
                _offset += copy;
                return copy;
            }

            return inner.Read(buffer, offset, count);
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_offset < prefix.Length)
            {
                var copy = Math.Min(buffer.Length, prefix.Length - _offset);
                prefix.AsSpan(_offset, copy).CopyTo(buffer.Span);
                _offset += copy;
                return ValueTask.FromResult(copy);
            }

            return inner.ReadAsync(buffer, cancellationToken);
        }

        public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => inner.WriteAsync(buffer, cancellationToken);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
