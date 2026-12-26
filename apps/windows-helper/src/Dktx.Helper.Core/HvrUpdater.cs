using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Dktx.Helper.Core;

public sealed record HvrAssetDescriptor(
    [property: JsonPropertyName("file")] string File,
    [property: JsonPropertyName("sha256")] string Sha256,
    [property: JsonPropertyName("size")] long Size);

public sealed record HvrManifestAssets(
    [property: JsonPropertyName("windowsExe")] HvrAssetDescriptor WindowsExe,
    [property: JsonPropertyName("windowsZip")] HvrAssetDescriptor WindowsZip,
    [property: JsonPropertyName("linuxTar")] HvrAssetDescriptor LinuxTar,
    [property: JsonPropertyName("windowsArm64Zip")] HvrAssetDescriptor? WindowsArm64Zip = null);

public sealed record HvrManifestNotes(
    [property: JsonPropertyName("en")] string? En,
    [property: JsonPropertyName("vi")] string? Vi);

public sealed record HvrReleaseManifest(
    [property: JsonPropertyName("schemaVersion")] int SchemaVersion,
    [property: JsonPropertyName("artifactType")] string ArtifactType,
    [property: JsonPropertyName("channel")] string Channel,
    [property: JsonPropertyName("version")] string Version,
    [property: JsonPropertyName("releaseDate")] string ReleaseDate,
    [property: JsonPropertyName("commit")] string Commit,
    [property: JsonPropertyName("keyId")] string? KeyId,
    [property: JsonPropertyName("lockfileSha256")] string? LockfileSha256,
    [property: JsonPropertyName("notes")] HvrManifestNotes? Notes,
    [property: JsonPropertyName("assets")] HvrManifestAssets Assets);

public sealed record HvrUpdateCheckResult(
    bool Ok,
    bool UpdateAvailable,
    string CurrentVersion,
    string? LatestVersion,
    bool ManifestVerified,
    string? Commit,
    string? KeyId,
    string? NotesEn,
    string? NotesVi,
    string? DownloadZipUrl,
    string? DownloadExeUrl,
    string? ExpectedZipSha256,
    long ExpectedZipSize,
    string StatusMessage,
    string? ExpectedLockfileSha256 = null,
    Architecture? TargetArchitecture = null);

public sealed record HvrStagedBundleResult(
    bool Ok,
    string? StagedDirectory,
    string? StagedExePath,
    string? Error);

/// <summary>
/// Checks <c>/api/hvr/latest</c>, cryptographically verifies Ed25519 release manifests against the pinned
/// Hub public key (<c>HNMO-HVR-MANIFEST-V1\n</c>), verifies SHA-256 of downloaded archives, and stages
/// updates safely against ZipSlip traversal.
/// </summary>
public static partial class HvrUpdater
{
    public const string DefaultHubOrigin = "https://hnmo.au";
    public const string DefaultFeedUrl = $"{DefaultHubOrigin}/api/hvr/latest";
    public const string ManifestSignDomain = "HNMO-HVR-MANIFEST-V1\n";
    private const int MaxManifestBytes = 512 * 1024;
    private const int MaxSignatureBytes = 8 * 1024;
    private const long MaxArchiveBytes = 250L * 1024 * 1024;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
    };

    [GeneratedRegex(@"^v?(?<maj>\d+)\.(?<min>\d+)\.(?<pat>\d+)\z", RegexOptions.CultureInvariant)]
    private static partial Regex SemVerRegex();

    [GeneratedRegex(@"^[0-9a-fA-F]{64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex Sha256Regex();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]*\.zip\z", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex SafeZipFileNameRegex();

    [GeneratedRegex(@"/[^/]+$", RegexOptions.CultureInvariant)]
    private static partial Regex TrailingPathSegmentRegex();

    internal static bool IsSafeZipFileName(string? fileName)
    {
        if (string.IsNullOrEmpty(fileName) || fileName.Length <= 4 || !string.Equals(fileName.Trim(), fileName, StringComparison.Ordinal))
        {
            return false;
        }

        if (fileName.Contains('/') || fileName.Contains('\\') || fileName.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }

        return SafeZipFileNameRegex().IsMatch(fileName);
    }

    internal static bool IsValidZipAsset(HvrAssetDescriptor? asset) =>
        asset is not null &&
        IsSafeZipFileName(asset.File) &&
        !string.IsNullOrWhiteSpace(asset.Sha256) &&
        Sha256Regex().IsMatch(asset.Sha256) &&
        asset.Size > 0 &&
        asset.Size <= MaxArchiveBytes;

    internal static string? TryDeriveSiblingUrl(string? baseUrl, string safeFileName, bool allowLoopbackForTests)
    {
        if (!IsSafeZipFileName(safeFileName) || !IsSafeRemoteUrl(baseUrl, allowLoopbackForTests))
        {
            return null;
        }

        if (!Uri.TryCreate(baseUrl!.Trim(), UriKind.Absolute, out var baseUri))
        {
            return null;
        }

        if (!string.IsNullOrEmpty(baseUri.UserInfo) ||
            !string.IsNullOrEmpty(baseUri.Query) ||
            !string.IsNullOrEmpty(baseUri.Fragment))
        {
            return null;
        }

        var path = baseUri.AbsolutePath;
        if (string.IsNullOrEmpty(path) || path == "/" || path.EndsWith('/'))
        {
            return null;
        }

        var siblingPath = TrailingPathSegmentRegex().Replace(path, "/" + safeFileName);
        if (!siblingPath.EndsWith("/" + safeFileName, StringComparison.Ordinal))
        {
            return null;
        }

        var builder = new UriBuilder(baseUri)
        {
            Path = siblingPath,
            Query = string.Empty,
            Fragment = string.Empty,
        };
        var candidate = builder.Uri.AbsoluteUri;

        if (!IsSafeRemoteUrl(candidate, allowLoopbackForTests) ||
            !Uri.TryCreate(candidate, UriKind.Absolute, out var candidateUri) ||
            !string.Equals(candidateUri.Scheme, baseUri.Scheme, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(candidateUri.Host, baseUri.Host, StringComparison.OrdinalIgnoreCase) ||
            candidateUri.Port != baseUri.Port)
        {
            return null;
        }

        return candidate;
    }

    internal static string ResolveArchiveFileName(string? downloadZipUrl, Architecture? targetArchitecture = null)
    {
        if (!string.IsNullOrWhiteSpace(downloadZipUrl) &&
            Uri.TryCreate(downloadZipUrl.Trim(), UriKind.Absolute, out var uri))
        {
            var segments = uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
            if (segments.Length > 0)
            {
                var leaf = segments[^1];
                if (IsSafeZipFileName(leaf))
                {
                    return leaf;
                }
            }
        }

        var arch = targetArchitecture ?? RuntimeInformation.ProcessArchitecture;
        return arch == Architecture.Arm64 ? "HVR-Windows-arm64.zip" : "HVR-Windows-x64.zip";
    }

    public static bool TryParseSemVer(string? raw, out (int Major, int Minor, int Patch) version)
    {
        version = default;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        var match = SemVerRegex().Match(raw.Trim());
        if (!match.Success)
        {
            return false;
        }

        if (!int.TryParse(match.Groups["maj"].Value, out var maj) ||
            !int.TryParse(match.Groups["min"].Value, out var min) ||
            !int.TryParse(match.Groups["pat"].Value, out var pat))
        {
            return false;
        }

        version = (maj, min, pat);
        return true;
    }

    public static int CompareVersions(string left, string right)
    {
        if (!TryParseSemVer(left, out var l) || !TryParseSemVer(right, out var r))
        {
            return string.Compare(left, right, StringComparison.OrdinalIgnoreCase);
        }

        var c = l.Major.CompareTo(r.Major);
        if (c != 0) return c;
        c = l.Minor.CompareTo(r.Minor);
        return c != 0 ? c : l.Patch.CompareTo(r.Patch);
    }

    public static bool IsSafeRemoteUrl(string? rawUrl, bool allowLoopbackForTests = false)
    {
        if (string.IsNullOrWhiteSpace(rawUrl) || !Uri.TryCreate(rawUrl.Trim(), UriKind.Absolute, out var uri))
        {
            return false;
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            return false;
        }

        if (string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (allowLoopbackForTests &&
            string.Equals(uri.Scheme, "http", StringComparison.OrdinalIgnoreCase) &&
            (string.Equals(uri.Host, "127.0.0.1", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(uri.Host, "localhost", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        return false;
    }

    /// <summary>
    /// Downloads and cryptographically verifies the signed HVR release manifest and selects the update
    /// package matching <paramref name="targetArchitectureOverride"/> or <see cref="RuntimeInformation.ProcessArchitecture"/>
    /// (so framework-dependent <c>--self-contained false</c> installs stay matched to their installed .NET Desktop Runtime ABI).
    /// </summary>
    public static async Task<HvrUpdateCheckResult> CheckForUpdateAsync(
        string currentVersion,
        HttpClient httpClient,
        string? feedUrl = null,
        string? trustedPublicKeyPem = null,
        bool allowLoopbackForTests = false,
        CancellationToken ct = default,
        Architecture? targetArchitectureOverride = null)
    {
        var targetFeed = string.IsNullOrWhiteSpace(feedUrl) ? DefaultFeedUrl : feedUrl.Trim();
        var usingCompiledPin = string.IsNullOrWhiteSpace(trustedPublicKeyPem);
        var pubPem = usingCompiledPin
            ? Ed25519Verifier.PinnedHvrPublicKeyPem
            : trustedPublicKeyPem!;

        if (!IsSafeRemoteUrl(targetFeed, allowLoopbackForTests))
        {
            return Failure(currentVersion, "Update feed URL must use HTTPS.");
        }

        if (Ed25519Verifier.IsPlaceholderPublicKey(pubPem) ||
            (usingCompiledPin && Ed25519Verifier.IsPlaceholderPublicKey(Ed25519Verifier.PinnedHvrKeyId)))
        {
            return Failure(currentVersion, "Pinned HVR Ed25519 release public key is not configured yet (placeholder). Automatic updates are disabled.");
        }

        if (!Ed25519Verifier.TryParseSpkiPem(pubPem, out var pubRaw, out var expectedKeyId))
        {
            return Failure(currentVersion, "Pinned Ed25519 release public key is invalid.");
        }

        if (usingCompiledPin &&
            !string.Equals(expectedKeyId, Ed25519Verifier.PinnedHvrKeyId, StringComparison.OrdinalIgnoreCase))
        {
            return Failure(currentVersion, "Pinned HVR Ed25519 key ID mismatch.");
        }

        LatestFeedDto? feed;
        try
        {
            using var res = await httpClient.GetAsync(targetFeed, ct).ConfigureAwait(false);
            if ((int)res.StatusCode == 404)
            {
                return new HvrUpdateCheckResult(
                    Ok: true,
                    UpdateAvailable: false,
                    CurrentVersion: currentVersion,
                    LatestVersion: null,
                    ManifestVerified: false,
                    Commit: null,
                    KeyId: expectedKeyId,
                    NotesEn: null,
                    NotesVi: null,
                    DownloadZipUrl: null,
                    DownloadExeUrl: null,
                    ExpectedZipSha256: null,
                    ExpectedZipSize: 0,
                    StatusMessage: "No HVR release has been published on the Hub yet.");
            }

            if (!res.IsSuccessStatusCode)
            {
                return Failure(currentVersion, $"Update feed returned HTTP {(int)res.StatusCode}.");
            }

            var jsonBytes = await ReadBoundedAsync(res.Content, MaxManifestBytes, ct).ConfigureAwait(false);
            feed = JsonSerializer.Deserialize<LatestFeedDto>(jsonBytes, JsonOptions);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return Failure(currentVersion, $"Unable to contact HVR update feed: {ex.Message}");
        }

        if (feed is null || !TryParseSemVer(feed.TagName, out _))
        {
            return Failure(currentVersion, "Update feed returned an invalid version payload.");
        }

        if (!string.IsNullOrWhiteSpace(feed.KeyId) &&
            !string.Equals(feed.KeyId, expectedKeyId, StringComparison.OrdinalIgnoreCase))
        {
            return Failure(currentVersion, "Update feed key ID does not match the pinned HVR signing key.");
        }

        if (!IsSafeRemoteUrl(feed.ManifestUrl, allowLoopbackForTests) ||
            !IsSafeRemoteUrl(feed.SignatureUrl, allowLoopbackForTests))
        {
            return Failure(currentVersion, "Release feed did not provide valid signed manifest URLs.");
        }

        byte[] manifestBytes;
        byte[] sigBytes;
        try
        {
            using var manRes = await httpClient.GetAsync(feed.ManifestUrl, ct).ConfigureAwait(false);
            if (!manRes.IsSuccessStatusCode)
            {
                return Failure(currentVersion, $"Failed to fetch release manifest (HTTP {(int)manRes.StatusCode}).");
            }

            manifestBytes = await ReadBoundedAsync(manRes.Content, MaxManifestBytes, ct).ConfigureAwait(false);

            using var sigRes = await httpClient.GetAsync(feed.SignatureUrl, ct).ConfigureAwait(false);
            if (!sigRes.IsSuccessStatusCode)
            {
                return Failure(currentVersion, $"Failed to fetch manifest signature (HTTP {(int)sigRes.StatusCode}).");
            }

            sigBytes = await ReadBoundedAsync(sigRes.Content, MaxSignatureBytes, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return Failure(currentVersion, $"Failed to download release signature metadata: {ex.Message}");
        }

        SignatureDocDto? sigDoc;
        try
        {
            sigDoc = JsonSerializer.Deserialize<SignatureDocDto>(sigBytes, JsonOptions);
        }
        catch (JsonException)
        {
            return Failure(currentVersion, "Release signature file is malformed JSON.");
        }

        if (sigDoc is null ||
            sigDoc.SchemaVersion != 1 ||
            !string.Equals(sigDoc.Algorithm, "ed25519", StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(sigDoc.KeyId, expectedKeyId, StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrWhiteSpace(sigDoc.Signature))
        {
            return Failure(currentVersion, "Release signature metadata rejected (key ID or algorithm mismatch).");
        }

        byte[] rawSig;
        try
        {
            rawSig = Convert.FromBase64String(sigDoc.Signature);
        }
        catch (FormatException)
        {
            return Failure(currentVersion, "Release signature base64 encoding is invalid.");
        }

        var domainBytes = Encoding.UTF8.GetBytes(ManifestSignDomain);
        var signedPayload = new byte[domainBytes.Length + manifestBytes.Length];
        domainBytes.CopyTo(signedPayload, 0);
        manifestBytes.CopyTo(signedPayload, domainBytes.Length);

        if (!Ed25519Verifier.Verify(pubRaw, signedPayload, rawSig))
        {
            return Failure(currentVersion, "Ed25519 release signature verification failed.");
        }

        HvrReleaseManifest? manifest;
        try
        {
            manifest = JsonSerializer.Deserialize<HvrReleaseManifest>(manifestBytes, JsonOptions);
        }
        catch (JsonException)
        {
            return Failure(currentVersion, "Signed release manifest is malformed JSON.");
        }

        if (manifest is null ||
            manifest.SchemaVersion != 1 ||
            !string.Equals(manifest.ArtifactType, "hnmo-vps-remote", StringComparison.Ordinal) ||
            !string.Equals(manifest.Channel, "official", StringComparison.Ordinal) ||
            !string.Equals(manifest.Version, feed.TagName, StringComparison.Ordinal) ||
            string.IsNullOrWhiteSpace(manifest.KeyId) ||
            !string.Equals(manifest.KeyId.Trim(), expectedKeyId, StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrWhiteSpace(manifest.LockfileSha256) ||
            !Sha256Regex().IsMatch(manifest.LockfileSha256) ||
            !IsValidZipAsset(manifest.Assets?.WindowsZip))
        {
            return Failure(currentVersion, "Signed manifest contents failed structural validation.");
        }

        if (manifest.Assets!.WindowsArm64Zip is not null && !IsValidZipAsset(manifest.Assets.WindowsArm64Zip))
        {
            return Failure(currentVersion, "Signed manifest windowsArm64Zip asset failed validation.");
        }

        var hasFeedArm64Zip = !string.IsNullOrWhiteSpace(feed.Downloads?.WindowsArm64Zip);
        if (hasFeedArm64Zip && manifest.Assets.WindowsArm64Zip is null)
        {
            return Failure(currentVersion, "Update feed provided windows_arm64_zip without a signed windowsArm64Zip manifest asset.");
        }

        if (hasFeedArm64Zip && !IsSafeRemoteUrl(feed.Downloads!.WindowsArm64Zip, allowLoopbackForTests))
        {
            return Failure(currentVersion, "ARM64 update package URL is missing or uses an unsafe scheme.");
        }

        var targetArch = targetArchitectureOverride ?? RuntimeInformation.ProcessArchitecture;
        var selectedArch = targetArch == Architecture.Arm64 && manifest.Assets.WindowsArm64Zip is not null
            ? Architecture.Arm64
            : Architecture.X64;
        HvrAssetDescriptor selectedAsset;
        string? zipUrl;

        if (selectedArch == Architecture.Arm64)
        {
            selectedAsset = manifest.Assets.WindowsArm64Zip!;
            if (hasFeedArm64Zip)
            {
                zipUrl = feed.Downloads!.WindowsArm64Zip!.Trim();
            }
            else
            {
                zipUrl = TryDeriveSiblingUrl(feed.Downloads?.WindowsZip, selectedAsset.File, allowLoopbackForTests);
                if (string.IsNullOrWhiteSpace(zipUrl))
                {
                    return Failure(currentVersion, "Unable to resolve a safe ARM64 update package URL from release feed.");
                }
            }
        }
        else
        {
            selectedAsset = manifest.Assets.WindowsZip;
            if (!IsSafeRemoteUrl(feed.Downloads?.WindowsZip, allowLoopbackForTests))
            {
                return Failure(currentVersion, "Update package URL is missing or uses an unsafe scheme.");
            }
            zipUrl = feed.Downloads!.WindowsZip!.Trim();
        }

        var updateAvailable = CompareVersions(currentVersion, manifest.Version) < 0;
        return new HvrUpdateCheckResult(
            Ok: true,
            UpdateAvailable: updateAvailable,
            CurrentVersion: currentVersion,
            LatestVersion: manifest.Version,
            ManifestVerified: true,
            Commit: manifest.Commit,
            KeyId: expectedKeyId,
            NotesEn: manifest.Notes?.En,
            NotesVi: manifest.Notes?.Vi,
            DownloadZipUrl: zipUrl,
            DownloadExeUrl: IsSafeRemoteUrl(feed.Downloads?.WindowsExe, allowLoopbackForTests) ? feed.Downloads?.WindowsExe?.Trim() : null,
            ExpectedZipSha256: selectedAsset.Sha256.ToLowerInvariant(),
            ExpectedZipSize: selectedAsset.Size,
            ExpectedLockfileSha256: manifest.LockfileSha256.ToLowerInvariant(),
            TargetArchitecture: selectedArch,
            StatusMessage: updateAvailable
                ? $"Verified update v{manifest.Version} available (current v{currentVersion})."
                : $"Already running the latest HVR release (v{currentVersion}).");
    }

    public static Task<HvrStagedBundleResult> DownloadAndStageBundleAsync(
        HvrUpdateCheckResult check,
        string stageRootDirectory,
        HttpClient httpClient,
        bool allowLoopbackForTests = false,
        CancellationToken ct = default) =>
        DownloadAndStageBundleAsync(check, stageRootDirectory, httpClient, allowLoopbackForTests, createArchiveStream: null, ct);

    /// <summary>
    /// Downloads, verifies and unpacks a release into <c>stageRoot/version/staged</c>. It never touches the
    /// running install: on ANY failure (broken connection, timeout/cancel, disk full, wrong size or checksum,
    /// unsafe zip) the half-written folder is removed and the old version keeps working. Only one stage can run
    /// per stage root at a time (also across two HVR processes); a second one is refused without deleting anything.
    /// </summary>
    internal static async Task<HvrStagedBundleResult> DownloadAndStageBundleAsync(
        HvrUpdateCheckResult check,
        string stageRootDirectory,
        HttpClient httpClient,
        bool allowLoopbackForTests,
        Func<string, Stream>? createArchiveStream,
        CancellationToken ct = default)
    {
        if (!check.Ok || !check.ManifestVerified || string.IsNullOrWhiteSpace(check.LatestVersion) ||
            string.IsNullOrWhiteSpace(check.DownloadZipUrl) || string.IsNullOrWhiteSpace(check.ExpectedZipSha256) ||
            check.ExpectedZipSize <= 0 || check.ExpectedZipSize > MaxArchiveBytes)
        {
            return new HvrStagedBundleResult(false, null, null, "Update check result is not verified or incomplete.");
        }

        if (!IsSafeRemoteUrl(check.DownloadZipUrl, allowLoopbackForTests))
        {
            return new HvrStagedBundleResult(false, null, null, "Refusing non-HTTPS package download URL.");
        }

        var stageRoot = Path.GetFullPath(stageRootDirectory);
        Directory.CreateDirectory(stageRoot);
        FileStream stageLock;
        try
        {
            stageLock = new FileStream(
                Path.Combine(stageRoot, ".stage.lock"),
                FileMode.OpenOrCreate,
                FileAccess.ReadWrite,
                FileShare.None,
                1,
                FileOptions.DeleteOnClose);
        }
        catch (IOException)
        {
            return new HvrStagedBundleResult(false, null, null, AlreadyUpdatingMessage);
        }

        await using (stageLock.ConfigureAwait(false))
        {
            return await StageLockedAsync(check, stageRoot, httpClient, createArchiveStream, ct).ConfigureAwait(false);
        }
    }

    public const string AlreadyUpdatingMessage = "Another HVR update is already running. / Một lần cập nhật HVR khác đang chạy.";

    private static async Task<HvrStagedBundleResult> StageLockedAsync(
        HvrUpdateCheckResult check,
        string stageRoot,
        HttpClient httpClient,
        Func<string, Stream>? createArchiveStream,
        CancellationToken ct)
    {
        var versionDir = Path.Combine(stageRoot, check.LatestVersion!);
        var zipPath = Path.Combine(versionDir, ResolveArchiveFileName(check.DownloadZipUrl!, check.TargetArchitecture));
        var stagedDir = Path.Combine(versionDir, "staged");
        if (Directory.Exists(versionDir))
        {
            Directory.Delete(versionDir, recursive: true);
        }

        Directory.CreateDirectory(versionDir);
        var succeeded = false;

        try
        {
            using var res = await httpClient.GetAsync(check.DownloadZipUrl, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (!res.IsSuccessStatusCode)
            {
                return new HvrStagedBundleResult(false, null, null, $"Package download failed with HTTP {(int)res.StatusCode}.");
            }

            if (res.Content.Headers.ContentLength is long len && len != check.ExpectedZipSize)
            {
                return new HvrStagedBundleResult(false, null, null, "Package byte length does not match signed manifest.");
            }

            await using (var remoteStream = await res.Content.ReadAsStreamAsync(ct).ConfigureAwait(false))
            await using (var fileStream = createArchiveStream?.Invoke(zipPath) ?? new FileStream(zipPath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                var buffer = new byte[65536];
                long total = 0;
                int read;
                while ((read = await remoteStream.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
                {
                    total += read;
                    if (total > MaxArchiveBytes || total > check.ExpectedZipSize)
                    {
                        return new HvrStagedBundleResult(false, null, null, "Downloaded archive exceeded manifest size.");
                    }

                    await fileStream.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
                }

                if (total != check.ExpectedZipSize)
                {
                    return new HvrStagedBundleResult(false, null, null, "Downloaded archive ended early (size mismatch).");
                }
            }

            string actualHash;
            await using (var verifyStream = File.OpenRead(zipPath))
            {
                var digest = await SHA256.HashDataAsync(verifyStream, ct).ConfigureAwait(false);
                actualHash = Convert.ToHexStringLower(digest);
            }

            if (!string.Equals(actualHash, check.ExpectedZipSha256, StringComparison.OrdinalIgnoreCase))
            {
                TryDeleteDir(versionDir);
                return new HvrStagedBundleResult(false, null, null, "Archive SHA-256 verification failed. Update aborted.");
            }

            Directory.CreateDirectory(stagedDir);
            var stagedRoot = Path.GetFullPath(stagedDir);
            var rootPrefix = stagedRoot.EndsWith(Path.DirectorySeparatorChar)
                ? stagedRoot
                : stagedRoot + Path.DirectorySeparatorChar;

            using (var archive = ZipFile.OpenRead(zipPath))
            {
                foreach (var entry in archive.Entries)
                {
                    var normalizedEntry = entry.FullName.Replace('/', Path.DirectorySeparatorChar);
                    var destinationPath = Path.GetFullPath(Path.Combine(stagedRoot, normalizedEntry));
                    if (!destinationPath.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase))
                    {
                        TryDeleteDir(versionDir);
                        return new HvrStagedBundleResult(false, null, null, $"Blocked unsafe zip entry path '{entry.FullName}'.");
                    }

                    if (string.IsNullOrEmpty(entry.Name))
                    {
                        Directory.CreateDirectory(destinationPath);
                        continue;
                    }

                    Directory.CreateDirectory(Path.GetDirectoryName(destinationPath)!);
                    entry.ExtractToFile(destinationPath, overwrite: true);
                }
            }

            var stagedExe = Path.Combine(stagedRoot, "HVR.exe");
            if (!File.Exists(stagedExe))
            {
                TryDeleteDir(versionDir);
                return new HvrStagedBundleResult(false, null, null, "Extracted update package does not contain HVR.exe.");
            }

            if (!string.IsNullOrWhiteSpace(check.ExpectedLockfileSha256))
            {
                var stagedLock = Path.Combine(stagedRoot, "package-lock.json");
                if (!File.Exists(stagedLock))
                {
                    TryDeleteDir(versionDir);
                    return new HvrStagedBundleResult(false, null, null, "Extracted update package does not contain package-lock.json.");
                }

                string actualLockHash;
                await using (var lockStream = File.OpenRead(stagedLock))
                {
                    actualLockHash = Convert.ToHexStringLower(await SHA256.HashDataAsync(lockStream, ct).ConfigureAwait(false));
                }

                if (!string.Equals(actualLockHash, check.ExpectedLockfileSha256, StringComparison.OrdinalIgnoreCase))
                {
                    TryDeleteDir(versionDir);
                    return new HvrStagedBundleResult(false, null, null, "Extracted package-lock.json does not match signed lockfileSha256.");
                }
            }

            succeeded = true;
            return new HvrStagedBundleResult(true, stagedRoot, stagedExe, null);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new HvrStagedBundleResult(false, null, null, $"Failed to stage update bundle: {ex.Message}");
        }
        finally
        {
            if (!succeeded)
            {
                TryDeleteDir(versionDir);
            }
        }
    }

    private static HvrUpdateCheckResult Failure(string currentVersion, string message) =>
        new(
            Ok: false,
            UpdateAvailable: false,
            CurrentVersion: currentVersion,
            LatestVersion: null,
            ManifestVerified: false,
            Commit: null,
            KeyId: null,
            NotesEn: null,
            NotesVi: null,
            DownloadZipUrl: null,
            DownloadExeUrl: null,
            ExpectedZipSha256: null,
            ExpectedZipSize: 0,
            StatusMessage: message,
            ExpectedLockfileSha256: null);

    private static async Task<byte[]> ReadBoundedAsync(HttpContent content, int maxBytes, CancellationToken ct)
    {
        if (content.Headers.ContentLength is long len && len > maxBytes)
        {
            throw new InvalidOperationException("HTTP response exceeds maximum allowed size.");
        }

        await using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var ms = new MemoryStream();
        var buf = new byte[8192];
        int n;
        while ((n = await stream.ReadAsync(buf, ct).ConfigureAwait(false)) > 0)
        {
            if (ms.Length + n > maxBytes)
            {
                throw new InvalidOperationException("HTTP response exceeds maximum allowed size.");
            }

            ms.Write(buf, 0, n);
        }

        return ms.ToArray();
    }

    private static void TryDeleteDir(string dir)
    {
        try
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
        catch
        {
            // Ignore cleanup errors.
        }
    }

    private sealed record LatestFeedDto(
        [property: JsonPropertyName("tag_name")] string? TagName,
        [property: JsonPropertyName("key_id")] string? KeyId,
        [property: JsonPropertyName("manifest_url")] string? ManifestUrl,
        [property: JsonPropertyName("signature_url")] string? SignatureUrl,
        [property: JsonPropertyName("downloads")] FeedDownloadsDto? Downloads);

    private sealed record FeedDownloadsDto(
        [property: JsonPropertyName("windows_exe")] string? WindowsExe,
        [property: JsonPropertyName("windows_zip")] string? WindowsZip,
        [property: JsonPropertyName("linux_tar")] string? LinuxTar,
        [property: JsonPropertyName("windows_arm64_zip")] string? WindowsArm64Zip = null);

    private sealed record SignatureDocDto(
        [property: JsonPropertyName("schemaVersion")] int SchemaVersion,
        [property: JsonPropertyName("algorithm")] string? Algorithm,
        [property: JsonPropertyName("keyId")] string? KeyId,
        [property: JsonPropertyName("signature")] string? Signature);
}
