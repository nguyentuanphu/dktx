using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Xunit;

namespace Dktx.Helper.Core.Tests;

/// <summary>
/// Job 3: the self-update must never hurt the running version. Each case checks that the stage folder
/// is left clean (no half-written update) and that the "install" folder is untouched.
/// </summary>
public sealed class HvrUpdaterFailureTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "hvr-upd-fail-" + Guid.NewGuid().ToString("N"));
    private readonly string _stage;
    private readonly string _install;
    private readonly byte[] _zip;

    public HvrUpdaterFailureTests()
    {
        _stage = Path.Combine(_root, "updates");
        _install = Path.Combine(_root, "install");
        Directory.CreateDirectory(_install);
        File.WriteAllText(Path.Combine(_install, "HVR.exe"), "old-version");
        _zip = BuildZip(("HVR.exe", "new-version"), ("apps/web/dist/index.html", "<html></html>"));
    }

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private static byte[] BuildZip(params (string Path, string Content)[] entries)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (p, c) in entries)
            {
                using var w = new StreamWriter(zip.CreateEntry(p).Open(), new UTF8Encoding(false));
                w.Write(c);
            }
        }

        return ms.ToArray();
    }

    private HvrUpdateCheckResult Check(string? sha = null, long? size = null) => new(
        Ok: true,
        UpdateAvailable: true,
        CurrentVersion: "0.2.116",
        LatestVersion: "0.2.117",
        ManifestVerified: true,
        Commit: "abc",
        KeyId: "62602187510a3e9c",
        NotesEn: null,
        NotesVi: null,
        DownloadZipUrl: "https://cdn.example/hvr/HVR-Windows-x64.zip",
        DownloadExeUrl: null,
        ExpectedZipSha256: sha ?? Convert.ToHexStringLower(SHA256.HashData(_zip)),
        ExpectedZipSize: size ?? _zip.Length,
        StatusMessage: "ok");

    private sealed class StubHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> f) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct) => f(r, ct);
    }

    /// <summary>Gives <paramref name="okBytes"/> bytes, then fails like a dropped connection.</summary>
    private sealed class BreakingStream(byte[] data, int okBytes) : Stream
    {
        private int _pos;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => data.Length;
        public override long Position { get => _pos; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long o, SeekOrigin s) => throw new NotSupportedException();
        public override void SetLength(long v) => throw new NotSupportedException();
        public override void Write(byte[] b, int o, int c) => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_pos >= okBytes)
            {
                throw new IOException("The connection was reset by the remote host.");
            }

            var n = Math.Min(count, okBytes - _pos);
            Array.Copy(data, _pos, buffer, offset, n);
            _pos += n;
            return n;
        }
    }

    /// <summary>A file stream that reports "disk full" after a few bytes.</summary>
    private sealed class DiskFullStream(string path) : FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None)
    {
        private long _written;
        public override void Write(ReadOnlySpan<byte> buffer)
        {
            Fail(buffer.Length);
            base.Write(buffer);
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
        {
            Fail(buffer.Length);
            return base.WriteAsync(buffer, ct);
        }

        private void Fail(int n)
        {
            _written += n;
            if (_written > 16)
            {
                throw new IOException("There is not enough space on the disk.", unchecked((int)0x80070070));
            }
        }
    }

    private HttpClient Client(Func<HttpContent> content) =>
        new(new StubHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = content() })));

    private void AssertNothingLeftAndOldVersionIntact()
    {
        Assert.False(Directory.Exists(Path.Combine(_stage, "0.2.117")), "a half-written update folder was left behind");
        Assert.Equal("old-version", File.ReadAllText(Path.Combine(_install, "HVR.exe")));
    }

    [Fact]
    public async Task ConnectionBreaksInTheMiddle_NothingLeft_OldVersionWorks()
    {
        using var http = Client(() => new StreamContent(new BreakingStream(_zip, _zip.Length / 2)));
        var r = await HvrUpdater.DownloadAndStageBundleAsync(Check(), _stage, http);
        Assert.False(r.Ok);
        AssertNothingLeftAndOldVersionIntact();
    }

    [Fact]
    public async Task DownloadEndsEarly_NothingLeft_OldVersionWorks()
    {
        // The server closes cleanly after half the bytes (no length header): the size check must catch it.
        using var http = Client(() => new StreamContent(new MemoryStream(_zip, 0, _zip.Length / 2)));
        var r = await HvrUpdater.DownloadAndStageBundleAsync(Check(), _stage, http);
        Assert.False(r.Ok);
        Assert.True(
            r.Error!.Contains("ended early", StringComparison.OrdinalIgnoreCase) ||
            r.Error.Contains("does not match signed manifest", StringComparison.OrdinalIgnoreCase),
            r.Error);
        AssertNothingLeftAndOldVersionIntact();
    }

    [Fact]
    public async Task TimeoutOrCancelInTheMiddle_NothingLeft_OldVersionWorks()
    {
        using var cts = new CancellationTokenSource();
        var slow = new BreakingStreamThatCancels(_zip, _zip.Length / 3, cts);
        using var http = Client(() => new StreamContent(slow));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            HvrUpdater.DownloadAndStageBundleAsync(Check(), _stage, http, false, cts.Token));
        AssertNothingLeftAndOldVersionIntact();
    }

    private sealed class BreakingStreamThatCancels(byte[] data, int okBytes, CancellationTokenSource cts) : Stream
    {
        private int _pos;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => data.Length;
        public override long Position { get => _pos; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long o, SeekOrigin s) => throw new NotSupportedException();
        public override void SetLength(long v) => throw new NotSupportedException();
        public override void Write(byte[] b, int o, int c) => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            if (_pos >= okBytes)
            {
                cts.Cancel();
                throw new OperationCanceledException(cts.Token);
            }

            var n = Math.Min(buffer.Length, okBytes - _pos);
            data.AsSpan(_pos, n).CopyTo(buffer.Span);
            _pos += n;
            return ValueTask.FromResult(n);
        }
    }

    [Fact]
    public async Task DiskFull_NothingLeft_OldVersionWorks()
    {
        using var http = Client(() => new ByteArrayContent(_zip));
        var r = await HvrUpdater.DownloadAndStageBundleAsync(
            Check(), _stage, http, allowLoopbackForTests: false, createArchiveStream: p => new DiskFullStream(p));
        Assert.False(r.Ok);
        Assert.Contains("not enough space", r.Error, StringComparison.OrdinalIgnoreCase);
        AssertNothingLeftAndOldVersionIntact();
    }

    [Fact]
    public async Task WrongChecksum_NothingLeft_OldVersionWorks()
    {
        using var http = Client(() => new ByteArrayContent(_zip));
        var r = await HvrUpdater.DownloadAndStageBundleAsync(Check(sha: new string('0', 64)), _stage, http);
        Assert.False(r.Ok);
        Assert.Contains("SHA-256", r.Error);
        AssertNothingLeftAndOldVersionIntact();
    }

    [Fact]
    public async Task TwoUpdatesAtOnce_SecondIsRefused_FirstFinishes()
    {
        var gate = new TaskCompletionSource();
        var firstStarted = new TaskCompletionSource();
        using var http = new HttpClient(new StubHandler(async (_, ct) =>
        {
            firstStarted.TrySetResult();
            await gate.Task.WaitAsync(ct);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(_zip) };
        }));

        var first = HvrUpdater.DownloadAndStageBundleAsync(Check(), _stage, http);
        await firstStarted.Task.WaitAsync(TimeSpan.FromSeconds(10));

        // A second HVR (or a second click) tries the same update while the first is downloading.
        var second = await HvrUpdater.DownloadAndStageBundleAsync(Check(), _stage, http);
        Assert.False(second.Ok);
        Assert.Equal(HvrUpdater.AlreadyUpdatingMessage, second.Error);

        gate.SetResult();
        var firstResult = await first;
        Assert.True(firstResult.Ok, firstResult.Error);
        Assert.Equal("new-version", File.ReadAllText(firstResult.StagedExePath!));
        Assert.Equal("old-version", File.ReadAllText(Path.Combine(_install, "HVR.exe")));
    }

    [Fact]
    public async Task AfterAFailure_TheNextTryWorks()
    {
        using var broken = Client(() => new StreamContent(new BreakingStream(_zip, 10)));
        Assert.False((await HvrUpdater.DownloadAndStageBundleAsync(Check(), _stage, broken)).Ok);

        using var good = Client(() => new ByteArrayContent(_zip));
        var r = await HvrUpdater.DownloadAndStageBundleAsync(Check(), _stage, good);
        Assert.True(r.Ok, r.Error);
        Assert.Equal("new-version", File.ReadAllText(r.StagedExePath!));
    }
}
