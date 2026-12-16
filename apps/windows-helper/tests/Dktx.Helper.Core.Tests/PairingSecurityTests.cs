using System.Text;
using Dktx.Helper.Core;
using Xunit;

namespace Dktx.Helper.Core.Tests;

public sealed class PairingSecurityTests
{
    [Fact]
    public void GeneratePairingToken_CreatesHighEntropyUrlSafeUniqueTokens()
    {
        var t1 = PairingSecurity.GeneratePairingToken();
        var t2 = PairingSecurity.GeneratePairingToken();

        Assert.NotEqual(t1, t2);
        Assert.True(t1.Length >= 40);
        Assert.DoesNotContain('=', t1);
        Assert.DoesNotContain('+', t1);
        Assert.DoesNotContain('/', t1);
    }

    [Fact]
    public void VerifyBearerToken_EnforcesConstantTimeAndMinLength()
    {
        var expected = PairingSecurity.GeneratePairingToken();
        Assert.True(PairingSecurity.VerifyBearerToken(expected, expected));
        Assert.True(PairingSecurity.VerifyBearerToken($"  {expected}  ", expected));

        var wrongSameLength = expected[..^1] + (expected[^1] == 'a' ? 'b' : 'a');
        Assert.False(PairingSecurity.VerifyBearerToken(wrongSameLength, expected));
        Assert.False(PairingSecurity.VerifyBearerToken(expected[..10], expected));
        Assert.False(PairingSecurity.VerifyBearerToken(null, expected));
        Assert.False(PairingSecurity.VerifyBearerToken("short", "short"));
    }

    [Fact]
    public void ExtractBearerToken_ReadsCustomHeaderOrAuthorizationHeader()
    {
        Assert.Equal("tok-custom", PairingSecurity.ExtractBearerToken("Bearer tok-auth", "tok-custom"));
        Assert.Equal("tok-auth", PairingSecurity.ExtractBearerToken("bearer tok-auth", null));
        Assert.Null(PairingSecurity.ExtractBearerToken("Basic abc", null));
    }

    [Fact]
    public void VerifyHmacSignature_ValidatesMethodPathBodyAndClockSkew()
    {
        var token = PairingSecurity.GeneratePairingToken();
        var now = DateTimeOffset.FromUnixTimeSeconds(1_765_000_000);
        var ts = now.ToUnixTimeSeconds() - 30;
        var body = Encoding.UTF8.GetBytes("{\"host\":\"100.64.0.2\",\"port\":3389}");

        var sig = PairingSecurity.ComputeHmacSignatureHex(token, "POST", "/rdp", ts, body);

        Assert.True(PairingSecurity.VerifyHmacSignature(sig, token, "POST", "/rdp", ts, body, now));
        Assert.False(PairingSecurity.VerifyHmacSignature(sig, token, "GET", "/rdp", ts, body, now));
        Assert.False(PairingSecurity.VerifyHmacSignature(sig, token, "POST", "/keys", ts, body, now));
        Assert.False(PairingSecurity.VerifyHmacSignature(sig, token, "POST", "/rdp", ts, Encoding.UTF8.GetBytes("{}"), now));
        Assert.False(PairingSecurity.VerifyHmacSignature(sig, token, "POST", "/rdp", ts, body, now.AddMinutes(10)));
        Assert.False(PairingSecurity.VerifyHmacSignature("not-hex", token, "POST", "/rdp", ts, body, now));
    }

    [Fact]
    public void VerifyWsConnectSignature_ValidatesNonceAndSkew()
    {
        var token = PairingSecurity.GeneratePairingToken();
        var now = DateTimeOffset.FromUnixTimeSeconds(1_765_000_000);
        var ts = now.ToUnixTimeSeconds();
        var nonce = "nonce-12345";

        var sig = PairingSecurity.ComputeWsConnectSignatureHex(token, "/ws/ssh", ts, nonce);

        Assert.True(PairingSecurity.VerifyWsConnectSignature(sig, token, "/ws/ssh", ts, nonce, now));
        Assert.False(PairingSecurity.VerifyWsConnectSignature(sig, token, "/ws/ssh", ts, "other-nonce", now));
        Assert.False(PairingSecurity.VerifyWsConnectSignature(sig, token, "/ws/other", ts, nonce, now));
        Assert.False(PairingSecurity.VerifyWsConnectSignature(sig, token, "/ws/ssh", ts - 600, nonce, now));
    }

    [Theory]
    [InlineData("http://localhost:5173", true)]
    [InlineData("https://localhost:5173", true)]
    [InlineData("http://127.0.0.1:4173", true)]
    [InlineData("http://[::1]:5173", true)]
    [InlineData("null", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    [InlineData("https://evil.example", false)]
    [InlineData("http://localhost:5173/subpath", false)]
    [InlineData("http://user@localhost:5173", false)]
    [InlineData("file://localhost", false)]
    [InlineData("https://panel.tailnet.ts.net", false)]
    public void IsOriginAllowed_DefaultPolicyEnforcesStrictLoopbackOnly(string? origin, bool expected)
    {
        Assert.Equal(expected, PairingSecurity.IsOriginAllowed(origin));
    }

    [Fact]
    public void IsOriginAllowed_RespectsExplicitAllowlistAndTailscaleHttpsFlag()
    {
        var policy = new OriginPolicyOptions
        {
            AllowedOrigins = ["https://dktx.internal.example"],
            AllowLoopbackOrigins = false,
            AllowTailscaleHttpsOrigins = true,
            AllowMissingOrigin = false,
        };

        Assert.True(PairingSecurity.IsOriginAllowed("https://dktx.internal.example", policy));
        Assert.True(PairingSecurity.IsOriginAllowed("https://dktx.internal.example:443", policy));
        Assert.True(PairingSecurity.IsOriginAllowed("https://panel.tailnet1.ts.net", policy));
        Assert.False(PairingSecurity.IsOriginAllowed("http://panel.tailnet1.ts.net", policy));
        Assert.False(PairingSecurity.IsOriginAllowed("http://localhost:5173", policy));
        Assert.False(PairingSecurity.IsOriginAllowed("https://attacker.example", policy));
    }
}
