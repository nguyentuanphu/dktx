using System.Text;
using Xunit;

namespace Dktx.Helper.Core.Tests;

public sealed class Ed25519VerifierTests
{
    [Fact]
    public void TryParseSpkiPem_ExtractsPinnedHubPublicKeyAndKeyId()
    {
        var ok = Ed25519Verifier.TryParseSpkiPem(
            Ed25519Verifier.PinnedHubPublicKeyPem,
            out var raw,
            out var keyId);

        Assert.True(ok);
        Assert.Equal(32, raw.Length);
        Assert.Equal(Ed25519Verifier.PinnedHubKeyId, keyId);
    }

    [Fact]
    public void Verify_MatchesOfficialRfc8032Vectors1And2And3()
    {
        // RFC 8032 Section 7.1 TEST 1 (empty message)
        var pk1 = Convert.FromHexString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        var sig1 = Convert.FromHexString(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
        Assert.True(Ed25519Verifier.Verify(pk1, [], sig1));
        Assert.False(Ed25519Verifier.Verify(pk1, [0x00], sig1));

        // RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)
        var pk2 = Convert.FromHexString("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        var sig2 = Convert.FromHexString(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" +
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
        Assert.True(Ed25519Verifier.Verify(pk2, [0x72], sig2));
        Assert.False(Ed25519Verifier.Verify(pk2, [0x73], sig2));

        // RFC 8032 Section 7.1 TEST 3 (2-byte message 0xaf 0x82)
        var pk3 = Convert.FromHexString("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
        var sig3 = Convert.FromHexString(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac" +
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");
        Assert.True(Ed25519Verifier.Verify(pk3, [0xaf, 0x82], sig3));

        // Mutated signature bit must fail
        var badSig = (byte[])sig3.Clone();
        badSig[10] ^= 0x01;
        Assert.False(Ed25519Verifier.Verify(pk3, [0xaf, 0x82], badSig));
    }

    [Fact]
    public void Verify_RejectsMalformedInputsAndNonCanonicalS()
    {
        var pk = new byte[32];
        var sig = new byte[64];
        Assert.False(Ed25519Verifier.Verify(new byte[31], Encoding.UTF8.GetBytes("hi"), sig));
        Assert.False(Ed25519Verifier.Verify(pk, Encoding.UTF8.GetBytes("hi"), new byte[63]));

        Array.Fill(sig, (byte)0xFF);
        Assert.False(Ed25519Verifier.Verify(pk, Encoding.UTF8.GetBytes("hi"), sig));
    }

    [Fact]
    public void VerifyPem_VerifiesRealNodeCryptoEd25519SignatureAndKeyId()
    {
        const string nodeSpkiPem =
            "-----BEGIN PUBLIC KEY-----\n" +
            "MCowBQYDK2VwAyEAVsms3qJurBlDXkyzq3sw0NLgzzrGYbzS2YAqHvS06zs=\n" +
            "-----END PUBLIC KEY-----";
        const string expectedKeyId = "0cd0456189f22e1d";
        var msgBytes = Convert.FromBase64String("SE5NTy1IVlItTUFOSUZFU1QtVjEKe3ZlcnNpb246OTl9");
        var sigBytes = Convert.FromBase64String(
            "IlykYuDRsLRagEjmM5cBnKgAe/Dncsqc7zimOBYUMGefHJ6lT+vLbKu45CzweveWGuEIlLva2P4VIwiRDlRsBA==");

        Assert.True(Ed25519Verifier.TryParseSpkiPem(nodeSpkiPem, out _, out var actualKeyId));
        Assert.Equal(expectedKeyId, actualKeyId);
        Assert.True(Ed25519Verifier.VerifyPem(nodeSpkiPem, msgBytes, sigBytes));

        var altered = (byte[])msgBytes.Clone();
        altered[^2] ^= 0x01;
        Assert.False(Ed25519Verifier.VerifyPem(nodeSpkiPem, altered, sigBytes));
    }
}
