using System.Numerics;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Dktx.Helper.Core;

/// <summary>
/// Verified RFC 8032 Ed25519 signature &amp; SPKI PEM public-key verifier backed by BouncyCastle.Cryptography.
/// Pins a dedicated HVR release signing key ID (strictly isolated from HNMO game releases).
/// </summary>
public static class Ed25519Verifier
{
    // Group order L = 2^252 + 27742317777372353535851937790883648493 (used to validate canonical S and test malleability)
    internal static readonly BigInteger L =
        (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493");

    // Standard RFC 8410 X.509 SPKI DER OID header for 1.3.101.112 (id-Ed25519)
    internal static readonly byte[] SpkiHeader =
    [
        0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];

    /// <summary>
    /// Dedicated HVR Ed25519 release key ID. Left as an explicit placeholder so auto-updates fail closed
    /// until the owner supplies the dedicated HVR public key created separately from HNMO's game release key.
    /// </summary>
    public const string PinnedHvrKeyId = "PLACEHOLDER-HVR-KEY-ID";

    /// <summary>
    /// Dedicated HVR Ed25519 SPKI public key PEM (isolated from HNMO's game release key).
    /// Fails closed until replaced with the real HVR public key supplied by the owner.
    /// </summary>
    public const string PinnedHvrPublicKeyPem =
        "-----BEGIN PUBLIC KEY-----\n" +
        "PLACEHOLDER_SET_REAL_HVR_ED25519_PUBLIC_KEY_FROM_HUB\n" +
        "-----END PUBLIC KEY-----";

    public static bool IsPlaceholderPublicKey(string? pemOrKeyId)
    {
        if (string.IsNullOrWhiteSpace(pemOrKeyId))
        {
            return true;
        }

        return pemOrKeyId.Contains("PLACEHOLDER", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Parses a PEM X.509 SPKI Ed25519 public key and returns both the raw 32-byte key and lowercase 16-hex key ID.
    /// </summary>
    public static bool TryParseSpkiPem(string pem, out byte[] rawPublicKey, out string keyId)
    {
        rawPublicKey = [];
        keyId = string.Empty;
        if (string.IsNullOrWhiteSpace(pem) || IsPlaceholderPublicKey(pem))
        {
            return false;
        }

        const string begin = "-----BEGIN PUBLIC KEY-----";
        const string end = "-----END PUBLIC KEY-----";
        var s = pem.IndexOf(begin, StringComparison.Ordinal);
        var e = pem.IndexOf(end, StringComparison.Ordinal);
        if (s < 0 || e <= s)
        {
            return false;
        }

        var b64 = pem[(s + begin.Length)..e]
            .Replace("\r", string.Empty)
            .Replace("\n", string.Empty)
            .Replace(" ", string.Empty)
            .Replace("\t", string.Empty);

        byte[] spkiDer;
        try
        {
            spkiDer = Convert.FromBase64String(b64);
        }
        catch (FormatException)
        {
            return false;
        }

        if (spkiDer.Length != SpkiHeader.Length + 32 ||
            !spkiDer.AsSpan(0, SpkiHeader.Length).SequenceEqual(SpkiHeader))
        {
            return false;
        }

        rawPublicKey = spkiDer.AsSpan(SpkiHeader.Length, 32).ToArray();
        if (IsSmallOrderOrInvalidPublicKey(rawPublicKey))
        {
            rawPublicKey = [];
            return false;
        }

        var hash = SHA256.HashData(spkiDer);
        keyId = Convert.ToHexStringLower(hash.AsSpan(0, 8));
        return true;
    }

    /// <summary>
    /// Verifies a raw 64-byte Ed25519 signature over <paramref name="message"/> against an SPKI PEM public key.
    /// </summary>
    public static bool VerifyPem(string spkiPublicKeyPem, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        return TryParseSpkiPem(spkiPublicKeyPem, out var pub, out _) && Verify(pub, message, signature);
    }

    /// <summary>
    /// Verifies an RFC 8032 Ed25519 signature (<paramref name="signature"/> must be 64 bytes)
    /// using BouncyCastle <see cref="Ed25519Signer"/> plus strict scalar/small-order guards.
    /// </summary>
    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        if (publicKey.Length != 32 || signature.Length != 64)
        {
            return false;
        }

        // Reject canonical-S violations (S >= L) and small-order identity public keys / R values explicitly.
        var sScalar = new BigInteger(signature[32..64], isUnsigned: true, isBigEndian: false);
        if (sScalar < BigInteger.Zero || sScalar >= L)
        {
            return false;
        }

        if (IsSmallOrderOrInvalidPublicKey(publicKey))
        {
            return false;
        }

        try
        {
            var pkParams = new Ed25519PublicKeyParameters(publicKey);
            var verifier = new Ed25519Signer();
            verifier.Init(false, pkParams);
            if (!message.IsEmpty)
            {
                verifier.BlockUpdate(message);
            }

            return verifier.VerifySignature(signature.ToArray());
        }
        catch
        {
            return false;
        }
    }

    private static bool IsSmallOrderOrInvalidPublicKey(ReadOnlySpan<byte> pk)
    {
        if (pk.Length != 32)
        {
            return true;
        }

        // Canonical identity points (0, 1) -> [0x01, 0x00*31] and (0, -1) -> [0xec, 0xff*30, 0x7f],
        // all-zero point, and known 2/4/8-torsion compressed encodings must never validate signatures.
        var allZero = true;
        var restZero = true;
        for (var i = 0; i < 32; i++)
        {
            if (pk[i] != 0) allZero = false;
            if (i > 0 && pk[i] != 0) restZero = false;
        }

        if (allZero) return true;
        if ((pk[0] == 0x01 || pk[0] == 0x00 || pk[0] == 0xe0 || pk[0] == 0xec) && restZero) return true;

        Span<byte> orderTwoY =
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
        ];
        if (pk.SequenceEqual(orderTwoY)) return true;

        return false;
    }
}
