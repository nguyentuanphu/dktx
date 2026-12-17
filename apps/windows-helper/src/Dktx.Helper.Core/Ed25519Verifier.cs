using System.Numerics;
using System.Security.Cryptography;

namespace Dktx.Helper.Core;

/// <summary>
/// Pure-managed RFC 8032 Ed25519 signature &amp; SPKI PEM public-key verifier (zero native deps).
/// Supports domain-separated release manifest verification identical to Node crypto / OpenSSL.
/// </summary>
public static class Ed25519Verifier
{
    // p = 2^255 - 19
    private static readonly BigInteger P = (BigInteger.One << 255) - 19;

    // Group order L = 2^252 + 27742317777372353535851937790883648493
    internal static readonly BigInteger L =
        (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493");

    // sqrt(-1) mod p = 2^((p-1)/4) mod p
    private static readonly BigInteger SqrtM1 = BigInteger.ModPow(2, (P - 1) / 4, P);

    // d = -121665 / 121666 mod p
    private static readonly BigInteger D = ModP(-121665 * ModInvP(121666));

    // Base point B = (Bx, By) where By = 4/5 mod p, Bx > 0 even
    internal static readonly ExtPoint BasePoint = BuildBasePoint();

    // Standard RFC 8410 X.509 SPKI DER OID header for 1.3.101.112 (id-Ed25519)
    internal static readonly byte[] SpkiHeader =
    [
        0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];

    public const string PinnedHubKeyId = "c98d42ed2e1127d3";

    public const string PinnedHubPublicKeyPem =
        "-----BEGIN PUBLIC KEY-----\n" +
        "MCowBQYDK2VwAyEAu7y+sRIV51zCl+kWL0ffJhnJA+f6ixPmHUHQlFOvKCw=\n" +
        "-----END PUBLIC KEY-----";

    internal readonly record struct ExtPoint(BigInteger X, BigInteger Y, BigInteger Z, BigInteger T)
    {
        public static readonly ExtPoint Neutral = new(BigInteger.Zero, BigInteger.One, BigInteger.One, BigInteger.Zero);
    }

    private static ExtPoint BuildBasePoint()
    {
        var by = ModP(4 * ModInvP(5));
        if (!TryRecoverX(by, sign: 0, out var bx))
        {
            throw new InvalidOperationException("Failed to initialize Ed25519 base point.");
        }

        return new ExtPoint(bx, by, BigInteger.One, ModP(bx * by));
    }

    /// <summary>
    /// Parses a PEM X.509 SPKI Ed25519 public key and returns both the raw 32-byte key and lowercase 16-hex key ID.
    /// </summary>
    public static bool TryParseSpkiPem(string pem, out byte[] rawPublicKey, out string keyId)
    {
        rawPublicKey = [];
        keyId = string.Empty;
        if (string.IsNullOrWhiteSpace(pem))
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
    /// over <paramref name="message"/> using the 32-byte compressed point <paramref name="publicKey"/>.
    /// </summary>
    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        if (publicKey.Length != 32 || signature.Length != 64)
        {
            return false;
        }

        if (!TryDecodePoint(publicKey, out var aPoint) ||
            !TryDecodePoint(signature[..32], out var rPoint))
        {
            return false;
        }

        var sScalar = DecodeLittleEndian(signature[32..64]);
        if (sScalar < BigInteger.Zero || sScalar >= L)
        {
            return false;
        }

        var digestInput = new byte[32 + 32 + message.Length];
        signature[..32].CopyTo(digestInput.AsSpan(0, 32));
        publicKey.CopyTo(digestInput.AsSpan(32, 32));
        message.CopyTo(digestInput.AsSpan(64));

        var hDigest = SHA512.HashData(digestInput);
        var h = DecodeLittleEndian(hDigest) % L;

        // Cofactored RFC 8032 Section 5.1.7 verification: [8][S]B == [8]R + [8][k]A
        var lhs = ScalarMult8(ScalarMult(sScalar, BasePoint));
        var rhs = ScalarMult8(PointAdd(rPoint, ScalarMult(h, aPoint)));

        return PointsEqual(lhs, rhs);
    }

    internal static BigInteger ModP(BigInteger v)
    {
        var r = v % P;
        return r < 0 ? r + P : r;
    }

    private static BigInteger ModInvP(BigInteger v) => BigInteger.ModPow(ModP(v), P - 2, P);

    internal static BigInteger DecodeLittleEndian(ReadOnlySpan<byte> bytes) =>
        new(bytes, isUnsigned: true, isBigEndian: false);

    internal static byte[] EncodePoint(in ExtPoint pt)
    {
        var invZ = ModInvP(pt.Z);
        var x = ModP(pt.X * invZ);
        var y = ModP(pt.Y * invZ);
        var outBytes = new byte[32];
        y.TryWriteBytes(outBytes, out _, isUnsigned: true, isBigEndian: false);
        if (!x.IsEven)
        {
            outBytes[31] |= 0x80;
        }
        return outBytes;
    }

    private static bool TryDecodePoint(ReadOnlySpan<byte> encoded, out ExtPoint point)
    {
        point = default;
        if (encoded.Length != 32)
        {
            return false;
        }

        Span<byte> yBytes = stackalloc byte[32];
        encoded.CopyTo(yBytes);
        var sign = (yBytes[31] >> 7) & 1;
        yBytes[31] &= 0x7F;

        var y = DecodeLittleEndian(yBytes);
        if (y >= P)
        {
            return false;
        }

        if (!TryRecoverX(y, sign, out var x))
        {
            return false;
        }

        point = new ExtPoint(x, y, BigInteger.One, ModP(x * y));
        return true;
    }

    private static bool TryRecoverX(BigInteger y, int sign, out BigInteger x)
    {
        x = BigInteger.Zero;
        var y2 = ModP(y * y);
        var u = ModP(y2 - 1);
        var v = ModP(D * y2 + 1);

        // x = (u * v^3) * (u * v^7)^((p - 5) / 8) mod p
        var v3 = ModP(v * v * v);
        var v7 = ModP(v3 * v3 * v);
        var cand = ModP(u * v3 * BigInteger.ModPow(ModP(u * v7), (P - 5) / 8, P));

        var check = ModP(v * cand * cand);
        if (check != u)
        {
            if (check != ModP(-u))
            {
                return false;
            }

            cand = ModP(cand * SqrtM1);
        }

        if (cand.IsZero && sign == 1)
        {
            return false;
        }

        if ((cand.IsEven ? 0 : 1) != sign)
        {
            cand = ModP(P - cand);
        }

        x = cand;
        return true;
    }

    private static ExtPoint PointAdd(in ExtPoint p, in ExtPoint q)
    {
        // Extended twisted Edwards addition (a = -1): RFC 8032 Section 5.1.4
        var a = ModP((p.Y - p.X) * (q.Y - q.X));
        var b = ModP((p.Y + p.X) * (q.Y + q.X));
        var c = ModP(2 * D * p.T * q.T);
        var d = ModP(2 * p.Z * q.Z);
        var e = ModP(b - a);
        var f = ModP(d - c);
        var g = ModP(d + c);
        var h = ModP(b + a);
        return new ExtPoint(ModP(e * f), ModP(g * h), ModP(f * g), ModP(e * h));
    }

    private static ExtPoint PointDouble(in ExtPoint p)
    {
        // Fast doubling for a = -1 in extended coordinates
        var a = ModP(p.X * p.X);
        var b = ModP(p.Y * p.Y);
        var c = ModP(2 * p.Z * p.Z);
        var h = ModP(a + b);
        var sum = ModP(p.X + p.Y);
        var e = ModP(h - sum * sum);
        var g = ModP(a - b);
        var f = ModP(c + g);
        return new ExtPoint(ModP(e * f), ModP(g * h), ModP(f * g), ModP(e * h));
    }

    internal static ExtPoint ScalarMult(BigInteger scalar, in ExtPoint pt)
    {
        var acc = ExtPoint.Neutral;
        var addend = pt;
        var k = scalar;
        while (k > 0)
        {
            if (!k.IsEven)
            {
                acc = PointAdd(acc, addend);
            }

            k >>= 1;
            if (k > 0)
            {
                addend = PointDouble(addend);
            }
        }

        return acc;
    }

    private static ExtPoint ScalarMult8(in ExtPoint pt) =>
        PointDouble(PointDouble(PointDouble(pt)));

    private static bool PointsEqual(in ExtPoint a, in ExtPoint b) =>
        ModP(a.X * b.Z) == ModP(b.X * a.Z) &&
        ModP(a.Y * b.Z) == ModP(b.Y * a.Z);
}
