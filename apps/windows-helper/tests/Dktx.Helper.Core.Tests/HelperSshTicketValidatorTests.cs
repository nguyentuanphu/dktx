using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Dktx.Helper.Core;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Xunit;

namespace Dktx.Helper.Core.Tests;

public sealed class HelperSshTicketValidatorTests
{
    private static (byte[] RawPublicKey, string KeyId, Ed25519PrivateKeyParameters PrivateKey) CreateKeyPair()
    {
        var gen = new Ed25519KeyPairGenerator();
        gen.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
        var kp = gen.GenerateKeyPair();
        var priv = (Ed25519PrivateKeyParameters)kp.Private;
        var pub = (Ed25519PublicKeyParameters)kp.Public;
        var rawPub = pub.GetEncoded();
        var spkiDer = new byte[Ed25519Verifier.SpkiHeader.Length + 32];
        Buffer.BlockCopy(Ed25519Verifier.SpkiHeader, 0, spkiDer, 0, Ed25519Verifier.SpkiHeader.Length);
        Buffer.BlockCopy(rawPub, 0, spkiDer, Ed25519Verifier.SpkiHeader.Length, 32);
        var keyId = Convert.ToHexStringLower(SHA256.HashData(spkiDer).AsSpan(0, 8));
        return (rawPub, keyId, priv);
    }

    private static string ToBase64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static string SignTicket(HelperSshTicketClaims claims, Ed25519PrivateKeyParameters priv)
    {
        var payloadB64 = ToBase64Url(JsonSerializer.SerializeToUtf8Bytes(claims));
        var msg = Encoding.UTF8.GetBytes($"{HelperSshTicketValidator.TicketSignDomain}{payloadB64}");
        var signer = new Ed25519Signer();
        signer.Init(true, priv);
        signer.BlockUpdate(msg, 0, msg.Length);
        var sig = signer.GenerateSignature();
        return $"{payloadB64}.{ToBase64Url(sig)}";
    }

    [Fact]
    public async Task ValidatesSignedTicketOnce_RejectsReplayExpiredTamperedWrongKeyAndPublicTarget()
    {
        var (rawPub, keyId, priv) = CreateKeyPair();
        var (_, otherKeyId, otherPriv) = CreateKeyPair();
        var now = DateTimeOffset.FromUnixTimeSeconds(1_750_000_000);
        var validator = new HelperSshTicketValidator(() => now);
        Task<byte[]?> Resolver(string requestedKeyId, CancellationToken _) =>
            Task.FromResult<byte[]?>(string.Equals(requestedKeyId, keyId, StringComparison.Ordinal) ? rawPub : null);

        var validClaims = new HelperSshTicketClaims
        {
            Version = 1,
            Jti = "jti-001",
            KeyId = keyId,
            SubjectUserId = "usr-1",
            LoginName = "admin",
            Role = "Administrator",
            InstanceId = "inst-linux-1",
            DisplayName = "hnmo-linux",
            Host = "100.64.0.10",
            Port = 22,
            Username = "ubuntu",
            IssuedAtUnixSeconds = now.ToUnixTimeSeconds(),
            ExpiresAtUnixSeconds = now.ToUnixTimeSeconds() + 60,
        };
        var validTicket = SignTicket(validClaims, priv);

        var okResult = await validator.ValidateAndConsumeAsync(validTicket, Resolver);
        Assert.True(okResult.Valid, okResult.Error);
        Assert.NotNull(okResult.Claims);
        Assert.Equal("100.64.0.10", okResult.Claims!.Host);
        Assert.Equal("inst-linux-1", okResult.Claims.InstanceId);

        // Single-use replay must be refused.
        var replayResult = await validator.ValidateAndConsumeAsync(validTicket, Resolver);
        Assert.False(replayResult.Valid);
        Assert.Contains("used", replayResult.Error, StringComparison.OrdinalIgnoreCase);

        // Untrusted key id must be refused.
        var wrongKeyTicket = SignTicket(validClaims with { Jti = "jti-002", KeyId = otherKeyId }, otherPriv);
        var wrongKeyRes = await validator.ValidateAndConsumeAsync(wrongKeyTicket, Resolver);
        Assert.False(wrongKeyRes.Valid);

        // Wrong private key signing under trusted key id must be refused.
        var forgedSigTicket = SignTicket(validClaims with { Jti = "jti-003" }, otherPriv);
        var forgedRes = await validator.ValidateAndConsumeAsync(forgedSigTicket, Resolver);
        Assert.False(forgedRes.Valid);

        // Tampered payload bytes must fail signature verification.
        var parts = SignTicket(validClaims with { Jti = "jti-004" }, priv).Split('.');
        var alteredClaimsJson = Encoding.UTF8.GetBytes(
            JsonSerializer.Serialize(validClaims with { Jti = "jti-004", Host = "100.64.0.99" }));
        var tamperedTicket = $"{ToBase64Url(alteredClaimsJson)}.{parts[1]}";
        var tamperedRes = await validator.ValidateAndConsumeAsync(tamperedTicket, Resolver);
        Assert.False(tamperedRes.Valid);

        // Expired ticket must fail.
        var expiredTicket = SignTicket(
            validClaims with
            {
                Jti = "jti-005",
                IssuedAtUnixSeconds = now.ToUnixTimeSeconds() - 90,
                ExpiresAtUnixSeconds = now.ToUnixTimeSeconds() - 10,
            },
            priv);
        var expiredRes = await validator.ValidateAndConsumeAsync(expiredTicket, Resolver);
        Assert.False(expiredRes.Valid);
        Assert.Contains("expired", expiredRes.Error, StringComparison.OrdinalIgnoreCase);

        // Public IP inside signed ticket must fail TailscaleGuard policy.
        var publicTargetTicket = SignTicket(
            validClaims with { Jti = "jti-006", Host = "198.51.100.25" },
            priv);
        var publicRes = await validator.ValidateAndConsumeAsync(publicTargetTicket, Resolver);
        Assert.False(publicRes.Valid);

        // Purpose isolation: ssh ticket cannot be used for admin_tunnel and vice-versa.
        var adminTicket = SignTicket(
            validClaims with { Jti = "jti-007", Purpose = "admin_tunnel", RemoteAdminPort = 8096 },
            priv);
        var wrongPurpose = await validator.ValidateAndConsumeAsync(adminTicket, Resolver, expectedPurpose: "ssh");
        Assert.False(wrongPurpose.Valid);
        var rightPurpose = await validator.ValidateAndConsumeAsync(adminTicket, Resolver, expectedPurpose: "admin_tunnel");
        Assert.True(rightPurpose.Valid, rightPurpose.Error);
        Assert.Equal(8096, rightPurpose.Claims!.RemoteAdminPort);
    }
}
