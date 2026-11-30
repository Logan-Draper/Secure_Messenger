using System.Text;
using PqMessenger.Crypto;

namespace PqMessenger.Tests;

public class SigningTests
{
    private static byte[] Bytes(string s) => Encoding.UTF8.GetBytes(s);

    // ---- Round trip: sign then verify ----

    [Theory]
    [InlineData(MLDsaLevel.Level2_MLDsa44)]
    [InlineData(MLDsaLevel.Level3_MLDsa65)]
    [InlineData(MLDsaLevel.Level5_MLDsa87)]
    public void SignThenVerify_ValidSignature_ReturnsTrue(MLDsaLevel level)
    {
        PqKeyPair keys = Signing.GenerateKeyPair(level);
        byte[] signature = Signing.Sign(Bytes("Hello, post-quantum world!"), keys.PrivateKey, level);

        bool ok = Signing.Verify(Bytes("Hello, post-quantum world!"), signature, keys.PublicKey, level);

        Assert.True(ok);
    }

    [Fact]
    public void SignThenVerify_StringOverloads_RoundTrip()
    {
        PqKeyPair keys = Signing.GenerateKeyPair();
        byte[] signature = Signing.Sign("Hello, post-quantum world!", keys.PrivateKey);

        Assert.True(Signing.Verify("Hello, post-quantum world!", signature, keys.PublicKey));
    }

    [Fact]
    public void SignThenVerify_DomainHashTranscript_RoundTrip()
    {
        PqKeyPair keys = Signing.GenerateKeyPair();
        byte[] transcript = Hashing.DomainHash("handshake-v1", Bytes("clientRandom"), Bytes("serverRandom"));
        byte[] signature = Signing.Sign(transcript, keys.PrivateKey);

        Assert.True(Signing.Verify(transcript, signature, keys.PublicKey));
    }

    // ---- Tamper detection ----

    [Fact]
    public void Verify_TamperedMessage_ReturnsFalse()
    {
        PqKeyPair keys = Signing.GenerateKeyPair();
        byte[] signature = Signing.Sign("original message", keys.PrivateKey);

        Assert.False(Signing.Verify("tampered message", signature, keys.PublicKey));
    }

    [Fact]
    public void Verify_TamperedSignature_ReturnsFalse()
    {
        PqKeyPair keys = Signing.GenerateKeyPair();
        byte[] signature = Signing.Sign("message", keys.PrivateKey);
        signature[^1] ^= 0x01;

        Assert.False(Signing.Verify("message", signature, keys.PublicKey));
    }

    [Fact]
    public void Verify_EmptyMessage_RoundTrips()
    {
        PqKeyPair keys = Signing.GenerateKeyPair();
        byte[] signature = Signing.Sign([], keys.PrivateKey);

        Assert.True(Signing.Verify([], signature, keys.PublicKey));
    }

    // ---- Wrong key ----

    [Fact]
    public void Verify_WrongPublicKey_ReturnsFalse()
    {
        PqKeyPair keysA = Signing.GenerateKeyPair();
        PqKeyPair keysB = Signing.GenerateKeyPair();
        byte[] signature = Signing.Sign("message", keysA.PrivateKey);

        Assert.False(Signing.Verify("message", signature, keysB.PublicKey));
    }

    [Fact]
    public void Verify_SignatureFromDifferentMessage_DoesNotCollide()
    {
        PqKeyPair keys = Signing.GenerateKeyPair();
        byte[] sigOne = Signing.Sign("message one", keys.PrivateKey);
        byte[] sigTwo = Signing.Sign("message two", keys.PrivateKey);

        Assert.False(Signing.Verify("message one", sigTwo, keys.PublicKey));
        Assert.False(Signing.Verify("message two", sigOne, keys.PublicKey));
    }

    // ---- Level mismatch ----

    [Fact]
    public void Verify_MismatchedLevel_ReturnsFalseOrThrowsHandledFalse()
    {
        PqKeyPair keys = Signing.GenerateKeyPair(MLDsaLevel.Level3_MLDsa65);
        byte[] signature = Signing.Sign("message", keys.PrivateKey, MLDsaLevel.Level3_MLDsa65);

        bool ok = Signing.Verify("message", signature, keys.PublicKey, MLDsaLevel.Level5_MLDsa87);

        Assert.False(ok);
    }

    // ---- Malformed input never throws ----

    [Fact]
    public void Verify_GarbageSignature_ReturnsFalse()
    {
        PqKeyPair keys = Signing.GenerateKeyPair();

        bool ok = Signing.Verify("message", new byte[] { 1, 2, 3 }, keys.PublicKey);

        Assert.False(ok);
    }

    [Fact]
    public void Verify_GarbagePublicKey_ReturnsFalse()
    {
        bool ok = Signing.Verify("message", new byte[] { 1, 2, 3 }, new byte[] { 4, 5, 6 });

        Assert.False(ok);
    }

    [Fact]
    public void Verify_NullSignatureOrPublicKey_ReturnsFalse()
    {
        PqKeyPair keys = Signing.GenerateKeyPair();

        Assert.False(Signing.Verify("message", null!, keys.PublicKey));
        Assert.False(Signing.Verify("message", Signing.Sign("message", keys.PrivateKey), null!));
    }

    [Fact]
    public void Sign_NullPrivateKey_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => Signing.Sign("message", null!));
    }

    // ---- Key pair sanity ----

    [Fact]
    public void GenerateKeyPair_PublicAndPrivateKeysAreNonEmptyAndDiffer()
    {
        PqKeyPair keys = Signing.GenerateKeyPair();

        Assert.NotEmpty(keys.PublicKey);
        Assert.NotEmpty(keys.PrivateKey);
        Assert.NotEqual(keys.PublicKey, keys.PrivateKey);
    }

    [Fact]
    public void GenerateKeyPair_TwoCallsProduceDifferentKeys()
    {
        PqKeyPair a = Signing.GenerateKeyPair();
        PqKeyPair b = Signing.GenerateKeyPair();

        Assert.NotEqual(a.PublicKey, b.PublicKey);
        Assert.NotEqual(a.PrivateKey, b.PrivateKey);
    }

    [Fact]
    public void GenerateKeyPair_StoresRequestedLevel()
    {
        PqKeyPair keys = Signing.GenerateKeyPair(MLDsaLevel.Level5_MLDsa87);

        Assert.Equal(MLDsaLevel.Level5_MLDsa87, keys.Level);
    }

    [Fact]
    public void Sign_SameMessageTwice_ProducesVerifiableSignaturesBothTimes()
    {
        // ML-DSA signing is randomized, so signatures need not be byte-identical across calls -
        // both must still independently verify.
        PqKeyPair keys = Signing.GenerateKeyPair();

        byte[] sig1 = Signing.Sign("message", keys.PrivateKey);
        byte[] sig2 = Signing.Sign("message", keys.PrivateKey);

        Assert.True(Signing.Verify("message", sig1, keys.PublicKey));
        Assert.True(Signing.Verify("message", sig2, keys.PublicKey));
    }
}

