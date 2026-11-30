using System.Text;
using PqMessenger.Crypto;

namespace PqMessenger.Tests;

public class HashingTests
{
    private static byte[] Bytes(string s) => Encoding.UTF8.GetBytes(s);

    // ---- Known-answer tests (SHA-512, FIPS 180-4 / NIST examples) ----

    [Theory]
    [InlineData("",
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e")]
    [InlineData("abc",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")]
    [InlineData("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c33596fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445")]
    public void Hash_MatchesKnownSha512Vectors(string input, string expectedHex)
    {
        byte[] result = Hashing.Hash(Bytes(input));

        Assert.Equal(expectedHex, Convert.ToHexString(result).ToLowerInvariant());
    }

    [Fact]
    public void Hash_OutputIs64Bytes()
    {
        Assert.Equal(Hashing.HashSize, Hashing.Hash(Bytes("anything")).Length);
        Assert.Equal(64, Hashing.HashSize);
    }

    [Fact]
    public void Hash_IsDeterministic()
    {
        Assert.Equal(Hashing.Hash(Bytes("hello")), Hashing.Hash(Bytes("hello")));
    }

    [Fact]
    public void Hash_SingleBitChange_ChangesOutput()
    {
        byte[] a = Hashing.Hash([0x00]);
        byte[] b = Hashing.Hash([0x01]);

        Assert.NotEqual(a, b);
    }

    // ---- HMAC-SHA512 (RFC 4231, test case 1) ----

    [Fact]
    public void Hmac_MatchesRfc4231TestCase1()
    {
        byte[] key = Enumerable.Repeat((byte)0x0b, 20).ToArray();

        byte[] mac = Hashing.Hmac(key, Bytes("Hi There"));

        Assert.Equal(
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
            Convert.ToHexString(mac).ToLowerInvariant());
    }

    [Fact]
    public void Hmac_DifferentKeys_GiveDifferentMacs()
    {
        byte[] data = Bytes("message");

        Assert.NotEqual(
            Hashing.Hmac(Bytes("key one"), data),
            Hashing.Hmac(Bytes("key two"), data));
    }

    // ---- DomainHash ----

    [Fact]
    public void DomainHash_MatchesReferenceVector()
    {
        // Reference computed independently: SHA-512( len32(label) || label || len32(p) || p ... ), big-endian lengths.
        byte[] result = Hashing.DomainHash("test", Bytes("ab"), Bytes("c"));

        Assert.Equal(
            "8a2c2f44c2e2cac114961659451a89adfa4e28103c9c391a1e216ea1387134381f7b3f553dfe52eae88215429efffba90d746ff00c9646ddc7ffbaaa1515c616",
            Convert.ToHexString(result).ToLowerInvariant());
    }

    [Fact]
    public void DomainHash_OutputIs64Bytes()
    {
        Assert.Equal(Hashing.HashSize, Hashing.DomainHash("label", Bytes("x")).Length);
    }

    [Fact]
    public void DomainHash_DifferentSplitsOfSameBytes_DoNotCollide()
    {
        byte[] split1 = Hashing.DomainHash("test", Bytes("ab"), Bytes("c"));
        byte[] split2 = Hashing.DomainHash("test", Bytes("a"), Bytes("bc"));

        Assert.NotEqual(split1, split2);
    }

    [Fact]
    public void DomainHash_DifferentLabels_DoNotCollide()
    {
        byte[] a = Hashing.DomainHash("handshake", Bytes("data"));
        byte[] b = Hashing.DomainHash("session", Bytes("data"));

        Assert.NotEqual(a, b);
    }

    [Fact]
    public void DomainHash_PartOrderMatters()
    {
        byte[] a = Hashing.DomainHash("test", Bytes("one"), Bytes("two"));
        byte[] b = Hashing.DomainHash("test", Bytes("two"), Bytes("one"));

        Assert.NotEqual(a, b);
    }

    [Fact]
    public void DomainHash_EmptyPartIsNotTheSameAsNoPart()
    {
        byte[] withEmpty = Hashing.DomainHash("test", Bytes("a"), []);
        byte[] without = Hashing.DomainHash("test", Bytes("a"));

        Assert.NotEqual(withEmpty, without);
    }

    [Fact]
    public void DomainHash_IsDeterministic()
    {
        Assert.Equal(
            Hashing.DomainHash("test", Bytes("a"), Bytes("b")),
            Hashing.DomainHash("test", Bytes("a"), Bytes("b")));
    }

    // ---- ConstantTimeEquals ----

    [Fact]
    public void ConstantTimeEquals_EqualInputs_ReturnsTrue()
    {
        byte[] h = Hashing.Hash(Bytes("abc"));

        Assert.True(Hashing.ConstantTimeEquals(h, (byte[])h.Clone()));
    }

    [Fact]
    public void ConstantTimeEquals_DifferentInputs_ReturnsFalse()
    {
        Assert.False(Hashing.ConstantTimeEquals(Hashing.Hash(Bytes("abc")), Hashing.Hash(Bytes("abd"))));
    }

    [Fact]
    public void ConstantTimeEquals_DifferentLengths_ReturnsFalse()
    {
        Assert.False(Hashing.ConstantTimeEquals(new byte[32], new byte[64]));
    }

    [Fact]
    public void ConstantTimeEquals_LastByteDiffers_ReturnsFalse()
    {
        byte[] a = Hashing.Hash(Bytes("abc"));
        byte[] b = (byte[])a.Clone();
        b[^1] ^= 0x01;

        Assert.False(Hashing.ConstantTimeEquals(a, b));
    }
}
