using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace PqMessenger.Crypto;

/// <summary>
/// Quantum-resistant hashing helpers built on SHA-512 from the .NET BCL (no extra packages).
///
/// Why SHA-512 is a safe choice against quantum attackers:
///  - Grover's algorithm only square-roots brute-force search, so preimage resistance drops from
///    512 bits to roughly 256 bits of quantum work, which is still far beyond reach.
///  - Quantum collision finding is no better than classical in practice, and classical birthday
///    collisions already cost about 2^256 for a 512-bit hash.
///  - SHA-256 would also be acceptable (about 128-bit post-quantum preimage security);
///    SHA-512 simply leaves a larger margin and is available on every platform.
///
/// Note: hashes are NOT broken by Shor's algorithm, which is why only the public-key parts of the
/// protocol (key exchange and signatures) need post-quantum replacements.
/// </summary>
public static class Hashing
{
    /// <summary>Output size of <see cref="Hash"/> and <see cref="DomainHash"/> in bytes.</summary>
    public const int HashSize = 64;

    /// <summary>Plain SHA-512.</summary>
    public static byte[] Hash(ReadOnlySpan<byte> data) => SHA512.HashData(data);

    /// <summary>
    /// Domain-separated hash over several inputs. The label and every part are length-prefixed
    /// (4-byte big-endian), so <c>("ab","c")</c> and <c>("a","bc")</c> never hash to the same value
    /// and hashes for different purposes (different labels) never collide with each other.
    /// Use this for handshake transcripts and anything that hashes more than one field.
    /// </summary>
    public static byte[] DomainHash(string label, params byte[][] parts)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        AppendLengthPrefixed(hash, Encoding.UTF8.GetBytes(label));
        foreach (var part in parts)
            AppendLengthPrefixed(hash, part);
        return hash.GetHashAndReset();
    }

    /// <summary>HMAC-SHA512 (keyed hash / MAC).</summary>
    public static byte[] Hmac(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
        => HMACSHA512.HashData(key, data);

    /// <summary>Constant-time comparison for hashes, MACs and fingerprints. Never use == or SequenceEqual.</summary>
    public static bool ConstantTimeEquals(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
        => CryptographicOperations.FixedTimeEquals(a, b);

    private static void AppendLengthPrefixed(IncrementalHash hash, byte[] data)
    {
        Span<byte> length = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(length, (uint)data.Length);
        hash.AppendData(length);
        hash.AppendData(data);
    }
}
