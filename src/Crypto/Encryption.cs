using System.Security.Cryptography;

namespace PqMessenger.Crypto;

/// <summary>
/// AES-256-GCM authenticated encryption (AEAD) from the .NET BCL.
///
/// Quantum note: Grover's algorithm only halves the effective key strength, so a 256-bit key still
/// gives about 128 bits of post-quantum security. AES-256 therefore needs no replacement.
///
/// Sealed layout: ciphertext || 16-byte authentication tag (plaintext length + 16 bytes).
///
/// SAFETY RULE: never encrypt two messages with the same (key, nonce) pair. GCM breaks completely
/// if a nonce is reused. Derive a fresh key (or a never-repeating nonce) for every message.
/// </summary>
public static class Encryption
{
    public const int KeySize = 32;
    public const int NonceSize = 12;
    public const int TagSize = 16;

    /// <summary>Generates a random 256-bit key (for tests and key files).</summary>
    public static byte[] GenerateKey() => RandomNumberGenerator.GetBytes(KeySize);

    /// <summary>Generates a random 96-bit nonce. Safe only for a small number of messages per key; prefer a counter.</summary>
    public static byte[] GenerateNonce() => RandomNumberGenerator.GetBytes(NonceSize);

    /// <summary>Encrypts and authenticates <paramref name="plaintext"/>; the associated data is authenticated but not encrypted.</summary>
    public static byte[] Encrypt(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> associatedData = default)
    {
        ValidateKeyAndNonce(key, nonce);

        var sealedData = new byte[plaintext.Length + TagSize];
        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(
            nonce,
            plaintext,
            sealedData.AsSpan(0, plaintext.Length),
            sealedData.AsSpan(plaintext.Length, TagSize),
            associatedData);
        return sealedData;
    }

    /// <summary>Verifies and decrypts a value produced by <see cref="Encrypt"/>.</summary>
    /// <exception cref="CryptographicException">
    /// Wrong key or nonce, modified ciphertext or tag, or different associated data. No plaintext is released.
    /// </exception>
    public static byte[] Decrypt(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> sealedData,
        ReadOnlySpan<byte> associatedData = default)
    {
        ValidateKeyAndNonce(key, nonce);
        if (sealedData.Length < TagSize)
            throw new CryptographicException("Ciphertext is shorter than the authentication tag.");

        int ciphertextLength = sealedData.Length - TagSize;
        var plaintext = new byte[ciphertextLength];
        using var aes = new AesGcm(key, TagSize);
        aes.Decrypt(
            nonce,
            sealedData[..ciphertextLength],
            sealedData[ciphertextLength..],
            plaintext,
            associatedData);
        return plaintext;
    }

    private static void ValidateKeyAndNonce(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce)
    {
        if (key.Length != KeySize)
            throw new ArgumentException($"Key must be {KeySize} bytes.", nameof(key));
        if (nonce.Length != NonceSize)
            throw new ArgumentException($"Nonce must be {NonceSize} bytes.", nameof(nonce));
    }
}

