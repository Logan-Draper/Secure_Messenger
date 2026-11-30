using System;
using System.Text;
using System.Security.Cryptography;

namespace PqMessenger.Crypto;

/// <summary>
/// Quantum-resistant digital signatures using ML-DSA (CRYSTALS-Dilithium, FIPS 204),
/// via the native .NET implementation in System.Security.Cryptography (.NET 10+).
///
/// Why this replaces RSA/ECDSA/Ed25519:
///  - Shor's algorithm solves integer factorization and discrete log in polynomial time on a
///    sufficiently large quantum computer, which completely breaks RSA, ECDSA and Ed25519.
///    No amount of extra key length saves them; the underlying math problem is simply solved.
///  - ML-DSA is a lattice-based scheme (built on Module-LWE / Module-SIS). No efficient quantum
///    algorithm is known for these problems, and it is the signature scheme NIST standardized
///    in FIPS 204 after the multi-year PQC competition.
///  - Pair this with <see cref="Hashing"/> for transcript/message digests: hashes stay secure
///    against Grover's algorithm with adequate output size (see Hashing.cs), so only the
///    public-key signature step needed a quantum-safe replacement.
///
/// Requires: .NET 10 or later (no NuGet package needed). The ML-DSA API is still marked
/// [Experimental] (SYSLIB5006) as of .NET 10, so this file suppresses that warning locally.
///
/// Parameter sets (choose based on your security/size needs):
///   ML-DSA-44  -> NIST Level 2 (smallest, ~128-bit classical security)
///   ML-DSA-65  -> NIST Level 3 (recommended default, ~192-bit security)
///   ML-DSA-87  -> NIST Level 5 (highest security, largest keys/signatures)
/// </summary>
public enum MLDsaLevel
{
    Level2_MLDsa44,
    Level3_MLDsa65,
    Level5_MLDsa87
}

/// <summary>
/// A generated ML-DSA key pair, with raw encoded bytes for storage/transport.
/// Persist <see cref="Level"/> alongside the keys: it must match on every future sign/verify call.
/// </summary>
public sealed class PqKeyPair
{
    public byte[] PublicKey { get; }
    public byte[] PrivateKey { get; }
    public MLDsaLevel Level { get; }

    internal PqKeyPair(byte[] publicKey, byte[] privateKey, MLDsaLevel level)
    {
        PublicKey = publicKey;
        PrivateKey = privateKey;
        Level = level;
    }
}

/// <summary>
/// Post-quantum secure signer/verifier using ML-DSA (CRYSTALS-Dilithium, FIPS 204).
/// </summary>
#pragma warning disable SYSLIB5006 // MLDsa is experimental as of .NET 10
public static class Signing
{
    /// <summary>Default parameter set used when none is specified.</summary>
    public const MLDsaLevel DefaultLevel = MLDsaLevel.Level3_MLDsa65;

    private static MLDsaAlgorithm ResolveAlgorithm(MLDsaLevel level) => level switch
    {
        MLDsaLevel.Level2_MLDsa44 => MLDsaAlgorithm.MLDsa44,
        MLDsaLevel.Level3_MLDsa65 => MLDsaAlgorithm.MLDsa65,
        MLDsaLevel.Level5_MLDsa87 => MLDsaAlgorithm.MLDsa87,
        _ => throw new ArgumentOutOfRangeException(nameof(level))
    };

    /// <summary>
    /// Generates a new ML-DSA key pair.
    /// </summary>
    /// <param name="level">Security level / parameter set. Defaults to Level 3 (ML-DSA-65).</param>
    public static PqKeyPair GenerateKeyPair(MLDsaLevel level = DefaultLevel)
    {
        var algorithm = ResolveAlgorithm(level);
        using MLDsa mlDsa = MLDsa.GenerateKey(algorithm);

        byte[] publicKey = mlDsa.ExportMLDsaPublicKey();
        byte[] privateKey = mlDsa.ExportMLDsaPrivateKey();

        return new PqKeyPair(publicKey, privateKey, level);
    }

    /// <summary>
    /// Signs a message with an ML-DSA private key. Returns the detached signature bytes.
    /// Pass a hash from <see cref="Hashing"/> (e.g. a DomainHash transcript) when signing
    /// structured/multi-field data, or raw bytes for a single opaque payload.
    /// </summary>
    public static byte[] Sign(byte[] message, byte[] privateKeyBytes, MLDsaLevel level = DefaultLevel)
    {
        if (privateKeyBytes == null) throw new ArgumentNullException(nameof(privateKeyBytes));

        var algorithm = ResolveAlgorithm(level);
        using MLDsa mlDsa = MLDsa.ImportMLDsaPrivateKey(algorithm, privateKeyBytes);
        return mlDsa.SignData(message);
    }

    /// <summary>
    /// Verifies a detached ML-DSA signature against a message and public key.
    /// Returns true if valid, false otherwise. Never throws on malformed/malicious input -
    /// bad keys or signatures are treated as a failed verification, not an exception.
    /// </summary>
    public static bool Verify(ReadOnlySpan<byte> message, byte[] signature, byte[] publicKeyBytes, MLDsaLevel level = DefaultLevel)
    {
        if (signature == null || publicKeyBytes == null) return false;

        try
        {
            var algorithm = ResolveAlgorithm(level);
            using MLDsa mlDsa = MLDsa.ImportMLDsaPublicKey(algorithm, publicKeyBytes);
            return mlDsa.VerifyData(message, signature);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Convenience overload: signs a UTF-8 string message.</summary>
    public static byte[] Sign(string message, byte[] privateKeyBytes, MLDsaLevel level = DefaultLevel)
        => Sign(Encoding.UTF8.GetBytes(message), privateKeyBytes, level);

    /// <summary>Convenience overload: verifies a UTF-8 string message.</summary>
    public static bool Verify(string message, byte[] signature, byte[] publicKeyBytes, MLDsaLevel level = DefaultLevel)
        => Verify(Encoding.UTF8.GetBytes(message), signature, publicKeyBytes, level);
}
#pragma warning restore SYSLIB5006

// -----------------------------------------------------------------------
// Example usage:
//
// var keys = Signing.GenerateKeyPair(MLDsaLevel.Level3_MLDsa65);
//
// // Sign a single payload directly...
// byte[] sig1 = Signing.Sign("Hello, post-quantum world!", keys.PrivateKey);
//
// // ...or sign a domain-separated transcript hash for multi-field/structured data:
// byte[] transcript = Hashing.DomainHash("handshake-v1", clientRandom, serverRandom, pubKeyBytes);
// byte[] sig2 = Signing.Sign(transcript, keys.PrivateKey);
//
// bool ok = Signing.Verify("Hello, post-quantum world!", sig1, keys.PublicKey);
// Console.WriteLine(ok ? "Signature valid" : "Signature invalid");
//
// Store keys.PublicKey / keys.PrivateKey (e.g. Base64) alongside keys.Level,
// since the level must match when signing/verifying later.
//
// Requires the project to target .NET 10 (<TargetFramework>net10.0</TargetFramework>) or later.
// No NuGet package is needed - MLDsa ships in System.Security.Cryptography.
// -----------------------------------------------------------------------

