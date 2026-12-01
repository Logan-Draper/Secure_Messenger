using System;
using System.Text;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace PqMessenger.Crypto;

/// <summary>
/// Quantum-resistant digital signatures using ML-DSA (CRYSTALS-Dilithium, FIPS 204),
/// via Bouncy Castle's managed implementation.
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
/// The Bouncy Castle ML-DSA implementation is experimental and may change between releases.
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
public static class Signing
{
    /// <summary>Default parameter set used when none is specified.</summary>
    public const MLDsaLevel DefaultLevel = MLDsaLevel.Level3_MLDsa65;

    private static MLDsaParameters ResolveAlgorithm(MLDsaLevel level) => level switch
    {
        MLDsaLevel.Level2_MLDsa44 => MLDsaParameters.ml_dsa_44,
        MLDsaLevel.Level3_MLDsa65 => MLDsaParameters.ml_dsa_65,
        MLDsaLevel.Level5_MLDsa87 => MLDsaParameters.ml_dsa_87,
        _ => throw new ArgumentOutOfRangeException(nameof(level))
    };

    /// <summary>
    /// Generates a new ML-DSA key pair.
    /// </summary>
    /// <param name="level">Security level / parameter set. Defaults to Level 3 (ML-DSA-65).</param>
    public static PqKeyPair GenerateKeyPair(MLDsaLevel level = DefaultLevel)
    {
        var algorithm = ResolveAlgorithm(level);
        var generator = new MLDsaKeyPairGenerator();
        generator.Init(new MLDsaKeyGenerationParameters(new SecureRandom(), algorithm));

        var keyPair = generator.GenerateKeyPair();
        var publicKey = (MLDsaPublicKeyParameters)keyPair.Public;
        var privateKey = (MLDsaPrivateKeyParameters)keyPair.Private;

        return new PqKeyPair(publicKey.GetEncoded(), privateKey.GetEncoded(), level);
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
        MLDsaPrivateKeyParameters privateKey =
            MLDsaPrivateKeyParameters.FromEncoding(algorithm, privateKeyBytes);
        var signer = new MLDsaSigner(algorithm, deterministic: false);
        signer.Init(true, new ParametersWithRandom(privateKey, new SecureRandom()));
        signer.BlockUpdate(message, 0, message.Length);
        return signer.GenerateSignature();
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
            MLDsaPublicKeyParameters publicKey =
                MLDsaPublicKeyParameters.FromEncoding(algorithm, publicKeyBytes);
            var signer = new MLDsaSigner(algorithm, deterministic: true);
            signer.Init(false, publicKey);
            signer.BlockUpdate(message);
            return signer.VerifySignature(signature);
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
// Uses Bouncy Castle's managed ML-DSA implementation.
// -----------------------------------------------------------------------

