using System.Security.Cryptography;
using System.Text;
using PqMessenger.Crypto;
using System;
namespace PqMessenger;

/// <summary>
/// Demonstrates hashing, ML-KEM key exchange, AES-256-GCM encryption, and ML-DSA signatures.
/// </summary>


public static class Program
{
    public static void Main(string[] args)
    {
        string message = args.Length > 0
            ? string.Join(' ', args)
            : "Hello from PqMessenger!";

        byte[] plaintext = Encoding.UTF8.GetBytes(message);

        Console.WriteLine("=== PQ MESSENGER ===");
        Console.WriteLine($"Message: {message}");
        Console.WriteLine();

        // 1. Hash the message using SHA-512.
        byte[] hash = Hashing.Hash(plaintext);

        Console.WriteLine("1. MESSAGE HASHING");
        Console.WriteLine($"SHA-512: {Convert.ToHexString(hash)[..32]}...");
        Console.WriteLine();

        // 2. ALICE generates an ML-KEM-768 key pair.
        Console.WriteLine("2. ALICE GENERATES KEY PAIR");

        using var alice = KeyExchange.GenerateKeyPair();

        byte[] alicePublicKey = alice.ExportPublicKey();

        Console.WriteLine("Alice generated her ML-KEM-768 keys.");
        Console.WriteLine($"Public key size: {alicePublicKey.Length} bytes");
        Console.WriteLine("Private key remains with Alice.");
        Console.WriteLine();

        // 3. BOB receives Alice's public key and encapsulates a secret.
        Console.WriteLine("3. BOB ENCAPSULATES SHARED SECRET");

        EncapsulationResult encapsulation =
            KeyExchange.Encapsulate(alicePublicKey);

        Console.WriteLine("Bob generated a shared secret.");
        Console.WriteLine($"Ciphertext size: {encapsulation.Ciphertext.Length} bytes");
        Console.WriteLine("Bob sends ciphertext and salt to Alice.");
        Console.WriteLine();

        // 4. ALICE decapsulates the ciphertext.
        Console.WriteLine("4. ALICE DECAPSULATES SHARED SECRET");

        byte[] aliceKey = alice.Decapsulate(
            encapsulation.Ciphertext,
            encapsulation.Salt
        );

        byte[] bobKey = encapsulation.SessionKey;

        Console.WriteLine("Alice recovered the shared secret.");
        Console.WriteLine();

        // 5. Verify that both parties derived the same session key.
        Console.WriteLine("5. VERIFY KEY EXCHANGE");

        bool keysMatch = CryptographicOperations.FixedTimeEquals(
            aliceKey,
            bobKey
        );

        Console.WriteLine($"Alice and Bob keys match: {keysMatch}");

        if (!keysMatch)
        {
            throw new CryptographicException(
                "ML-KEM key exchange failed.");
        }

        Console.WriteLine();

        // 6. BOB encrypts the message using AES-256-GCM.
        Console.WriteLine("6. AES-256-GCM ENCRYPTION");

        byte[] nonce = Encryption.GenerateNonce();

        byte[] header = Encoding.UTF8.GetBytes(
            "sender=bob;recipient=alice");

        byte[] sealedMessage = Encryption.Encrypt(
            bobKey,
            nonce,
            plaintext,
            header
        );

        Console.WriteLine("Bob encrypted the message.");
        Console.WriteLine($"Ciphertext: {Convert.ToHexString(sealedMessage)}");
        Console.WriteLine();

        // 7. ALICE decrypts using her derived session key.
        Console.WriteLine("7. AES-256-GCM DECRYPTION");

        byte[] decrypted = Encryption.Decrypt(
            aliceKey,
            nonce,
            sealedMessage,
            header
        );

        Console.WriteLine($"Decrypted: {Encoding.UTF8.GetString(decrypted)}");

        bool hashMatches = Hashing.ConstantTimeEquals(
            hash,
            Hashing.Hash(decrypted)
        );

        Console.WriteLine($"Hash matches: {hashMatches}");

        if (!hashMatches)
        {
            throw new CryptographicException("Decrypted message hash does not match.");
        }

        Console.WriteLine();

        // 8. Test tamper detection.
        Console.WriteLine("8. TAMPER DETECTION");

        sealedMessage[0] ^= 0x01;

        bool ciphertextTamperRejected;

        try
        {
            Encryption.Decrypt(
                aliceKey,
                nonce,
                sealedMessage,
                header
            );

            ciphertextTamperRejected = false;
        }
        catch (CryptographicException)
        {
            ciphertextTamperRejected = true;
        }

        Console.WriteLine($"Tampered ciphertext rejected: {ciphertextTamperRejected}");

        if (!ciphertextTamperRejected)
        {
            throw new CryptographicException(
                "AES-GCM accepted modified ciphertext.");
        }

        // 9. Sign the message and verify the signature.
        Console.WriteLine("9. ML-DSA SIGNATURE");

        PqKeyPair signingKeys = Signing.GenerateKeyPair();
        byte[] signature = Signing.Sign(
            plaintext,
            signingKeys.PrivateKey,
            signingKeys.Level
        );

        bool signatureValid = Signing.Verify(
            plaintext,
            signature,
            signingKeys.PublicKey,
            signingKeys.Level
        );

        Console.WriteLine($"Signature verified: {signatureValid}");

        if (!signatureValid)
        {
            throw new CryptographicException("ML-DSA signature verification failed.");
        }

        Console.WriteLine();

        // 10. Verify that a signature does not validate for a modified message.
        Console.WriteLine("10. SIGNATURE TAMPER DETECTION");

        byte[] tamperedPlaintext = Encoding.UTF8.GetBytes(message + "!");
        bool tamperedMessageAccepted = Signing.Verify(
            tamperedPlaintext,
            signature,
            signingKeys.PublicKey,
            signingKeys.Level
        );

        Console.WriteLine($"Tampered message accepted: {tamperedMessageAccepted}");

        if (tamperedMessageAccepted)
        {
            throw new CryptographicException(
                "ML-DSA accepted a signature for a modified message.");
        }

        // 11. Clear sensitive key material.
        CryptographicOperations.ZeroMemory(aliceKey);
        CryptographicOperations.ZeroMemory(bobKey);
        CryptographicOperations.ZeroMemory(signingKeys.PrivateKey);

        Console.WriteLine();
        Console.WriteLine("=== DEMONSTRATION COMPLETE ===");
    }
}