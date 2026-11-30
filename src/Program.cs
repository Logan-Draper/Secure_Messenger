using System.Security.Cryptography;
using System.Text;
using PqMessenger.Crypto;

namespace PqMessenger;

/// <summary>
/// Simple demo driver. Shows the pieces that exist so far: hashing and AES-256-GCM encryption.
/// Key exchange, signing and the mailbox plug in here once they are written.
/// </summary>
public static class Driver
{
    public static void Main(string[] args)
    {
        string message = args.Length > 0 ? string.Join(' ', args) : "Hello from PqMessenger!";
        byte[] plaintext = Encoding.UTF8.GetBytes(message);

        Console.WriteLine($"Message:     {message}");

        // 1. Hash the message (SHA-512).
        byte[] hash = Hashing.Hash(plaintext);
        Console.WriteLine($"SHA-512:     {Convert.ToHexString(hash)[..32]}...");

        // 2. Encrypt it (AES-256-GCM). For now the key is random; later it comes from the key exchange.
        byte[] key = Encryption.GenerateKey();
        byte[] nonce = Encryption.GenerateNonce();
        byte[] header = Encoding.UTF8.GetBytes("sender=alice;recipient=bob");

        byte[] sealedMessage = Encryption.Encrypt(key, nonce, plaintext, header);
        Console.WriteLine($"Ciphertext:  {Convert.ToHexString(sealedMessage)}");

        // 3. Decrypt it and check it matches.
        byte[] decrypted = Encryption.Decrypt(key, nonce, sealedMessage, header);
        Console.WriteLine($"Decrypted:   {Encoding.UTF8.GetString(decrypted)}");
        Console.WriteLine($"Hash matches: {Hashing.ConstantTimeEquals(hash, Hashing.Hash(decrypted))}");

        // 4. Show that tampering is detected.
        sealedMessage[0] ^= 0x01;
        try
        {
            Encryption.Decrypt(key, nonce, sealedMessage, header);
            Console.WriteLine("Tampered message was accepted (this should never happen).");
        }
        catch (CryptographicException)
        {
            Console.WriteLine("Tampered message rejected.");
        }
    }
}

