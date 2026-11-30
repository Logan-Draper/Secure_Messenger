// ML-KEM-68

using System;
using System.Security.Cryptography;
using System.Text;

namespace PqMessenger.Crypto;

public sealed class KeyExchange : IDisposable
{
  private static readonly MLKemAlgorithm Algorithm =
      MLKemAlgorithm.MLKem768;

  private static readonly byte[] HkdfInfo =
      Encoding.UTF8.GetBytes("MyApplication-MLKEM768-SessionKey-v1");

  private readonly MLKem _privateKey;

  private KeyExchange(MLKem privateKey)
  {
    _privateKey = privateKey;
  }

  // Generate the ML-KEM-768 key pair.
  public static KeyExchange GenerateKeyPair()
  {
    if (!MLKem.IsSupported)
    {
      throw new PlatformNotSupportedException(
          "ML-KEM is not supported on this platform.");
    }

    MLKem privateKey = MLKem.GenerateKey(Algorithm);

    return new KeyExchange(privateKey);
  }

  // Export the public encapsulation key.
  // This key can safely be shared with the other party.
  public byte[] ExportPublicKey()
  {
    return _privateKey.ExportEncapsulationKey();
  }

  // Sender: Encapsulate a shared secret using the receiver's public key.
  public static EncapsulationResult Encapsulate(byte[] recipientPublicKey)
  {
    ArgumentNullException.ThrowIfNull(recipientPublicKey);

    if (recipientPublicKey.Length != Algorithm.EncapsulationKeySizeInBytes)
    {
      throw new ArgumentException("Invalid ML-KEM-768 public key size.");
    }

    using MLKem publicKey = MLKem.ImportEncapsulationKey(Algorithm, recipientPublicKey);

    publicKey.Encapsulate(out byte[] ciphertext, out byte[] sharedSecret);

    // Generate a public, random HKDF salt.
    byte[] salt = RandomNumberGenerator.GetBytes(32);

    try
    {
      byte[] sessionKey = HKDF.DeriveKey(
          HashAlgorithmName.SHA256,
          sharedSecret,
          32,
          salt,
          HkdfInfo
      );

      return new EncapsulationResult(
          ciphertext,
          salt,
          sessionKey
      );
    }
    finally
    {
      CryptographicOperations.ZeroMemory(sharedSecret);
    }
  }

  // Receiver: Recover the shared secret from the ciphertext.
  public byte[] Decapsulate(byte[] ciphertext, byte[] salt)
  {
    ArgumentNullException.ThrowIfNull(ciphertext);
    ArgumentNullException.ThrowIfNull(salt);

    if (ciphertext.Length != Algorithm.CiphertextSizeInBytes)
    {
      throw new ArgumentException("Invalid ML-KEM-768 ciphertext size.");
    }

    if (salt.Length != 32)
    {
      throw new ArgumentException("HKDF salt must be 32 bytes.");
    }

    byte[] sharedSecret = _privateKey.Decapsulate(ciphertext);

    try
    {
      return HKDF.DeriveKey(
          HashAlgorithmName.SHA256,
          sharedSecret,
          32,
          salt,
          HkdfInfo
      );
    }
    finally
    {
      CryptographicOperations.ZeroMemory(sharedSecret);
    }
  }

  public void Dispose()
  {
    _privateKey.Dispose();
  }
}

// Contains the information the sender must transmit.
public sealed record EncapsulationResult(
    byte[] Ciphertext,
    byte[] Salt,
    byte[] SessionKey
);
