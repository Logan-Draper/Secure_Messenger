using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace PqMessenger.Crypto;

public sealed class KeyExchange : IDisposable
{
  private const int EncapsulationKeySizeInBytes = 1184;
  private static readonly MLKemParameters Algorithm = MLKemParameters.ml_kem_768;

  private static readonly byte[] HkdfInfo =
      Encoding.UTF8.GetBytes("MyApplication-MLKEM768-SessionKey-v1");

  private readonly byte[] _privateKey;
  private readonly byte[] _publicKey;
  private bool _disposed;

  private KeyExchange(byte[] privateKey, byte[] publicKey)
  {
    _privateKey = privateKey;
    _publicKey = publicKey;
  }

  public static KeyExchange GenerateKeyPair()
  {
    var generator = new MLKemKeyPairGenerator();
    generator.Init(new MLKemKeyGenerationParameters(new SecureRandom(), Algorithm));

    var keyPair = generator.GenerateKeyPair();
    var privateKey = (MLKemPrivateKeyParameters)keyPair.Private;

    return new KeyExchange(
        privateKey.GetEncoded(),
        privateKey.GetPublicKeyEncoded());
  }

  public byte[] ExportPublicKey()
  {
    ObjectDisposedException.ThrowIf(_disposed, this);
    return (byte[])_publicKey.Clone();
  }

  public static EncapsulationResult Encapsulate(byte[] recipientPublicKey)
  {
    ArgumentNullException.ThrowIfNull(recipientPublicKey);

    if (recipientPublicKey.Length != EncapsulationKeySizeInBytes)
    {
      throw new ArgumentException("Invalid ML-KEM-768 public key size.", nameof(recipientPublicKey));
    }

    MLKemPublicKeyParameters publicKey =
        MLKemPublicKeyParameters.FromEncoding(Algorithm, recipientPublicKey);
    var encapsulator = new MLKemEncapsulator(Algorithm);
    encapsulator.Init(new ParametersWithRandom(publicKey, new SecureRandom()));

    byte[] ciphertext = new byte[encapsulator.EncapsulationLength];
    byte[] sharedSecret = new byte[encapsulator.SecretLength];

    try
    {
      encapsulator.Encapsulate(ciphertext, 0, ciphertext.Length, sharedSecret, 0, sharedSecret.Length);
      byte[] salt = RandomNumberGenerator.GetBytes(32);

      byte[] sessionKey = HKDF.DeriveKey(
          HashAlgorithmName.SHA256,
          sharedSecret,
          32,
          salt,
          HkdfInfo);

      return new EncapsulationResult(ciphertext, salt, sessionKey);
    }
    finally
    {
      CryptographicOperations.ZeroMemory(sharedSecret);
    }
  }

  public byte[] Decapsulate(byte[] ciphertext, byte[] salt)
  {
    ArgumentNullException.ThrowIfNull(ciphertext);
    ArgumentNullException.ThrowIfNull(salt);
    ObjectDisposedException.ThrowIf(_disposed, this);

    if (ciphertext.Length != Algorithm.ParameterSet.EncapsulationLength)
    {
      throw new ArgumentException("Invalid ML-KEM-768 ciphertext size.", nameof(ciphertext));
    }

    if (salt.Length != 32)
    {
      throw new ArgumentException("HKDF salt must be 32 bytes.", nameof(salt));
    }

    MLKemPrivateKeyParameters privateKey =
        MLKemPrivateKeyParameters.FromEncoding(Algorithm, _privateKey);
    var decapsulator = new MLKemDecapsulator(Algorithm);
    decapsulator.Init(privateKey);

    byte[] sharedSecret = new byte[decapsulator.SecretLength];

    try
    {
      decapsulator.Decapsulate(ciphertext, 0, ciphertext.Length, sharedSecret, 0, sharedSecret.Length);

      return HKDF.DeriveKey(
          HashAlgorithmName.SHA256,
          sharedSecret,
          32,
          salt,
          HkdfInfo);
    }
    finally
    {
      CryptographicOperations.ZeroMemory(sharedSecret);
    }
  }

  public void Dispose()
  {
    if (_disposed)
    {
      return;
    }

    CryptographicOperations.ZeroMemory(_privateKey);
    _disposed = true;
  }
}

public sealed record EncapsulationResult(
    byte[] Ciphertext,
    byte[] Salt,
    byte[] SessionKey
);
