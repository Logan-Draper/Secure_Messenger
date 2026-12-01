using System;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using PqMessenger.Crypto;

namespace PqMessenger.Client.Services;

public sealed record PublicIdentity(
    byte[] KemPublicKey,
    byte[] SigningPublicKey
);

public sealed record EncryptedPayload(
    string Sender,
    string Recipient,
    Guid MessageId,
    byte[] KemCiphertext,
    byte[] Salt,
    byte[] Nonce,
    byte[] Ciphertext
);

public sealed record EncryptedMessage(
    EncryptedPayload Payload,
    byte[] Signature
);

public sealed class SecureChatService : IDisposable
{
    private readonly KeyExchange _kem;
    private readonly PqKeyPair _signing;

    public string Username { get; }

    public SecureChatService(string username)
    {
        Username = username;
        _kem = KeyExchange.GenerateKeyPair();

        try
        {
            _signing = Signing.GenerateKeyPair();
        }
        catch
        {
            _kem.Dispose();
            throw;
        }
    }

    public PublicIdentity ExportPublicIdentity()
    {
        return new PublicIdentity(
            _kem.ExportPublicKey(),
            (byte[])_signing.PublicKey.Clone()
        );
    }

    private static byte[] CreateHeader(
        string sender,
        string recipient,
        Guid messageId)
    {
        return JsonSerializer.SerializeToUtf8Bytes(new
        {
            Protocol = "PqMessenger-Demo-v1",
            Sender = sender,
            Recipient = recipient,
            MessageId = messageId
        });
    }

    public EncryptedMessage EncryptMessage(
        string recipient,
        PublicIdentity recipientIdentity,
        string message)
    {
        var exchange = KeyExchange.Encapsulate(
            recipientIdentity.KemPublicKey
        );

        byte[] plaintext = Encoding.UTF8.GetBytes(message);

        try
        {
            Guid messageId = Guid.NewGuid();

            byte[] nonce = Encryption.GenerateNonce();

            byte[] header = CreateHeader(
                Username,
                recipient,
                messageId
            );

            byte[] ciphertext = Encryption.Encrypt(
                exchange.SessionKey,
                nonce,
                plaintext,
                header
            );

            var payload = new EncryptedPayload(
                Username,
                recipient,
                messageId,
                exchange.Ciphertext,
                exchange.Salt,
                nonce,
                ciphertext
            );

            byte[] signature = Signing.Sign(
                JsonSerializer.SerializeToUtf8Bytes(payload),
                _signing.PrivateKey,
                _signing.Level
            );

            return new EncryptedMessage(
                payload,
                signature
            );
        }
        finally
        {
            CryptographicOperations.ZeroMemory(
                exchange.SessionKey
            );

            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public string DecryptMessage(
        EncryptedMessage message,
        string expectedSender,
        PublicIdentity senderIdentity)
    {
        var payload = message.Payload;

        if (payload.Recipient != Username ||
            payload.Sender != expectedSender)
        {
            throw new CryptographicException(
                "Incorrect sender or recipient."
            );
        }

        bool validSignature = Signing.Verify(
            JsonSerializer.SerializeToUtf8Bytes(payload),
            message.Signature,
            senderIdentity.SigningPublicKey
        );

        if (!validSignature)
        {
            throw new CryptographicException(
                "Invalid message signature."
            );
        }

        byte[] sessionKey = _kem.Decapsulate(
            payload.KemCiphertext,
            payload.Salt
        );

        try
        {
            byte[] header = CreateHeader(
                payload.Sender,
                payload.Recipient,
                payload.MessageId
            );

            byte[] plaintext = Encryption.Decrypt(
                sessionKey,
                payload.Nonce,
                payload.Ciphertext,
                header
            );

            try
            {
                return Encoding.UTF8.GetString(plaintext);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sessionKey);
        }
    }

    public void Dispose()
    {
        _kem.Dispose();

        CryptographicOperations.ZeroMemory(
            _signing.PrivateKey
        );
    }
}
