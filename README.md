# Secure_Messenger

Applied Cryptography Collaborative Project

## Run the demo with Docker

From the repository root, build the image once:

```bash
docker build -t secure-messenger .
```

Then run the program:

```bash
docker run --rm secure-messenger
```

To pass a message to the demo:

```bash
docker run --rm secure-messenger "Hello Alice"
```

The demo exercises hashing, ML-KEM key exchange, AES-256-GCM encryption/decryption and tamper detection, plus ML-DSA signing and signature verification. The Alpine-based image provides the native cryptography support required for ML-KEM and ML-DSA.
