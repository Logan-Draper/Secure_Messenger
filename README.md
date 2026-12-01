# PqMessenger

PqMessenger is a cross-platform, post-quantum encrypted messaging application developed using C#, .NET 10, Avalonia UI, ASP.NET Core, and SignalR.

The application allows independent users to register, add friends, and exchange encrypted messages through a localhost server.

## Cryptographic Features

- **ML-KEM-768:** Post-quantum key encapsulation.
- **ML-DSA-65:** Post-quantum digital signatures.
- **AES-256-GCM:** Authenticated message encryption.
- **HKDF-SHA256:** Symmetric key derivation.
- **SHA-512:** Cryptographic hashing.
- Client-side encryption and decryption.
- Public-key fingerprints.
- Basic replay protection.

## Prerequisites

- Git
- .NET 10 SDK
- Windows, macOS, or Linux
- Operating system and cryptographic runtime support for ML-KEM and ML-DSA

Check your .NET installation:

```bash
dotnet --version
```

## Clone the Repository

```bash
git clone https://github.com/Logan-Draper/Secure_Messenger.git
cd PqMessenger
```

Navigate to the directory containing `SimpleMessenger.csproj` before running the following commands.

## Restore Dependencies

```bash
dotnet restore PqMessenger.Client/PqMessenger.Client.csproj
dotnet restore PqMessenger.Server/PqMessenger.Server.csproj
```

## Build the Client

```bash
dotnet build PqMessenger.Client/PqMessenger.Client.csproj
```

## Build the Server

```bash
dotnet build PqMessenger.Server/PqMessenger.Server.csproj
```

## Run the Application

Three separate terminals are required to demonstrate communication between two independent users.

### Terminal 1 — Start the Server

```bash
dotnet run --project PqMessenger.Server/PqMessenger.Server.csproj --no-launch-profile
```

The server listens at:

```text
http://127.0.0.1:5000
```

Verify that the server is running by visiting:

```text
http://127.0.0.1:5000/health
```

### Terminal 2 — Start the First Client

```bash
dotnet run --project PqMessenger.Client/PqMessenger.Client.csproj --no-build
```

### Terminal 3 — Start the Second Client

```bash
dotnet run --project PqMessenger.Client/PqMessenger.Client.csproj --no-build
```

## Test Encrypted Messaging

1. Register the first client as Alice.
2. Register the second client as Bob.
3. Select Bob from Alice's online user list.
4. Send Bob a friend request.
5. Accept the friend request from Bob's application.
6. Select the newly added contact.
7. Exchange messages between both clients.

Messages are encrypted and digitally signed before transmission. The receiving client verifies the signature and decrypts the message locally.

The server relays encrypted message packets without requiring access to users' private keys or plaintext messages.

## Run the Cryptographic Demonstration

The original console application demonstrates key encapsulation, encryption, hashing, digital signatures, and tamper detection.

```bash
dotnet run --project SimpleMessenger.csproj
```

## Project Structure

```text
PqMessenger/
├── PqMessenger.Client/     # Avalonia desktop application
├── PqMessenger.Crypto/     # Cryptographic primitives
├── PqMessenger.Server/     # ASP.NET Core and SignalR server
├── Program.cs             # Cryptographic demonstration
├── SimpleMessenger.csproj
└── README.md
```

## Current Limitations

- Communication is restricted to localhost.
- User registrations, friendships, and conversation history are temporary.
- Password-based account authentication is not implemented.
- Contact public keys require independent verification.
- Perfect forward secrecy is not implemented.
- Offline messaging is not supported.
- Cross-platform compatibility depends on cryptographic runtime support.

## Project Purpose

PqMessenger is an educational and research-oriented implementation demonstrating the integration of post-quantum cryptography into an end-to-end encrypted messaging application. It is not intended for production use without further security testing and review.
