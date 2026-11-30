
# PqMessenger - Development Setup

## Prerequisites
- Git
- .NET 10 SDK
- Windows, macOS, or Linux

Check your .NET installation:

```bash
dotnet --version
```

## Clone the repository

```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd PqMessenger
```

## Restore dependencies

```bash
dotnet restore PqMessenger.Client/PqMessenger.Client.csproj
```

## Build the client

```bash
dotnet build PqMessenger.Client/PqMessenger.Client.csproj
```

## Run the Avalonia application

```bash
dotnet run --project PqMessenger.Client/PqMessenger.Client.csproj
```

## Build the server

```bash
dotnet build SimpleMessenger.csproj
```
