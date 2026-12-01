

using System;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.SignalR.Client;

namespace PqMessenger.Client.Services;

public sealed record PublicUser(
    string Username,
    byte[] KemPublicKey,
    byte[] SigningPublicKey
);

public sealed class MessengerConnection : IAsyncDisposable
{
    private readonly HubConnection _connection;

    private static readonly JsonSerializerOptions JsonOptions =
        new(JsonSerializerDefaults.Web);

    public event Action? UsersChanged;
    public event Action<string>? FriendRequestReceived;
    public event Action<string>? FriendAdded;

    public event Action<string, EncryptedMessage>?
        MessageReceived;

    public event Action? Disconnected;

    public MessengerConnection()
    {
        _connection = new HubConnectionBuilder()
            .WithUrl("http://127.0.0.1:5000/messenger")
            .Build();

        _connection.On("UsersChanged", () =>
        {
            UsersChanged?.Invoke();
        });

        _connection.On<string>("FriendRequest", username =>
        {
            FriendRequestReceived?.Invoke(username);
        });

        _connection.On<string>("FriendAdded", username =>
        {
            FriendAdded?.Invoke(username);
        });

        _connection.On<string, JsonElement>(
            "ReceiveEncryptedMessage",
            (sender, json) =>
            {
                try
                {
                    var message =
                        json.Deserialize<EncryptedMessage>(
                            JsonOptions);

                    if (message is not null)
                        MessageReceived?.Invoke(sender, message);
                }
                catch (JsonException)
                {
                    Console.WriteLine(
                        "Rejected malformed encrypted packet.");
                }
            });

        _connection.Closed += error =>
        {
            Disconnected?.Invoke();
            return Task.CompletedTask;
        };
    }

    public async Task ConnectAsync(
        string username,
        PublicIdentity identity)
    {
        await _connection.StartAsync();

        await _connection.InvokeAsync(
            "Register",
            username,
            identity.KemPublicKey,
            identity.SigningPublicKey
        );
    }

    public Task<PublicUser[]> GetUsersAsync()
    {
        return _connection.InvokeAsync<PublicUser[]>(
            "GetUsers");
    }

    public Task SendFriendRequestAsync(string username)
    {
        return _connection.InvokeAsync(
            "SendFriendRequest", username);
    }

    public Task AcceptFriendRequestAsync(string username)
    {
        return _connection.InvokeAsync(
            "AcceptFriendRequest", username);
    }

    public Task SendMessageAsync(
        string recipient,
        EncryptedMessage message)
    {
        return _connection.InvokeAsync(
            "SendEncryptedMessage",
            recipient,
            message
        );
    }

    public async ValueTask DisposeAsync()
    {
        await _connection.DisposeAsync();
    }
}
