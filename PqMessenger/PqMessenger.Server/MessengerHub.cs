using Microsoft.AspNetCore.SignalR;
using System.Collections.Concurrent;
using System.Text.Json;

namespace PqMessenger.Server;

public sealed record RegisteredUser(
    string Username,
    string ConnectionId,
    byte[] KemPublicKey,
    byte[] SigningPublicKey
);

public sealed record PublicUser(
    string Username,
    byte[] KemPublicKey,
    byte[] SigningPublicKey
);

public sealed class MessengerHub : Hub
{
    private static readonly ConcurrentDictionary
        <string, RegisteredUser> Users =
        new(StringComparer.Ordinal);

    private static readonly object ContactLock = new();

    private static readonly HashSet
        <(string Sender, string Recipient)> PendingRequests = new();

    private static readonly HashSet
        <(string User, string Friend)> Friendships = new();

    private RegisteredUser CurrentUser()
    {
        return Users.Values.FirstOrDefault(
            user => user.ConnectionId == Context.ConnectionId
        ) ?? throw new HubException("Not registered.");
    }

    public async Task Register(
        string username,
        byte[] kemPublicKey,
        byte[] signingPublicKey)
    {
        username = username.Trim();

        if (username.Length < 1 ||
            username.Length > 32 ||
            !username.All(c =>
                char.IsAsciiLetterOrDigit(c) || c == '_'))
        {
            throw new HubException("Invalid username.");
        }

        if (kemPublicKey.Length == 0 ||
            kemPublicKey.Length > 8192 ||
            signingPublicKey.Length == 0 ||
            signingPublicKey.Length > 8192)
        {
            throw new HubException("Invalid public keys.");
        }

        lock (ContactLock)
        {
            if (Users.Values.Any(user =>
                user.ConnectionId == Context.ConnectionId))
            {
                throw new HubException("Already registered.");
            }

            var user = new RegisteredUser(
                username,
                Context.ConnectionId,
                kemPublicKey,
                signingPublicKey
            );

            if (!Users.TryAdd(username, user))
            {
                throw new HubException("Username already in use.");
            }
        }

        Console.WriteLine($"Registered: {username}");

        await Clients.All.SendAsync("UsersChanged");
    }

    public PublicUser[] GetUsers()
    {
        var current = CurrentUser();

        return Users.Values
            .Where(user => user.Username != current.Username)
            .Select(user => new PublicUser(
                user.Username,
                user.KemPublicKey,
                user.SigningPublicKey
            ))
            .ToArray();
    }

    public async Task SendFriendRequest(string recipient)
    {
        var sender = CurrentUser();

        RegisteredUser target;

        lock (ContactLock)
        {
            if (sender.Username == recipient)
                throw new HubException("Cannot add yourself.");

            if (!Users.TryGetValue(recipient, out var found))
                throw new HubException("User not found.");

            target = found;

            if (Friendships.Contains(
                (sender.Username, recipient)))
            {
                throw new HubException("Already friends.");
            }

            if (!PendingRequests.Add(
                (sender.Username, recipient)))
            {
                throw new HubException("Request already sent.");
            }
        }

        await Clients.Client(target.ConnectionId)
            .SendAsync("FriendRequest", sender.Username);
    }

    public async Task AcceptFriendRequest(string sender)
    {
        var recipient = CurrentUser();

        RegisteredUser requester;

        lock (ContactLock)
        {
            if (!Users.TryGetValue(sender, out var found))
                throw new HubException("User not found.");

            requester = found;

            if (!PendingRequests.Remove(
                (sender, recipient.Username)))
            {
                throw new HubException("Request not found.");
            }

            PendingRequests.Remove(
                (recipient.Username, sender));

            Friendships.Add(
                (sender, recipient.Username));

            Friendships.Add(
                (recipient.Username, sender));
        }

        await Clients.Client(requester.ConnectionId)
            .SendAsync("FriendAdded", recipient.Username);

        await Clients.Caller
            .SendAsync("FriendAdded", sender);
    }

    public async Task SendEncryptedMessage(
        string recipient,
        JsonElement encryptedMessage)
    {
        var sender = CurrentUser();

        RegisteredUser target;

        lock (ContactLock)
        {
            if (!Friendships.Contains(
                (sender.Username, recipient)))
            {
                throw new HubException("Not friends.");
            }

            if (!Users.TryGetValue(recipient, out var found))
                throw new HubException("Recipient is offline.");

            target = found;
        }

        Console.WriteLine(
            $"Encrypted packet: {sender.Username} -> {recipient}"
        );

        await Clients.Client(target.ConnectionId)
            .SendAsync(
                "ReceiveEncryptedMessage",
                sender.Username,
                encryptedMessage
            );
    }

    public override async Task OnDisconnectedAsync(
        Exception? exception)
    {
        lock (ContactLock)
        {
            var user = Users.Values.FirstOrDefault(
                u => u.ConnectionId == Context.ConnectionId
            );

            if (user is not null)
            {
                Users.TryRemove(user.Username, out _);

                PendingRequests.RemoveWhere(
                    request =>
                        request.Sender == user.Username ||
                        request.Recipient == user.Username
                );

                Friendships.RemoveWhere(
                    friendship =>
                        friendship.User == user.Username ||
                        friendship.Friend == user.Username
                );

                Console.WriteLine(
                    $"Disconnected: {user.Username}"
                );
            }
        }

        await Clients.All.SendAsync("UsersChanged");

        await base.OnDisconnectedAsync(exception);
    }
}
