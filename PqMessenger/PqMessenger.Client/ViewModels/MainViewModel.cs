

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using PqMessenger.Client.Services;

namespace PqMessenger.Client.ViewModels;

public partial class MainViewModel :
    ViewModelBase, IAsyncDisposable
{
    [ObservableProperty]
    public partial string Username { get; set; } = "";

    [ObservableProperty]
    public partial bool IsConnected { get; set; }

    [ObservableProperty]
    public partial string MessageText { get; set; } = "";

    [ObservableProperty]
    public partial string SelectedContact { get; set; } = "";

    [ObservableProperty]
    public partial string SecurityStatus { get; set; }
        = "Not connected";

    [ObservableProperty]
    public partial string ConnectionStatus { get; set; }
        = "Enter a username to connect.";

    [ObservableProperty]
    public partial string? SelectedOnlineUser { get; set; }

    [ObservableProperty]
    public partial string? SelectedRequest { get; set; }

    [ObservableProperty]
    public partial string ContactFingerprint { get; set; }
        = "No contact selected";

    [ObservableProperty]
    public partial ObservableCollection<string> Messages
        { get; set; } = new();

    public ObservableCollection<string> Contacts { get; }
        = new();

    public ObservableCollection<string> OnlineUsers { get; }
        = new();

    public ObservableCollection<string> FriendRequests { get; }
        = new();

    private readonly Dictionary<string, PublicIdentity>
        _trustedContacts = new();

    private readonly Dictionary<string, ObservableCollection<string>>
        _conversations = new();

    private readonly HashSet<Guid> _receivedMessageIds = new();

    private MessengerConnection? _connection;
    private SecureChatService? _crypto;

    private bool _disposed;

    [RelayCommand]
    private async Task ConnectAsync()
    {
        if (IsConnected || _disposed)
            return;

        string username = Username.Trim();

        if (string.IsNullOrWhiteSpace(username))
        {
            ConnectionStatus = "Enter a username.";
            return;
        }

        try
        {
            Username = username;

            ConnectionStatus = "Generating cryptographic keys...";

            _crypto = new SecureChatService(username);
            _connection = new MessengerConnection();

            ConfigureEvents(_connection);

            await _connection.ConnectAsync(
                username,
                _crypto.ExportPublicIdentity()
            );

            IsConnected = true;

            ConnectionStatus = $"Connected as {username}";

            SecurityStatus =
                "ML-KEM and ML-DSA identities generated";

            await RefreshUsersAsync();
        }
        catch (Exception ex)
        {
            IsConnected = false;

            ConnectionStatus =
                $"Connection failed: {ex.Message}";

            await ReleaseConnectionAsync();
        }
    }

    private void ConfigureEvents(
        MessengerConnection connection)
    {
        connection.UsersChanged += () =>
        {
            Dispatcher.UIThread.Post(async () =>
            {
                if (_connection == connection && IsConnected)
                    await RefreshUsersAsync();
            });
        };

        connection.FriendRequestReceived += sender =>
        {
            Dispatcher.UIThread.Post(() =>
            {
                if (_connection != connection || _disposed)
                    return;

                if (!FriendRequests.Contains(sender))
                    FriendRequests.Add(sender);

                ConnectionStatus =
                    $"Friend request from {sender}";
            });
        };

        connection.FriendAdded += username =>
        {
            Dispatcher.UIThread.Post(async () =>
            {
                if (_connection == connection && !_disposed)
                    await AddContactAsync(username);
            });
        };

        connection.MessageReceived += (sender, message) =>
        {
            Dispatcher.UIThread.Post(() =>
            {
                if (_connection == connection && !_disposed)
                    ReceiveMessage(sender, message);
            });
        };

        connection.Disconnected += () =>
        {
            Dispatcher.UIThread.Post(() =>
            {
                if (_connection != connection || _disposed)
                    return;

                IsConnected = false;
                ConnectionStatus = "Disconnected from server";
                SecurityStatus = "Session ended";

                Contacts.Clear();
                OnlineUsers.Clear();
                FriendRequests.Clear();

                SelectedContact = "";
                Messages = new();

                _trustedContacts.Clear();
                _conversations.Clear();
                _receivedMessageIds.Clear();

                ContactFingerprint = "No contact selected";
            });
        };
    }

    [RelayCommand]
    private async Task RefreshUsersAsync()
    {
        if (_connection is null || !IsConnected)
            return;

        try
        {
            var users = await _connection.GetUsersAsync();

            OnlineUsers.Clear();

            foreach (var user in users)
            {
                OnlineUsers.Add(user.Username);
            }

            // The current server removes friendships when
            // a user disconnects.
            foreach (var contact in Contacts.ToArray())
            {
                if (users.Any(u => u.Username == contact))
                    continue;

                Contacts.Remove(contact);
                _trustedContacts.Remove(contact);
                _conversations.Remove(contact);

                if (SelectedContact == contact)
                {
                    SelectedContact = "";
                    Messages = new();
                    ContactFingerprint = "No contact selected";
                }
            }
        }
        catch (Exception ex)
        {
            ConnectionStatus =
                $"User refresh failed: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task SendFriendRequestAsync()
    {
        if (_connection is null ||
            !IsConnected ||
            string.IsNullOrWhiteSpace(SelectedOnlineUser))
        {
            return;
        }

        try
        {
            string recipient = SelectedOnlineUser;

            await _connection.SendFriendRequestAsync(recipient);

            ConnectionStatus =
                $"Friend request sent to {recipient}";
        }
        catch (Exception ex)
        {
            ConnectionStatus = ex.Message;
        }
    }

    [RelayCommand]
    private async Task AcceptFriendRequestAsync()
    {
        if (_connection is null ||
            !IsConnected ||
            string.IsNullOrWhiteSpace(SelectedRequest))
        {
            return;
        }

        try
        {
            string sender = SelectedRequest;

            await _connection.AcceptFriendRequestAsync(sender);

            FriendRequests.Remove(sender);

            ConnectionStatus =
                $"Accepted friend request from {sender}";
        }
        catch (Exception ex)
        {
            ConnectionStatus = ex.Message;
        }
    }

    private async Task AddContactAsync(string username)
    {
        if (_connection is null)
            return;

        try
        {
            var users = await _connection.GetUsersAsync();

            var user = users.FirstOrDefault(
                u => u.Username == username);

            if (user is null)
            {
                ConnectionStatus = "Contact is offline.";
                return;
            }

            if (_trustedContacts.TryGetValue(
                username, out var existing))
            {
                if (!CryptographicOperations.FixedTimeEquals(
                        existing.KemPublicKey,
                        user.KemPublicKey) ||
                    !CryptographicOperations.FixedTimeEquals(
                        existing.SigningPublicKey,
                        user.SigningPublicKey))
                {
                    SecurityStatus =
                        "WARNING: Contact public keys changed.";

                    return;
                }
            }
            else
            {
                _trustedContacts[username] =
                    new PublicIdentity(
                        user.KemPublicKey,
                        user.SigningPublicKey
                    );
            }

            if (!_conversations.ContainsKey(username))
            {
                _conversations[username] = new();
            }

            if (!Contacts.Contains(username))
                Contacts.Add(username);

            SelectContact(username);

            ConnectionStatus = $"{username} added as a friend";

            SecurityStatus =
                "Contact keys loaded; fingerprint unverified";
        }
        catch (Exception ex)
        {
            ConnectionStatus =
                $"Could not add contact: {ex.Message}";
        }
    }

    [RelayCommand]
    private void SelectContact(string? contact)
    {
        if (contact is null ||
            !_conversations.TryGetValue(
                contact, out var conversation))
        {
            return;
        }

        SelectedContact = contact;
        Messages = conversation;

        if (_trustedContacts.TryGetValue(
            contact, out var identity))
        {
            ContactFingerprint = Convert.ToHexString(
                SHA256.HashData(
                    identity.KemPublicKey
                        .Concat(identity.SigningPublicKey)
                        .ToArray()
                )
            );
        }
    }

    [RelayCommand]
    private async Task SendMessageAsync()
    {
        if (_connection is null ||
            _crypto is null ||
            !IsConnected ||
            string.IsNullOrWhiteSpace(MessageText))
        {
            return;
        }

        string recipient = SelectedContact;
        string plaintext = MessageText.Trim();

        if (!_trustedContacts.TryGetValue(
            recipient, out var identity))
        {
            SecurityStatus = "Select a valid contact.";
            return;
        }

        if (!_conversations.TryGetValue(
            recipient, out var conversation))
        {
            return;
        }

        try
        {
            var encrypted = _crypto.EncryptMessage(
                recipient,
                identity,
                plaintext
            );

            await _connection.SendMessageAsync(
                recipient,
                encrypted
            );

            conversation.Add($"You: {plaintext}");

            if (MessageText.Trim() == plaintext)
                MessageText = "";

            SecurityStatus =
                "Message encrypted, signed and submitted";

            Console.WriteLine(
                $"Encrypted packet sent to {recipient}");

            Console.WriteLine(
                $"Ciphertext: " +
                Convert.ToHexString(
                    encrypted.Payload.Ciphertext)
            );
        }
        catch (Exception ex)
        {
            SecurityStatus =
                $"Send failed: {ex.Message}";
        }
    }

    private void ReceiveMessage(
        string sender,
        EncryptedMessage message)
    {
        if (_crypto is null ||
            !_trustedContacts.TryGetValue(
                sender, out var identity))
        {
            SecurityStatus =
                "Rejected message from unknown contact.";

            return;
        }

        try
        {
            Guid messageId = message.Payload.MessageId;

            if (_receivedMessageIds.Contains(messageId))
            {
                SecurityStatus =
                    "Rejected duplicate message.";

                return;
            }

            string plaintext = _crypto.DecryptMessage(
                message,
                sender,
                identity
            );

            _receivedMessageIds.Add(messageId);

            if (!_conversations.TryGetValue(
                sender, out var conversation))
            {
                conversation = new();
                _conversations[sender] = conversation;
            }

            conversation.Add($"{sender}: {plaintext}");

            SecurityStatus =
                "Signature verified; message decrypted";

            Console.WriteLine(
                $"Authenticated packet received from {sender}");
        }
        catch (Exception)
        {
            SecurityStatus =
                "Rejected message: authentication or decryption failed.";
        }
    }

    private async Task ReleaseConnectionAsync()
    {
        var connection = _connection;
        _connection = null;

        try
        {
            if (connection is not null)
                await connection.DisposeAsync();
        }
        finally
        {
            _crypto?.Dispose();
            _crypto = null;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
            return;

        _disposed = true;

        await ReleaseConnectionAsync();
    }
}
