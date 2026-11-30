
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using System.Collections.ObjectModel;

namespace PqMessenger.Client.ViewModels;

public partial class MainViewModel : ViewModelBase
{
    [ObservableProperty]
    public partial string MessageText { get; set; } = "";

    [ObservableProperty]
    public partial string SelectedContact { get; set; } = "Alice";

    public ObservableCollection<string> Contacts { get; } =
    [
        "Alice",
        "Bob"
    ];

    public ObservableCollection<string> Messages { get; } =
    [
        "Alice: Hey! Welcome to PqMessenger.",
        "You: This is our first secure messaging prototype.",
        "Alice: Looking forward to testing it!"
    ];

    [RelayCommand]
    private void SendMessage()
    {
        if (string.IsNullOrWhiteSpace(MessageText))
            return;

        Messages.Add($"You: {MessageText.Trim()}");
        MessageText = "";
    }

    [RelayCommand]
    private void SelectContact(string contact)
    {
        SelectedContact = contact;
        Messages.Clear();

        Messages.Add($"{contact}: This is a local demo conversation.");
    }
}

