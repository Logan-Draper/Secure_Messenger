

using System;
using Avalonia.Controls;

namespace PqMessenger.Client.Views;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();

        Closed += async (_, _) =>
        {
            try
            {
                if (DataContext is IAsyncDisposable disposable)
                {
                    await disposable.DisposeAsync();
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine(
                    $"Shutdown error: {ex.Message}");
            }
        };
    }
}
