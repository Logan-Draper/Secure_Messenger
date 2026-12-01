

using PqMessenger.Server;

var builder = WebApplication.CreateBuilder(args);

builder.WebHost.UseUrls("http://127.0.0.1:5000");

builder.Services.AddSignalR(options =>
{
    options.MaximumReceiveMessageSize = 128 * 1024;
    options.EnableDetailedErrors = false;
});

var app = builder.Build();

app.MapGet("/", () => "PqMessenger server is running.");

app.MapGet("/health", () => Results.Ok(new
{
    Status = "Online",
    Service = "PqMessenger"
}));

app.MapHub<MessengerHub>("/messenger");

app.Run();
