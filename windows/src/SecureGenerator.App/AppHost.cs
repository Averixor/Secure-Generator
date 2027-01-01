using System.IO;
using System.Text.Json;
using Microsoft.Win32;
using SecureGenerator.Core.Crypto;
using SecureGenerator.Core.Generate;
using SecureGenerator.Core.Sync;
using SecureGenerator.Core.Vault;

namespace SecureGenerator.App;

public sealed class AppHost : IAsyncDisposable
{
    public WordList Words { get; } = WordList.LoadEmbedded();
    public VaultStore Store { get; private set; }
    public DeviceIdentity Identity { get; private set; }
    public LanSyncHub? Hub { get; private set; }
    public WindowsClipboard Clipboard { get; } = new();
    public string Root { get; private set; }
    public string SessionPath => Path.Combine(Root, "session.bin");
    public string? LastSyncAt { get; set; }

    public AppHost()
    {
        string? overrideRoot = Environment.GetEnvironmentVariable("SG_VAULT_PATH");
        Root = string.IsNullOrWhiteSpace(overrideRoot)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SecureGenerator", "vault")
            : overrideRoot;
        Directory.CreateDirectory(Root);
        Store = new VaultStore(Root, Words);
        Identity = DeviceIdentityStore.LoadOrCreate(Path.Combine(Root, "device.identity"), Environment.MachineName, "windows");
        if (string.IsNullOrWhiteSpace(overrideRoot) && Store.Exists)
        {
            AppSettings settings = Store.ReadSettings();
            if (!string.IsNullOrWhiteSpace(settings.VaultPath) && Directory.Exists(settings.VaultPath) && !string.Equals(settings.VaultPath, Root, StringComparison.OrdinalIgnoreCase))
            {
                Relocate(settings.VaultPath);
            }
        }
    }

    public void Relocate(string path)
    {
        Directory.CreateDirectory(path);
        Store.Dispose();
        Root = path;
        Store = new VaultStore(Root, Words);
        Identity = DeviceIdentityStore.LoadOrCreate(Path.Combine(Root, "device.identity"), Environment.MachineName, "windows");
    }

    public void RegisterNativeMessaging()
    {
        string host = Path.Combine(AppContext.BaseDirectory, "SecureGenerator.NativeHost.exe");
        if (!File.Exists(host))
        {
            return;
        }

        string manifestDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SecureGenerator");
        Directory.CreateDirectory(manifestDir);
        string manifestPath = Path.Combine(manifestDir, "com.averixor.secure_generator.json");
        var manifest = new
        {
            name = "com.averixor.secure_generator",
            description = "Secure Generator native messaging host",
            path = host,
            type = "stdio",
            allowed_origins = new[] { "chrome-extension://bacjbiipceonhhabmhfenflhjeppaodd/" }
        };
        File.WriteAllText(manifestPath, JsonSerializer.Serialize(manifest, new JsonSerializerOptions { WriteIndented = true }));
        using RegistryKey key = Registry.CurrentUser.CreateSubKey(@"Software\Google\Chrome\NativeMessagingHosts\com.averixor.secure_generator");
        key.SetValue("", manifestPath);
    }

    public async Task EnsureHubAsync(bool enabled, int port, Func<PairingSession, Task<bool>> confirm)
    {
        if (Hub is not null)
        {
            await Hub.DisposeAsync().ConfigureAwait(false);
            Hub = null;
        }

        if (!enabled)
        {
            return;
        }

        Hub = new LanSyncHub(Store, Identity, confirm);
        await Hub.StartAsync(port, CancellationToken.None).ConfigureAwait(false);
    }

    public async ValueTask DisposeAsync()
    {
        if (Hub is not null)
        {
            await Hub.DisposeAsync().ConfigureAwait(false);
        }

        Store.Dispose();
    }
}
