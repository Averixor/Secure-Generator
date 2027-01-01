using System.Security.Cryptography;
using System.Windows;
using SecureGenerator.Core.Crypto;
using SecureGenerator.Core.Vault;

namespace SecureGenerator.App;

public partial class App : System.Windows.Application
{
    public static AppHost Host { get; private set; } = null!;
    private TrayService? _tray;
    private NativePipeServer? _pipe;

    public void RefreshTrayLanguage() => _tray?.ApplyLanguage();

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        Host = new AppHost();
        Loc.Language = Loc.Normalize(Host.Store.ReadSettings().Language);
        Host.RegisterNativeMessaging();
        bool unlocked = false;
        if (Host.Store.Exists)
        {
            byte[]? sessionKey = SessionWrap.TryLoad(Host.SessionPath);
            if (sessionKey is not null)
            {
                try
                {
                    Host.Store.UnlockWithVaultKey(sessionKey, Host.Identity.DeviceId);
                    unlocked = Host.Store.IsUnlocked;
                }
                catch (Exception)
                {
                    SessionWrap.Clear(Host.SessionPath);
                    Host.Store.Lock();
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(sessionKey);
                }
            }
        }

        if (!unlocked)
        {
            var unlock = new UnlockWindow();
            bool? ok = unlock.ShowDialog();
            if (ok != true)
            {
                Shutdown();
                return;
            }
        }

        var main = new MainWindow();
        MainWindow = main;
        _tray = new TrayService(main);
        _pipe = new NativePipeServer();
        main.Show();
        AppSettings settings = Host.Store.ReadSettings();
        Loc.Language = Loc.Normalize(settings.Language);
        Host.Clipboard.ClearAfterSeconds = settings.ClipboardClearSeconds;
        ThemeService.Apply(settings.Theme);
        HotkeyService.Register(main);
        if (settings.LanServerEnabled)
        {
            await Host.EnsureHubAsync(true, settings.LanPort, main.ConfirmPairingAsync).ConfigureAwait(true);
        }
    }

    protected override async void OnExit(ExitEventArgs e)
    {
        HotkeyService.Unregister();
        _tray?.Dispose();
        _pipe?.Dispose();
        if (Host is not null)
        {
            await Host.DisposeAsync().ConfigureAwait(true);
        }

        base.OnExit(e);
    }
}
