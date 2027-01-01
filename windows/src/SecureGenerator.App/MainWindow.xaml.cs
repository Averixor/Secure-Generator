using System.ComponentModel;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using SecureGenerator.Core.Crypto;
using SecureGenerator.Core.Generate;
using SecureGenerator.Core.Model;
using SecureGenerator.Core.Sync;
using SecureGenerator.Core.Vault;

namespace SecureGenerator.App;

public partial class MainWindow : Window
{
    private HistoryRecord? _selected;
    private readonly System.Windows.Threading.DispatcherTimer _lockTimer = new();
    private readonly System.Windows.Threading.DispatcherTimer _refreshTimer = new();
    private bool _allowClose;
    private int _historyCount = -1;

    public MainWindow()
    {
        InitializeComponent();
        ApplyTexts();
        ModeBox.SelectedIndex = 0;
        PasswordKindBox.SelectedIndex = 0;
        LoginKindBox.SelectedIndex = 0;
        SortBox.SelectedIndex = 0;
        AppSettings settings = App.Host.Store.ReadSettings();
        LanguageBox.SelectedIndex = LanguageIndex(Loc.Normalize(settings.Language));
        ThemeBox.SelectedIndex = ThemeIndex(settings.Theme);
        VaultPathBox.Text = App.Host.Root;
        AutostartBox.IsChecked = settings.Autostart;
        LanBox.IsChecked = settings.LanServerEnabled;
        ReloadHistory();
        ReloadDevices();
        _lockTimer.Interval = TimeSpan.FromSeconds(Math.Max(30, settings.AutoLockSeconds));
        _lockTimer.Tick += (_, _) => LockNow();
        _lockTimer.Start();
        _refreshTimer.Interval = TimeSpan.FromSeconds(2);
        _refreshTimer.Tick += (_, _) => RefreshSyncedState();
        _refreshTimer.Start();
        PreviewMouseMove += (_, _) => { _lockTimer.Stop(); _lockTimer.Start(); };
        PreviewKeyDown += (_, _) => { _lockTimer.Stop(); _lockTimer.Start(); };
        Closing += OnClosing;
    }

    public void AllowClose() => _allowClose = true;

    private void OnClosing(object? sender, CancelEventArgs e)
    {
        if (_allowClose)
        {
            return;
        }

        e.Cancel = true;
        Hide();
    }

    public void ShowQuickGenerator()
    {
        Show();
        WindowState = WindowState.Normal;
        Activate();
        if (!App.Host.Store.IsUnlocked)
        {
            LockNow();
            return;
        }

        ShowGenerator();
        OnGenerate(this, new RoutedEventArgs());
    }

    public async Task<bool> ConfirmPairingAsync(PairingSession session)
    {
        bool accepted = false;
        await Dispatcher.InvokeAsync(() =>
        {
            Show();
            WindowState = WindowState.Normal;
            Activate();
            PairInfo.Text = $"SAS {session.Sas} — {session.RemoteName} ({session.RemotePlatform})";
            accepted = ShowPairingDialog(session);
            ReloadDevices();
        });
        return accepted;
    }

    private bool ShowPairingDialog(PairingSession session)
    {
        var dialog = new Window
        {
            Owner = this,
            Title = Loc.T("sync"),
            Width = 420,
            Height = 220,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Topmost = true,
            ResizeMode = ResizeMode.NoResize,
            Background = Background,
            Foreground = Foreground
        };
        var text = new TextBlock
        {
            Text = $"{Loc.T("confirmPairing")}\n{Loc.T("pairingSas")}: {session.Sas}\n{Loc.T("pairingDevice")}: {session.RemoteName}",
            Margin = new Thickness(16),
            TextWrapping = TextWrapping.Wrap
        };
        var yes = new System.Windows.Controls.Button { Content = Loc.T("yes"), Width = 100, Height = 32, Margin = new Thickness(0, 0, 8, 0), IsDefault = true };
        var no = new System.Windows.Controls.Button { Content = Loc.T("no"), Width = 100, Height = 32, IsCancel = true };
        yes.Click += (_, _) => dialog.DialogResult = true;
        no.Click += (_, _) => dialog.DialogResult = false;
        var buttons = new StackPanel { Orientation = System.Windows.Controls.Orientation.Horizontal, HorizontalAlignment = System.Windows.HorizontalAlignment.Right, Margin = new Thickness(16) };
        buttons.Children.Add(yes);
        buttons.Children.Add(no);
        var panel = new DockPanel();
        DockPanel.SetDock(buttons, Dock.Bottom);
        panel.Children.Add(buttons);
        panel.Children.Add(text);
        dialog.Content = panel;
        return dialog.ShowDialog() == true;
    }

    private void RefreshSyncedState()
    {
        if (!App.Host.Store.IsUnlocked)
        {
            return;
        }

        int count = App.Host.Store.List(SearchBox.Text, SortCode(SortBox.SelectedIndex)).Count;
        if (count != _historyCount)
        {
            ReloadHistory();
        }

        ReloadDevices();
    }

    public void LockNow()
    {
        _lockTimer.Stop();
        App.Host.Clipboard.TryClearIfOwnedNow();
        App.Host.Store.Lock();
        SessionWrap.Clear(App.Host.SessionPath);
        _selected = null;
        LoginOut.Text = "";
        PasswordOut.Text = "";
        HistoryLogin.Text = "";
        HistoryPassword.Text = "";
        TitleBox.Text = "";
        MetaDomainBox.Text = "";
        NoteBox.Text = "";
        PairInfo.Text = "";
        HistoryList.ItemsSource = null;
        Hide();
        var unlock = new UnlockWindow();
        if (unlock.ShowDialog() == true)
        {
            Show();
            ReloadHistory();
            _lockTimer.Start();
        }
        else
        {
            AllowClose();
            System.Windows.Application.Current.Shutdown();
        }
    }

    private void ApplyTexts()
    {
        string[] labels = Loc.Language switch
        {
            "ru" => ["Генератор", "Пароли", "Лёгкий", "Средний", "Сложный", "Правила генерации"],
            "en" => ["Generator", "Passwords", "Easy", "Medium", "Complex", "Generation rules"],
            _ => ["Генератор", "Паролі", "Легкий", "Середній", "Складний", "Правила генерації"]
        };
        GeneratorTab.Header = labels[0];
        HistoryTab.Header = labels[1];
        Login0.Content = Password0.Content = labels[2];
        Login1.Content = Password1.Content = labels[3];
        Login2.Content = Password2.Content = labels[4];
        LoginLevelLabel.Text = Loc.T("login");
        PasswordLevelLabel.Text = Loc.T("password");
        CustomPanel.Header = labels[5];
        CustomGenerate.Content = Loc.T("generate");
        SettingsLink.Content = Loc.T("settings");
        SyncTab.Header = Loc.T("sync");
        SettingsTab.Header = Loc.T("settings");
        LockButton.Content = Loc.T("lock");
        ExitButton.Content = Loc.T("exit");
        GenerateButton.Content = Loc.T("generate");
        DomainLabel.Text = Loc.T("domain");
        LoginLabel.Text = Loc.T("login");
        PasswordLabel.Text = Loc.T("password");
        CopyLoginButton.Content = Loc.T("copyLogin");
        CopyPasswordButton.Content = Loc.T("copyPassword");
        CopyBothButton.Content = Loc.T("copyBoth");
        CopyHistoryLoginButton.Content = Loc.T("copyLogin");
        CopyHistoryPasswordButton.Content = Loc.T("copyPassword");
        DeleteButton.Content = Loc.T("delete");
        SaveMetaButton.Content = Loc.T("save");
        LanBox.Content = Loc.T("lan");
        PairButton.Content = Loc.T("pairDevice");
        RevokeButton.Content = Loc.T("revoke");
        LanguageLabel.Text = Loc.T("language");
        ThemeLabel.Text = Loc.T("theme");
        VaultLabel.Text = Loc.T("vaultPath");
        AutostartBox.Content = Loc.T("autostart");
        BackupButton.Content = Loc.T("backup");
        RestoreButton.Content = Loc.T("restore");
        SaveSettingsButton.Content = Loc.T("save");
        SyncHint.Text = Loc.T("offline");
        LoginKindLabel.Text = Loc.T("loginKind");
        LoginLengthLabel.Text = Loc.T("loginLength");
        LoginPrefixLabel.Text = Loc.T("loginPrefix");
        LoginSuffixLabel.Text = Loc.T("loginSuffix");
        CustomCharsetLabel.Text = Loc.T("customCharset");
        PasswordLengthLabel.Text = Loc.T("passwordLength");
        SymbolsBox.Content = Loc.T("symbols");
        AmbiguousBox.Content = Loc.T("excludeAmbiguous");
        MinUpperLabel.Text = Loc.T("minUpper");
        MinLowerLabel.Text = Loc.T("minLower");
        MinDigitsLabel.Text = Loc.T("minDigits");
        MinSymbolsLabel.Text = Loc.T("minSymbols");
        PinLengthLabel.Text = Loc.T("pinLength");
        PassphraseWordsLabel.Text = Loc.T("passphraseWords");
        ApplyPresetButton.Content = Loc.T("applyPreset");
        SavePresetButton.Content = Loc.T("savePreset");
        TitleLabel.Text = Loc.T("title");
        MetaDomainLabel.Text = Loc.T("domain");
        NoteLabel.Text = Loc.T("note");
        SearchBox.ToolTip = Loc.T("search");
        Title = Loc.T("app");
        RefreshChoiceLists();
        if (System.Windows.Application.Current is App app)
        {
            app.RefreshTrayLanguage();
        }
    }

    private void RefreshChoiceLists()
    {
        int modeIndex = ModeBox.SelectedIndex;
        int passwordKindIndex = PasswordKindBox.SelectedIndex;
        int loginKindIndex = LoginKindBox.SelectedIndex;
        int languageIndex = LanguageBox.SelectedIndex;
        int themeIndex = ThemeBox.SelectedIndex;
        int sortIndex = SortBox.SelectedIndex;
        ModeBox.ItemsSource = new[] { Loc.T("pair"), Loc.T("login"), Loc.T("password") };
        PasswordKindBox.ItemsSource = new[] { Loc.T("kindCharacters"), Loc.T("kindPin"), Loc.T("kindPassphrase") };
        LoginKindBox.ItemsSource = new[] { Loc.T("kindWords"), Loc.T("kindAlnum"), Loc.T("kindCustom") };
        LanguageBox.ItemsSource = new[] { Loc.T("langUk"), Loc.T("langEn"), Loc.T("langRu") };
        ThemeBox.ItemsSource = new[] { Loc.T("themeSystem"), Loc.T("themeLight"), Loc.T("themeDark") };
        SortBox.ItemsSource = new[] { Loc.T("sortCreatedDesc"), Loc.T("sortCreatedAsc"), Loc.T("sortDomain"), Loc.T("sortTitle") };
        ModeBox.SelectedIndex = modeIndex >= 0 ? modeIndex : 0;
        PasswordKindBox.SelectedIndex = passwordKindIndex >= 0 ? passwordKindIndex : 0;
        LoginKindBox.SelectedIndex = loginKindIndex >= 0 ? loginKindIndex : 0;
        LanguageBox.SelectedIndex = languageIndex >= 0 ? languageIndex : 0;
        ThemeBox.SelectedIndex = themeIndex >= 0 ? themeIndex : 0;
        SortBox.SelectedIndex = sortIndex >= 0 ? sortIndex : 0;
    }

    private static int LanguageIndex(string language) => language switch
    {
        "en" => 1,
        "ru" => 2,
        "uk" => 0,
        _ => 0
    };

    private static string LanguageCode(int index) => index switch
    {
        1 => "en",
        2 => "ru",
        _ => "uk"
    };

    private static int ThemeIndex(string theme) => theme switch
    {
        "light" => 1,
        "dark" => 2,
        "system" => 0,
        _ => 0
    };

    private static string ThemeCode(int index) => index switch
    {
        1 => "light",
        2 => "dark",
        _ => "system"
    };

    private static string SortCode(int index) => index switch
    {
        1 => "createdAsc",
        2 => "domain",
        3 => "title",
        0 => "createdDesc",
        _ => "createdDesc"
    };

    private void OpenSettings(object sender, RoutedEventArgs e)
    {
        if (Preferences.Visibility == Visibility.Visible) { ShowGenerator(); return; }
        Pages.Visibility = Visibility.Collapsed;
        Preferences.Visibility = Visibility.Visible;
        SettingsLink.Content = "← " + GeneratorTab.Header;
    }

    private void ShowGenerator()
    {
        Preferences.Visibility = Visibility.Collapsed;
        Pages.Visibility = Visibility.Visible;
        Pages.SelectedIndex = 0;
        SettingsLink.Content = Loc.T("settings");
    }

    private void OnCustomGenerate(object sender, RoutedEventArgs e)
    {
        ShowGenerator();
        OnGenerate(CustomGenerate, e);
    }

    private GenerationRequest SimpleRequest() => GenerationRequest.ForLevels(
        Login0.IsChecked == true ? 0 : Login2.IsChecked == true ? 2 : 1,
        Password0.IsChecked == true ? 0 : Password2.IsChecked == true ? 2 : 1);

    private void OnGenerate(object sender, RoutedEventArgs e)
    {
        try
        {
            GenerationResult result = App.Host.Store.GenerateAndStore(sender == CustomGenerate ? BuildRequest() : SimpleRequest());
            LoginOut.Text = result.Login ?? "";
            PasswordOut.Text = result.Password ?? "";
            StatusText.Text = Loc.T("saved");
            ReloadHistory();
            UpdatePending();
        }
        catch (Exception ex)
        {
            StatusText.Text = ex.Message;
        }
    }

    private GenerationRequest BuildRequest()
    {
        return new GenerationRequest
        {
            Mode = ModeBox.SelectedIndex switch
            {
                1 => GenerateMode.Login,
                2 => GenerateMode.Password,
                _ => GenerateMode.Pair
            },
            Domain = DomainBox.Text,
            Password = new PasswordOptions
            {
                Kind = PasswordKindBox.SelectedIndex switch
                {
                    1 => PasswordKind.Pin,
                    2 => PasswordKind.Passphrase,
                    _ => PasswordKind.Characters
                },
                Length = (int)LengthSlider.Value,
                Upper = UpperBox.IsChecked == true,
                Lower = LowerBox.IsChecked == true,
                Digits = DigitsBox.IsChecked == true,
                Symbols = SymbolsBox.IsChecked == true,
                ExcludeAmbiguous = AmbiguousBox.IsChecked == true,
                MinUpper = ParseMin(MinUpperBox.Text),
                MinLower = ParseMin(MinLowerBox.Text),
                MinDigits = ParseMin(MinDigitsBox.Text),
                MinSymbols = ParseMin(MinSymbolsBox.Text),
                PinLength = (int)PinLengthSlider.Value,
                WordCount = (int)PassphraseWordsSlider.Value
            },
            Login = new LoginOptions
            {
                Kind = LoginKindBox.SelectedIndex switch
                {
                    1 => LoginKind.Alnum,
                    2 => LoginKind.Custom,
                    _ => LoginKind.Words
                },
                Length = (int)LoginLengthSlider.Value,
                WordCount = Math.Clamp((int)LoginLengthSlider.Value, 1, 6),
                Prefix = LoginPrefixBox.Text,
                Suffix = LoginSuffixBox.Text,
                CustomCharset = LoginCharsetBox.Text
            }
        };
    }

    private static int ParseMin(string text) => int.TryParse(text, out int value) ? value : 0;

    private void OnSavePreset(object sender, RoutedEventArgs e)
    {
        try
        {
            GenerationRequest request = BuildRequest();
            List<GeneratorPreset> presets = App.Host.Store.ReadPresets();
            string name = string.IsNullOrWhiteSpace(request.Domain) ? "default" : request.Domain.Trim();
            presets.RemoveAll(item => string.Equals(item.Name, name, StringComparison.OrdinalIgnoreCase));
            presets.Add(new GeneratorPreset
            {
                Id = Guid.NewGuid().ToString(),
                Name = name,
                DomainPattern = string.IsNullOrWhiteSpace(request.Domain) ? null : request.Domain.Trim(),
                Mode = request.Mode,
                Password = request.Password,
                Login = request.Login
            });
            App.Host.Store.PersistPresets(presets);
            StatusText.Text = Loc.T("presetSaved");
        }
        catch (Exception ex)
        {
            StatusText.Text = ex.Message;
        }
    }

    private void OnApplyPreset(object sender, RoutedEventArgs e)
    {
        GeneratorPreset? preset = PresetMatcher.Find(App.Host.Store.ReadPresets(), DomainBox.Text);
        if (preset is null)
        {
            StatusText.Text = Loc.T("noPreset");
            return;
        }

        ModeBox.SelectedIndex = preset.Mode switch
        {
            GenerateMode.Login => 1,
            GenerateMode.Password => 2,
            GenerateMode.Pair => 0,
            _ => throw new InvalidOperationException("Unknown generate mode.")
        };
        PasswordKindBox.SelectedIndex = preset.Password.Kind switch
        {
            PasswordKind.Pin => 1,
            PasswordKind.Passphrase => 2,
            PasswordKind.Characters => 0,
            _ => throw new InvalidOperationException("Unknown password kind.")
        };
        LoginKindBox.SelectedIndex = preset.Login.Kind switch
        {
            LoginKind.Alnum => 1,
            LoginKind.Custom => 2,
            LoginKind.Words => 0,
            _ => throw new InvalidOperationException("Unknown login kind.")
        };
        LengthSlider.Value = preset.Password.Length;
        UpperBox.IsChecked = preset.Password.Upper;
        LowerBox.IsChecked = preset.Password.Lower;
        DigitsBox.IsChecked = preset.Password.Digits;
        SymbolsBox.IsChecked = preset.Password.Symbols;
        AmbiguousBox.IsChecked = preset.Password.ExcludeAmbiguous;
        MinUpperBox.Text = preset.Password.MinUpper.ToString();
        MinLowerBox.Text = preset.Password.MinLower.ToString();
        MinDigitsBox.Text = preset.Password.MinDigits.ToString();
        MinSymbolsBox.Text = preset.Password.MinSymbols.ToString();
        PinLengthSlider.Value = preset.Password.PinLength;
        PassphraseWordsSlider.Value = preset.Password.WordCount;
        LoginLengthSlider.Value = preset.Login.Kind == LoginKind.Words ? preset.Login.WordCount : preset.Login.Length;
        LoginPrefixBox.Text = preset.Login.Prefix;
        LoginSuffixBox.Text = preset.Login.Suffix;
        LoginCharsetBox.Text = preset.Login.CustomCharset;
        StatusText.Text = Loc.T("presetApplied") + ": " + preset.Name;
    }

    private void OnCopyLogin(object sender, RoutedEventArgs e) => CopyIfPresent(LoginOut.Text);
    private void OnCopyPassword(object sender, RoutedEventArgs e) => CopyIfPresent(PasswordOut.Text);
    private void OnCopyBoth(object sender, RoutedEventArgs e)
    {
        string both = string.Join(Environment.NewLine, new[] { LoginOut.Text, PasswordOut.Text }.Where(static value => !string.IsNullOrEmpty(value)));
        CopyIfPresent(both);
    }

    private void CopyIfPresent(string value)
    {
        if (!string.IsNullOrEmpty(value))
        {
            App.Host.Clipboard.Copy(value);
        }
    }

    private void ReloadHistory()
    {
        if (!App.Host.Store.IsUnlocked)
        {
            return;
        }

        string sort = SortCode(SortBox.SelectedIndex);
        var items = App.Host.Store.List(SearchBox.Text, sort)
            .Select(record => new HistoryItem(record))
            .ToList();
        HistoryList.ItemsSource = items;
        _historyCount = items.Count;
        UpdatePending();
    }

    private void OnSearch(object sender, TextChangedEventArgs e) => ReloadHistory();
    private void OnSortChanged(object sender, SelectionChangedEventArgs e) => ReloadHistory();
    private void OnCopyHistoryLogin(object sender, RoutedEventArgs e) => CopyIfPresent(HistoryLogin.Text);
    private void OnCopyHistoryPassword(object sender, RoutedEventArgs e) => CopyIfPresent(HistoryPassword.Text);

    private void OnHistorySelected(object sender, SelectionChangedEventArgs e)
    {
        if (HistoryList.SelectedItem is HistoryItem item)
        {
            _selected = item.Record;
            TitleBox.Text = item.Record.Title ?? "";
            MetaDomainBox.Text = item.Record.Domain ?? "";
            NoteBox.Text = item.Record.Note ?? "";
            HistoryLogin.Text = item.Record.Login ?? "";
            HistoryPassword.Text = item.Record.Password ?? "";
        }
    }

    private void OnSaveMeta(object sender, RoutedEventArgs e)
    {
        if (_selected is null)
        {
            return;
        }

        try
        {
            App.Host.Store.UpdateMetadata(_selected.Id, MetaDomainBox.Text, TitleBox.Text, NoteBox.Text);
            ReloadHistory();
        }
        catch (Exception ex)
        {
            StatusText.Text = ex.Message;
        }
    }

    private void OnDelete(object sender, RoutedEventArgs e)
    {
        if (_selected is null)
        {
            return;
        }

        if (System.Windows.MessageBox.Show(this, Loc.T("deleteConfirm"), Loc.T("delete"), MessageBoxButton.YesNo) != MessageBoxResult.Yes)
        {
            return;
        }

        try
        {
            App.Host.Store.Delete(_selected.Id);
            _selected = null;
            TitleBox.Text = "";
            MetaDomainBox.Text = "";
            NoteBox.Text = "";
            HistoryLogin.Text = "";
            HistoryPassword.Text = "";
            ReloadHistory();
        }
        catch (Exception ex)
        {
            StatusText.Text = ex.Message;
        }
    }

    private async void OnLanToggle(object sender, RoutedEventArgs e)
    {
        try
        {
            AppSettings settings = App.Host.Store.ReadSettings();
            settings.LanServerEnabled = LanBox.IsChecked == true;
            App.Host.Store.PersistSettings(settings);
            await App.Host.EnsureHubAsync(settings.LanServerEnabled, settings.LanPort, ConfirmPairingAsync);
            UpdateLanStatus();
        }
        catch (Exception ex)
        {
            LanBox.IsChecked = false;
            LanStatus.Text = Loc.T("lanFailed") + ": " + ex.Message;
        }
    }

    private void OnStartPairing(object sender, RoutedEventArgs e)
    {
        if (App.Host.Hub is null)
        {
            PairInfo.Text = Loc.T("enableLanFirst");
            return;
        }

        string token = App.Host.Hub.StartPairing();
        PairInfo.Text = string.Format(Loc.T("pairHint"), LocalIp(), App.Host.Hub.Port, token, App.Host.Hub.CertificatePin);
    }

    private void OnRevoke(object sender, RoutedEventArgs e)
    {
        if (DeviceList.SelectedItem is not DeviceRecord device)
        {
            return;
        }

        App.Host.Store.UpdateDevices(directory =>
        {
            var found = directory.Devices.FirstOrDefault(item => item.DeviceId == device.DeviceId);
            if (found != null) found.Revoked = true;
        });
        ReloadDevices();
    }

    private void ReloadDevices()
    {
        DeviceList.ItemsSource = App.Host.Store.ReadDevices().Devices;
        DeviceList.DisplayMemberPath = "Name";
        UpdateLanStatus();
        UpdatePending();
    }

    private void UpdateLanStatus()
    {
        string state = App.Host.Hub?.IsRunning == true ? $"{Loc.T("lanListening")} :{App.Host.Hub.Port}" : Loc.T("lanStopped");
        LanStatus.Text = state + " | " + Loc.T("lastSync") + ": " + (App.Host.Hub?.LastSyncAt ?? App.Host.LastSyncAt ?? Loc.T("never"));
    }

    private void UpdatePending()
    {
        if (App.Host.Store.IsUnlocked)
        {
            PendingText.Text = Loc.T("pending") + ": " + App.Host.Store.PendingIds().Count;
        }
    }

    private void OnBackup(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.SaveFileDialog { Filter = "Secure Generator backup|*.sgbackup", FileName = "secure-generator.sgbackup" };
        if (dialog.ShowDialog() == true)
        {
            try
            {
                BackupService.Export(App.Host.Store, dialog.FileName);
                StatusText.Text = Loc.T("backupExported");
            }
            catch (Exception ex)
            {
                System.Windows.MessageBox.Show(this, ex.Message, Loc.T("backup"), MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
    }

    private void OnRestore(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog { Filter = "Secure Generator backup|*.sgbackup" };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        string password = PromptPassword(this);
        if (string.IsNullOrEmpty(password))
        {
            return;
        }

        try
        {
            BackupService.Restore(dialog.FileName, App.Host.Root, password, App.Host.Identity.DeviceId, App.Host.Words);
            App.Host.Store.Unlock(password, App.Host.Identity.DeviceId);
            SessionWrap.Save(App.Host.SessionPath, App.Host.Store.ExportVaultKey());
            ReloadHistory();
            StatusText.Text = Loc.T("backupRestored");
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(this, Loc.T("restoreFailed") + ": " + ex.Message, Loc.T("restore"), MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void OnSaveSettings(object sender, RoutedEventArgs e)
    {
        try
        {
            AppSettings settings = App.Host.Store.ReadSettings();
            settings.Language = LanguageCode(LanguageBox.SelectedIndex);
            settings.Theme = ThemeCode(ThemeBox.SelectedIndex);
            settings.Autostart = AutostartBox.IsChecked == true;
            settings.VaultPath = VaultPathBox.Text.Trim();
            App.Host.Store.PersistSettings(settings);
            Loc.Language = Loc.Normalize(settings.Language);
            ThemeService.Apply(settings.Theme);
            AutostartService.Set(settings.Autostart);
            App.Host.Clipboard.ClearAfterSeconds = Math.Max(5, settings.ClipboardClearSeconds);
            _lockTimer.Interval = TimeSpan.FromSeconds(Math.Max(30, settings.AutoLockSeconds));
            if (!string.Equals(settings.VaultPath, App.Host.Root, StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(settings.VaultPath))
            {
                App.Host.Relocate(settings.VaultPath);
            }

            ApplyTexts();
            StatusText.Text = Loc.T("settingsSaved");
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(this, ex.Message, Loc.T("settings"), MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void OnLock(object sender, RoutedEventArgs e) => LockNow();
    private void OnExit(object sender, RoutedEventArgs e)
    {
        AllowClose();
        System.Windows.Application.Current.Shutdown();
    }

    private static string LocalIp()
    {
        try
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            socket.Connect("8.8.8.8", 65530);
            return (socket.LocalEndPoint as IPEndPoint)?.Address.ToString() ?? "127.0.0.1";
        }
        catch (SocketException)
        {
            return "127.0.0.1";
        }
    }

    private static string PromptPassword(Window owner)
    {
        var window = new Window { Owner = owner, Title = Loc.T("master"), Width = 360, Height = 160, WindowStartupLocation = WindowStartupLocation.CenterOwner };
        var box = new PasswordBox { Margin = new Thickness(12) };
        var button = new System.Windows.Controls.Button { Content = Loc.T("unlock"), Margin = new Thickness(12), Height = 32 };
        var panel = new StackPanel();
        panel.Children.Add(box);
        panel.Children.Add(button);
        window.Content = panel;
        string value = "";
        button.Click += (_, _) => { value = box.Password; window.DialogResult = true; };
        window.ShowDialog();
        return value;
    }

    private sealed class HistoryItem
    {
        public HistoryItem(HistoryRecord record) => Record = record;
        public HistoryRecord Record { get; }
        public override string ToString() => $"{Record.CreatedAt}  {Record.Type}  {Record.Domain}  {Record.Title}";
    }
}
