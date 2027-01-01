using System.Windows;
using SecureGenerator.Core.Crypto;

namespace SecureGenerator.App;

public partial class UnlockWindow : Window
{
    private readonly bool _creating;

    public UnlockWindow()
    {
        InitializeComponent();
        _creating = !App.Host.Store.Exists;
        Title = Loc.T("app");
        TitleText.Text = Loc.T("app");
        MasterLabel.Text = Loc.T("master");
        ConfirmLabel.Text = Loc.T("confirm");
        ConfirmLabel.Visibility = _creating ? Visibility.Visible : Visibility.Collapsed;
        ConfirmBox.Visibility = _creating ? Visibility.Visible : Visibility.Collapsed;
        ActionButton.Content = _creating ? Loc.T("create") : Loc.T("unlock");
    }

    private void OnAction(object sender, RoutedEventArgs e)
    {
        try
        {
            if (_creating)
            {
                if (MasterBox.Password.Length < 10)
                {
                    ErrorText.Text = Loc.T("minPassword");
                    return;
                }

                if (MasterBox.Password != ConfirmBox.Password)
                {
                    ErrorText.Text = Loc.T("mismatch");
                    return;
                }

                App.Host.Store.Create(MasterBox.Password, KdfParameters.Production, App.Host.Identity.DeviceId);
            }
            else
            {
                App.Host.Store.Unlock(MasterBox.Password, App.Host.Identity.DeviceId);
            }

            SessionWrap.Save(App.Host.SessionPath, App.Host.Store.ExportVaultKey());
            DialogResult = true;
        }
        catch (Exception ex)
        {
            ErrorText.Text = ex.GetType().Name;
        }
    }
}
