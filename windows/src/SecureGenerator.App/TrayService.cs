using System.Drawing;
using System.Windows;
using Forms = System.Windows.Forms;

namespace SecureGenerator.App;

public sealed class TrayService : IDisposable
{
    private readonly Forms.NotifyIcon _icon;
    private readonly MainWindow _main;
    private readonly Forms.ToolStripItem _quickItem;
    private readonly Forms.ToolStripItem _generateItem;
    private readonly Forms.ToolStripItem _lockItem;
    private readonly Forms.ToolStripItem _exitItem;

    public TrayService(MainWindow main)
    {
        _main = main;
        _icon = new Forms.NotifyIcon
        {
            Visible = true,
            Text = "Secure Generator",
            Icon = SystemIcons.Shield
        };
        _icon.DoubleClick += (_, _) => ShowMain();
        var menu = new Forms.ContextMenuStrip();
        _quickItem = menu.Items.Add(Loc.T("quick"), null, (_, _) => _main.ShowQuickGenerator());
        _generateItem = menu.Items.Add(Loc.T("generate"), null, (_, _) => ShowMain());
        _lockItem = menu.Items.Add(Loc.T("lock"), null, (_, _) => _main.LockNow());
        _exitItem = menu.Items.Add(Loc.T("exit"), null, (_, _) =>
        {
            _main.AllowClose();
            System.Windows.Application.Current.Shutdown();
        });
        _icon.ContextMenuStrip = menu;
    }

    public void ApplyLanguage()
    {
        _quickItem.Text = Loc.T("quick");
        _generateItem.Text = Loc.T("generate");
        _lockItem.Text = Loc.T("lock");
        _exitItem.Text = Loc.T("exit");
    }

    private void ShowMain()
    {
        _main.Show();
        _main.WindowState = WindowState.Normal;
        _main.Activate();
    }

    public void Dispose()
    {
        _icon.Visible = false;
        _icon.Dispose();
    }
}
