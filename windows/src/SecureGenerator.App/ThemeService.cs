using System.Windows;
using System.Windows.Media;
using Microsoft.Win32;

namespace SecureGenerator.App;

public static class ThemeService
{
    public static void Apply(string theme)
    {
        bool dark = theme == "dark" || (theme == "system" && IsSystemDark());
        var app = System.Windows.Application.Current;
        app.Resources["BgBrush"] = new SolidColorBrush(dark ? System.Windows.Media.Color.FromRgb(16, 22, 32) : System.Windows.Media.Color.FromRgb(244, 247, 251));
        app.Resources["FgBrush"] = new SolidColorBrush(dark ? System.Windows.Media.Color.FromRgb(232, 238, 247) : System.Windows.Media.Color.FromRgb(18, 32, 51));
        app.Resources["CardBrush"] = new SolidColorBrush(dark ? System.Windows.Media.Color.FromRgb(28, 38, 54) : System.Windows.Media.Colors.White);
        app.Resources["AccentBrush"] = new SolidColorBrush(System.Windows.Media.Color.FromRgb(31, 111, 235));
    }

    private static bool IsSystemDark()
    {
        object? value = Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 1);
        return value is int i && i == 0;
    }
}
