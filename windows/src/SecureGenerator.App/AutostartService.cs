using Microsoft.Win32;

namespace SecureGenerator.App;

public static class AutostartService
{
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";

    public static void Set(bool enabled)
    {
        using RegistryKey key = Registry.CurrentUser.CreateSubKey(RunKey);
        if (enabled)
        {
            string exe = Environment.ProcessPath ?? "";
            key.SetValue("SecureGenerator", $"\"{exe}\"");
        }
        else
        {
            key.DeleteValue("SecureGenerator", false);
        }
    }
}
