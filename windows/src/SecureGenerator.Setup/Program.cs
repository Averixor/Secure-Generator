using Microsoft.Win32;

namespace SecureGenerator.Setup;

internal static class Program
{
    private static int Main(string[] args)
    {
        bool uninstall = args.Any(static arg => string.Equals(arg, "/uninstall", StringComparison.OrdinalIgnoreCase));
        string installDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "SecureGenerator");
        if (uninstall)
        {
            return Uninstall(installDir);
        }

        string payload = Path.Combine(AppContext.BaseDirectory, "payload");
        if (!Directory.Exists(payload))
        {
            Console.Error.WriteLine("Installer payload folder is missing.");
            return 2;
        }

        Directory.CreateDirectory(installDir);
        foreach (string file in Directory.GetFiles(payload, "*", SearchOption.AllDirectories))
        {
            string relative = Path.GetRelativePath(payload, file);
            string target = Path.Combine(installDir, relative);
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            File.Copy(file, target, overwrite: true);
        }

        string exe = Path.Combine(installDir, "SecureGenerator.exe");
        string startMenu = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.StartMenu), "Programs");
        Directory.CreateDirectory(startMenu);
        CreateShortcut(Path.Combine(startMenu, "Secure Generator.lnk"), exe);

        string host = Path.Combine(installDir, "SecureGenerator.NativeHost.exe");
        string manifestDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SecureGenerator");
        Directory.CreateDirectory(manifestDir);
        string manifestPath = Path.Combine(manifestDir, "com.averixor.secure_generator.json");
        File.WriteAllText(manifestPath, "{\n  \"name\": \"com.averixor.secure_generator\",\n  \"description\": \"Secure Generator native messaging host\",\n  \"path\": \"" + host.Replace("\\", "\\\\") + "\",\n  \"type\": \"stdio\",\n  \"allowed_origins\": [\"chrome-extension://bacjbiipceonhhabmhfenflhjeppaodd/\"]\n}\n");
        using RegistryKey key = Registry.CurrentUser.CreateSubKey(@"Software\Google\Chrome\NativeMessagingHosts\com.averixor.secure_generator");
        key.SetValue("", manifestPath);
        using RegistryKey uninstallKey = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\SecureGenerator");
        uninstallKey.SetValue("DisplayName", "Secure Generator");
        uninstallKey.SetValue("DisplayVersion", typeof(Program).Assembly.GetName().Version!.ToString(3));
        uninstallKey.SetValue("Publisher", "Averixor");
        uninstallKey.SetValue("InstallLocation", installDir);
        uninstallKey.SetValue("UninstallString", $"\"{Path.Combine(installDir, "SecureGenerator.Setup.exe")}\" /uninstall");
        // The apphost needs the installer assembly and its runtime configuration.
        foreach (string suffix in new[] { ".exe", ".dll", ".runtimeconfig.json", ".deps.json" })
        {
            string name = "SecureGenerator.Setup" + suffix;
            File.Copy(Path.Combine(AppContext.BaseDirectory, name), Path.Combine(installDir, name), overwrite: true);
        }
        Console.WriteLine("Secure Generator installed to " + installDir);
        return 0;
    }

    private static int Uninstall(string installDir)
    {
        Registry.CurrentUser.DeleteSubKeyTree(@"Software\Google\Chrome\NativeMessagingHosts\com.averixor.secure_generator", false);
        Registry.CurrentUser.DeleteSubKeyTree(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\SecureGenerator", false);
        string startMenu = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.StartMenu), "Programs", "Secure Generator.lnk");
        if (File.Exists(startMenu)) File.Delete(startMenu);
        if (Directory.Exists(installDir))
        {
            foreach (string file in Directory.GetFiles(installDir, "*", SearchOption.AllDirectories))
            {
                try { File.Delete(file); } catch (IOException) { }
            }
        }

        Console.WriteLine("Secure Generator uninstalled. Vault files in LocalApplicationData\\SecureGenerator were left in place.");
        return 0;
    }

    private static void CreateShortcut(string shortcutPath, string targetPath)
    {
        Type? type = Type.GetTypeFromProgID("WScript.Shell");
        if (type is null) return;
        dynamic shell = Activator.CreateInstance(type)!;
        var shortcut = shell.CreateShortcut(shortcutPath);
        shortcut.TargetPath = targetPath;
        shortcut.WorkingDirectory = Path.GetDirectoryName(targetPath);
        shortcut.Save();
    }
}
