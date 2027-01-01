using System.Buffers.Binary;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using SecureGenerator.Core.Model;

namespace SecureGenerator.NativeHost;

public static class Program
{
    public const string AllowedExtensionId = "bacjbiipceonhhabmhfenflhjeppaodd";
    public const string PipeName = "SecureGenerator.Native";

    public static int Main(string[] args)
    {
        if (args.Any(static arg => string.Equals(arg, "--register", StringComparison.OrdinalIgnoreCase))
            || Environment.GetCommandLineArgs().Any(static arg => string.Equals(arg, "--register", StringComparison.OrdinalIgnoreCase)))
        {
            InstallManifest(Path.Combine(AppContext.BaseDirectory, "SecureGenerator.NativeHost.exe"), AllowedExtensionId);
            Environment.Exit(0);
            return 0;
        }

        if (args.Any(static arg => arg.StartsWith("chrome-extension://", StringComparison.OrdinalIgnoreCase)))
        {
            string expectedOrigin = $"chrome-extension://{AllowedExtensionId}/";
            string origin = args.First(static arg => arg.StartsWith("chrome-extension://", StringComparison.OrdinalIgnoreCase));
            if (!string.Equals(origin, expectedOrigin, StringComparison.OrdinalIgnoreCase))
            {
                return 2;
            }
        }

        using Stream stdin = Console.OpenStandardInput();
        using Stream stdout = Console.OpenStandardOutput();
        while (true)
        {
            byte[]? lengthBytes = ReadExact(stdin, 4);
            if (lengthBytes is null)
            {
                return 0;
            }

            int length = BinaryPrimitives.ReadInt32LittleEndian(lengthBytes);
            if (length <= 0 || length > 1024 * 1024)
            {
                return 3;
            }

            byte[] payload = ReadExact(stdin, length) ?? [];
            string json = Encoding.UTF8.GetString(payload);
            string response = Forward(json);
            byte[] responseBytes = Encoding.UTF8.GetBytes(response);
            byte[] header = new byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(header, responseBytes.Length);
            stdout.Write(header);
            stdout.Write(responseBytes);
            stdout.Flush();
        }
    }

    public static void InstallManifest(string hostPath, string extensionId)
    {
        string manifestDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SecureGenerator");
        Directory.CreateDirectory(manifestDir);
        string manifestPath = Path.Combine(manifestDir, "com.averixor.secure_generator.json");
        var manifest = new
        {
            name = "com.averixor.secure_generator",
            description = "Secure Generator native messaging host",
            path = hostPath,
            type = "stdio",
            allowed_origins = new[] { $"chrome-extension://{extensionId}/" }
        };
        File.WriteAllText(manifestPath, JsonSerializer.Serialize(manifest, JsonOptions.Indented));
        using RegistryKey key = Registry.CurrentUser.CreateSubKey(@"Software\Google\Chrome\NativeMessagingHosts\com.averixor.secure_generator");
        key.SetValue("", manifestPath);
    }

    private static string Forward(string json)
    {
        try
        {
            using var pipe = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut);
            pipe.Connect(1500);
            byte[] payload = Encoding.UTF8.GetBytes(json);
            byte[] header = new byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(header, payload.Length);
            pipe.Write(header);
            pipe.Write(payload);
            pipe.Flush();
            byte[] responseHeader = ReadExact(pipe, 4) ?? throw new IOException("No host response.");
            int length = BinaryPrimitives.ReadInt32LittleEndian(responseHeader);
            if (length <= 0 || length > 1024 * 1024)
            {
                throw new InvalidDataException("Invalid host response length.");
            }

            byte[] response = ReadExact(pipe, length) ?? [];
            return Encoding.UTF8.GetString(response);
        }
        catch (Exception ex)
        {
            return JsonSerializer.Serialize(new { ok = false, error = ex.GetType().Name }, JsonOptions.Default);
        }
    }

    private static byte[]? ReadExact(Stream stream, int length)
    {
        byte[] buffer = new byte[length];
        int read = 0;
        while (read < length)
        {
            int n = stream.Read(buffer, read, length - read);
            if (n == 0)
            {
                return read == 0 ? null : throw new EndOfStreamException();
            }

            read += n;
        }

        return buffer;
    }
}
