using System.Security.Cryptography;

namespace SecureGenerator.Core.Crypto;

public static class SessionWrap
{
    public static void Save(string path, byte[] vaultKey)
    {
        byte[] protectedBytes = ProtectedData.Protect(vaultKey, optionalEntropy: "SecureGenerator.session.v1"u8.ToArray(), DataProtectionScope.CurrentUser);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, protectedBytes);
    }

    public static byte[]? TryLoad(string path)
    {
        if (!File.Exists(path))
        {
            return null;
        }

        try
        {
            return ProtectedData.Unprotect(File.ReadAllBytes(path), optionalEntropy: "SecureGenerator.session.v1"u8.ToArray(), DataProtectionScope.CurrentUser);
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    public static void Clear(string path)
    {
        if (File.Exists(path))
        {
            File.Delete(path);
        }
    }
}
