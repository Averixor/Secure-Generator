using System.Security.Cryptography;
using System.Text;
using Konscious.Security.Cryptography;

namespace SecureGenerator.Core.Crypto;

public static class Argon2Kdf
{
    public static byte[] DeriveKek(string masterPassword, byte[] salt, KdfParameters parameters)
    {
        ArgumentException.ThrowIfNullOrEmpty(masterPassword);
        ArgumentNullException.ThrowIfNull(salt);
        ArgumentNullException.ThrowIfNull(parameters);
        if (salt.Length < 16)
        {
            throw new CryptographicException("Argon2id salt must be at least 16 bytes.");
        }

        byte[] passwordBytes = Encoding.UTF8.GetBytes(masterPassword);
        try
        {
            using var argon2 = new Argon2id(passwordBytes)
            {
                Salt = salt,
                MemorySize = parameters.MemoryKiB,
                Iterations = parameters.Iterations,
                DegreeOfParallelism = parameters.Parallelism
            };
            return argon2.GetBytes(parameters.HashLength);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }
}
