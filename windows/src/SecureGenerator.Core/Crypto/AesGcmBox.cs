using System.Security.Cryptography;
using System.Text;

namespace SecureGenerator.Core.Crypto;

public sealed class AesGcmBox
{
    public required byte[] Nonce { get; init; }
    public required byte[] Ciphertext { get; init; }
    public required byte[] Tag { get; init; }
}

public static class AesGcmCipher
{
    public const int NonceSize = 12;
    public const int TagSize = 16;
    public const int KeySize = 32;

    public static AesGcmBox Encrypt(byte[] key, byte[] plaintext, byte[] aad)
    {
        ValidateKey(key);
        byte[] nonce = Csprng.GetBytes(NonceSize);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[TagSize];
        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);
        return new AesGcmBox { Nonce = nonce, Ciphertext = ciphertext, Tag = tag };
    }

    public static byte[] Decrypt(byte[] key, AesGcmBox box, byte[] aad)
    {
        ValidateKey(key);
        if (box.Nonce.Length != NonceSize || box.Tag.Length != TagSize)
        {
            throw new CryptographicException("Invalid AES-GCM nonce or tag length.");
        }

        byte[] plaintext = new byte[box.Ciphertext.Length];
        using var aes = new AesGcm(key, TagSize);
        aes.Decrypt(box.Nonce, box.Ciphertext, box.Tag, plaintext, aad);
        return plaintext;
    }

    public static byte[] Aad(string value) => Encoding.UTF8.GetBytes(value);

    private static void ValidateKey(byte[] key)
    {
        if (key.Length != KeySize)
        {
            throw new CryptographicException("AES-256-GCM requires a 32-byte key.");
        }
    }
}
