using System.Security.Cryptography;

namespace SecureGenerator.Core.Crypto;

public static class Csprng
{
    public static byte[] GetBytes(int length)
    {
        if (length < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(length));
        }

        var buffer = new byte[length];
        RandomNumberGenerator.Fill(buffer);
        return buffer;
    }

    public static int Uniform(int exclusiveUpperBound)
    {
        if (exclusiveUpperBound <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(exclusiveUpperBound));
        }

        if (exclusiveUpperBound == 1)
        {
            return 0;
        }

        Span<byte> raw = stackalloc byte[4];
        uint bound = (uint)exclusiveUpperBound;
        uint limit = uint.MaxValue - (uint.MaxValue % bound);
        while (true)
        {
            RandomNumberGenerator.Fill(raw);
            uint value = ((uint)raw[0] << 24) | ((uint)raw[1] << 16) | ((uint)raw[2] << 8) | raw[3];
            if (value < limit)
            {
                return (int)(value % bound);
            }
        }
    }

    public static void Shuffle<T>(IList<T> items)
    {
        for (int i = items.Count - 1; i > 0; i--)
        {
            int j = Uniform(i + 1);
            (items[i], items[j]) = (items[j], items[i]);
        }
    }

    public static T Pick<T>(IReadOnlyList<T> items)
    {
        if (items.Count == 0)
        {
            throw new InvalidOperationException("Cannot pick from an empty set.");
        }

        return items[Uniform(items.Count)];
    }

    public static string Hex(byte[] data) => Convert.ToHexString(data).ToLowerInvariant();
}
