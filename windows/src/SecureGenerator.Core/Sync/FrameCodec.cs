using System.Buffers.Binary;
using System.Net.Security;
using System.Text;
using System.Text.Json;
using SecureGenerator.Core.Model;

namespace SecureGenerator.Core.Sync;

public static class FrameCodec
{
    public const int MaxFrame = 1024 * 1024;

    public static async Task WriteAsync<T>(Stream stream, T message, CancellationToken cancellationToken)
    {
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(message, JsonOptions.Default);
        if (json.Length > MaxFrame)
        {
            throw new InvalidOperationException("Frame exceeds 1 MiB.");
        }

        byte[] header = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(header, json.Length);
        await stream.WriteAsync(header, cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(json, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public static async Task<T> ReadAsync<T>(Stream stream, CancellationToken cancellationToken)
    {
        byte[] header = await ReadExactAsync(stream, 4, cancellationToken).ConfigureAwait(false);
        int length = BinaryPrimitives.ReadInt32BigEndian(header);
        if (length <= 0 || length > MaxFrame)
        {
            throw new InvalidOperationException("Invalid frame length.");
        }

        byte[] json = await ReadExactAsync(stream, length, cancellationToken).ConfigureAwait(false);
        return JsonSerializer.Deserialize<T>(json, JsonOptions.Default)
               ?? throw new InvalidOperationException("Empty frame.");
    }

    public static async Task<byte[]> ReadExactAsync(Stream stream, int length, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[length];
        int read = 0;
        while (read < length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(read, length - read), cancellationToken).ConfigureAwait(false);
            if (n == 0)
            {
                throw new EndOfStreamException();
            }

            read += n;
        }

        return buffer;
    }
}

public static class CanonicalVector
{
    public static string Serialize(Dictionary<string, int> versions)
    {
        var ordered = versions.OrderBy(static pair => pair.Key, StringComparer.Ordinal);
        var builder = new StringBuilder();
        foreach (var pair in ordered)
        {
            builder.Append(pair.Key).Append('=').Append(pair.Value).Append(';');
        }

        return builder.ToString();
    }

    public static byte[] HelloPayload(string deviceId, long unixMs, Dictionary<string, int> versions)
    {
        string hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(Serialize(versions)))).ToLowerInvariant();
        return Encoding.UTF8.GetBytes($"{deviceId}|{unixMs}|{hash}");
    }
}
