using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SecureGenerator.Core.Model;

namespace SecureGenerator.Core.Crypto;

public static class RecordEnvelope
{
    public static readonly byte[] Magic = "SG1\0"u8.ToArray();
    public const byte EnvelopeVersion = 1;
    public const byte AlgAes256Gcm = 1;
    public const int HeaderSize = 44;

    public static byte[] Seal(byte[] vaultKey, HistoryRecord record)
    {
        byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(record, JsonOptions.Default);
        try
        {
            var box = AesGcmCipher.Encrypt(vaultKey, plaintext, Aad(record.Id, record.Version));
            byte[] envelope = new byte[HeaderSize + box.Ciphertext.Length + AesGcmCipher.TagSize];
            Magic.CopyTo(envelope, 0);
            envelope[4] = EnvelopeVersion;
            envelope[5] = AlgAes256Gcm;
            Guid.Parse(record.Id).TryWriteBytes(envelope.AsSpan(8, 16), bigEndian: true, out _);
            BinaryPrimitives.WriteInt32BigEndian(envelope.AsSpan(24, 4), record.Version);
            box.Nonce.CopyTo(envelope, 28);
            BinaryPrimitives.WriteInt32BigEndian(envelope.AsSpan(40, 4), box.Ciphertext.Length);
            box.Ciphertext.CopyTo(envelope, 44);
            box.Tag.CopyTo(envelope, 44 + box.Ciphertext.Length);
            return envelope;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public static HistoryRecord Open(byte[] vaultKey, byte[] envelope)
    {
        EnvelopeHeader header = ReadHeader(envelope);
        int cipherLength = header.CiphertextLength;
        var box = new AesGcmBox
        {
            Nonce = envelope.AsSpan(28, 12).ToArray(),
            Ciphertext = envelope.AsSpan(44, cipherLength).ToArray(),
            Tag = envelope.AsSpan(44 + cipherLength, 16).ToArray()
        };

        byte[] plaintext = AesGcmCipher.Decrypt(vaultKey, box, Aad(header.Id, header.RecordVersion));
        try
        {
            HistoryRecord record = JsonSerializer.Deserialize<HistoryRecord>(plaintext, JsonOptions.Default)
                                   ?? throw new CryptographicException("Record payload is empty.");
            if (!string.Equals(record.Id, header.Id, StringComparison.OrdinalIgnoreCase) || record.Version != header.RecordVersion)
            {
                throw new CryptographicException("Envelope header does not match payload.");
            }

            return record;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public static EnvelopeHeader ReadHeader(byte[] envelope)
    {
        if (envelope.Length < HeaderSize + AesGcmCipher.TagSize)
        {
            throw new CryptographicException("Envelope is truncated.");
        }

        if (!envelope.AsSpan(0, 4).SequenceEqual(Magic) || envelope[4] != EnvelopeVersion || envelope[5] != AlgAes256Gcm || envelope[6] != 0 || envelope[7] != 0)
        {
            throw new CryptographicException("Unsupported envelope format.");
        }

        int cipherLength = BinaryPrimitives.ReadInt32BigEndian(envelope.AsSpan(40, 4));
        if (cipherLength < 0 || HeaderSize + cipherLength + AesGcmCipher.TagSize != envelope.Length)
        {
            throw new CryptographicException("Envelope length mismatch.");
        }

        return new EnvelopeHeader
        {
            Id = new Guid(envelope.AsSpan(8, 16), bigEndian: true).ToString(),
            RecordVersion = BinaryPrimitives.ReadInt32BigEndian(envelope.AsSpan(24, 4)),
            CiphertextLength = cipherLength
        };
    }

    public static string ContentHash(byte[] envelope) => Convert.ToHexString(SHA256.HashData(envelope)).ToLowerInvariant();

    public static byte[] Aad(string id, int version) => Encoding.UTF8.GetBytes($"{id}|{version}");
}

public sealed class EnvelopeHeader
{
    public required string Id { get; init; }
    public required int RecordVersion { get; init; }
    public required int CiphertextLength { get; init; }
}
