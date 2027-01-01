using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SecureGenerator.Core.Crypto;
using SecureGenerator.Core.IO;
using SecureGenerator.Core.Model;

namespace SecureGenerator.Core.Vault;

public static class BackupService
{
    private static readonly byte[] Magic = "SGB1"u8.ToArray();

    public static void Export(VaultStore store, string destinationPath)
    {
        if (!store.IsUnlocked)
        {
            throw new InvalidOperationException("Vault is locked.");
        }

        using var buffer = new MemoryStream();
        buffer.Write(Magic);
        buffer.WriteByte(1);
        byte[] header = File.ReadAllBytes(store.HeaderPath);
        WriteInt32(buffer, header.Length);
        buffer.Write(header);

        string[] files = Directory.Exists(store.RecordsPath) ? Directory.GetFiles(store.RecordsPath, "*.bin") : [];
        WriteInt32(buffer, files.Length);
        foreach (string file in files)
        {
            string id = Path.GetFileNameWithoutExtension(file);
            byte[] idBytes = Encoding.UTF8.GetBytes(id);
            WriteUInt16(buffer, idBytes.Length);
            buffer.Write(idBytes);
            byte[] envelope = File.ReadAllBytes(file);
            WriteInt32(buffer, envelope.Length);
            buffer.Write(envelope);
        }

        AtomicFile.WriteAllBytes(destinationPath, buffer.ToArray());
    }

    public static void Restore(string backupPath, string vaultPath, string masterPassword, string deviceId, Generate.WordList wordList)
    {
        byte[] data = File.ReadAllBytes(backupPath);
        if (data.Length < 13 || !data.AsSpan(0, 4).SequenceEqual(Magic) || data[4] != 1)
        {
            throw new InvalidOperationException("Unsupported backup format.");
        }

        int offset = 5;
        int headerLength = ReadInt32(data, ref offset);
        if (headerLength <= 0 || headerLength > 1024 * 1024 || offset + headerLength + 4 > data.Length)
        {
            throw new InvalidOperationException("Backup header is truncated or invalid.");
        }

        byte[] headerBytes = data.AsSpan(offset, headerLength).ToArray();
        offset += headerLength;
        int count = ReadInt32(data, ref offset);
        if (count < 0 || count > 1_000_000)
        {
            throw new InvalidOperationException("Backup record count is invalid.");
        }

        VaultHeader header = JsonSerializer.Deserialize<VaultHeader>(headerBytes, JsonOptions.Default)
                             ?? throw new InvalidOperationException("Backup vault header is invalid.");
        if (header.FormatVersion != 1)
        {
            throw new InvalidOperationException($"Unsupported vault formatVersion {header.FormatVersion}.");
        }

        byte[] salt = Convert.FromBase64String(header.Kdf.SaltB64);
        byte[] kek = Argon2Kdf.DeriveKek(masterPassword, salt, header.Kdf.ToParameters());
        byte[] vaultKey;
        try
        {
            var box = new AesGcmBox
            {
                Nonce = Convert.FromBase64String(header.WrappedVaultKey.NonceB64),
                Ciphertext = Convert.FromBase64String(header.WrappedVaultKey.CiphertextB64),
                Tag = Convert.FromBase64String(header.WrappedVaultKey.TagB64)
            };
            vaultKey = AesGcmCipher.Decrypt(kek, box, AesGcmCipher.Aad("vault-key|1"));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }

        try
        {
            var validated = new List<(string Id, byte[] Envelope)>(count);
            for (int i = 0; i < count; i++)
            {
                int idLength = ReadUInt16(data, ref offset);
                if (idLength <= 0 || offset + idLength + 4 > data.Length)
                {
                    throw new InvalidOperationException("Backup record entry is truncated.");
                }

                string id = Encoding.UTF8.GetString(data, offset, idLength);
                offset += idLength;
                if (!Guid.TryParse(id, out Guid entryGuid))
                {
                    throw new InvalidOperationException("Backup contains an invalid record ID.");
                }

                int envelopeLength = ReadInt32(data, ref offset);
                if (envelopeLength < RecordEnvelope.HeaderSize + AesGcmCipher.TagSize || offset + envelopeLength > data.Length)
                {
                    throw new InvalidOperationException("Backup envelope is truncated or invalid.");
                }

                byte[] envelope = data.AsSpan(offset, envelopeLength).ToArray();
                offset += envelopeLength;
                EnvelopeHeader envHeader = RecordEnvelope.ReadHeader(envelope);
                if (!string.Equals(envHeader.Id, entryGuid.ToString(), StringComparison.OrdinalIgnoreCase))
                {
                    throw new CryptographicException("Backup entry ID does not match envelope header.");
                }

                _ = RecordEnvelope.Open(vaultKey, envelope);
                validated.Add((entryGuid.ToString(), envelope));
            }

            if (offset != data.Length)
            {
                throw new InvalidOperationException("Backup file contains unexpected trailing data.");
            }

            // Everything verified before mutating the target vault directory.
            string recordsDir = Path.Combine(vaultPath, "records");
            Directory.CreateDirectory(vaultPath);
            Directory.CreateDirectory(recordsDir);

            // Stage new records and remove stale records safely.
            var restoredIds = new HashSet<string>(validated.Select(static item => item.Id + ".bin"), StringComparer.OrdinalIgnoreCase);
            foreach (var (id, envelope) in validated)
            {
                AtomicFile.WriteAllBytes(Path.Combine(recordsDir, id + ".bin"), envelope);
            }

            foreach (string existing in Directory.GetFiles(recordsDir, "*.bin"))
            {
                if (!restoredIds.Contains(Path.GetFileName(existing)))
                {
                    File.Delete(existing);
                }
            }

            AtomicFile.WriteAllBytes(Path.Combine(vaultPath, "vault.json"), headerBytes);

            // Reset sync queue encrypted with the restored vault key so queue.bin matches vaultKey.
            byte[] queuePlain = JsonSerializer.SerializeToUtf8Bytes(new SyncQueue(), JsonOptions.Default);
            try
            {
                var qBox = AesGcmCipher.Encrypt(vaultKey, queuePlain, AesGcmCipher.Aad("queue|1"));
                byte[] qBlob = new byte[12 + qBox.Ciphertext.Length + 16];
                qBox.Nonce.CopyTo(qBlob, 0);
                qBox.Ciphertext.CopyTo(qBlob, 12);
                qBox.Tag.CopyTo(qBlob, 12 + qBox.Ciphertext.Length);
                AtomicFile.WriteAllBytes(Path.Combine(vaultPath, "queue.bin"), qBlob);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(queuePlain);
            }

            _ = deviceId;
            _ = wordList;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(vaultKey);
        }
    }

    private static void WriteInt32(Stream stream, int value)
    {
        Span<byte> raw = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(raw, value);
        stream.Write(raw);
    }

    private static void WriteUInt16(Stream stream, int value)
    {
        Span<byte> raw = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(raw, (ushort)value);
        stream.Write(raw);
    }

    private static int ReadInt32(byte[] data, ref int offset)
    {
        if (offset + 4 > data.Length)
        {
            throw new InvalidOperationException("Backup file is truncated.");
        }

        int value = BinaryPrimitives.ReadInt32BigEndian(data.AsSpan(offset, 4));
        offset += 4;
        return value;
    }

    private static int ReadUInt16(byte[] data, ref int offset)
    {
        if (offset + 2 > data.Length)
        {
            throw new InvalidOperationException("Backup file is truncated.");
        }

        int value = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(offset, 2));
        offset += 2;
        return value;
    }
}
