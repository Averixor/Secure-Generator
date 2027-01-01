using System.Security.Cryptography;
using System.Text.Json;
using SecureGenerator.Core.Crypto;
using SecureGenerator.Core.Generate;
using SecureGenerator.Core.IO;
using SecureGenerator.Core.Model;

namespace SecureGenerator.Core.Vault;

public sealed class VaultStore : IDisposable
{
    private readonly object _gate = new();
    private readonly CredentialGenerator _generator;
    private byte[]? _vaultKey;
    private Dictionary<string, HistoryRecord> _index = new(StringComparer.OrdinalIgnoreCase);

    public VaultStore(string rootPath, WordList wordList)
    {
        RootPath = rootPath;
        _generator = new CredentialGenerator(wordList);
        Directory.CreateDirectory(rootPath);
        Directory.CreateDirectory(RecordsPath);
    }

    public string RootPath { get; }
    public string HeaderPath => Path.Combine(RootPath, "vault.json");
    public string RecordsPath => Path.Combine(RootPath, "records");
    public string DevicesPath => Path.Combine(RootPath, "devices.json");
    public string QueuePath => Path.Combine(RootPath, "queue.bin");
    public string SettingsPath => Path.Combine(RootPath, "settings.json");
    public string PresetsPath => Path.Combine(RootPath, "presets.bin");
    public bool Exists => File.Exists(HeaderPath);
    public bool IsUnlocked => _vaultKey is not null;
    public string DeviceId { get; private set; } = "";

    public void Create(string masterPassword, KdfParameters parameters, string deviceId)
    {
        lock (_gate)
        {
            if (Exists)
            {
                throw new InvalidOperationException("Vault already exists.");
            }

            byte[] salt = Csprng.GetBytes(parameters.SaltLength);
            byte[] kek = Argon2Kdf.DeriveKek(masterPassword, salt, parameters);
            byte[] vaultKey = Csprng.GetBytes(32);
            try
            {
                var wrapped = AesGcmCipher.Encrypt(kek, vaultKey, AesGcmCipher.Aad("vault-key|1"));
                var header = new VaultHeader
                {
                    Kdf = new KdfHeader
                    {
                        SaltB64 = Convert.ToBase64String(salt),
                        MemoryKiB = parameters.MemoryKiB,
                        Iterations = parameters.Iterations,
                        Parallelism = parameters.Parallelism,
                        HashLength = parameters.HashLength
                    },
                    WrappedVaultKey = new WrappedKeyHeader
                    {
                        NonceB64 = Convert.ToBase64String(wrapped.Nonce),
                        CiphertextB64 = Convert.ToBase64String(wrapped.Ciphertext),
                        TagB64 = Convert.ToBase64String(wrapped.Tag)
                    },
                    CreatedAt = DateTimeOffset.UtcNow.ToString("O")
                };
                AtomicFile.WriteAllText(HeaderPath, JsonSerializer.Serialize(header, JsonOptions.Indented));
                DeviceId = deviceId;
                _vaultKey = vaultKey;
                vaultKey = [];
                PersistSettings(new AppSettings { VaultPath = RootPath });
                PersistDevices(new DeviceDirectory());
                PersistQueue(new SyncQueue());
            }
            finally
            {
                CryptographicOperations.ZeroMemory(kek);
                if (vaultKey.Length > 0)
                {
                    CryptographicOperations.ZeroMemory(vaultKey);
                }
            }
        }
    }

    public void Unlock(string masterPassword, string deviceId)
    {
        lock (_gate)
        {
            VaultHeader header = ReadHeader();
            if (header.FormatVersion != 1)
            {
                throw new InvalidOperationException($"Unsupported vault formatVersion {header.FormatVersion}.");
            }

            byte[] salt = Convert.FromBase64String(header.Kdf.SaltB64);
            byte[] kek = Argon2Kdf.DeriveKek(masterPassword, salt, header.Kdf.ToParameters());
            try
            {
                var box = new AesGcmBox
                {
                    Nonce = Convert.FromBase64String(header.WrappedVaultKey.NonceB64),
                    Ciphertext = Convert.FromBase64String(header.WrappedVaultKey.CiphertextB64),
                    Tag = Convert.FromBase64String(header.WrappedVaultKey.TagB64)
                };
                byte[] vaultKey = AesGcmCipher.Decrypt(kek, box, AesGcmCipher.Aad("vault-key|1"));
                LockUnlocked();
                _vaultKey = vaultKey;
                DeviceId = deviceId;
                LoadIndex();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(kek);
            }
        }
    }

    public void UnlockWithVaultKey(byte[] vaultKey, string deviceId)
    {
        lock (_gate)
        {
            LockUnlocked();
            _vaultKey = vaultKey.ToArray();
            DeviceId = deviceId;
            LoadIndex();
            try
            {
                _ = ReadQueue();
            }
            catch (CryptographicException)
            {
                PersistQueue(new SyncQueue());
            }
        }
    }

    public byte[] ExportVaultKey()
    {
        lock (_gate)
        {
            EnsureUnlocked();
            return _vaultKey!.ToArray();
        }
    }

    public void Lock()
    {
        lock (_gate)
        {
            LockUnlocked();
        }
    }

    public GenerationResult GenerateAndStore(GenerationRequest request)
    {
        lock (_gate)
        {
            EnsureUnlocked();
            (string? login, string? password, RecordType type) = _generator.Generate(request);
            string now = DateTimeOffset.UtcNow.ToString("O");
            var record = new HistoryRecord
            {
                Id = Guid.NewGuid().ToString(),
                Version = 1,
                CreatedAt = now,
                UpdatedAt = now,
                Type = RecordTypeNames.ToWire(type),
                Login = login,
                Password = password,
                Domain = EmptyToNull(request.Domain),
                Title = EmptyToNull(request.Title),
                Note = EmptyToNull(request.Note),
                Tombstone = false,
                DeviceId = DeviceId,
                Origin = RecordOriginNames.ToWire(RecordOrigin.Generated)
            };
            WriteRecord(record);
            Enqueue(record.Id);
            return new GenerationResult { Record = record.Clone() };
        }
    }

    public IReadOnlyList<HistoryRecord> List(string? query, string sort)
    {
        lock (_gate)
        {
            EnsureUnlocked();
            IEnumerable<HistoryRecord> items = _index.Values.Where(static record => !record.Tombstone);
            if (!string.IsNullOrWhiteSpace(query))
            {
                items = items.Where(record => record.SearchBlob().Contains(query, StringComparison.OrdinalIgnoreCase));
            }

            items = sort switch
            {
                "createdAsc" => items.OrderBy(static record => record.CreatedAt),
                "domain" => items.OrderBy(static record => record.Domain).ThenByDescending(static record => record.CreatedAt),
                "title" => items.OrderBy(static record => record.Title).ThenByDescending(static record => record.CreatedAt),
                _ => items.OrderByDescending(static record => record.CreatedAt)
            };
            return items.Select(static record => record.Clone()).ToArray();
        }
    }

    public HistoryRecord Get(string id)
    {
        lock (_gate)
        {
            EnsureUnlocked();
            return _index[id].Clone();
        }
    }

    public HistoryRecord UpdateMetadata(string id, string? domain, string? title, string? note)
    {
        lock (_gate)
        {
            EnsureUnlocked();
            HistoryRecord current = _index[id].Clone();
            current.Domain = EmptyToNull(domain);
            current.Title = EmptyToNull(title);
            current.Note = EmptyToNull(note);
            current.Version += 1;
            current.UpdatedAt = DateTimeOffset.UtcNow.ToString("O");
            current.DeviceId = DeviceId;
            current.Origin = RecordOriginNames.ToWire(RecordOrigin.Edited);
            WriteRecord(current);
            Enqueue(current.Id);
            return current.Clone();
        }
    }

    public void Delete(string id)
    {
        lock (_gate)
        {
            EnsureUnlocked();
            HistoryRecord current = _index[id].Clone();
            current.Tombstone = true;
            current.Login = null;
            current.Password = null;
            current.Note = null;
            current.Version += 1;
            current.UpdatedAt = DateTimeOffset.UtcNow.ToString("O");
            current.DeviceId = DeviceId;
            WriteRecord(current);
            Enqueue(current.Id);
        }
    }

    public Dictionary<string, int> VersionVector()
    {
        lock (_gate)
        {
            EnsureUnlocked();
            return _index.ToDictionary(static pair => pair.Key, static pair => pair.Value.Version, StringComparer.OrdinalIgnoreCase);
        }
    }

    public byte[] ReadEnvelope(string id)
    {
        lock (_gate)
        {
            EnsureUnlocked();
            return File.ReadAllBytes(RecordPath(id));
        }
    }

    public IReadOnlyList<string> PendingIds()
    {
        lock (_gate)
        {
            EnsureUnlocked();
            return ReadQueue().PendingIds.ToArray();
        }
    }

    public void MarkDelivered(IEnumerable<(string Id, int Version)> delivered)
    {
        lock (_gate)
        {
            MarkSynced(delivered.Where(item => _index.TryGetValue(item.Id, out var current) &&
                current.Version == item.Version).Select(item => item.Id));
        }
    }

    public void MarkSynced(IEnumerable<string> ids)
    {
        lock (_gate)
        {
            EnsureUnlocked();
            SyncQueue queue = ReadQueue();
            var remove = new HashSet<string>(ids, StringComparer.OrdinalIgnoreCase);
            queue.PendingIds.RemoveAll(remove.Contains);
            PersistQueue(queue);
        }
    }

    public ApplyResult ApplyRemoteEnvelope(byte[] envelope)
    {
        lock (_gate)
        {
            EnsureUnlocked();
            RecordEnvelope.ReadHeader(envelope);
            HistoryRecord incoming = RecordEnvelope.Open(_vaultKey!, envelope);
            if (!_index.TryGetValue(incoming.Id, out HistoryRecord? local))
            {
                WriteEnvelope(incoming.Id, envelope);
                _index[incoming.Id] = incoming;
                return ApplyResult.Inserted;
            }

            if (local.Tombstone && !incoming.Tombstone)
            {
                // A deleted record must outrank an offline edit in the peer's version vector.
                if (incoming.Version >= local.Version)
                    PublishResolution(local, incoming.Version);
                return ApplyResult.IgnoredOlder;
            }

            if (incoming.Tombstone && !local.Tombstone)
            {
                if (incoming.Version <= local.Version)
                    PublishResolution(incoming, local.Version);
                else
                {
                    WriteEnvelope(incoming.Id, envelope);
                    _index[incoming.Id] = incoming;
                }
                return ApplyResult.Updated;
            }

            if (incoming.Tombstone && local.Tombstone && incoming.Version == local.Version)
                return ApplyResult.Idempotent;

            if (incoming.Version < local.Version)
            {
                if (_index.ContainsKey(DeterministicConflictId(local.Id, RecordEnvelope.ContentHash(envelope))))
                    return ApplyResult.Idempotent;
                return ApplyResult.IgnoredOlder;
            }

            if (incoming.Version == local.Version)
            {
                string localHash = RecordEnvelope.ContentHash(File.ReadAllBytes(RecordPath(local.Id)));
                string incomingHash = RecordEnvelope.ContentHash(envelope);
                if (localHash == incomingHash || SamePayload(local, incoming))
                {
                    return ApplyResult.Idempotent;
                }

                return ApplyConflict(local, incoming, incomingHash);
            }

            WriteEnvelope(incoming.Id, envelope);
            _index[incoming.Id] = incoming;
            return ApplyResult.Updated;
        }
    }

    public DeviceDirectory ReadDevices()
    {
        lock (_gate)
        {
            if (!File.Exists(DevicesPath))
            {
                return new DeviceDirectory();
            }

            return JsonSerializer.Deserialize<DeviceDirectory>(File.ReadAllText(DevicesPath), JsonOptions.Default) ?? new DeviceDirectory();
        }
    }

    public void PersistDevices(DeviceDirectory directory)
    {
        lock (_gate)
        {
            AtomicFile.WriteAllText(DevicesPath, JsonSerializer.Serialize(directory, JsonOptions.Indented));
        }
    }

    public void UpdateDevices(Action<DeviceDirectory> update)
    {
        lock (_gate)
        {
            var directory = ReadDevices();
            update(directory);
            PersistDevices(directory);
        }
    }

    public AppSettings ReadSettings()
    {
        if (!File.Exists(SettingsPath))
        {
            return new AppSettings { VaultPath = RootPath };
        }

        return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(SettingsPath), JsonOptions.Default) ?? new AppSettings { VaultPath = RootPath };
    }

    public void PersistSettings(AppSettings settings)
    {
        AtomicFile.WriteAllText(SettingsPath, JsonSerializer.Serialize(settings, JsonOptions.Indented));
    }

    public List<GeneratorPreset> ReadPresets()
    {
        lock (_gate)
        {
            EnsureUnlocked();
            if (!File.Exists(PresetsPath))
            {
                return [];
            }

            byte[] envelope = File.ReadAllBytes(PresetsPath);
            byte[] plaintext = OpenNamedBlob(envelope, "presets|1");
            try
            {
                return JsonSerializer.Deserialize<List<GeneratorPreset>>(plaintext, JsonOptions.Default) ?? [];
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
    }

    public void PersistPresets(List<GeneratorPreset> presets)
    {
        lock (_gate)
        {
            EnsureUnlocked();
            byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(presets, JsonOptions.Default);
            try
            {
                AtomicFile.WriteAllBytes(PresetsPath, SealNamedBlob(plaintext, "presets|1"));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
    }

    public VaultHeader ReadHeader()
    {
        return JsonSerializer.Deserialize<VaultHeader>(File.ReadAllText(HeaderPath), JsonOptions.Default)
               ?? throw new InvalidOperationException("Vault header is invalid.");
    }

    public void Dispose() => Lock();

    private void PublishResolution(HistoryRecord record, int highestVersion)
    {
        var resolved = record.Clone();
        resolved.Version = checked(highestVersion + 1);
        WriteRecord(resolved);
        Enqueue(resolved.Id);
    }

    private ApplyResult ApplyConflict(HistoryRecord local, HistoryRecord incoming, string incomingHash)
    {
        string conflictId = DeterministicConflictId(local.Id, incomingHash);
        if (_index.ContainsKey(conflictId))
        {
            // Resume if the previous attempt stopped after writing the copy.
            PublishResolution(local, local.Version);
            return ApplyResult.Idempotent;
        }

        HistoryRecord copy = incoming.Clone();
        copy.Id = conflictId;
        copy.ConflictOf = local.Id;
        copy.Origin = RecordOriginNames.ToWire(RecordOrigin.Conflict);
        copy.Version = 1;
        WriteRecord(copy);
        Enqueue(copy.Id);
        // Publish the original only once the peer's variant is durable.
        PublishResolution(local, local.Version);
        return ApplyResult.ConflictKept;
    }

    public static bool SamePayload(HistoryRecord local, HistoryRecord incoming)
    {
        return local.Version == incoming.Version
            && local.Tombstone == incoming.Tombstone
            && string.Equals(local.Type, incoming.Type, StringComparison.Ordinal)
            && string.Equals(local.Login, incoming.Login, StringComparison.Ordinal)
            && string.Equals(local.Password, incoming.Password, StringComparison.Ordinal)
            && string.Equals(local.Domain, incoming.Domain, StringComparison.Ordinal)
            && string.Equals(local.Title, incoming.Title, StringComparison.Ordinal)
            && string.Equals(local.Note, incoming.Note, StringComparison.Ordinal)
            && string.Equals(local.ConflictOf, incoming.ConflictOf, StringComparison.Ordinal);
    }

    public static string DeterministicConflictId(string localId, string incomingHash)
    {
        byte[] hash = SHA256.HashData(System.Text.Encoding.UTF8.GetBytes($"sg-conflict|{localId.ToLowerInvariant()}|{incomingHash.ToLowerInvariant()}"));
        byte[] guidBytes = new byte[16];
        Array.Copy(hash, guidBytes, 16);
        guidBytes[6] = (byte)((guidBytes[6] & 0x0F) | 0x50);
        guidBytes[8] = (byte)((guidBytes[8] & 0x3F) | 0x80);
        return new Guid(guidBytes, bigEndian: true).ToString();
    }

    private void WriteRecord(HistoryRecord record)
    {
        byte[] envelope = RecordEnvelope.Seal(_vaultKey!, record);
        WriteEnvelope(record.Id, envelope);
        _index[record.Id] = record.Clone();
    }

    private void WriteEnvelope(string id, byte[] envelope)
    {
        AtomicFile.WriteAllBytes(RecordPath(id), envelope);
    }

    private string RecordPath(string id)
    {
        if (!Guid.TryParse(id, out Guid parsed))
        {
            throw new ArgumentException("Invalid record ID.", nameof(id));
        }

        return Path.Combine(RecordsPath, parsed.ToString() + ".bin");
    }

    private void LoadIndex()
    {
        _index = new Dictionary<string, HistoryRecord>(StringComparer.OrdinalIgnoreCase);
        if (!Directory.Exists(RecordsPath))
        {
            return;
        }

        foreach (string file in Directory.GetFiles(RecordsPath, "*.bin"))
        {
            byte[] envelope = File.ReadAllBytes(file);
            HistoryRecord record = RecordEnvelope.Open(_vaultKey!, envelope);
            _index[record.Id] = record;
        }
    }

    private void Enqueue(string id)
    {
        SyncQueue queue = ReadQueue();
        if (!queue.PendingIds.Contains(id, StringComparer.OrdinalIgnoreCase))
        {
            queue.PendingIds.Add(id);
            PersistQueue(queue);
        }
    }

    private SyncQueue ReadQueue()
    {
        if (!File.Exists(QueuePath) || _vaultKey is null)
        {
            return new SyncQueue();
        }

        byte[] plaintext = OpenNamedBlob(File.ReadAllBytes(QueuePath), "queue|1");
        try
        {
            return JsonSerializer.Deserialize<SyncQueue>(plaintext, JsonOptions.Default) ?? new SyncQueue();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private void PersistQueue(SyncQueue queue)
    {
        if (_vaultKey is null)
        {
            return;
        }

        byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(queue, JsonOptions.Default);
        try
        {
            AtomicFile.WriteAllBytes(QueuePath, SealNamedBlob(plaintext, "queue|1"));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private byte[] SealNamedBlob(byte[] plaintext, string aad)
    {
        var box = AesGcmCipher.Encrypt(_vaultKey!, plaintext, AesGcmCipher.Aad(aad));
        byte[] output = new byte[12 + box.Ciphertext.Length + 16];
        box.Nonce.CopyTo(output, 0);
        box.Ciphertext.CopyTo(output, 12);
        box.Tag.CopyTo(output, 12 + box.Ciphertext.Length);
        return output;
    }

    private byte[] OpenNamedBlob(byte[] blob, string aad)
    {
        var box = new AesGcmBox
        {
            Nonce = blob.AsSpan(0, 12).ToArray(),
            Ciphertext = blob.AsSpan(12, blob.Length - 28).ToArray(),
            Tag = blob.AsSpan(blob.Length - 16, 16).ToArray()
        };
        return AesGcmCipher.Decrypt(_vaultKey!, box, AesGcmCipher.Aad(aad));
    }

    private void EnsureUnlocked()
    {
        if (_vaultKey is null)
        {
            throw new InvalidOperationException("Vault is locked.");
        }
    }

    private void LockUnlocked()
    {
        if (_vaultKey is not null)
        {
            CryptographicOperations.ZeroMemory(_vaultKey);
            _vaultKey = null;
        }

        _index.Clear();
    }

    private static string? EmptyToNull(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}

public enum ApplyResult
{
    Inserted,
    Updated,
    Idempotent,
    IgnoredOlder,
    ConflictKept
}
