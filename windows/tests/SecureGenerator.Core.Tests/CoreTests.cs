using System.Security.Cryptography;
using SecureGenerator.Core.Clipboard;
using SecureGenerator.Core.Crypto;
using SecureGenerator.Core.Generate;
using SecureGenerator.Core.Model;
using SecureGenerator.Core.Sync;
using SecureGenerator.Core.Vault;
using Xunit;

namespace SecureGenerator.Core.Tests;

public sealed class CoreTests
{
    private static readonly WordList Words = WordList.LoadEmbedded();

    [Fact]
    public void AllNineLevelPairsUseFourClasses()
    {
        var generator = new CredentialGenerator(Words);
        int[] sizes = [5, 8, 10];
        for (int l = 0; l < 3; l++)
        for (int p = 0; p < 3; p++)
        {
            var result = generator.Generate(GenerationRequest.ForLevels(l, p));
            Assert.Equal(sizes[l], result.Login!.Length);
            Assert.Equal(sizes[p], result.Password!.Length);
            foreach (string text in new[] { result.Login, result.Password })
            {
                Assert.Contains(text, char.IsUpper);
                Assert.Contains(text, char.IsLower);
                Assert.Contains(text, char.IsDigit);
                Assert.Contains(text, c => !char.IsLetterOrDigit(c));
            }
        }
    }

    [Fact]
    public void Uniform_RejectsInvalidBound()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => Csprng.Uniform(0));
    }

    [Fact]
    public void SharedCryptoVector_OpensWindowsEnvelopeAndArgon2()
    {
        string json = File.ReadAllText(@"D:\Projects\Secure-Generator\protocol\vectors\crypto-v1.json");
        using var document = System.Text.Json.JsonDocument.Parse(json);
        System.Text.Json.JsonElement root = document.RootElement;
        byte[] vaultKey = Convert.FromHexString(root.GetProperty("vaultKeyHex").GetString()!);
        byte[] envelope = Convert.FromHexString(root.GetProperty("envelopeHex").GetString()!);
        HistoryRecord record = RecordEnvelope.Open(vaultKey, envelope);
        Assert.Equal("maple.river42", record.Login);
        Assert.Equal("Vector-Pass-9!", record.Password);
        Assert.Equal("example.test", record.Domain);

        byte[] salt = Convert.FromHexString(root.GetProperty("argon2id").GetProperty("saltHex").GetString()!);
        byte[] kek = Argon2Kdf.DeriveKek(root.GetProperty("argon2id").GetProperty("password").GetString()!, salt, KdfParameters.TestOnly);
        Assert.Equal(root.GetProperty("argon2id").GetProperty("testOnly").GetProperty("kekHex").GetString(), Convert.ToHexString(kek).ToLowerInvariant());

        byte[] productionKek = Argon2Kdf.DeriveKek(root.GetProperty("argon2id").GetProperty("password").GetString()!, salt, KdfParameters.Production);
        Assert.Equal(root.GetProperty("argon2id").GetProperty("production").GetProperty("kekHex").GetString(), Convert.ToHexString(productionKek).ToLowerInvariant());
    }

    [Fact]
    public void Password_RespectsClassesAndLength()
    {
        var generator = new CredentialGenerator(Words);
        string password = generator.GeneratePassword(new PasswordOptions
        {
            Length = 24,
            Upper = true,
            Lower = true,
            Digits = true,
            Symbols = true,
            MinUpper = 2,
            MinLower = 2,
            MinDigits = 2,
            MinSymbols = 2,
            ExcludeAmbiguous = true
        });
        Assert.Equal(24, password.Length);
        Assert.True(password.Count(char.IsUpper) >= 2);
        Assert.True(password.Count(char.IsLower) >= 2);
        Assert.True(password.Count(char.IsDigit) >= 2);
        Assert.DoesNotContain(password, ch => "O0Il1|".Contains(ch));
    }

    [Fact]
    public void Password_ImpossibleConstraintsThrow()
    {
        var generator = new CredentialGenerator(Words);
        Assert.Throws<GeneratorException>(() => generator.GeneratePassword(new PasswordOptions
        {
            Length = 4,
            Upper = true,
            Lower = true,
            Digits = true,
            Symbols = true,
            MinUpper = 2,
            MinLower = 2,
            MinDigits = 2,
            MinSymbols = 2
        }));
    }

    [Fact]
    public void Pin_And_Passphrase_And_Login()
    {
        var generator = new CredentialGenerator(Words);
        string pin = generator.GeneratePassword(new PasswordOptions { Kind = PasswordKind.Pin, PinLength = 8 });
        Assert.Equal(8, pin.Length);
        Assert.All(pin, ch => Assert.True(char.IsDigit(ch)));

        string phrase = generator.GeneratePassword(new PasswordOptions { Kind = PasswordKind.Passphrase, WordCount = 5, PassphraseAddNumber = true });
        Assert.Contains('-', phrase);

        string login = generator.GenerateLogin(new LoginOptions { Kind = LoginKind.Words, Prefix = "u_", Suffix = "_x", WordCount = 2, AppendDigits = true, DigitCount = 2 });
        Assert.StartsWith("u_", login);
        Assert.EndsWith("_x", login);
    }

    [Fact]
    public void Vault_EncryptsHistory_AndSurvivesRestart()
    {
        string root = NewTemp();
        string deviceId = Guid.NewGuid().ToString();
        string recordId;
        using (var store = new VaultStore(root, Words))
        {
            store.Create("correct horse battery staple", KdfParameters.TestOnly, deviceId);
            GenerationResult generated = store.GenerateAndStore(new GenerationRequest { Mode = GenerateMode.Pair, Domain = "example.test" });
            recordId = generated.Record.Id;
            Assert.False(string.IsNullOrEmpty(generated.Password));
            store.Lock();
        }

        string disk = File.ReadAllText(Path.Combine(root, "records", recordId + ".bin"));
        Assert.DoesNotContain("example.test", disk);
        byte[] raw = File.ReadAllBytes(Path.Combine(root, "records", recordId + ".bin"));
        Assert.Equal("SG1\0", System.Text.Encoding.ASCII.GetString(raw, 0, 3) + "\0");

        using (var store = new VaultStore(root, Words))
        {
            store.Unlock("correct horse battery staple", deviceId);
            HistoryRecord record = store.Get(recordId);
            Assert.Equal("example.test", record.Domain);
            Assert.False(string.IsNullOrEmpty(record.Password));
        }
    }

    [Fact]
    public void SessionUnlock_KeepsUnsyncedQueue()
    {
        string root = NewTemp();
        string deviceId = Guid.NewGuid().ToString();
        byte[] key;
        using (var store = new VaultStore(root, Words))
        {
            store.Create("queue-master-password", KdfParameters.TestOnly, deviceId);
            store.GenerateAndStore(new GenerationRequest { Mode = GenerateMode.Password });
            Assert.Single(store.PendingIds());
            key = store.ExportVaultKey();
            store.Lock();
        }

        using (var store = new VaultStore(root, Words))
        {
            store.UnlockWithVaultKey(key, deviceId);
            Assert.Single(store.PendingIds());
        }
    }

    [Fact]
    public void WrongPassword_FailsClosed()
    {
        string root = NewTemp();
        using var store = new VaultStore(root, Words);
        store.Create("right-password-value", KdfParameters.TestOnly, Guid.NewGuid().ToString());
        store.Lock();
        Assert.ThrowsAny<CryptographicException>(() => store.Unlock("wrong-password-value", Guid.NewGuid().ToString()));
        Assert.False(store.IsUnlocked);
    }

    [Fact]
    public void Backup_Restore_RoundTrip()
    {
        string root = NewTemp();
        string restored = NewTemp();
        string backup = Path.Combine(NewTemp(), "vault.sgbackup");
        string deviceId = Guid.NewGuid().ToString();
        string recordId;
        using (var store = new VaultStore(root, Words))
        {
            store.Create("backup-master-password", KdfParameters.TestOnly, deviceId);
            recordId = store.GenerateAndStore(new GenerationRequest { Mode = GenerateMode.Password }).Record.Id;
            BackupService.Export(store, backup);
        }

        byte[] backupBytes = File.ReadAllBytes(backup);
        Assert.DoesNotContain("backup-master-password", System.Text.Encoding.UTF8.GetString(backupBytes));
        BackupService.Restore(backup, restored, "backup-master-password", deviceId, Words);
        using var restoredStore = new VaultStore(restored, Words);
        restoredStore.Unlock("backup-master-password", deviceId);
        Assert.False(string.IsNullOrEmpty(restoredStore.Get(recordId).Password));
    }

    [Fact]
    public void ClipboardPolicy_NeverClearsForeignOrUnverifiable()
    {
        Assert.False(ClipboardClearPolicy.Decide(false, 1, 1, "secret", "secret").ShouldClear);
        Assert.False(ClipboardClearPolicy.Decide(true, 1, 2, "secret", "secret").ShouldClear);
        Assert.False(ClipboardClearPolicy.Decide(true, 1, 1, "secret", "other").ShouldClear);
        Assert.True(ClipboardClearPolicy.Decide(true, 7, 7, "secret", "secret").ShouldClear);
    }

    [Fact]
    public void OldDeliveryDoesNotClearNewEdit()
    {
        using var store = new VaultStore(NewTemp(), Words);
        store.Create("test-master-only", KdfParameters.TestOnly, Guid.NewGuid().ToString());
        var record = store.GenerateAndStore(GenerationRequest.ForLevels(0,2)).Record;
        var edited = store.UpdateMetadata(record.Id, "test.invalid", "new", null);
        store.MarkDelivered([(record.Id,record.Version)]);
        Assert.Contains(record.Id, store.PendingIds());
        store.MarkDelivered([(edited.Id,edited.Version)]);
        Assert.Empty(store.PendingIds());
    }

    [Fact]
    public void Conflict_KeepsBothVersions()
    {
        string leftPath = NewTemp();
        string rightPath = NewTemp();
        string deviceA = Guid.NewGuid().ToString();
        string deviceB = Guid.NewGuid().ToString();
        using var left = new VaultStore(leftPath, Words);
        left.Create("shared-master-password", KdfParameters.TestOnly, deviceA);
        GenerationResult generated = left.GenerateAndStore(new GenerationRequest { Mode = GenerateMode.Login });
        byte[] key = left.ExportVaultKey();

        using var right = new VaultStore(rightPath, Words);
        right.Create("other-master", KdfParameters.TestOnly, deviceB);
        right.UnlockWithVaultKey(key, deviceB);
        right.ApplyRemoteEnvelope(left.ReadEnvelope(generated.Record.Id));

        left.UpdateMetadata(generated.Record.Id, "a.example", "Left", null);
        right.UpdateMetadata(generated.Record.Id, "b.example", "Right", null);
        byte[] conflictingEnvelope = right.ReadEnvelope(generated.Record.Id);
        ApplyResult result = left.ApplyRemoteEnvelope(conflictingEnvelope);
        Assert.Equal(ApplyResult.ConflictKept, result);
        Assert.Equal(2, left.List(null, "createdDesc").Count);

        Assert.True(left.Get(generated.Record.Id).Version > right.Get(generated.Record.Id).Version);
        foreach (var id in SyncEngine.MissingOrOutdated(right.VersionVector(),left.VersionVector()))
            right.ApplyRemoteEnvelope(left.ReadEnvelope(id));
        Assert.Equal(new[] { "Left", "Right" }, right.List(null,"createdDesc").Select(r=>r.Title).OrderBy(x=>x));

        // Repeated delivery of the same conflicting envelope must be idempotent (no duplicate conflict copies).
        ApplyResult retry = left.ApplyRemoteEnvelope(conflictingEnvelope);
        Assert.Equal(ApplyResult.Idempotent, retry);
        Assert.Equal(2, left.List(null, "createdDesc").Count);
    }

    [Fact]
    public void SamePayload_ResealedEnvelope_IsIdempotent()
    {
        string path = NewTemp();
        using var store = new VaultStore(path, Words);
        store.Create("shared-master-password", KdfParameters.TestOnly, Guid.NewGuid().ToString());
        GenerationResult generated = store.GenerateAndStore(new GenerationRequest { Mode = GenerateMode.Pair, Domain = "idempotent.example" });
        byte[] key = store.ExportVaultKey();
        HistoryRecord opened = RecordEnvelope.Open(key, store.ReadEnvelope(generated.Record.Id));
        byte[] resealed = RecordEnvelope.Seal(key, opened);
        ApplyResult result = store.ApplyRemoteEnvelope(resealed);
        Assert.Equal(ApplyResult.Idempotent, result);
        Assert.Single(store.List(null, "createdDesc"));
        CryptographicOperations.ZeroMemory(key);
    }

    [Fact]
    public void Backup_WrongPasswordOrCorruptFile_PreservesExistingVault()
    {
        string srcPath = NewTemp();
        string targetPath = NewTemp();
        string backup = Path.Combine(NewTemp(), "vault.sgbackup");
        string deviceId = Guid.NewGuid().ToString();
        string existingId;
        using (var existing = new VaultStore(targetPath, Words))
        {
            existing.Create("existing-master-password", KdfParameters.TestOnly, deviceId);
            existingId = existing.GenerateAndStore(new GenerationRequest { Mode = GenerateMode.Pair, Domain = "keep.test" }).Record.Id;
        }

        using (var src = new VaultStore(srcPath, Words))
        {
            src.Create("backup-master-password", KdfParameters.TestOnly, deviceId);
            src.GenerateAndStore(new GenerationRequest { Mode = GenerateMode.Password, Domain = "src.test" });
            BackupService.Export(src, backup);
        }

        Assert.ThrowsAny<CryptographicException>(() => BackupService.Restore(backup, targetPath, "wrong-password", deviceId, Words));

        byte[] corrupt = File.ReadAllBytes(backup);
        corrupt[^1] ^= 0xFF;
        string corruptPath = Path.Combine(NewTemp(), "corrupt.sgbackup");
        File.WriteAllBytes(corruptPath, corrupt);
        Assert.ThrowsAny<Exception>(() => BackupService.Restore(corruptPath, targetPath, "backup-master-password", deviceId, Words));

        using var verify = new VaultStore(targetPath, Words);
        verify.Unlock("existing-master-password", deviceId);
        Assert.Equal("keep.test", verify.Get(existingId).Domain);
    }

    [Fact]
    public void Tombstone_BlocksResurrectionFromOlderLiveCopy()
    {
        string aPath = NewTemp();
        string bPath = NewTemp();
        string deviceA = Guid.NewGuid().ToString();
        string deviceB = Guid.NewGuid().ToString();
        using var a = new VaultStore(aPath, Words);
        a.Create("shared-master-password", KdfParameters.TestOnly, deviceA);
        GenerationResult gen = a.GenerateAndStore(new GenerationRequest { Mode = GenerateMode.Pair, Domain = "gone.test" });
        byte[] oldLiveEnvelope = a.ReadEnvelope(gen.Record.Id);
        byte[] key = a.ExportVaultKey();

        a.Delete(gen.Record.Id);
        byte[] tombstoneEnvelope = a.ReadEnvelope(gen.Record.Id);

        using var b = new VaultStore(bPath, Words);
        b.Create("other-master", KdfParameters.TestOnly, deviceB);
        b.UnlockWithVaultKey(key, deviceB);
        b.ApplyRemoteEnvelope(tombstoneEnvelope);
        Assert.Empty(b.List(null, "createdDesc"));

        ApplyResult stale = b.ApplyRemoteEnvelope(oldLiveEnvelope);
        Assert.Equal(ApplyResult.IgnoredOlder, stale);
        Assert.Empty(b.List(null, "createdDesc"));
        Assert.True(b.Get(gen.Record.Id).Tombstone);
    }

    [Fact]
    public void Tombstone_WinsOverNewerLiveCopy()
    {
        string aPath = NewTemp();
        string bPath = NewTemp();
        using var a = new VaultStore(aPath, Words);
        a.Create("shared-master-password", KdfParameters.TestOnly, Guid.NewGuid().ToString());
        GenerationResult gen = a.GenerateAndStore(new GenerationRequest { Mode = GenerateMode.Pair, Domain = "gone.test" });
        byte[] key = a.ExportVaultKey();
        a.Delete(gen.Record.Id);
        byte[] tombstoneEnvelope = a.ReadEnvelope(gen.Record.Id);

        using var b = new VaultStore(bPath, Words);
        b.Create("other-master", KdfParameters.TestOnly, Guid.NewGuid().ToString());
        b.UnlockWithVaultKey(key, Guid.NewGuid().ToString());
        b.ApplyRemoteEnvelope(tombstoneEnvelope);

        HistoryRecord live = b.Get(gen.Record.Id);
        live.Tombstone = false;
        live.Login = "resurrected.login";
        live.Password = "Resurrected-Pass-1!";
        live.Version = 9;
        live.UpdatedAt = DateTimeOffset.UtcNow.ToString("O");
        byte[] newerLive = RecordEnvelope.Seal(key, live);
        ApplyResult blocked = b.ApplyRemoteEnvelope(newerLive);
        Assert.Equal(ApplyResult.IgnoredOlder, blocked);
        Assert.True(b.Get(gen.Record.Id).Version > live.Version);
        Assert.True(b.Get(gen.Record.Id).Tombstone);
        Assert.Empty(b.List(null, "createdDesc"));
    }

    [Fact]
    public void Envelope_RejectsCorruptReservedByteAndMismatch()
    {
        byte[] key = Csprng.GetBytes(32);
        var record = new HistoryRecord
        {
            Id = "11111111-1111-4111-8111-111111111111",
            Version = 1,
            CreatedAt = DateTimeOffset.UtcNow.ToString("O"),
            UpdatedAt = DateTimeOffset.UtcNow.ToString("O"),
            Type = "password",
            Password = "Test-Password-1!",
            Tombstone = false,
            DeviceId = Guid.NewGuid().ToString(),
            Origin = "generated"
        };
        byte[] envelope = RecordEnvelope.Seal(key, record);
        byte[] badReserved = envelope.ToArray();
        badReserved[6] = 1;
        Assert.Throws<CryptographicException>(() => RecordEnvelope.Open(key, badReserved));

        byte[] truncated = envelope[..^1];
        Assert.Throws<CryptographicException>(() => RecordEnvelope.Open(key, truncated));

        Assert.Equal(
            VaultStore.DeterministicConflictId("11111111-1111-4111-8111-111111111111", "abcd"),
            VaultStore.DeterministicConflictId("11111111-1111-4111-8111-111111111111", "ABCD"));
    }

    [Fact]
    public void PresetMatcher_MatchesExactAndWildcard()
    {
        var presets = new List<GeneratorPreset>
        {
            new() { Id = "1", Name = "exact", DomainPattern = "example.com" },
            new() { Id = "2", Name = "wild", DomainPattern = "*.corp.test" }
        };
        Assert.Equal("exact", PresetMatcher.Find(presets, "example.com")?.Name);
        Assert.Equal("wild", PresetMatcher.Find(presets, "sso.corp.test")?.Name);
        Assert.Null(PresetMatcher.Find(presets, "unknown.test"));
    }

    [Fact]
    public async Task LanSync_RejectsBadSas_AndRevokedDevice_AndReplayedHello()
    {
        string hubPath = NewTemp();
        string clientPath = NewTemp();
        using var hubStore = new VaultStore(hubPath, Words);
        hubStore.Create("lan-sec-master-password", KdfParameters.TestOnly, Guid.NewGuid().ToString());
        hubStore.GenerateAndStore(new GenerationRequest { Mode = GenerateMode.Pair, Domain = "sec.test" });

        DeviceIdentity hubIdentity = DeviceIdentityStore.Create("hub", "windows");
        DeviceIdentity clientIdentity = DeviceIdentityStore.Create("client", "android");
        await using var hub = new LanSyncHub(hubStore, hubIdentity, _ => Task.FromResult(true));
        int port = 19000 + RandomNumberGenerator.GetInt32(900);
        await hub.StartAsync(port, CancellationToken.None);

        var client = new LanSyncClient();
        string rejectedToken = hub.StartPairing();
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            client.PairAsync("127.0.0.1", port, rejectedToken, clientIdentity, _ => Task.FromResult(false), (_, _) => { }, CancellationToken.None));
        Assert.Empty(hubStore.ReadDevices().Devices);

        string token = hub.StartPairing();
        byte[]? transferred = null;
        string pin = "";
        await client.PairAsync("127.0.0.1", port, token, clientIdentity, _ => Task.FromResult(true), (key, remotePin) =>
        {
            transferred = key.ToArray();
            pin = remotePin;
        }, CancellationToken.None);

        using var clientStore = new VaultStore(clientPath, Words);
        clientStore.Create("unused-local", KdfParameters.TestOnly, clientIdentity.DeviceId);
        clientStore.UnlockWithVaultKey(transferred!, clientIdentity.DeviceId);

        // Revoke device and confirm sync is denied.
        DeviceDirectory dir = hubStore.ReadDevices();
        dir.Devices.Single(d => d.DeviceId == clientIdentity.DeviceId).Revoked = true;
        hubStore.PersistDevices(dir);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            client.SyncAsync("127.0.0.1", port, pin, clientIdentity, clientStore, CancellationToken.None));

        // Unrevoke and verify stale hello replay is denied.
        dir.Devices.Single(d => d.DeviceId == clientIdentity.DeviceId).Revoked = false;
        hubStore.PersistDevices(dir);
        using var tcp = new System.Net.Sockets.TcpClient();
        await tcp.ConnectAsync("127.0.0.1", port);
        using var ssl = new System.Net.Security.SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
        await ssl.AuthenticateAsClientAsync("SecureGenerator");
        long staleMs = DateTimeOffset.UtcNow.AddMinutes(-15).ToUnixTimeMilliseconds();
        var emptyVec = new Dictionary<string, int>();
        byte[] sig = clientIdentity.Sign(CanonicalVector.HelloPayload(clientIdentity.DeviceId, staleMs, emptyVec));
        await FrameCodec.WriteAsync(ssl, new SyncMessage
        {
            Type = "hello",
            DeviceId = clientIdentity.DeviceId,
            UnixMs = staleMs,
            SignatureB64 = Convert.ToBase64String(sig),
            Versions = emptyVec
        }, CancellationToken.None);
        SyncMessage err = await FrameCodec.ReadAsync<SyncMessage>(ssl, CancellationToken.None);
        Assert.Equal("error", err.Type);
        Assert.Equal("skew", err.Code);
        await hub.StopAsync();
    }

    [Fact]
    public void Tombstone_HidesRecordAndKeepsFile()
    {
        string root = NewTemp();
        using var store = new VaultStore(root, Words);
        store.Create("tombstone-master-password", KdfParameters.TestOnly, Guid.NewGuid().ToString());
        string id = store.GenerateAndStore(new GenerationRequest { Mode = GenerateMode.Password }).Record.Id;
        store.Delete(id);
        Assert.Empty(store.List(null, "createdDesc"));
        Assert.True(File.Exists(Path.Combine(root, "records", id + ".bin")));
        Assert.True(store.Get(id).Tombstone);
    }

    [Fact]
    public void UnknownFormatVersion_IsRejected()
    {
        string root = NewTemp();
        using var store = new VaultStore(root, Words);
        store.Create("format-master-password", KdfParameters.TestOnly, Guid.NewGuid().ToString());
        store.Lock();
        string json = File.ReadAllText(store.HeaderPath).Replace("\"formatVersion\": 1", "\"formatVersion\": 99");
        File.WriteAllText(store.HeaderPath, json);
        Assert.Throws<InvalidOperationException>(() => store.Unlock("format-master-password", Guid.NewGuid().ToString()));
    }

    [Fact]
    public async Task LanSync_TransfersEncryptedRecords()
    {
        string hubPath = NewTemp();
        string clientPath = NewTemp();
        var words = Words;
        using var hubStore = new VaultStore(hubPath, words);
        hubStore.Create("lan-master-password", KdfParameters.TestOnly, Guid.NewGuid().ToString());
        GenerationResult generated = hubStore.GenerateAndStore(new GenerationRequest { Mode = GenerateMode.Pair, Domain = "lan.test" });

        DeviceIdentity hubIdentity = DeviceIdentityStore.Create("hub", "windows");
        DeviceIdentity clientIdentity = DeviceIdentityStore.Create("client", "android");
        var tcs = new TaskCompletionSource<bool>();
        await using var hub = new LanSyncHub(hubStore, hubIdentity, session =>
        {
            tcs.TrySetResult(true);
            return Task.FromResult(true);
        });
        int port = 18000 + RandomNumberGenerator.GetInt32(1000);
        await hub.StartAsync(port, CancellationToken.None);
        string token = hub.StartPairing();

        var client = new LanSyncClient();
        byte[]? transferred = null;
        string pin = "";
        try
        {
            await client.PairAsync("127.0.0.1", port, token, clientIdentity, _ => Task.FromResult(true), (key, remotePin) =>
            {
                transferred = key.ToArray();
                pin = remotePin;
            }, CancellationToken.None);
        }
        catch (Exception ex)
        {
            await Task.Delay(200);
            throw new InvalidOperationException((hub.LastError ?? "no hub error") + " | client: " + ex.Message, ex);
        }

        Assert.True(transferred is not null, hub.LastError ?? "pairing produced no vault key");
        using var clientStore = new VaultStore(clientPath, words);
        clientStore.Create("unused-local-master", KdfParameters.TestOnly, clientIdentity.DeviceId);
        clientStore.UnlockWithVaultKey(transferred!, clientIdentity.DeviceId);

        DeviceDirectory directory = hubStore.ReadDevices();
        Assert.Contains(directory.Devices, device => device.DeviceId == clientIdentity.DeviceId && !device.Revoked);

        await client.SyncAsync("127.0.0.1", port, pin, clientIdentity, clientStore, CancellationToken.None);
        HistoryRecord copied = clientStore.Get(generated.Record.Id);
        Assert.Equal("lan.test", copied.Domain);
        Assert.Equal(generated.Password, copied.Password);

        byte[] wireSample = File.ReadAllBytes(Path.Combine(clientPath, "records", generated.Record.Id + ".bin"));
        Assert.DoesNotContain("lan.test", System.Text.Encoding.UTF8.GetString(wireSample));
        await hub.StopAsync();
    }

    [Fact]
    public async Task LanSync_RejectsConcurrentPairing()
    {
        string hubPath = NewTemp();
        using var hubStore = new VaultStore(hubPath, Words);
        hubStore.Create("lan-busy-master-password", KdfParameters.TestOnly, Guid.NewGuid().ToString());
        DeviceIdentity hubIdentity = DeviceIdentityStore.Create("hub", "windows");
        DeviceIdentity firstIdentity = DeviceIdentityStore.Create("phone-a", "android");
        DeviceIdentity secondIdentity = DeviceIdentityStore.Create("phone-b", "android");
        var holdConfirm = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var confirmStarted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var hub = new LanSyncHub(hubStore, hubIdentity, async _ =>
        {
            confirmStarted.TrySetResult(true);
            return await holdConfirm.Task.ConfigureAwait(false);
        });
        int port = 19100 + RandomNumberGenerator.GetInt32(800);
        await hub.StartAsync(port, CancellationToken.None);
        string token = hub.StartPairing();
        var firstClient = new LanSyncClient();
        Task firstPair = firstClient.PairAsync("127.0.0.1", port, token, firstIdentity, _ => Task.FromResult(true), (_, _) => { }, CancellationToken.None);
        await confirmStarted.Task.WaitAsync(TimeSpan.FromSeconds(10));
        var secondClient = new LanSyncClient();
        InvalidOperationException busy = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            secondClient.PairAsync("127.0.0.1", port, token, secondIdentity, _ => Task.FromResult(true), (_, _) => { }, CancellationToken.None));
        Assert.Contains("already in progress", busy.Message, StringComparison.OrdinalIgnoreCase);
        holdConfirm.TrySetResult(true);
        await firstPair;
        Assert.Contains(hubStore.ReadDevices().Devices, device => device.DeviceId == firstIdentity.DeviceId && !device.Revoked);
        Assert.DoesNotContain(hubStore.ReadDevices().Devices, device => device.DeviceId == secondIdentity.DeviceId);
        await hub.StopAsync();
    }

    private static string NewTemp()
    {
        string path = Path.Combine(Path.GetTempPath(), "sg-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        return path;
    }
}
