using System.Diagnostics;
using System.Text.Json;
using SecureGenerator.Core.Crypto;
using SecureGenerator.Core.Generate;
using SecureGenerator.Core.Model;
using SecureGenerator.Core.Vault;

namespace SecureGenerator.Core.Tools;

public static class VectorExport
{
    public static void Write(string protocolDir)
    {
        Directory.CreateDirectory(Path.Combine(protocolDir, "vectors"));
        byte[] salt = Convert.FromHexString("000102030405060708090a0b0c0d0e0f");
        var sw = Stopwatch.StartNew();
        byte[] productionKek = Argon2Kdf.DeriveKek("vector-master-password", salt, KdfParameters.Production);
        sw.Stop();
        byte[] testKek = Argon2Kdf.DeriveKek("vector-master-password", salt, KdfParameters.TestOnly);
        byte[] vaultKey = Convert.FromHexString("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        var record = new HistoryRecord
        {
            Id = "11111111-1111-1111-1111-111111111111",
            Version = 1,
            CreatedAt = "2026-12-30T00:00:00.0000000Z",
            UpdatedAt = "2026-12-30T00:00:00.0000000Z",
            Type = "pair",
            Login = "maple.river42",
            Password = "Vector-Pass-9!",
            Domain = "example.test",
            Title = "Vector",
            Note = "fixture",
            Tombstone = false,
            DeviceId = "22222222-2222-2222-2222-222222222222",
            Origin = "generated"
        };
        byte[] envelope = RecordEnvelope.Seal(vaultKey, record);
        var wrapped = AesGcmCipher.Encrypt(testKek, vaultKey, AesGcmCipher.Aad("vault-key|1"));

        var payload = new Dictionary<string, object?>
        {
            ["protocol"] = "secure-generator/1",
            ["argon2id"] = new Dictionary<string, object?>
            {
                ["password"] = "vector-master-password",
                ["saltHex"] = Convert.ToHexString(salt).ToLowerInvariant(),
                ["testOnly"] = new Dictionary<string, object?>
                {
                    ["memoryKiB"] = 8192,
                    ["iterations"] = 1,
                    ["parallelism"] = 1,
                    ["kekHex"] = Convert.ToHexString(testKek).ToLowerInvariant()
                },
                ["production"] = new Dictionary<string, object?>
                {
                    ["memoryKiB"] = 65536,
                    ["iterations"] = 3,
                    ["parallelism"] = 1,
                    ["kekHex"] = Convert.ToHexString(productionKek).ToLowerInvariant(),
                    ["measuredMs"] = sw.ElapsedMilliseconds
                }
            },
            ["record"] = record,
            ["vaultKeyHex"] = Convert.ToHexString(vaultKey).ToLowerInvariant(),
            ["envelopeHex"] = Convert.ToHexString(envelope).ToLowerInvariant(),
            ["wrappedVaultKeyTest"] = new Dictionary<string, string>
            {
                ["nonceB64"] = Convert.ToBase64String(wrapped.Nonce),
                ["ciphertextB64"] = Convert.ToBase64String(wrapped.Ciphertext),
                ["tagB64"] = Convert.ToBase64String(wrapped.Tag)
            }
        };

        File.WriteAllText(
            Path.Combine(protocolDir, "vectors", "crypto-v1.json"),
            JsonSerializer.Serialize(payload, JsonOptions.Indented));

        var generator = new CredentialGenerator(WordList.LoadEmbedded());
        try
        {
            generator.GeneratePassword(new PasswordOptions
            {
                Length = 4,
                MinUpper = 2,
                MinLower = 2,
                MinDigits = 2,
                MinSymbols = 2
            });
            throw new InvalidOperationException("Expected impossible password constraints to fail.");
        }
        catch (GeneratorException)
        {
        }

        File.WriteAllText(
            Path.Combine(protocolDir, "vectors", "generator-v1.json"),
            JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["impossiblePassword"] = new { length = 4, minUpper = 2, minLower = 2, minDigits = 2, minSymbols = 2 },
                ["pinLength"] = 6,
                ["loginPrefix"] = "u_",
                ["loginSuffix"] = "_x"
            }, JsonOptions.Indented));
    }
}
