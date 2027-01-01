using SecureGenerator.Core.Crypto;

namespace SecureGenerator.Core.Vault;

public sealed class VaultHeader
{
    public string Protocol { get; set; } = "secure-generator/1";
    public int FormatVersion { get; set; } = 1;
    public KdfHeader Kdf { get; set; } = new();
    public WrappedKeyHeader WrappedVaultKey { get; set; } = new();
    public string CreatedAt { get; set; } = DateTimeOffset.UtcNow.ToString("O");
}

public sealed class KdfHeader
{
    public string Alg { get; set; } = "argon2id";
    public string SaltB64 { get; set; } = "";
    public int MemoryKiB { get; set; }
    public int Iterations { get; set; }
    public int Parallelism { get; set; }
    public int HashLength { get; set; } = 32;

    public KdfParameters ToParameters() => new()
    {
        Alg = Alg,
        MemoryKiB = MemoryKiB,
        Iterations = Iterations,
        Parallelism = Parallelism,
        HashLength = HashLength
    };
}

public sealed class WrappedKeyHeader
{
    public string NonceB64 { get; set; } = "";
    public string CiphertextB64 { get; set; } = "";
    public string TagB64 { get; set; } = "";
}
