namespace SecureGenerator.Core.Crypto;

public sealed class KdfParameters
{
    public string Alg { get; init; } = "argon2id";
    public int SaltLength { get; init; } = 16;
    public int MemoryKiB { get; init; } = 65536;
    public int Iterations { get; init; } = 3;
    public int Parallelism { get; init; } = 1;
    public int HashLength { get; init; } = 32;

    public static KdfParameters Production { get; } = new();

    public static KdfParameters TestOnly { get; } = new()
    {
        MemoryKiB = 8192,
        Iterations = 1,
        Parallelism = 1
    };
}
