using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using NSec.Cryptography;
using SecureGenerator.Core.IO;
using SecureGenerator.Core.Model;

namespace SecureGenerator.Core.Crypto;

public sealed class DeviceIdentity
{
    public required string DeviceId { get; init; }
    public required string Name { get; set; }
    public required string Platform { get; init; }
    public required byte[] Ed25519Private { get; init; }
    public required byte[] Ed25519Public { get; init; }
    public required byte[] X25519Private { get; init; }
    public required byte[] X25519Public { get; init; }
    public required byte[] CertificatePfx { get; init; }
    public required string CertificatePinSha256 { get; init; }

    public string Ed25519PublicB64 => Convert.ToBase64String(Ed25519Public);
    public string X25519PublicB64 => Convert.ToBase64String(X25519Public);

    public byte[] Sign(byte[] data)
    {
        var algorithm = SignatureAlgorithm.Ed25519;
        using Key key = Key.Import(algorithm, Ed25519Private, KeyBlobFormat.RawPrivateKey, new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport });
        return algorithm.Sign(key, data);
    }

    public static bool Verify(byte[] publicKey, byte[] data, byte[] signature)
    {
        var algorithm = SignatureAlgorithm.Ed25519;
        NSec.Cryptography.PublicKey key = NSec.Cryptography.PublicKey.Import(algorithm, publicKey, KeyBlobFormat.RawPublicKey);
        return algorithm.Verify(key, data, signature);
    }

    public X509Certificate2 LoadCertificate()
    {
        return X509CertificateLoader.LoadPkcs12(
            CertificatePfx,
            password: null,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.PersistKeySet);
    }
}

public static class DeviceIdentityStore
{
    public static DeviceIdentity LoadOrCreate(string path, string name, string platform)
    {
        if (File.Exists(path))
        {
            return Load(path);
        }

        DeviceIdentity identity = Create(name, platform);
        Save(path, identity);
        return identity;
    }

    public static DeviceIdentity Create(string name, string platform)
    {
        var ed = SignatureAlgorithm.Ed25519;
        using Key edKey = Key.Create(ed, new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport });
        var xd = KeyAgreementAlgorithm.X25519;
        using Key xKey = Key.Create(xd, new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport });

        using RSA rsa = RSA.Create(2048);
        var request = new CertificateRequest($"CN=SecureGenerator-{Guid.NewGuid():N}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        using X509Certificate2 cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10));
        byte[] pin = SHA256.HashData(cert.PublicKey.ExportSubjectPublicKeyInfo());

        return new DeviceIdentity
        {
            DeviceId = Guid.NewGuid().ToString(),
            Name = name,
            Platform = platform,
            Ed25519Private = edKey.Export(KeyBlobFormat.RawPrivateKey),
            Ed25519Public = edKey.PublicKey.Export(KeyBlobFormat.RawPublicKey),
            X25519Private = xKey.Export(KeyBlobFormat.RawPrivateKey),
            X25519Public = xKey.PublicKey.Export(KeyBlobFormat.RawPublicKey),
            CertificatePfx = cert.Export(X509ContentType.Pfx),
            CertificatePinSha256 = Convert.ToHexString(pin).ToLowerInvariant()
        };
    }

    public static void Save(string path, DeviceIdentity identity)
    {
        var dto = new IdentityDto
        {
            DeviceId = identity.DeviceId,
            Name = identity.Name,
            Platform = identity.Platform,
            Ed25519PrivateB64 = Convert.ToBase64String(identity.Ed25519Private),
            Ed25519PublicB64 = Convert.ToBase64String(identity.Ed25519Public),
            X25519PrivateB64 = Convert.ToBase64String(identity.X25519Private),
            X25519PublicB64 = Convert.ToBase64String(identity.X25519Public),
            CertificatePfxB64 = Convert.ToBase64String(identity.CertificatePfx),
            CertificatePinSha256 = identity.CertificatePinSha256
        };
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(dto, JsonOptions.Default);
        byte[] protectedBytes = ProtectedData.Protect(json, optionalEntropy: null, DataProtectionScope.CurrentUser);
        AtomicFile.WriteAllBytes(path, protectedBytes);
        CryptographicOperations.ZeroMemory(json);
    }

    public static DeviceIdentity Load(string path)
    {
        byte[] protectedBytes = File.ReadAllBytes(path);
        byte[] json = ProtectedData.Unprotect(protectedBytes, optionalEntropy: null, DataProtectionScope.CurrentUser);
        try
        {
            IdentityDto dto = JsonSerializer.Deserialize<IdentityDto>(json, JsonOptions.Default)
                              ?? throw new InvalidOperationException("Device identity is invalid.");
            return new DeviceIdentity
            {
                DeviceId = dto.DeviceId,
                Name = dto.Name,
                Platform = dto.Platform,
                Ed25519Private = Convert.FromBase64String(dto.Ed25519PrivateB64),
                Ed25519Public = Convert.FromBase64String(dto.Ed25519PublicB64),
                X25519Private = Convert.FromBase64String(dto.X25519PrivateB64),
                X25519Public = Convert.FromBase64String(dto.X25519PublicB64),
                CertificatePfx = Convert.FromBase64String(dto.CertificatePfxB64),
                CertificatePinSha256 = dto.CertificatePinSha256
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(json);
        }
    }

    private sealed class IdentityDto
    {
        public string DeviceId { get; set; } = "";
        public string Name { get; set; } = "";
        public string Platform { get; set; } = "";
        public string Ed25519PrivateB64 { get; set; } = "";
        public string Ed25519PublicB64 { get; set; } = "";
        public string X25519PrivateB64 { get; set; } = "";
        public string X25519PublicB64 { get; set; } = "";
        public string CertificatePfxB64 { get; set; } = "";
        public string CertificatePinSha256 { get; set; } = "";
    }
}

public static class PairingCrypto
{
    public static byte[] Agree(byte[] localPrivate, byte[] remotePublic)
    {
        var algorithm = KeyAgreementAlgorithm.X25519;
        using Key key = Key.Import(algorithm, localPrivate, KeyBlobFormat.RawPrivateKey, new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport });
        NSec.Cryptography.PublicKey remote = NSec.Cryptography.PublicKey.Import(algorithm, remotePublic, KeyBlobFormat.RawPublicKey);
        using SharedSecret secret = algorithm.Agree(key, remote, new SharedSecretCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport })
                                    ?? throw new CryptographicException("X25519 agreement failed.");
        return secret.Export(SharedSecretBlobFormat.RawSharedSecret);
    }

    public static byte[] Hkdf(byte[] ikm, byte[] salt, string info, int length)
    {
        return HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, length, salt, Encoding.UTF8.GetBytes(info));
    }

    public static string ComputeSas(byte[] shared, byte[] initiatorNonce, byte[] responderNonce)
    {
        byte[] salt = initiatorNonce.Concat(responderNonce).ToArray();
        byte[] prk = Hkdf(shared, salt, "sg-pair-v1", 32);
        byte[] sasBytes = Hkdf(prk, salt, "sas", 4);
        uint value = ((uint)sasBytes[0] << 24) | ((uint)sasBytes[1] << 16) | ((uint)sasBytes[2] << 8) | sasBytes[3];
        return (value % 1_000_000).ToString("D6");
    }

    public static AesGcmBox WrapVaultKey(byte[] shared, byte[] initiatorNonce, byte[] responderNonce, byte[] vaultKey)
    {
        byte[] salt = initiatorNonce.Concat(responderNonce).ToArray();
        byte[] prk = Hkdf(shared, salt, "sg-pair-v1", 32);
        byte[] wrapKey = Hkdf(prk, salt, "vault-transfer", 32);
        try
        {
            return AesGcmCipher.Encrypt(wrapKey, vaultKey, AesGcmCipher.Aad("vault-transfer|1"));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrapKey);
            CryptographicOperations.ZeroMemory(prk);
        }
    }

    public static byte[] UnwrapVaultKey(byte[] shared, byte[] initiatorNonce, byte[] responderNonce, AesGcmBox box)
    {
        byte[] salt = initiatorNonce.Concat(responderNonce).ToArray();
        byte[] prk = Hkdf(shared, salt, "sg-pair-v1", 32);
        byte[] wrapKey = Hkdf(prk, salt, "vault-transfer", 32);
        try
        {
            return AesGcmCipher.Decrypt(wrapKey, box, AesGcmCipher.Aad("vault-transfer|1"));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrapKey);
            CryptographicOperations.ZeroMemory(prk);
        }
    }
}
