namespace SecureGenerator.Core.Sync;

public sealed class SyncMessage
{
    public string Type { get; set; } = "";
    public string? DeviceId { get; set; }
    public long? UnixMs { get; set; }
    public string? SignatureB64 { get; set; }
    public Dictionary<string, int>? Versions { get; set; }
    public List<string>? Ids { get; set; }
    public List<SyncRecordPayload>? Records { get; set; }
    public List<SyncAck>? Accepted { get; set; }
    public string? Code { get; set; }
    public string? Message { get; set; }
    public string? Name { get; set; }
    public string? Platform { get; set; }
    public string? Ed25519PublicB64 { get; set; }
}

public sealed class SyncRecordPayload
{
    public required string Id { get; set; }
    public required int Version { get; set; }
    public required string ContentHash { get; set; }
    public required string EnvelopeB64 { get; set; }
}

public sealed class SyncAck
{
    public required string Id { get; set; }
    public required int Version { get; set; }
}

public sealed class PairingMessage
{
    public string Type { get; set; } = "";
    public string? Token { get; set; }
    public string? DeviceId { get; set; }
    public string? Name { get; set; }
    public string? Platform { get; set; }
    public string? X25519PublicB64 { get; set; }
    public string? Ed25519PublicB64 { get; set; }
    public string? CertificatePinSha256 { get; set; }
    public string? NonceB64 { get; set; }
    public string? Sas { get; set; }
    public bool? Confirmed { get; set; }
    public string? WrapNonceB64 { get; set; }
    public string? WrapCiphertextB64 { get; set; }
    public string? WrapTagB64 { get; set; }
    public string? Code { get; set; }
    public string? Message { get; set; }
}
