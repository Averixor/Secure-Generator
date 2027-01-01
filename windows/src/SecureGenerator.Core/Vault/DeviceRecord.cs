namespace SecureGenerator.Core.Vault;

public sealed class DeviceRecord
{
    public required string DeviceId { get; set; }
    public required string Name { get; set; }
    public required string Platform { get; set; }
    public required string Ed25519PublicB64 { get; set; }
    public required string X25519PublicB64 { get; set; }
    public required string CertificatePinSha256 { get; set; }
    public required bool Revoked { get; set; }
    public string? LastSyncAt { get; set; }
    public required string PairedAt { get; set; }
}

public sealed class DeviceDirectory
{
    public List<DeviceRecord> Devices { get; set; } = [];
}

public sealed class SyncQueue
{
    public List<string> PendingIds { get; set; } = [];
}

public sealed class AppSettings
{
    public string Language { get; set; } = "uk";
    public string Theme { get; set; } = "system";
    public int AutoLockSeconds { get; set; } = 300;
    public int ClipboardClearSeconds { get; set; } = 30;
    public string Hotkey { get; set; } = "Ctrl+Shift+G";
    public bool Autostart { get; set; }
    public bool LanServerEnabled { get; set; }
    public int LanPort { get; set; } = 17843;
    public string VaultPath { get; set; } = "";
    public bool BiometricUnlock { get; set; } = true;
}
