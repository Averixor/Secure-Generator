using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using SecureGenerator.Core.Crypto;
using SecureGenerator.Core.Logging;
using SecureGenerator.Core.Model;
using SecureGenerator.Core.Vault;

namespace SecureGenerator.Core.Sync;

public sealed class PairingSession
{
    public required string Token { get; init; }
    public required string Sas { get; set; }
    public required string RemoteDeviceId { get; set; }
    public required string RemoteName { get; set; }
    public required string RemotePlatform { get; set; }
    public required byte[] Shared { get; init; }
    public required byte[] InitiatorNonce { get; init; }
    public required byte[] ResponderNonce { get; init; }
    public required string RemoteEd25519B64 { get; init; }
    public required string RemoteX25519B64 { get; init; }
    public required string RemotePin { get; init; }
    public bool LocalConfirmed { get; set; }
    public bool RemoteConfirmed { get; set; }
}

public sealed class LanSyncHub : IAsyncDisposable
{
    private readonly VaultStore _store;
    private readonly DeviceIdentity _identity;
    private readonly Func<PairingSession, Task<bool>> _confirmPairing;
    private TcpListener? _listener;
    private CancellationTokenSource? _cts;
    private Task? _loop;
    private string? _pairingToken;
    private DateTimeOffset _pairingExpiresAt;
    private PairingSession? _pending;
    private int _pairingInProgress;
    private static readonly TimeSpan PairingTtl = TimeSpan.FromMinutes(5);
    private const long MaxHelloSkewMs = 5 * 60 * 1000;

    public LanSyncHub(VaultStore store, DeviceIdentity identity, Func<PairingSession, Task<bool>> confirmPairing)
    {
        _store = store;
        _identity = identity;
        _confirmPairing = confirmPairing;
    }

    public bool IsRunning => _listener is not null;
    public int Port { get; private set; }
    public string? PairingToken => _pairingToken;
    public PairingSession? PendingPairing => _pending;
    public string CertificatePin => _identity.CertificatePinSha256;
    public string? LastError { get; private set; }
    public string? LastSyncAt { get; private set; }

    public string StartPairing()
    {
        _pairingToken = Convert.ToHexString(Csprng.GetBytes(8)).ToLowerInvariant();
        _pairingExpiresAt = DateTimeOffset.UtcNow.Add(PairingTtl);
        return _pairingToken;
    }

    public void CancelPairing()
    {
        _pairingToken = null;
        _pairingExpiresAt = DateTimeOffset.MinValue;
        _pending = null;
    }

    public async Task StartAsync(int port, CancellationToken cancellationToken)
    {
        if (_listener is not null)
        {
            return;
        }

        Port = port;
        _cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _listener = new TcpListener(IPAddress.Any, port);
        _listener.Start();
        SafeLog.Info("lan.start", port.ToString());
        _loop = Task.Run(() => AcceptLoopAsync(_cts.Token), _cts.Token);
        await Task.CompletedTask.ConfigureAwait(false);
    }

    public async Task StopAsync()
    {
        _cts?.Cancel();
        _listener?.Stop();
        _listener = null;
        if (_loop is not null)
        {
            try
            {
                await _loop.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }

        SafeLog.Info("lan.stop");
    }

    public async ValueTask DisposeAsync() => await StopAsync().ConfigureAwait(false);

    private async Task AcceptLoopAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested && _listener is not null)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }

            _ = Task.Run(() => HandleClientAsync(client, cancellationToken), cancellationToken);
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken cancellationToken)
    {
        using (client)
        using (var ssl = new SslStream(client.GetStream(), false, ValidateClientCertificate))
        {
            try
            {
                using X509Certificate2 serverCert = _identity.LoadCertificate();
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = serverCert,
                    ClientCertificateRequired = false,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                }, cancellationToken).ConfigureAwait(false);

                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeout.CancelAfter(TimeSpan.FromSeconds(180));
                JsonElement first = await FrameCodec.ReadAsync<JsonElement>(ssl, timeout.Token).ConfigureAwait(false);
                string type = first.GetProperty("type").GetString() ?? "";
                if (type.StartsWith("pair", StringComparison.Ordinal))
                {
                    PairingMessage hello = first.Deserialize<PairingMessage>(JsonOptions.Default)
                                           ?? throw new InvalidOperationException("Invalid pairing frame.");
                    await HandlePairingAsync(ssl, hello, timeout.Token).ConfigureAwait(false);
                }
                else
                {
                    SyncMessage hello = first.Deserialize<SyncMessage>(JsonOptions.Default)
                                        ?? throw new InvalidOperationException("Invalid sync frame.");
                    await HandleSyncAsync(ssl, hello, ssl.RemoteCertificate, timeout.Token).ConfigureAwait(false);
                }
            }
            catch (Exception ex)
            {
                LastError = ex.GetType().Name;
                SafeLog.Info("lan.client.error", LastError);
            }
        }
    }

    private bool ValidateClientCertificate(object sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors)
    {
        _ = sender;
        _ = chain;
        _ = errors;
        // Pairing happens before the device pin is stored. Authorization is enforced
        // later by pairing token + SAS, or by device signature and revocation checks.
        _ = certificate;
        return true;
    }

    private async Task HandlePairingAsync(SslStream ssl, PairingMessage hello, CancellationToken cancellationToken)
    {
        bool tokenOk = false;
        if (_pairingToken is not null && DateTimeOffset.UtcNow <= _pairingExpiresAt && hello.Token is not null)
        {
            byte[] expectedBytes = System.Text.Encoding.UTF8.GetBytes(_pairingToken);
            byte[] actualBytes = System.Text.Encoding.UTF8.GetBytes(hello.Token);
            tokenOk = expectedBytes.Length == actualBytes.Length && CryptographicOperations.FixedTimeEquals(expectedBytes, actualBytes);
        }

        if (hello.Type != "pairHello" || !tokenOk || !_store.IsUnlocked)
        {
            await FrameCodec.WriteAsync(ssl, new PairingMessage { Type = "pairError", Code = "denied", Message = "Pairing is not available." }, cancellationToken).ConfigureAwait(false);
            return;
        }

        if (Interlocked.CompareExchange(ref _pairingInProgress, 1, 0) != 0)
        {
            await FrameCodec.WriteAsync(ssl, new PairingMessage { Type = "pairError", Code = "busy", Message = "Pairing is already in progress." }, cancellationToken).ConfigureAwait(false);
            return;
        }

        try
        {
            await CompletePairingAsync(ssl, hello, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _pending = null;
            Interlocked.Exchange(ref _pairingInProgress, 0);
        }
    }

    private async Task CompletePairingAsync(SslStream ssl, PairingMessage hello, CancellationToken cancellationToken)
    {
        byte[] responderNonce = Csprng.GetBytes(16);
        byte[] initiatorNonce = Convert.FromBase64String(hello.NonceB64 ?? "");
        byte[] remotePublic = Convert.FromBase64String(hello.X25519PublicB64 ?? "");
        if (initiatorNonce.Length != 16 || remotePublic.Length != 32)
        {
            await FrameCodec.WriteAsync(ssl, new PairingMessage { Type = "pairError", Code = "bad_key", Message = "Invalid pairing key or nonce." }, cancellationToken).ConfigureAwait(false);
            return;
        }
        byte[] shared = PairingCrypto.Agree(_identity.X25519Private, remotePublic);
        string sas = PairingCrypto.ComputeSas(shared, initiatorNonce, responderNonce);
        _pending = new PairingSession
        {
            Token = _pairingToken!,
            Sas = sas,
            RemoteDeviceId = hello.DeviceId ?? Guid.NewGuid().ToString(),
            RemoteName = hello.Name ?? "device",
            RemotePlatform = hello.Platform ?? "unknown",
            Shared = shared,
            InitiatorNonce = initiatorNonce,
            ResponderNonce = responderNonce,
            RemoteEd25519B64 = hello.Ed25519PublicB64 ?? "",
            RemoteX25519B64 = hello.X25519PublicB64 ?? "",
            RemotePin = hello.CertificatePinSha256 ?? ""
        };

        await FrameCodec.WriteAsync(ssl, new PairingMessage
        {
            Type = "pairChallenge",
            DeviceId = _identity.DeviceId,
            Name = _identity.Name,
            Platform = _identity.Platform,
            X25519PublicB64 = _identity.X25519PublicB64,
            Ed25519PublicB64 = _identity.Ed25519PublicB64,
            CertificatePinSha256 = _identity.CertificatePinSha256,
            NonceB64 = Convert.ToBase64String(responderNonce),
            Sas = sas
        }, cancellationToken).ConfigureAwait(false);

        bool localOk = await _confirmPairing(_pending).ConfigureAwait(false);
        _pending.LocalConfirmed = localOk;
        PairingMessage remoteConfirm = await FrameCodec.ReadAsync<PairingMessage>(ssl, cancellationToken).ConfigureAwait(false);
        _pending.RemoteConfirmed = remoteConfirm.Type == "pairConfirm" && remoteConfirm.Confirmed == true && remoteConfirm.Sas == sas;
        if (!localOk || !_pending.RemoteConfirmed)
        {
            await FrameCodec.WriteAsync(ssl, new PairingMessage { Type = "pairError", Code = "sas", Message = "Pairing was rejected." }, cancellationToken).ConfigureAwait(false);
            CancelPairing();
            return;
        }

        byte[] vaultKey = _store.ExportVaultKey();
        try
        {
            AesGcmBox wrap = PairingCrypto.WrapVaultKey(shared, initiatorNonce, responderNonce, vaultKey);
            _store.UpdateDevices(directory =>
            {
                directory.Devices.RemoveAll(device => device.DeviceId == _pending.RemoteDeviceId);
                directory.Devices.Add(new DeviceRecord
                {
                    DeviceId = _pending.RemoteDeviceId,
                    Name = _pending.RemoteName,
                    Platform = _pending.RemotePlatform,
                    Ed25519PublicB64 = _pending.RemoteEd25519B64,
                    X25519PublicB64 = _pending.RemoteX25519B64,
                    CertificatePinSha256 = _pending.RemotePin,
                    Revoked = false,
                    PairedAt = DateTimeOffset.UtcNow.ToString("O")
                });
            });
            await FrameCodec.WriteAsync(ssl, new PairingMessage
            {
                Type = "pairComplete",
                WrapNonceB64 = Convert.ToBase64String(wrap.Nonce),
                WrapCiphertextB64 = Convert.ToBase64String(wrap.Ciphertext),
                WrapTagB64 = Convert.ToBase64String(wrap.Tag),
                DeviceId = _identity.DeviceId,
                CertificatePinSha256 = _identity.CertificatePinSha256
            }, cancellationToken).ConfigureAwait(false);
            SafeLog.Info("pair.complete", _pending.RemoteDeviceId);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(vaultKey);
            CancelPairing();
        }
    }

    private async Task HandleSyncAsync(SslStream ssl, SyncMessage hello, X509Certificate? remoteCertificate, CancellationToken cancellationToken)
    {
        if (!_store.IsUnlocked)
        {
            await FrameCodec.WriteAsync(ssl, new SyncMessage { Type = "error", Code = "locked", Message = "Hub vault is locked." }, cancellationToken).ConfigureAwait(false);
            return;
        }

        if (hello.Type != "hello" || hello.DeviceId is null || hello.UnixMs is null || hello.SignatureB64 is null || hello.Versions is null)
        {
            await FrameCodec.WriteAsync(ssl, new SyncMessage { Type = "error", Code = "hello", Message = "Invalid hello." }, cancellationToken).ConfigureAwait(false);
            return;
        }

        long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        if (Math.Abs(nowMs - hello.UnixMs.Value) > MaxHelloSkewMs)
        {
            await FrameCodec.WriteAsync(ssl, new SyncMessage { Type = "error", Code = "skew", Message = "Clock skew too large or replayed hello." }, cancellationToken).ConfigureAwait(false);
            return;
        }

        DeviceDirectory directory = _store.ReadDevices();
        DeviceRecord? device = directory.Devices.FirstOrDefault(item => item.DeviceId == hello.DeviceId);
        if (device is null || device.Revoked)
        {
            await FrameCodec.WriteAsync(ssl, new SyncMessage { Type = "error", Code = "revoked", Message = "Device is not paired." }, cancellationToken).ConfigureAwait(false);
            return;
        }

        if (remoteCertificate is not null)
        {
            using var cert2 = new X509Certificate2(remoteCertificate);
            string pin = Convert.ToHexString(SHA256.HashData(cert2.PublicKey.ExportSubjectPublicKeyInfo())).ToLowerInvariant();
            if (!string.IsNullOrEmpty(device.CertificatePinSha256) && !string.Equals(device.CertificatePinSha256, pin, StringComparison.OrdinalIgnoreCase))
            {
                await FrameCodec.WriteAsync(ssl, new SyncMessage { Type = "error", Code = "pin", Message = "Certificate pin mismatch." }, cancellationToken).ConfigureAwait(false);
                return;
            }
        }

        byte[] payload = CanonicalVector.HelloPayload(hello.DeviceId, hello.UnixMs.Value, hello.Versions);
        if (!DeviceIdentity.Verify(Convert.FromBase64String(device.Ed25519PublicB64), payload, Convert.FromBase64String(hello.SignatureB64)))
        {
            await FrameCodec.WriteAsync(ssl, new SyncMessage { Type = "error", Code = "sig", Message = "Hello signature is invalid." }, cancellationToken).ConfigureAwait(false);
            return;
        }

        Dictionary<string, int> local = _store.VersionVector();
        List<string> localNeed = SyncEngine.MissingOrOutdated(local, hello.Versions);
        await FrameCodec.WriteAsync(ssl, new SyncMessage
        {
            Type = "helloAck",
            DeviceId = _identity.DeviceId,
            Versions = local,
            Ids = localNeed
        }, cancellationToken).ConfigureAwait(false);

        SyncMessage push = await FrameCodec.ReadAsync<SyncMessage>(ssl, cancellationToken).ConfigureAwait(false);
        if (!_store.ReadDevices().Devices.Any(d => d.DeviceId == device.DeviceId && !d.Revoked &&
            d.Ed25519PublicB64 == device.Ed25519PublicB64))
        {
            await FrameCodec.WriteAsync(ssl, new SyncMessage { Type = "error", Code = "revoked" }, cancellationToken).ConfigureAwait(false);
            return;
        }
        var accepted = new List<SyncAck>();
        if (push.Type == "push" && push.Records is not null)
        {
            foreach (SyncRecordPayload record in push.Records)
            {
                SyncEngine.ApplyPayload(_store, record);
                accepted.Add(new SyncAck { Id = record.Id, Version = record.Version });
            }
        }

        List<string> remoteNeed = SyncEngine.MissingOrOutdated(hello.Versions, _store.VersionVector());
        var outgoing = remoteNeed
            .Where(id => File.Exists(Path.Combine(_store.RecordsPath, id + ".bin")))
            .Select(id => SyncEngine.ToPayload(_store, id))
            .ToList();
        await FrameCodec.WriteAsync(ssl, new SyncMessage { Type = "push", Records = outgoing }, cancellationToken).ConfigureAwait(false);
        await FrameCodec.WriteAsync(ssl, new SyncMessage { Type = "ack", Accepted = accepted }, cancellationToken).ConfigureAwait(false);

        LastSyncAt = DateTimeOffset.UtcNow.ToString("O");
        _store.UpdateDevices(current =>
        {
            var active = current.Devices.FirstOrDefault(d => d.DeviceId == device.DeviceId && !d.Revoked);
            if (active != null) active.LastSyncAt = LastSyncAt;
        });
        _store.MarkDelivered(accepted.Select(item => (item.Id, item.Version)).Concat(outgoing.Select(item => (item.Id, item.Version))));
        SafeLog.Info("sync.complete", hello.DeviceId);
    }
}
