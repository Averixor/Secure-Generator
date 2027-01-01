using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SecureGenerator.Core.Crypto;
using SecureGenerator.Core.Vault;

namespace SecureGenerator.Core.Sync;

public sealed class LanSyncClient
{
    public async Task PairAsync(
        string host,
        int port,
        string token,
        DeviceIdentity identity,
        Func<string, Task<bool>> confirmSas,
        Action<byte[], string> onVaultKey,
        CancellationToken cancellationToken)
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(host, port, cancellationToken).ConfigureAwait(false);
        using var ssl = new SslStream(tcp.GetStream(), false);
        using X509Certificate2 clientCert = identity.LoadCertificate();
        await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "SecureGenerator",
            ClientCertificates = [clientCert],
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            RemoteCertificateValidationCallback = (_, _, _, _) => true
        }, cancellationToken).ConfigureAwait(false);

        byte[] nonce = Csprng.GetBytes(16);
        await FrameCodec.WriteAsync(ssl, new PairingMessage
        {
            Type = "pairHello",
            Token = token,
            DeviceId = identity.DeviceId,
            Name = identity.Name,
            Platform = identity.Platform,
            X25519PublicB64 = identity.X25519PublicB64,
            Ed25519PublicB64 = identity.Ed25519PublicB64,
            CertificatePinSha256 = identity.CertificatePinSha256,
            NonceB64 = Convert.ToBase64String(nonce)
        }, cancellationToken).ConfigureAwait(false);

        PairingMessage challenge = await FrameCodec.ReadAsync<PairingMessage>(ssl, cancellationToken).ConfigureAwait(false);
        if (challenge.Type != "pairChallenge" || challenge.X25519PublicB64 is null || challenge.NonceB64 is null || challenge.Sas is null)
        {
            throw new InvalidOperationException(challenge.Message ?? "Pairing challenge failed.");
        }

        byte[] shared = PairingCrypto.Agree(identity.X25519Private, Convert.FromBase64String(challenge.X25519PublicB64));
        byte[] responderNonce = Convert.FromBase64String(challenge.NonceB64);
        string sas = PairingCrypto.ComputeSas(shared, nonce, responderNonce);
        if (!string.Equals(sas, challenge.Sas, StringComparison.Ordinal))
        {
            throw new InvalidOperationException("SAS mismatch.");
        }

        bool confirmed = await confirmSas(sas).ConfigureAwait(false);
        await FrameCodec.WriteAsync(ssl, new PairingMessage { Type = "pairConfirm", Confirmed = confirmed, Sas = sas }, cancellationToken).ConfigureAwait(false);
        PairingMessage complete = await FrameCodec.ReadAsync<PairingMessage>(ssl, cancellationToken).ConfigureAwait(false);
        if (!confirmed || complete.Type != "pairComplete")
        {
            throw new InvalidOperationException(complete.Message ?? "Pairing rejected.");
        }

        var box = new AesGcmBox
        {
            Nonce = Convert.FromBase64String(complete.WrapNonceB64 ?? ""),
            Ciphertext = Convert.FromBase64String(complete.WrapCiphertextB64 ?? ""),
            Tag = Convert.FromBase64String(complete.WrapTagB64 ?? "")
        };
        byte[] vaultKey = PairingCrypto.UnwrapVaultKey(shared, nonce, responderNonce, box);
        onVaultKey(vaultKey, complete.CertificatePinSha256 ?? "");
        CryptographicOperations.ZeroMemory(vaultKey);
    }

    public async Task SyncAsync(
        string host,
        int port,
        string expectedPin,
        DeviceIdentity identity,
        VaultStore store,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(expectedPin))
        {
            throw new InvalidOperationException("Hub certificate pin is missing. Pair this device first.");
        }

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(host, port, cancellationToken).ConfigureAwait(false);
        using var ssl = new SslStream(tcp.GetStream(), false);
        using X509Certificate2 clientCert = identity.LoadCertificate();
        await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "SecureGenerator",
            ClientCertificates = [clientCert],
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            RemoteCertificateValidationCallback = (_, cert, _, _) => PinMatches(cert, expectedPin)
        }, cancellationToken).ConfigureAwait(false);

        Dictionary<string, int> versions = store.VersionVector();
        long unixMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        byte[] signature = identity.Sign(CanonicalVector.HelloPayload(identity.DeviceId, unixMs, versions));
        await FrameCodec.WriteAsync(ssl, new SyncMessage
        {
            Type = "hello",
            DeviceId = identity.DeviceId,
            UnixMs = unixMs,
            SignatureB64 = Convert.ToBase64String(signature),
            Versions = versions,
            Name = identity.Name,
            Platform = identity.Platform,
            Ed25519PublicB64 = identity.Ed25519PublicB64
        }, cancellationToken).ConfigureAwait(false);

        SyncMessage ack = await FrameCodec.ReadAsync<SyncMessage>(ssl, cancellationToken).ConfigureAwait(false);
        if (ack.Type != "helloAck")
        {
            throw new InvalidOperationException(ack.Message ?? "Sync hello failed.");
        }

        var outgoing = new List<SyncRecordPayload>();
        foreach (string id in store.PendingIds())
        {
            if (File.Exists(Path.Combine(store.RecordsPath, id + ".bin")))
            {
                outgoing.Add(SyncEngine.ToPayload(store, id));
            }
        }

        if (ack.Ids is not null)
        {
            foreach (string id in ack.Ids)
            {
                if (outgoing.All(item => item.Id != id) && File.Exists(Path.Combine(store.RecordsPath, id + ".bin")))
                {
                    outgoing.Add(SyncEngine.ToPayload(store, id));
                }
            }
        }

        await FrameCodec.WriteAsync(ssl, new SyncMessage { Type = "push", Records = outgoing }, cancellationToken).ConfigureAwait(false);
        SyncMessage remotePush = await FrameCodec.ReadAsync<SyncMessage>(ssl, cancellationToken).ConfigureAwait(false);
        if (remotePush.Records is not null)
        {
            foreach (SyncRecordPayload record in remotePush.Records)
            {
                SyncEngine.ApplyPayload(store, record);
            }
        }

        SyncMessage done = await FrameCodec.ReadAsync<SyncMessage>(ssl, cancellationToken).ConfigureAwait(false);
        if (done.Accepted is not null)
        {
            store.MarkSynced(done.Accepted.Select(static item => item.Id).Concat(outgoing.Select(static item => item.Id)));
        }
    }

    private static bool PinMatches(X509Certificate? certificate, string expectedPin)
    {
        if (certificate is null)
        {
            return false;
        }

        using var cert2 = new X509Certificate2(certificate);
        string pin = Convert.ToHexString(SHA256.HashData(cert2.PublicKey.ExportSubjectPublicKeyInfo())).ToLowerInvariant();
        return string.Equals(pin, expectedPin, StringComparison.OrdinalIgnoreCase);
    }
}
