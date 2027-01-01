using SecureGenerator.Core.Crypto;
using SecureGenerator.Core.Vault;

namespace SecureGenerator.Core.Sync;

public sealed class SyncEngine
{
    public static List<string> MissingOrOutdated(Dictionary<string, int> local, Dictionary<string, int> remote)
    {
        var need = new List<string>();
        foreach (var pair in remote)
        {
            if (!local.TryGetValue(pair.Key, out int version) || version < pair.Value)
            {
                need.Add(pair.Key);
            }
        }

        return need;
    }

    public static SyncRecordPayload ToPayload(VaultStore store, string id)
    {
        byte[] envelope = store.ReadEnvelope(id);
        var header = RecordEnvelope.ReadHeader(envelope);
        return new SyncRecordPayload
        {
            Id = header.Id,
            Version = header.RecordVersion,
            ContentHash = RecordEnvelope.ContentHash(envelope),
            EnvelopeB64 = Convert.ToBase64String(envelope)
        };
    }

    public static ApplyResult ApplyPayload(VaultStore store, SyncRecordPayload payload)
    {
        byte[] envelope = Convert.FromBase64String(payload.EnvelopeB64);
        string hash = RecordEnvelope.ContentHash(envelope);
        if (!string.Equals(hash, payload.ContentHash, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("Record content hash mismatch.");
        }

        var header = RecordEnvelope.ReadHeader(envelope);
        if (!string.Equals(header.Id, payload.Id, StringComparison.OrdinalIgnoreCase) || header.RecordVersion != payload.Version)
        {
            throw new InvalidOperationException("Record metadata does not match envelope header.");
        }

        return store.ApplyRemoteEnvelope(envelope);
    }
}
