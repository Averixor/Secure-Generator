using System.Buffers.Binary;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using SecureGenerator.Core.Crypto;
using SecureGenerator.Core.Model;
using SecureGenerator.Core.Sync;
using SecureGenerator.Core.Vault;
using SecureGenerator.NativeHost;

namespace SecureGenerator.App;

public sealed class NativePipeServer : IDisposable
{
    private const int MaxFrame = 1024 * 1024;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _loop;

    public NativePipeServer()
    {
        _loop = Task.Run(ListenAsync);
    }

    public void Dispose()
    {
        _cts.Cancel();
    }

    private async Task ListenAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            try
            {
                var security = new PipeSecurity();
                SecurityIdentifier? user = WindowsIdentity.GetCurrent().User;
                if (user is not null)
                {
                    security.AddAccessRule(new PipeAccessRule(user, PipeAccessRights.FullControl, AccessControlType.Allow));
                }

                using var pipe = NamedPipeServerStreamAcl.Create(
                    Program.PipeName,
                    PipeDirection.InOut,
                    1,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    inBufferSize: 0,
                    outBufferSize: 0,
                    pipeSecurity: security);
                await pipe.WaitForConnectionAsync(_cts.Token).ConfigureAwait(false);
                await HandleAsync(pipe, _cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (IOException)
            {
            }
            catch (Exception)
            {
                // Avoid tearing down the listener loop on a malformed client frame.
            }
        }
    }

    private static async Task HandleAsync(NamedPipeServerStream pipe, CancellationToken cancellationToken)
    {
        byte[] header = await ReadExactAsync(pipe, 4, cancellationToken).ConfigureAwait(false);
        int length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length <= 0 || length > MaxFrame)
        {
            throw new InvalidDataException("Invalid native pipe frame length.");
        }

        byte[] payload = await ReadExactAsync(pipe, length, cancellationToken).ConfigureAwait(false);
        object response;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(payload);
            string cmd = doc.RootElement.TryGetProperty("cmd", out JsonElement cmdEl) ? cmdEl.GetString() ?? "" : "";
            response = cmd switch
            {
                "status" => new { ok = true, unlocked = App.Host.Store.IsUnlocked, pending = App.Host.Store.IsUnlocked ? App.Host.Store.PendingIds().Count : 0 },
                "generate" => Generate(doc.RootElement),
                "list" => List(),
                "ids" => Ids(),
                "vaultKey" => VaultKey(),
                "pairStart" => PairStart(),
                "export" => Export(doc.RootElement),
                "exportAll" => ExportAll(),
                "import" => Import(doc.RootElement),
                _ => new { ok = false, error = "unknown_cmd" }
            };
        }
        catch (Exception ex)
        {
            response = new { ok = false, error = ex.GetType().Name };
        }

        byte[] json = JsonSerializer.SerializeToUtf8Bytes(response, JsonOptions.Default);
        byte[] outHeader = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(outHeader, json.Length);
        await pipe.WriteAsync(outHeader, cancellationToken).ConfigureAwait(false);
        await pipe.WriteAsync(json, cancellationToken).ConfigureAwait(false);
        await pipe.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private static object Generate(JsonElement root)
    {
        if (!App.Host.Store.IsUnlocked)
        {
            return new { ok = false, error = "locked" };
        }

        string mode = root.TryGetProperty("mode", out JsonElement modeEl) ? modeEl.GetString() ?? "pair" : "pair";
        var request = new GenerationRequest
        {
            Mode = mode switch
            {
                "login" => GenerateMode.Login,
                "password" => GenerateMode.Password,
                _ => GenerateMode.Pair
            },
            Domain = root.TryGetProperty("domain", out JsonElement domainEl) ? domainEl.GetString() : null
        };
        GenerationResult result = App.Host.Store.GenerateAndStore(request);
        return new { ok = true, id = result.Record.Id, login = result.Login, password = result.Password };
    }

    private static object List()
    {
        if (!App.Host.Store.IsUnlocked)
        {
            return new { ok = false, error = "locked" };
        }

        var records = App.Host.Store.List(null, "createdDesc").Select(record => new
        {
            record.Id,
            record.Version,
            record.Type,
            record.Domain,
            record.Title,
            record.CreatedAt
        });
        return new { ok = true, records };
    }

    private static object Ids()
    {
        if (!App.Host.Store.IsUnlocked)
        {
            return new { ok = false, error = "locked" };
        }

        return new { ok = true, ids = App.Host.Store.VersionVector().Keys.ToArray() };
    }

    private static object VaultKey()
    {
        if (!App.Host.Store.IsUnlocked)
        {
            return new { ok = false, error = "locked" };
        }

        byte[] key = App.Host.Store.ExportVaultKey();
        try
        {
            return new { ok = true, vaultKeyB64 = Convert.ToBase64String(key) };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static object ExportAll()
    {
        if (!App.Host.Store.IsUnlocked)
        {
            return new { ok = false, error = "locked" };
        }

        var records = App.Host.Store.VersionVector().Keys.Select(id =>
        {
            byte[] envelope = App.Host.Store.ReadEnvelope(id);
            return new { id, envelopeB64 = Convert.ToBase64String(envelope), hash = RecordEnvelope.ContentHash(envelope) };
        });
        return new { ok = true, records };
    }

    private static object PairStart()
    {
        if (App.Host.Hub is null)
        {
            return new { ok = false, error = "lan_disabled" };
        }

        return new { ok = true, token = App.Host.Hub.StartPairing(), pin = App.Host.Hub.CertificatePin, port = App.Host.Hub.Port };
    }

    private static object Export(JsonElement root)
    {
        if (!App.Host.Store.IsUnlocked)
        {
            return new { ok = false, error = "locked" };
        }

        string id = root.GetProperty("id").GetString() ?? "";
        byte[] envelope = App.Host.Store.ReadEnvelope(id);
        return new { ok = true, envelopeB64 = Convert.ToBase64String(envelope), hash = RecordEnvelope.ContentHash(envelope) };
    }

    private static object Import(JsonElement root)
    {
        if (!App.Host.Store.IsUnlocked)
        {
            return new { ok = false, error = "locked" };
        }

        byte[] envelope = Convert.FromBase64String(root.GetProperty("envelopeB64").GetString() ?? "");
        ApplyResult result = App.Host.Store.ApplyRemoteEnvelope(envelope);
        return new { ok = true, result = result.ToString() };
    }

    private static async Task<byte[]> ReadExactAsync(Stream stream, int length, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[length];
        int read = 0;
        while (read < length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(read, length - read), cancellationToken).ConfigureAwait(false);
            if (n == 0)
            {
                throw new EndOfStreamException();
            }

            read += n;
        }

        return buffer;
    }
}
