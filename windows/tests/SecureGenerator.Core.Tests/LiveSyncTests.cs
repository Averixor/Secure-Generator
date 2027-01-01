using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using SecureGenerator.App;
using SecureGenerator.Core.Crypto;
using SecureGenerator.Core.Model;
using SecureGenerator.Core.Sync;
using Xunit;

namespace SecureGenerator.Core.Tests;

[Collection("Window")]
public class LiveSyncTests
{
    private sealed class LiveFactAttribute : FactAttribute
    {
        public LiveFactAttribute()
        {
            if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("SG_LIVE_ROOT")))
                Skip = "Requires isolated emulator and Chrome integration environment";
        }
    }

    [LiveFact]
    public async Task ThreeClients()
    {
        string? root = Environment.GetEnvironmentVariable("SG_LIVE_ROOT");
        ArgumentException.ThrowIfNullOrEmpty(root);
        Assert.Empty(Process.GetProcessesByName("SecureGenerator"));
        string run = Guid.NewGuid().ToString("N");
        var previous = Environment.GetEnvironmentVariable("SG_VAULT_PATH");
        Environment.SetEnvironmentVariable("SG_VAULT_PATH", Path.Combine(Path.GetTempPath(),"sg-sync-"+run));
        await using var host = new AppHost();
        Environment.SetEnvironmentVariable("SG_VAULT_PATH", previous);
        typeof(SecureGenerator.App.App).GetProperty("Host")!.SetValue(null, host);
        var store = host.Store;
        store.Create(Guid.NewGuid().ToString(), KdfParameters.Production, host.Identity.DeviceId);
        var request = GenerationRequest.ForLevels(2,0);
        request.Domain = run+"win";
        var win = store.GenerateAndStore(request).Record;
        request.Domain = run+"race";
        var race = store.GenerateAndStore(request).Record;
        request.Domain = run+"removed";
        var removed = store.GenerateAndStore(request).Record;
        using var pipe = new NativePipeServer();
        bool allow = false;
        await using var hub = new LanSyncHub(store, host.Identity, session =>
            Task.FromResult(allow && session.RemotePlatform == "android" && session.Sas.Length > 0));
        // Drive the real TLS handler on loopback only, without LAN exposure.
        var handle = (Func<TcpClient,CancellationToken,Task>)typeof(LanSyncHub)
            .GetMethod("HandleClientAsync",BindingFlags.Instance | BindingFlags.NonPublic)!
            .CreateDelegate(typeof(Func<TcpClient,CancellationToken,Task>),hub);
        using var listener = new TcpListener(IPAddress.Loopback,0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port.ToString();
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(6));
        async Task Serve()
        {
            while (!timeout.IsCancellationRequested)
                _ = handle(await listener.AcceptTcpClientAsync(timeout.Token),timeout.Token);
        }
        var serving = Serve();
        async Task Run(string stage, string exe, params string[] args)
        {
            var info = new ProcessStartInfo(exe) { UseShellExecute=false, CreateNoWindow=true, RedirectStandardOutput=true, RedirectStandardError=true };
            foreach(var arg in args) info.ArgumentList.Add(arg);
            using var p = Process.Start(info)!;
            var stdout = p.StandardOutput.ReadToEndAsync();
            var stderr = p.StandardError.ReadToEndAsync();
            await p.WaitForExitAsync(timeout.Token);
            var output = await stdout;
            Assert.True(p.ExitCode == 0 && output.Contains("PASS"), stage+" "+output+" "+await stderr);
        }
        string? serial = Environment.GetEnvironmentVariable("SG_USB_QA");
        async Task MapUsb(bool create)
        {
            var info = new ProcessStartInfo("adb") { UseShellExecute=false, CreateNoWindow=true };
            foreach (string arg in new[]{"-s",serial!,"reverse",create ? "--no-rebind" : "--remove","tcp:"+port})
                info.ArgumentList.Add(arg);
            if (create) info.ArgumentList.Add("tcp:"+port);
            using var process = Process.Start(info)!;
            await process.WaitForExitAsync();
            Assert.Equal(0,process.ExitCode);
        }
        Task Android(string action) => Run(action,"adb","-s",serial ?? "emulator-5554","shell","am","instrument","--user","0","-w",
            "-e","usb",serial == null ? "false" : "true",
            "-e","run",run,"-e","port",port,"-e","action",action,"-e","pin",hub.CertificatePin,
            "-e","token",action is "pair" or "reject" ? hub.StartPairing() : "unused",
            "com.averixor.securegenerator.qa/com.averixor.securegenerator.SyncCheck");
        Task Chrome(string phase) => Run(phase,"pwsh","-NoProfile","-File",Path.Combine(root,"tests","chrome-sync.ps1"),run,phase,win.Id);
        HistoryRecord Find(string tag) => store.List(run,"createdDesc").Single(r=>r.Domain==run+tag);
        if (serial != null) await MapUsb(true);
        try
        {
            await Android("reject");
            Assert.Empty(store.ReadDevices().Devices);
            allow=true;
            await Android("pair");
            Assert.Equal(10,Find("android").Login!.Length);
            await Chrome("create");
            Assert.Equal("chrome-edit",Find("chrome").Title);
            store.UpdateMetadata(win.Id,win.Domain,"win-edit",null);
            // Stop the endpoint, then reopen the same port after the process restart.
            store.UpdateMetadata(race.Id,race.Domain,"desktop-version",null);
            store.Delete(removed.Id);
            listener.Stop();
            try { await serving; } catch (SocketException) { } catch (ObjectDisposedException) { }
            await Android("offline");
            using var restarted = new TcpListener(IPAddress.Loopback,int.Parse(port));
            restarted.Start();
            async Task Resume()
            {
                while (!timeout.IsCancellationRequested)
                    _ = handle(await restarted.AcceptTcpClientAsync(timeout.Token),timeout.Token);
            }
            var resumed = Resume();
            await Android("resume");
            Assert.Equal("android-edit",Find("android").Title);
            Assert.Equal(5,store.List(run,"createdDesc").Count);
            await Chrome("delete");
            store.Delete(win.Id);
            await Android("verify");
            var devices = store.ReadDevices();
            devices.Devices.Single().Revoked=true;
            store.PersistDevices(devices);
            await Android("revoked");
            Assert.Equal(3,store.List(run,"createdDesc").Count);
            await timeout.CancelAsync();
            try { await resumed; } catch (OperationCanceledException) { }
        }
        finally { await timeout.CancelAsync(); if (serial != null) await MapUsb(false); }
    }
}
