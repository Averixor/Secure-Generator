using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using SecureGenerator.Core.Clipboard;

namespace SecureGenerator.App;

public sealed class WindowsClipboard
{
    private string? _expected;
    private uint _sequence;
    private bool _hasOwnedCopy;
    private CancellationTokenSource? _cts;

    public int ClearAfterSeconds { get; set; } = 30;

    public void Copy(string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return;
        }

        try
        {
            var data = new System.Windows.DataObject();
            var marker = Guid.NewGuid().ToString("N");
            data.SetData("SecureGenerator.CopyId", new MemoryStream(System.Text.Encoding.ASCII.GetBytes(marker)));
            data.SetText(value);
            // Tell Windows Clipboard History (Win+V), cloud sync, and monitors to exclude this secret.
            data.SetData("ExcludeClipboardContentFromMonitorProcessing", new MemoryStream([1, 0, 0, 0]));
            data.SetData("CanIncludeInClipboardHistory", new MemoryStream([0, 0, 0, 0]));
            data.SetData("CanUploadToCloudClipboard", new MemoryStream([0, 0, 0, 0]));
            System.Windows.Clipboard.SetDataObject(data, copy: true);
            _hasOwnedCopy = false;
            _expected = null;
            _sequence = GetClipboardSequenceNumber();
            if (System.Windows.Clipboard.GetData("SecureGenerator.CopyId") is not MemoryStream bytes ||
                System.Text.Encoding.ASCII.GetString(bytes.ToArray()) != marker) return;
            _expected = value;
            _hasOwnedCopy = true;
            _cts?.Cancel();
            _cts = new CancellationTokenSource();
            _ = ClearLaterAsync(_cts.Token);
        }
        catch (ExternalException)
        {
            // Clipboard temporarily locked by another process; do not record fake ownership.
        }
    }

    public void TryClearIfOwnedNow()
    {
        _cts?.Cancel();
        ClearIfOwnedInternal();
    }

    private async Task ClearLaterAsync(CancellationToken cancellationToken)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(Math.Max(5, ClearAfterSeconds)), cancellationToken).ConfigureAwait(true);
            ClearIfOwnedInternal();
        }
        catch (TaskCanceledException)
        {
        }
    }

    private void ClearIfOwnedInternal()
    {
        if (!_hasOwnedCopy)
        {
            return;
        }

        try
        {
            uint sequenceNow = GetClipboardSequenceNumber();
            string? current = System.Windows.Clipboard.ContainsText() ? System.Windows.Clipboard.GetText() : null;
            ClipboardClearDecision decision = ClipboardClearPolicy.Decide(true, _sequence, sequenceNow, _expected, current);
            if (decision.ShouldClear && OpenClipboard(IntPtr.Zero))
            {
                try
                {
                    if (GetClipboardSequenceNumber() == _sequence) EmptyClipboard();
                }
                finally { CloseClipboard(); }
            }
        }
        catch (ExternalException)
        {
            // Ownership cannot be verified right now; leave clipboard unchanged.
        }
        finally
        {
            _hasOwnedCopy = false;
            _expected = null;
        }
    }

    [DllImport("user32.dll")]
    private static extern bool OpenClipboard(IntPtr owner);
    [DllImport("user32.dll")]
    private static extern bool EmptyClipboard();
    [DllImport("user32.dll")]
    private static extern bool CloseClipboard();
    [DllImport("user32.dll")]
    private static extern uint GetClipboardSequenceNumber();
}
