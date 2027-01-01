using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace SecureGenerator.App;

public static class HotkeyService
{
    private const int HotkeyId = 0x5347;
    private static HwndSource? _source;
    private static IntPtr _hwnd;

    public static bool IsRegistered { get; private set; }

    public static bool Register(Window window)
    {
        _hwnd = new WindowInteropHelper(window).EnsureHandle();
        _source = HwndSource.FromHwnd(_hwnd);
        _source?.AddHook(WndProc);
        IsRegistered = RegisterHotKey(_hwnd, HotkeyId, 0x0002 | 0x0004, 0x47);
        return IsRegistered;
    }

    public static void Unregister()
    {
        if (_hwnd != IntPtr.Zero)
        {
            UnregisterHotKey(_hwnd, HotkeyId);
            IsRegistered = false;
        }
    }

    private static IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg == 0x0312 && wParam.ToInt32() == HotkeyId)
        {
            if (System.Windows.Application.Current.MainWindow is MainWindow main)
            {
                main.ShowQuickGenerator();
            }

            handled = true;
        }

        return IntPtr.Zero;
    }

    [DllImport("user32.dll")]
    private static extern bool RegisterHotKey(IntPtr hWnd, int id, uint fsModifiers, uint vk);

    [DllImport("user32.dll")]
    private static extern bool UnregisterHotKey(IntPtr hWnd, int id);
}
