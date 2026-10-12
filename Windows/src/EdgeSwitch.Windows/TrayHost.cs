using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Threading;
using Forms = System.Windows.Forms;

namespace EdgeSwitch.Windows;

// A local, non-elevated notification icon. No service, autorun or scheduler registration.
internal sealed class TrayHost : Forms.NativeWindow, IDisposable
{
    private const uint Callback = 0x8000 + 41;
    private readonly uint taskbarCreated = RegisterWindowMessage("TaskbarCreated");
    private readonly Guid iconId = new("74bd6c52-cf8d-45fa-bdfa-81d2366e0443");
    private readonly System.Drawing.Icon icon;
    private readonly QuickPanel panel;
    private readonly Action refresh, main, settings, exit;
    private readonly Dispatcher dispatcher;
    private bool disposed;
    private bool positioning;
    private RectNative lastAnchor;
    private MonitorInfo lastMonitor;
    public bool Available { get; private set; }
    public TrayHost(QuickPanel panel, Action refresh, Action main, Action settings, Action exit)
    {
        this.panel = panel; this.refresh = refresh; this.main = main; this.settings = settings; this.exit = exit;
        dispatcher = panel.Dispatcher;
        icon = System.Drawing.Icon.ExtractAssociatedIcon(Environment.ProcessPath!) ?? throw new IOException("无法加载程序图标");
        CreateHandle(new Forms.CreateParams { Caption = "EdgeSwitch.TrayMessageWindow" }); Add();
        panel.SizeChanged += PanelSizeChanged;
    }
    private NotifyIconData Data() => new()
    {
        Size = (uint)Marshal.SizeOf<NotifyIconData>(), Window = Handle, Id = 1, Flags = 1 | 2 | 4 | 32,
        CallbackMessage = Callback, Icon = icon.Handle, Tip = "EdgeSwitch", Guid = iconId, Info = "", InfoTitle = ""
    };
    private void Add() { var data = Data(); Available = Shell_NotifyIcon(0, ref data); }
    protected override void WndProc(ref Forms.Message message)
    {
        if ((uint)message.Msg == taskbarCreated) { Available = false; if (!disposed) Add(); }
        else if ((uint)message.Msg == Callback)
        {
            var notification = (uint)message.LParam.ToInt64() & 0xffff;
            if (notification is 0x0202 or 0x0400 or 0x0401) dispatcher.BeginInvoke(Toggle);
            else if (notification is 0x0205 or 0x007b) dispatcher.BeginInvoke(Menu);
        }
        base.WndProc(ref message);
    }
    private void Toggle()
    {
        if (Dialogs.Active) return;
        if (panel.IsVisible) { panel.Hide(); return; }
        refresh();
        var identity = new NotifyIconIdentifier { Size = (uint)Marshal.SizeOf<NotifyIconIdentifier>(), Window = Handle, Id = 1, Guid = iconId };
        RectNative anchor;
        if (Shell_NotifyIconGetRect(ref identity, out anchor) != 0)
        { GetCursorPos(out var cursor); anchor = new RectNative { Left = cursor.X, Right = cursor.X + 1, Top = cursor.Y, Bottom = cursor.Y + 1 }; }
        var monitor = MonitorFromRect(ref anchor, 2);
        var info = new MonitorInfo { Size = (uint)Marshal.SizeOf<MonitorInfo>() };
        if (!GetMonitorInfo(monitor, ref info)) { main(); return; }
        var dpi = 96u;
        try { if (GetDpiForMonitor(monitor, 0, out var x, out _) == 0 && x > 0) dpi = x; } catch (DllNotFoundException) { }
        var scale = dpi / 96d;
        panel.MaxHeight = Math.Max(120, (info.Work.Bottom - info.Work.Top - 16) / scale);
        // Position the HWND on the target monitor first so WPF receives the monitor DPI.
        var hwnd = new WindowInteropHelper(panel).EnsureHandle();
        SetWindowPos(hwnd, IntPtr.Zero, anchor.Left, anchor.Top, 0, 0, 0x0001 | 0x0004 | 0x0010);
        panel.Show(); panel.UpdateLayout();
        lastAnchor = anchor; lastMonitor = info;
        PositionPanel(); SetForegroundWindow(hwnd); panel.Activate();
    }
    private void PanelSizeChanged(object sender, SizeChangedEventArgs e)
    {
        if (!disposed && panel.IsVisible && !positioning)
            dispatcher.BeginInvoke(PositionPanel, DispatcherPriority.Loaded);
    }
    private void PositionPanel()
    {
        if (positioning || !panel.IsVisible || lastMonitor.Size == 0) return;
        positioning = true;
        try
        {
            var hwnd = new WindowInteropHelper(panel).Handle;
            var actualDpi = GetDpiForWindow(hwnd); var scale = actualDpi > 0 ? actualDpi / 96d : 1d;
            var anchor = lastAnchor; var info = lastMonitor;
            panel.MaxHeight = Math.Max(120, (info.Work.Bottom - info.Work.Top - 16 * scale) / scale);
            panel.UpdateLayout();
            var width = (int)Math.Ceiling(panel.ActualWidth * scale); var height = (int)Math.Ceiling(panel.ActualHeight * scale);
            var gap = (int)Math.Ceiling(7 * scale);
            var left = (anchor.Left + anchor.Right - width) / 2;
            var top = anchor.Top - height - gap;
            if (anchor.Bottom <= info.Work.Top + gap) top = anchor.Bottom + gap;
            else if (anchor.Right <= info.Work.Left + gap) { left = anchor.Right + gap; top = anchor.Top; }
            else if (anchor.Left >= info.Work.Right - gap) { left = anchor.Left - width - gap; top = anchor.Top; }
            left = Math.Clamp(left, info.Work.Left + gap, Math.Max(info.Work.Left + gap, info.Work.Right - width - gap));
            top = Math.Clamp(top, info.Work.Top + gap, Math.Max(info.Work.Top + gap, info.Work.Bottom - height - gap));
            SetWindowPos(hwnd, new IntPtr(-1), left, top, width, height, 0x0010);
        }
        finally { positioning = false; }
    }
    private void Menu()
    {
        if (Dialogs.Active) return;
        panel.Hide(); var menu = new ContextMenu(); Ui.TrackMenu(menu);
        menu.Items.Add(Ui.Menu("打开 EdgeSwitch", main)); menu.Items.Add(Ui.Menu("设置…", settings));
        menu.Items.Add(new Separator()); menu.Items.Add(Ui.Menu("退出（保留规则）", exit));
        SetForegroundWindow(Handle); menu.IsOpen = true;
    }
    public void Dispose()
    {
        if (disposed) return; disposed = true;
        panel.SizeChanged -= PanelSizeChanged;
        var data = Data(); Shell_NotifyIcon(2, ref data); Available = false; DestroyHandle(); icon.Dispose();
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NotifyIconData
    {
        public uint Size; public IntPtr Window; public uint Id, Flags, CallbackMessage; public IntPtr Icon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string Tip;
        public uint State, StateMask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Info;
        public uint TimeoutOrVersion;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string InfoTitle;
        public uint InfoFlags; public Guid Guid; public IntPtr BalloonIcon;
    }
    [StructLayout(LayoutKind.Sequential)] private struct NotifyIconIdentifier { public uint Size; public IntPtr Window; public uint Id; public Guid Guid; }
    [StructLayout(LayoutKind.Sequential)] private struct RectNative { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] private struct PointNative { public int X, Y; }
    [StructLayout(LayoutKind.Sequential)] private struct MonitorInfo { public uint Size; public RectNative Monitor, Work; public uint Flags; }
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool Shell_NotifyIcon(uint operation, ref NotifyIconData data);
    [DllImport("shell32.dll")] private static extern int Shell_NotifyIconGetRect(ref NotifyIconIdentifier identifier, out RectNative rectangle);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern uint RegisterWindowMessage(string name);
    [DllImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetCursorPos(out PointNative point);
    [DllImport("user32.dll")] private static extern IntPtr MonitorFromRect(ref RectNative rectangle, uint flags);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetMonitorInfo(IntPtr monitor, ref MonitorInfo info);
    [DllImport("shcore.dll")] private static extern int GetDpiForMonitor(IntPtr monitor, int type, out uint x, out uint y);
    [DllImport("user32.dll")] private static extern uint GetDpiForWindow(IntPtr window);
    [DllImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool SetWindowPos(IntPtr window, IntPtr after, int x, int y, int width, int height, uint flags);
    [DllImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool SetForegroundWindow(IntPtr window);
}
