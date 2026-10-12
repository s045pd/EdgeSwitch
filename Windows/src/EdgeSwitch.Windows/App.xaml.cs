using System.Security.Principal;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace EdgeSwitch.Windows;

public partial class App : Application
{
    private Mutex? mutex;
    private EventWaitHandle? wake;
    private RegisteredWaitHandle? wakeRegistration;
    private AppModel? model;
    private MainWindow? main;
    private QuickPanel? quick;
    private TrayHost? tray;
    internal static ImageSource AppIcon() => BitmapFrame.Create(new Uri("pack://application:,,,/Assets/AppIcon.ico", UriKind.Absolute));
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (e.Args.Length > 0)
        {
            if (e.Args.Length == 2 && e.Args[0] == "--render-fixture")
            {
                try { VisualFixture.Render(Path.GetFullPath(e.Args[1])); Shutdown(0); }
                catch (Exception ex) { File.WriteAllText(Path.Combine(Path.GetFullPath(e.Args[1]), "render-error.txt"), ex.ToString()); Shutdown(2); }
            }
            else Shutdown(2);
            return; // Fixture never reaches production storage, network services, tray or elevation.
        }
        try
        {
            var sid = WindowsIdentity.GetCurrent().User?.Value ?? throw new InvalidOperationException("无法识别当前用户");
            var name = @"Local\EdgeSwitch." + sid;
            mutex = new Mutex(true, name, out var first);
            wake = new EventWaitHandle(false, EventResetMode.AutoReset, name + ".Open");
            if (!first) { wake.Set(); Shutdown(); return; }
            model = AppModel.Production();
            main = new MainWindow(model) { Icon = AppIcon() }; MainWindow = main;
            quick = new QuickPanel(model, ShowMain) { Icon = AppIcon() };
            tray = new TrayHost(quick, model.RefreshForPresentation, ShowMain, () => Dialogs.Settings(model, main.IsVisible ? main : quick), ExitRequested);
            main.HideRequested = () => { if (tray.Available) main.Hide(); else Dispatcher.BeginInvoke(ExitRequested); };
            wakeRegistration = ThreadPool.RegisterWaitForSingleObject(wake, (_, _) => Dispatcher.BeginInvoke(ShowMain), null, Timeout.Infinite, false);
            ShowMain();
            if (!tray.Available) model.Fail("托盘暂不可用；关闭窗口将退出，已写规则保留。");
        }
        catch (Exception ex) { Dialogs.Text(null, "启动失败", ex.Message); Shutdown(1); }
    }
    private void ShowMain()
    {
        if (main is null) return;
        quick?.Hide(); model?.RefreshForPresentation(); main.Show();
        if (main.WindowState == WindowState.Minimized) main.WindowState = WindowState.Normal;
        main.Activate();
    }
    private void ExitRequested()
    {
        if (model?.Busy == true && !model.Detecting) { Dialogs.Text(main, "无法退出", "系统任务尚未结束，请稍后退出。"); return; }
        if (main is not null) main.HideRequested = null;
        model?.Cancel(); tray?.Dispose(); tray = null; quick?.Close(); main?.Close(); Shutdown();
    }
    protected override void OnExit(ExitEventArgs e)
    {
        wakeRegistration?.Unregister(null); wake?.Dispose(); tray?.Dispose(); model?.Dispose(); mutex?.Dispose(); base.OnExit(e);
    }
}
