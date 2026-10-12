using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;

namespace EdgeSwitch.Windows;

public partial class QuickPanel : Window
{
    private readonly AppModel model;
    private readonly Action openMain;
    public QuickPanel(AppModel model, Action openMain)
    {
        this.model = model; this.openMain = openMain; InitializeComponent();
        model.Changed += Render; Closed += (_, _) => model.Changed -= Render;
        PreviewKeyDown += (_, e) => { if (e.Key == Key.Escape && !Dialogs.Active) Hide(); };
        Deactivated += (_, _) => Dispatcher.BeginInvoke(() => { if (!IsActive && !Dialogs.Active && Ui.PopupDepth == 0) Hide(); }, DispatcherPriority.ContextIdle);
        Render();
    }
    private void Render()
    {
        var restoreFocus = Ui.PreserveFocus(Body);
        Body.Children.Clear();
        var header = Ui.Columns(new GridLength(26), new GridLength(1, GridUnitType.Star), GridLength.Auto); header.Height = 29;
        Ui.Cell(header, Ui.Icon("\uE774", 21), 0); var title = Ui.Text("EdgeSwitch", 17); title.FontWeight = FontWeights.SemiBold; title.Margin = new Thickness(4, 0, 0, 0); Ui.Cell(header, title, 1);
        Ui.Cell(header, Ui.IconButton("\uE713", "设置", () => Dialogs.Settings(model, this)), 2); Body.Children.Add(header);
        if (model.Selected is { } domain)
        {
            var picker = Ui.DomainPicker(model); picker.Margin = new Thickness(0, 5, 0, 0); Body.Children.Add(picker);
            var protocol = Ui.Text(Ui.Protocol(domain.Settings), 14, "Secondary"); protocol.Height = 24; protocol.Margin = new Thickness(5, 0, 0, 0); Body.Children.Add(protocol);
            Body.Children.Add(Ui.Panel(Ui.Vertical(RouteViews.Current(model, true, () => Dialogs.Status(model, this)), RouteViews.Rows(model, true))));
            var actions = new StackPanel { Margin = new Thickness(0) };
            actions.Children.Add(ActionRow(model.Detecting ? "\uE711" : "\uE72C", model.Detecting ? "取消寻找" : "重新检测", async () => { if (model.Detecting) model.Cancel(); else await model.FindAsync(); }, !model.Busy || model.Detecting));
            actions.Children.Add(Ui.Line(9));
            actions.Children.Add(ActionRow("\uE968", "恢复系统解析…", () => Dialogs.RestoreAsync(model, false, this), !model.Busy)); actions.Children.Add(Ui.Line(9));
            actions.Children.Add(ActionRow("\uE737", "打开主窗口", () => { Hide(); openMain(); return Task.CompletedTask; }, true));
            var panel = Ui.Panel(actions); panel.Margin = new Thickness(0, 7, 0, 0); Body.Children.Add(panel);
        }
        else { var add = Ui.AsyncButton("添加域名…", async () => { Hide(); openMain(); await Dialogs.EditDomainAsync(model, null, true); }, true); add.Margin = new Thickness(0, 14, 0, 10); Body.Children.Add(add); }
        if (model.Busy) { var progress = Ui.Text(model.Progress, 11, "Secondary"); progress.Margin = new Thickness(3, 7, 0, 0); Body.Children.Add(progress); }
        if (model.HasPending || model.Error is not null)
        { var error = Ui.Button(model.HasPending ? "需要核对系统变更" : "查看错误", () => Dialogs.Status(model, this), plain: true); error.Foreground = Ui.Brush("Amber"); Body.Children.Add(error); }
        if (model.IsFixture) { var warning = Ui.Text("视觉数据 · 禁止系统写入", 10.5, "Amber"); warning.Margin = new Thickness(1, 7, 0, 1); Body.Children.Add(warning); }
        restoreFocus();
    }
    private static UIElement ActionRow(string icon, string text, Func<Task> action, bool enabled)
    {
        var grid = Ui.Columns(new GridLength(30), new GridLength(1, GridUnitType.Star), new GridLength(17)); grid.Height = 28;
        Ui.Cell(grid, Ui.Icon(icon, 18), 0); var label = Ui.Text(text, 14.7); label.Margin = new Thickness(5, 0, 0, 0); Ui.Cell(grid, label, 1); Ui.Cell(grid, Ui.Icon("\uE76C", 12, "Secondary"), 2);
        var button = Ui.AsyncButton(text, action, enabled: enabled, plain:true); button.Content = grid; button.Padding = new Thickness(6, 0, 6, 0); button.HorizontalContentAlignment = HorizontalAlignment.Stretch; return button;
    }
}
