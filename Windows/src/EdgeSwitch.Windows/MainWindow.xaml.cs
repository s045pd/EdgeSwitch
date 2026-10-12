using System.Windows;
using System.Windows.Controls;
using System.Windows.Shell;
using EdgeSwitch.Core;

namespace EdgeSwitch.Windows;

public partial class MainWindow : Window
{
    private readonly AppModel model;
    private bool advanced;
    internal Action? HideRequested;
    public MainWindow(AppModel model)
    {
        this.model = model; InitializeComponent();
        WindowChrome.SetWindowChrome(this, new WindowChrome { CaptionHeight = 32, ResizeBorderThickness = new Thickness(5), GlassFrameThickness = new Thickness(0), CornerRadius = new CornerRadius(8), UseAeroCaptionButtons = false });
        model.Changed += Render; Closed += (_, _) => model.Changed -= Render;
        Closing += (_, e) => { if (HideRequested is not null) { e.Cancel = true; HideRequested(); } };
        Render();
    }
    private void Render()
    {
        var restoreFocus = Ui.PreserveFocus(LayoutRoot);
        LayoutRoot.Children.Clear(); LayoutRoot.RowDefinitions.Clear();
        LayoutRoot.RowDefinitions.Add(new RowDefinition { Height = new GridLength(32) });
        LayoutRoot.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        LayoutRoot.RowDefinitions.Add(new RowDefinition { Height = new GridLength(29) });
        var title = Ui.Columns(new GridLength(1, GridUnitType.Star), GridLength.Auto, GridLength.Auto, GridLength.Auto);
        var heading = Ui.Text("EdgeSwitch", 14); heading.FontWeight = FontWeights.SemiBold; heading.Margin = new Thickness(13, 0, 0, 0); Ui.Cell(title, heading, 0);
        var minimize = Ui.IconButton("\uE921", "最小化", () => WindowState = WindowState.Minimized);
        var maximize = Ui.IconButton(WindowState == WindowState.Maximized ? "\uE923" : "\uE922", "最大化／还原", () => WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized);
        var close = Ui.IconButton("\uE8BB", "关闭到托盘", Close);
        minimize.Content = Ui.Icon("\uE921", 10); maximize.Content = Ui.Icon("\uE922", 10); close.Content = Ui.Icon("\uE8BB", 10);
        foreach (var button in new[] { minimize, maximize, close }) { button.Width = 39; WindowChrome.SetIsHitTestVisibleInChrome(button, true); }
        Ui.Cell(title, minimize, 1); Ui.Cell(title, maximize, 2); Ui.Cell(title, close, 3);
        LayoutRoot.Children.Add(new Border { Child = title, BorderBrush = Ui.Brush("Line"), BorderThickness = new Thickness(0, 0, 0, 1) });

        var body = new StackPanel { Margin = new Thickness(11, 10, 11, 10) };
        if (model.Selected is { } domain)
        {
            var header = Ui.Columns(new GridLength(1, GridUnitType.Star), new GridLength(8), new GridLength(112));
            Ui.Cell(header, Ui.DomainPicker(model), 0);
            var settings = Ui.Button("设置", () => Dialogs.Settings(model, this)); settings.Content = Ui.Horizontal(Ui.Icon("\uE713", 16), Ui.Text("  设置  ", 13), Ui.Icon("\uE70D", 11)); Ui.Cell(header, settings, 2); body.Children.Add(header);
            var protocol = Ui.Text(Ui.Protocol(domain.Settings), 14, "Secondary"); protocol.Height = 26; protocol.Margin = new Thickness(4, 0, 0, 0); body.Children.Add(protocol);
            body.Children.Add(Ui.Panel(RouteViews.Current(model, false, () => Dialogs.Status(model, this))));
            var table = Ui.Panel(RouteViews.Rows(model, false)); table.Margin = new Thickness(0, 6, 0, 0); body.Children.Add(table);
            var toggle = Ui.Button("高级", () => { advanced = !advanced; Render(); }, plain: true); toggle.Content = Ui.Horizontal(Ui.Icon(advanced ? "\uE70D" : "\uE76C", 12), Ui.Text("  高级", 13.5)); toggle.HorizontalAlignment = HorizontalAlignment.Left; toggle.Height = 31; toggle.Padding = new Thickness(2, 4, 8, 4); body.Children.Add(toggle);
            if (advanced) body.Children.Add(Advanced(domain)); else body.Children.Add(RouteViews.ProbeSummary(model));
        }
        else
        {
            var empty = new StackPanel { Margin = new Thickness(50, 65, 50, 40), HorizontalAlignment = HorizontalAlignment.Center };
            empty.Children.Add(Ui.Icon("\uE774", 32, "Secondary")); var label = Ui.Text("添加节点域名", 18); label.Margin = new Thickness(0, 15, 0, 14); empty.Children.Add(label);
            empty.Children.Add(Ui.AsyncButton("添加并寻找可用线路", () => Dialogs.EditDomainAsync(model, this, true), true, !model.Busy));
            var settings = Ui.Button("设置／导入", () => Dialogs.Settings(model, this), plain: true); settings.Margin = new Thickness(0, 10, 0, 0); empty.Children.Add(settings); body.Children.Add(empty);
        }
        var scroll = new ScrollViewer { Content = body }; Grid.SetRow(scroll, 1); LayoutRoot.Children.Add(scroll);
        var footer = Ui.Columns(new GridLength(1, GridUnitType.Star), GridLength.Auto, GridLength.Auto);
        footer.Margin = new Thickness(8, 0, 7, 0);
        var status = Ui.Button(model.Busy ? model.Progress : model.HasPending ? "需核对" : model.Error is not null ? "查看错误" : "查看状态", () => Dialogs.Status(model, this), plain: true);
        status.HorizontalAlignment = HorizontalAlignment.Left; status.FontSize = 12; status.Foreground = Ui.Brush(model.Error is null && !model.HasPending ? "Secondary" : "Amber"); Ui.Cell(footer, status, 0);
        if (model.Detecting) Ui.Cell(footer, Ui.Button("取消", model.Cancel, plain: true), 1);
        else if (model.IsFixture) Ui.Cell(footer, Ui.Text("视觉数据 · 禁止系统写入", 10, "Amber"), 1);
        else if (model.Warnings.Count > 0) Ui.Cell(footer, Ui.Button($"{model.Warnings.Count} 条提示", () => Dialogs.Status(model, this), plain: true), 1);
        Ui.Cell(footer, Ui.IconButton("\uE81C", "活动记录", () => Dialogs.Activity(model, this)), 2);
        var footerBorder = new Border { Child = footer, BorderBrush = Ui.Brush("Line"), BorderThickness = new Thickness(0, 1, 0, 0) }; Grid.SetRow(footerBorder, 2); LayoutRoot.Children.Add(footerBorder); restoreFocus();
    }
    private UIElement Advanced(DomainRecord domain)
    {
        var content = new StackPanel();
        var actions = new WrapPanel { Margin = new Thickness(0, 0, 0, 7) };
        var buttons = new[] {
            Ui.Button("手填 IP…", () => Dialogs.ManualIps(model, this), enabled: !model.Busy && !model.HasPending),
            Ui.AsyncButton("仅 DNS", () => model.FindAsync(dnsOnly:true), enabled: !model.Busy && !model.HasPending),
            Ui.AsyncButton("检测候选", () => model.FindAsync(advancedOnly:true), enabled: !model.Busy && !model.HasPending && domain.Candidates.Count>0),
            Ui.AsyncButton("检测选中", () => model.FindAsync(true,true), enabled: !model.Busy && !model.HasPending && model.SelectedCandidates.Count>0),
            Ui.Button("删除选中", model.RemoveCandidates, enabled: !model.Busy && !model.HasPending && model.SelectedCandidates.Count>0)
        };
        foreach (var button in buttons) { button.Margin = new Thickness(0, 0, 5, 4); button.FontSize = 11.5; actions.Children.Add(button); } content.Children.Add(actions);
        var rows = new StackPanel();
        foreach (var candidate in domain.Candidates)
        {
            var row = Ui.Columns(new GridLength(25), new GridLength(1, GridUnitType.Star), new GridLength(85), new GridLength(55), new GridLength(52)); row.Margin = new Thickness(7, 2, 7, 2);
            var check = new CheckBox { IsChecked = model.SelectedCandidates.Contains(candidate.Id), IsEnabled = !model.Busy };
            System.Windows.Automation.AutomationProperties.SetAutomationId(check, "candidate-" + candidate.Id);
            check.Checked += (_, _) => { model.SelectedCandidates.Add(candidate.Id); model.RefreshVisuals(); }; check.Unchecked += (_, _) => { model.SelectedCandidates.Remove(candidate.Id); model.RefreshVisuals(); }; Ui.Cell(row, check, 0);
            var label = Ui.Button(candidate.Ip, () => Dialogs.Candidate(model, candidate, this), plain:true); label.FontFamily = new System.Windows.Media.FontFamily("Consolas"); label.HorizontalContentAlignment = HorizontalAlignment.Left; label.FontSize = 12; label.Padding = new Thickness(1); Ui.Cell(row, label, 1);
            Ui.Cell(row, Ui.Text(model.IsHealthy(candidate) ? $"{candidate.Result!.HealthyCount}/{candidate.Result.Attempts.Count} · {Ui.Latency(candidate)}" : candidate.Result?.Stale == true ? "已过期" : candidate.Result?.Latest?.Health.ToString() ?? "未检测", 11, model.IsHealthy(candidate) ? "Green" : "Secondary"), 2);
            Ui.Cell(row, Ui.Text(Ui.Source(candidate), 10.5, "Secondary"), 3);
            var apply = Ui.AsyncButton("切换", () => Dialogs.SwitchAsync(model, candidate), enabled: !model.Busy && !model.HasPending && model.IsHealthy(candidate)); System.Windows.Automation.AutomationProperties.SetAutomationId(apply, "advanced-switch-" + domain.Id + "-" + candidate.Id); apply.Padding = new Thickness(3); apply.FontSize = 11; Ui.Cell(row, apply, 4);
            rows.Children.Add(row); rows.Children.Add(Ui.Line(8));
        }
        content.Children.Add(Ui.Panel(new ScrollViewer { Content = rows, MaxHeight = 230 }));
        var systems = new WrapPanel { Margin = new Thickness(0, 7, 0, 0) };
        systems.Children.Add(Ui.AsyncButton("读取系统解析", async () => Dialogs.Text(this, "系统解析", await model.ReadSystemResolutionAsync()), enabled: !model.Busy && !model.HasPending, plain: true));
        systems.Children.Add(Ui.AsyncButton("检测系统地址", async () => Dialogs.Text(this, "系统地址检测", await model.ProbeSystemAsync()), enabled: !model.Busy && !model.HasPending, plain: true)); content.Children.Add(systems);
        return content;
    }
}
