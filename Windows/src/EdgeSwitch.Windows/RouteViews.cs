using System.Windows;
using System.Windows.Controls;
using EdgeSwitch.Core;

namespace EdgeSwitch.Windows;

internal static class RouteViews
{
    public static UIElement Current(AppModel model, bool compact, Action details)
    {
        var grid = Ui.Columns(new GridLength(18), new GridLength(1, GridUnitType.Star), GridLength.Auto);
        grid.Height = compact ? 36 : 40; grid.Margin = new Thickness(10, 0, 8, 0);
        var known = model.Current?.Addresses.Any(ip => model.Routes.Any(c => c.Ip == ip)) == true;
        Ui.Cell(grid, Ui.Icon("\uEA3B", 10, known ? "Green" : "Blue"), 0);
        var label = model.Actual is null ? "规则未知" : model.Current is null ? "系统解析" : "当前 " + string.Join(" / ", model.Current.Addresses);
        var text = Ui.Text(label, 15.4, mono: model.Current is not null); text.Margin = new Thickness(5, 0, 0, 0); Ui.Cell(grid, text, 1);
        var actions = new StackPanel { Orientation = Orientation.Horizontal };
        actions.Children.Add(Ui.IconButton(compact ? "\uE76C" : "\uE946", "查看状态", details));
        if (!compact)
        {
            var reload = Ui.AsyncButton("重新检测", () => { if (model.Detecting) { model.Cancel(); return Task.CompletedTask; } return model.FindAsync(); }, enabled: !model.Busy || model.Detecting, plain: true);
            reload.Content = Ui.Icon(model.Detecting ? "\uE711" : "\uE72C"); reload.ToolTip = model.Detecting ? "取消检测" : "重新检测"; reload.Width = 29; reload.Padding = new Thickness(4); actions.Children.Add(reload);
            actions.Children.Add(Ui.IconButton("\uE7A7", "撤销上次变更", () => Dialogs.Undo(model), model.CanUndo));
        }
        Ui.Cell(grid, actions, 2); return grid;
    }
    public static UIElement Rows(AppModel model, bool compact)
    {
        var panel = new StackPanel(); var routes = model.Routes;
        var visible = routes.Take(model.Current is null ? 3 : 2).ToList();
        if (!compact)
        {
            var header = Ui.Columns(new GridLength(26), new GridLength(1, GridUnitType.Star), new GridLength(94), new GridLength(65), new GridLength(66));
            header.Height = 24; header.Margin = new Thickness(10, 0, 8, 0);
            foreach (var (name, column) in new[] { ("IP 地址", 1), ("来源", 2), ("延迟", 3), ("操作", 4) }) Ui.Cell(header, Ui.Text(name, 13.3, "Secondary"), column);
            panel.Children.Add(header); panel.Children.Add(Ui.Line());
        }
        if (visible.Count == 0)
        {
            var empty = new StackPanel { Margin = new Thickness(10, 14, 10, 14), HorizontalAlignment = HorizontalAlignment.Center };
            empty.Children.Add(Ui.Text(model.Detecting ? "检测中…" : model.Selected?.Candidates.Count > 0 ? "暂无可用线路" : "尚未检测", 14, "Secondary"));
            var find = Ui.AsyncButton("寻找可用线路", () => model.FindAsync(), true, !model.Busy && !model.HasPending);
            find.Margin = new Thickness(0, 9, 0, 0); empty.Children.Add(find); panel.Children.Add(empty);
        }
        for (int index = 0; index < visible.Count; index++)
        {
            var candidate = visible[index]; var active = model.Current?.Addresses.Contains(candidate.Ip) == true;
            panel.Children.Add(Row(model, candidate.Ip, Ui.Source(candidate), Ui.Latency(candidate), index == 0, active, compact, candidate));
            if (index < visible.Count - 1) panel.Children.Add(Ui.Line(10));
        }
        foreach (var ip in model.Current?.Addresses.Where(ip => !visible.Any(c => c.Ip == ip)) ?? [])
        {
            if (visible.Count != 0) panel.Children.Add(Ui.Line(10));
            var evidence = routes.FirstOrDefault(c => c.Ip == ip);
            panel.Children.Add(Row(model, ip, "本机覆盖", evidence is null ? "待验证" : Ui.Latency(evidence), false, true, compact, evidence));
        }
        return panel;
    }
    private static UIElement Row(AppModel model, string ip, string source, string latency, bool recommended, bool active, bool compact, Candidate? candidate)
    {
        var grid = compact ? Ui.Columns(new GridLength(27), new GridLength(1, GridUnitType.Star), new GridLength(62)) :
            Ui.Columns(new GridLength(26), new GridLength(1, GridUnitType.Star), new GridLength(94), new GridLength(65), new GridLength(66));
        grid.Height = compact ? 46 : 40; grid.Margin = new Thickness(10, 0, 8, 0);
        Ui.Cell(grid, Ui.Icon(active ? "\uEC61" : recommended ? "\uE735" : "\uEA3A", 19, active || recommended ? "Blue" : "Secondary"), 0);
        if (compact)
        {
            var text = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(1, 0, 0, 0) };
            text.Children.Add(Ui.Text(ip, 15.4, mono: true));
            var secondary = Ui.Horizontal(Ui.Text(source, 14, "Secondary"), Ui.Text(" " + latency, 14, latency == "待验证" ? "Secondary" : "Green"));
            text.Children.Add(secondary); Ui.Cell(grid, text, 1);
        }
        else
        {
            Ui.Cell(grid, Ui.Text(ip, 15.4, mono: true), 1); Ui.Cell(grid, Ui.Text(source, 14, source == "本机覆盖" ? "Secondary" : "Text"), 2);
            Ui.Cell(grid, Ui.Text(latency, 14, latency == "待验证" ? "Secondary" : "Green"), 3);
        }
        var button = Ui.AsyncButton(recommended && !active ? "切换…" : "—", () => candidate is null ? Task.CompletedTask : Dialogs.SwitchAsync(model, candidate), recommended && !active, !model.Busy && !model.HasPending && !active && candidate is not null, !recommended || active);
        System.Windows.Automation.AutomationProperties.SetAutomationId(button, "switch-" + ip);
        button.FontSize = 13.3; button.Padding = new Thickness(5, 3, 5, 3); button.MinHeight = 29; button.Height = 30; button.Margin = new Thickness(3, 0, 0, 0);
        button.ToolTip = active ? "当前线路" : "预览并切换此线路";
        if (!recommended && !active) { button.MouseEnter += (_, _) => button.Content = "切换…"; button.MouseLeave += (_, _) => button.Content = "—"; button.GotKeyboardFocus += (_, _) => button.Content = "切换…"; button.LostKeyboardFocus += (_, _) => button.Content = "—"; }
        Ui.Cell(grid, button, compact ? 2 : 4);
        if (compact && recommended && !active) return new Border { Child = grid, Background = Ui.Brush("Elevated"), CornerRadius = new CornerRadius(7) };
        return grid;
    }
    public static UIElement ProbeSummary(AppModel model)
    {
        var candidate = model.Routes.FirstOrDefault();
        if (candidate is null) return new Border();
        var grid = Ui.Columns(GridLength.Auto, GridLength.Auto, new GridLength(1, GridUnitType.Star), GridLength.Auto);
        grid.Height = 38; grid.Margin = new Thickness(10, 0, 10, 0);
        string[] layers = model.Selected?.Settings.Mode == ProbeMode.Websocket ? ["TCP", "TLS", "WebSocket"] : ["TCP", "TLS", "HTTP"];
        for (int i = 0; i < 3; i++)
        {
            var notApplicable = i == 1 && model.Selected?.Settings.Scheme == ProbeScheme.Http;
            var icon = Ui.Icon(notApplicable ? "\uE738" : "\uEC61", 15, notApplicable ? "Secondary" : "Green"); icon.Margin = new Thickness(0, 0, 6, 0);
            var section = Ui.Horizontal(icon, Ui.Text(layers[i], 13.4)); section.Margin = new Thickness(0, 0, i < 2 ? 13 : 0, 0); Ui.Cell(grid, section, i);
        }
        Ui.Cell(grid, Ui.Text(Ui.Latency(candidate), 14), 3);
        var button = Ui.Button("检测详情", () => Dialogs.Candidate(model, candidate), plain: true); button.Content = grid; button.Padding = new Thickness(0); button.HorizontalContentAlignment = HorizontalAlignment.Stretch;
        return Ui.Panel(button);
    }
}
