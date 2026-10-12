using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using EdgeSwitch.Core;
using Microsoft.Win32;

namespace EdgeSwitch.Windows;

internal static class Dialogs
{
    private static int depth;
    public static bool Active => depth > 0;
    private static Window? Owner(Window? supplied = null) => supplied?.IsVisible == true ? supplied : Application.Current.Windows.OfType<Window>().FirstOrDefault(w => w.IsActive);
    private static Window Shell(string title, UIElement body, Window? owner = null, double width = 450, double maxHeight = 570)
    {
        var window = new Window { Title = title, Width = width, SizeToContent = SizeToContent.Height, MaxHeight = Math.Min(maxHeight, SystemParameters.WorkArea.Height - 24), ResizeMode = ResizeMode.NoResize, ShowInTaskbar = false, WindowStartupLocation = WindowStartupLocation.CenterOwner, Content = new ScrollViewer { Content = body }, Icon = App.AppIcon() };
        var parent = Owner(owner); if (parent is not null) window.Owner = parent;
        else window.WindowStartupLocation = WindowStartupLocation.CenterScreen;
        window.PreviewKeyDown += (_, e) => { if (e.Key == System.Windows.Input.Key.Escape) window.Close(); };
        return window;
    }
    private static bool Show(Window window) { depth++; try { return window.ShowDialog() == true; } finally { depth--; } }
    private static TextBlock Paragraph(string text, string color = "Secondary") => new() { Text = text, TextWrapping = TextWrapping.Wrap, Foreground = Ui.Brush(color), FontSize = 12.5, Margin = new Thickness(0, 5, 0, 8) };
    private static StackPanel Body() => new() { Margin = new Thickness(16) };
    private static void Field(Panel body, string label, UIElement input)
    { var heading = Ui.Text(label, 12, "Secondary"); heading.Margin = new Thickness(0, 8, 0, 5); body.Children.Add(heading); body.Children.Add(input); }
    private static void Actions(Panel body, params UIElement[] buttons)
    { var row = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 14, 0, 0) }; foreach (var button in buttons) { if (button is FrameworkElement e) e.Margin = new Thickness(7, 0, 0, 5); row.Children.Add(button); } body.Children.Add(row); }
    public static void Error(DependencyObject? sender, string text)
    { Text(sender is null ? null : Window.GetWindow(sender), "无法完成", text); }
    public static void Text(Window? owner, string title, string text)
    {
        var body = Body(); var content = new TextBox { Text = text, IsReadOnly = true, AcceptsReturn = true, TextWrapping = TextWrapping.Wrap, MaxHeight = 360, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, FontSize = 13, BorderThickness = new Thickness(0), Background = Brushes.Transparent };
        body.Children.Add(content); var window = Shell(title, body, owner); Actions(body, Ui.Button("关闭", window.Close)); Show(window);
    }
    private static bool Confirm(string title, string details, string action, Window? owner = null)
    {
        var body = Body(); body.Children.Add(Paragraph(details, "Text")); var window = Shell(title, body, owner);
        Actions(body, Ui.Button("取消", window.Close), Ui.Button(action, () => window.DialogResult = true, true)); return Show(window);
    }
    public static async Task EditDomainAsync(AppModel model, Window? owner, bool adding)
    {
        if (model.Busy || model.HasPending) throw new InvalidOperationException("请先结束检测或核对此前系统变更");
        var original = adding ? null : model.Selected ?? throw new InvalidOperationException("请先添加域名");
        var settings = original?.Settings ?? new ProbeSettings { Mode = ProbeMode.Websocket };
        var body = Body(); var host = new TextBox { Text = original?.Hostname ?? "", MaxLength = 2048 };
        var protocol = new ComboBox { ItemsSource = new[] { "WSS", "WS", "HTTPS", "HTTP" }, SelectedIndex = settings.Mode == ProbeMode.Websocket ? settings.Scheme == ProbeScheme.Https ? 0 : 1 : settings.Scheme == ProbeScheme.Https ? 2 : 3 };
        var port = new TextBox { Text = settings.Port.ToString(CultureInfo.InvariantCulture), MaxLength = 5 };
        var path = new TextBox { Text = settings.Path, MaxLength = 2048 };
        var status = new TextBox { Text = string.Join(", ", settings.ExpectedStatusCodes), MaxLength = 120 };
        var note = new TextBox { Text = original?.Note ?? "", MaxLength = 512 };
        Field(body, "域名 / URL", host); Field(body, "协议", protocol); Field(body, "端口", port); Field(body, "路径", path); Field(body, "HTTP 预期状态码", status); Field(body, "备注", note);
        void RefreshStatus() { status.IsEnabled = protocol.SelectedIndex >= 2; }
        protocol.SelectionChanged += (_, _) => RefreshStatus(); RefreshStatus();
        host.LostKeyboardFocus += (_, _) =>
        {
            if (!host.Text.Contains("://", StringComparison.Ordinal)) return;
            try
            {
                var parsed = DomainValidator.ParseInput(host.Text); host.Text = parsed.Hostname;
                protocol.SelectedIndex = parsed.Settings.Mode == ProbeMode.Websocket ? parsed.Settings.Scheme == ProbeScheme.Https ? 0 : 1 : parsed.Settings.Scheme == ProbeScheme.Https ? 2 : 3;
                port.Text = parsed.Settings.Port.ToString(CultureInfo.InvariantCulture); path.Text = parsed.Settings.Path;
            }
            catch { /* Save presents the exact validation error. */ }
        };
        var window = Shell(adding ? "添加域名" : "编辑域名", body, owner, 400, 640);
        Actions(body, Ui.Button("取消", window.Close), Ui.Button(adding ? "添加并寻找" : "保存", () =>
        {
            var parsed = DomainValidator.ParseInput(host.Text);
            var actual = new ProbeSettings { Mode = protocol.SelectedIndex < 2 ? ProbeMode.Websocket : ProbeMode.Http, Scheme = protocol.SelectedIndex % 2 == 0 ? ProbeScheme.Https : ProbeScheme.Http, Port = int.Parse(port.Text, CultureInfo.InvariantCulture), Path = path.Text, ExpectedStatusCodes = status.Text.Split([',', '，', ' '], StringSplitOptions.RemoveEmptyEntries).Select(s => int.Parse(s, CultureInfo.InvariantCulture)).ToList() };
            if (host.Text.Contains("://", StringComparison.Ordinal)) actual = parsed.Settings;
            var record = original is null ? new DomainRecord(parsed.Hostname) : original with { Hostname = parsed.Hostname };
            record.Settings = actual; record.Note = note.Text; model.SaveDomain(record, adding); window.DialogResult = true;
        }, true));
        if (Show(window) && adding) await model.FindAsync();
    }
    public static void ManualIps(AppModel model, Window? owner)
    {
        var body = Body(); var input = new TextBox { AcceptsReturn = true, Height = 130, MaxLength = 8192, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, FontFamily = new FontFamily("Consolas") };
        Field(body, "候选 IP（逗号或换行分隔）", input); var window = Shell("高级候选", body, owner, 400);
        Actions(body, Ui.Button("取消", window.Close), Ui.Button("添加", () => { model.AddCandidates(input.Text); window.DialogResult = true; }, true)); Show(window);
    }
    public static void Settings(AppModel model, Window? owner)
    {
        var body = Body(); var window = Shell("设置", body, owner, 360);
        var dns = new ComboBox { ItemsSource = new[] { "自动 · Google + Cloudflare", "Google", "Cloudflare" }, SelectedIndex = (int)model.Dns, IsEnabled = !model.Busy && !model.HasPending };
        dns.SelectionChanged += (_, _) => { try { model.SetDns((DnsSelection)dns.SelectedIndex); } catch (Exception ex) { Error(window, ex.Message); } };
        Field(body, "解析来源", dns);
        var actions = new StackPanel { Margin = new Thickness(0, 10, 0, 0) };
        void Add(Button button) { button.Margin = new Thickness(0, 3, 0, 3); button.HorizontalContentAlignment = HorizontalAlignment.Left; actions.Children.Add(button); }
        Add(Ui.AsyncButton("添加域名…", async () => { window.Close(); await EditDomainAsync(model, owner, true); }, enabled: !model.Busy && !model.HasPending));
        Add(Ui.AsyncButton("编辑当前域名…", async () => { window.Close(); await EditDomainAsync(model, owner, false); }, enabled: model.Selected is not null && !model.Busy && !model.HasPending));
        Add(Ui.Button("删除当前域名", () => { if (Confirm("删除域名", model.Selected!.Hostname, "删除", window)) { model.RemoveDomain(); window.Close(); } }, enabled: model.Selected is not null && !model.Busy && !model.HasPending));
        Add(Ui.Button("导入配置…", () => Import(model, window), enabled: !model.Busy && !model.HasPending));
        Add(Ui.Button("导出配置…", () => SaveBytes(window, "EdgeSwitch-config.json", model.Export())));
        Add(Ui.AsyncButton("恢复全部系统解析…", async () => { window.Close(); await RestoreAsync(model, true, owner); }, enabled: !model.Busy));
        Add(Ui.Button("撤销上次变更…", () => { window.Close(); Undo(model); }, enabled: model.CanUndo));
        Add(Ui.Button("核对系统变更", () => { model.Reconcile(); window.Close(); Status(model, owner); }, enabled: !model.Busy));
        body.Children.Add(actions); body.Children.Add(Paragraph("EdgeSwitch 1.0.0 · Windows x64")); Actions(body, Ui.Button("关闭", window.Close)); Show(window);
    }
    private static void Import(AppModel model, Window owner)
    {
        var dialog = new OpenFileDialog { Title = "导入配置", Filter = "EdgeSwitch JSON|*.json", CheckFileExists = true };
        depth++; bool? accepted; try { accepted = dialog.ShowDialog(owner); } finally { depth--; }
        if (accepted != true) return;
        using var file = new FileStream(dialog.FileName, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length > 524288) throw new InvalidOperationException("配置不得超过 512 KiB");
        using var buffer = new MemoryStream(); file.CopyTo(buffer); var bytes = buffer.ToArray(); var domains = ConfigurationStore.PreviewImport(bytes);
        if (Confirm("导入配置", $"{domains.Count} 个域名\n" + string.Join("\n", domains.Select(d => d.Hostname)) + "\n\n仅导入配置，不修改系统解析。", "导入", owner)) { model.Import(bytes); owner.Close(); }
    }
    private static void SaveBytes(Window? owner, string name, byte[] bytes)
    {
        var dialog = new SaveFileDialog { FileName = name, Filter = "JSON / 文本|*.json;*.txt|所有文件|*.*", OverwritePrompt = true };
        depth++; bool? accepted; try { accepted = dialog.ShowDialog(owner); } finally { depth--; }
        if (accepted == true) File.WriteAllBytes(dialog.FileName, bytes);
    }
    public static async Task SwitchAsync(AppModel model, Candidate candidate) => await ConfirmWrite(model, model.PreviewSwitch(candidate), "切换线路");
    public static async Task RestoreAsync(AppModel model, bool all, Window? owner = null) => await ConfirmWrite(model, model.PreviewRestore(all), all ? "恢复全部系统解析" : "恢复当前域名", owner);
    public static async void Undo(AppModel model)
    { try { await ConfirmWrite(model, model.PreviewUndo(), "撤销上次变更"); } catch (Exception ex) { Error(null, ex.Message); } }
    private static async Task ConfirmWrite(AppModel model, ChangePreview preview, string title, Window? owner = null)
    {
        var body = Body(); body.Children.Add(Paragraph("影响本机所有账号；退出后保留。完成后请重连客户端。"));
        body.Children.Add(new TextBox { Text = preview.Diff, IsReadOnly = true, AcceptsReturn = true, FontFamily = new FontFamily("Consolas"), FontSize = 12, Height = 210, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto });
        var window = Shell(title, body, owner, 490); Actions(body, Ui.Button("取消", window.Close), Ui.Button("确认并授权", () => window.DialogResult = true, true));
        if (!Show(window)) return;
        depth++; try { await model.CommitAsync(preview); } finally { depth--; }
        Status(model, owner);
    }
    public static void Status(AppModel model, Window? owner)
    {
        var body = Body(); body.Children.Add(Paragraph(model.Busy ? model.Progress : model.Message, model.Error is not null || model.HasPending ? "Amber" : "Text"));
        if (model.Error is { } error && error != model.Message) body.Children.Add(Paragraph(error, "Amber"));
        foreach (var warning in model.Warnings) body.Children.Add(Paragraph(warning, "Amber"));
        var mapping = model.Actual is null ? "无法读取当前规则" : model.Actual.Mappings.Count == 0 ? "系统解析 · 无 EdgeSwitch 覆盖" : string.Join("\n", model.Actual.Mappings.Select(m => $"{m.Hostname}\n{string.Join(" / ", m.Addresses)}"));
        body.Children.Add(new TextBox { Text = mapping, IsReadOnly = true, TextWrapping = TextWrapping.Wrap, MaxHeight = 170, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        if (model.PendingRequestId is { } requestId) body.Children.Add(new TextBox { Text = "请求 " + requestId, IsReadOnly = true, FontSize = 11, BorderThickness = new Thickness(0), Background = Brushes.Transparent });
        if (model.HasPending) body.Children.Add(Paragraph("不会自动重试。先核对；仍无法确认时，请按随包安全说明人工核查。恢复操作也需独立确认。", "Amber"));
        var window = Shell("状态", body, owner); Actions(body,
            Ui.Button("核对", () => { model.Reconcile(); window.Close(); Status(model, owner); }, enabled: !model.Busy),
            Ui.AsyncButton("恢复全部…", async () => { window.Close(); await RestoreAsync(model, true, owner); }, enabled: !model.Busy), Ui.Button("关闭", window.Close)); Show(window);
    }
    public static void Candidate(AppModel model, Candidate candidate, Window? owner = null)
    {
        static string State(LayerState? state) => state switch { LayerState.Passed => "通过", LayerState.Failed => "失败", LayerState.NotApplicable => "不适用", _ => "未完成" };
        var lines = new List<string> { candidate.Ip + " · " + Ui.Source(candidate) };
        foreach (var dns in candidate.DnsSources ?? (candidate.Dns is null ? [] : [candidate.Dns])) lines.Add($"{dns.Resolver} · {dns.RecordType} · TTL {dns.Ttl?.ToString() ?? "—"} · {dns.QueriedAt.LocalDateTime:g}");
        if (candidate.Cdn is { } cdn) lines.Add($"{cdn.SourceUrl}\n{cdn.Cidr} · {cdn.QueriedAt.LocalDateTime:g}");
        if (candidate.Result is not { } result) lines.Add("尚未检测");
        else
        {
            lines.Add($"\n{result.HealthyCount}/{result.Attempts.Count} 健康 · {(model.IsHealthy(candidate) ? "有效" : "不可用于切换")}");
            foreach (var attempt in result.Attempts)
            {
                lines.Add($"\n{attempt.Date.LocalDateTime:T} · {attempt.Health}\nTCP {State(attempt.Tcp)} {attempt.TcpMilliseconds:0} ms\nTLS {State(attempt.Tls)} {attempt.TlsMilliseconds:0} ms\nHTTP {State(attempt.Http)} · {attempt.StatusCode}\nWebSocket {State(attempt.WebSocket)}\n首字节 {attempt.FirstByteMilliseconds:0} ms · {attempt.ConnectedIp}");
                if (attempt.Error is not null) lines.Add(attempt.Error);
                if (attempt.RedirectHost is not null) lines.Add("重定向至 " + attempt.RedirectHost);
            }
        }
        Text(owner, "检测详情", string.Join("\n", lines));
    }
    public static void Activity(AppModel model, Window? owner)
    {
        var body = Body(); body.Children.Add(new TextBox { Text = model.Activities.Count == 0 ? "暂无活动" : string.Join("\n\n", model.Activities.AsEnumerable().Reverse().Select(a => $"{a.Time.LocalDateTime:T}  {a.Category}\n{a.Message}")), IsReadOnly = true, TextWrapping = TextWrapping.Wrap, Height = 300, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        var window = Shell("活动记录", body, owner); Actions(body, Ui.Button("导出诊断…", () => SaveBytes(window, "EdgeSwitch-diagnostics.txt", System.Text.Encoding.UTF8.GetBytes(model.Diagnostics()))), Ui.Button("关闭", window.Close)); Show(window);
    }
}
