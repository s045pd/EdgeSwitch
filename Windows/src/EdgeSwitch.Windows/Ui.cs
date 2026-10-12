using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using EdgeSwitch.Core;

namespace EdgeSwitch.Windows;

internal static class Ui
{
    // Render replaces light control trees. Preserve the same logical keyboard target,
    // but never steal focus from a dialog or another control the user has entered.
    public static Action PreserveFocus(FrameworkElement root)
    {
        var old = System.Windows.Input.Keyboard.FocusedElement as FrameworkElement;
        if (old is null || !root.IsAncestorOf(old)) return () => { };
        var key = System.Windows.Automation.AutomationProperties.GetAutomationId(old);
        var byId = !string.IsNullOrEmpty(key);
        if (!byId) key = System.Windows.Automation.AutomationProperties.GetName(old);
        if (string.IsNullOrEmpty(key)) return () => { };
        return () => root.Dispatcher.BeginInvoke(() =>
        {
            if (Dialogs.Active || Window.GetWindow(root)?.IsActive != true) return;
            var current = System.Windows.Input.Keyboard.FocusedElement as DependencyObject;
            if (current is not null && !ReferenceEquals(current, old) && current is not Window && !ReferenceEquals(current, root)) return;
            var replacement = Descendants(root).OfType<FrameworkElement>().FirstOrDefault(e =>
                (byId ? System.Windows.Automation.AutomationProperties.GetAutomationId(e) : System.Windows.Automation.AutomationProperties.GetName(e)) == key && e.IsEnabled && e.Focusable);
            replacement?.Focus();
        }, System.Windows.Threading.DispatcherPriority.Input);
    }
    private static IEnumerable<DependencyObject> Descendants(DependencyObject root)
    {
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = VisualTreeHelper.GetChild(root, i); yield return child;
            foreach (var item in Descendants(child)) yield return item;
        }
    }
    public static int PopupDepth;
    public static Brush Brush(string name) => (Brush)Application.Current.FindResource(name + "Brush");
    public static TextBlock Text(string value, double size = 13, string color = "Text", bool mono = false) => new()
    {
        Text = value, FontSize = size, Foreground = Brush(color), FontFamily = new FontFamily(mono ? "Cascadia Mono, Consolas, Microsoft YaHei UI" : "Segoe UI, Microsoft YaHei UI"),
        FontWeight = mono ? FontWeights.SemiBold : FontWeights.Normal, TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center, ToolTip = value
    };
    public static Border Panel(UIElement content, bool raised = false) => new() { Child = content, Background = Brush(raised ? "Elevated" : "Surface"), BorderBrush = Brush("Line"), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(8), SnapsToDevicePixels = true };
    public static Border Line(double inset = 0) => new() { Height = 1, Background = Brush("Line"), Margin = new Thickness(inset, 0, inset, 0) };
    public static TextBlock Icon(string glyph, double size = 17, string color = "Text") => new() { Text = glyph, FontFamily = new FontFamily("Segoe MDL2 Assets"), FontSize = size, Foreground = Brush(color), VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Center };
    public static Button IconButton(string glyph, string label, Action action, bool enabled = true)
    { var button = Button(label, action, enabled: enabled, plain: true); button.Content = Icon(glyph); button.ToolTip = label; button.Width = 29; button.Padding = new Thickness(4); return button; }
    public static Button Button(string label, Action action, bool primary = false, bool enabled = true, bool plain = false)
    {
        var button = new Button { Content = label, Tag = primary ? "primary" : plain ? "plain" : null, IsEnabled = enabled };
        System.Windows.Automation.AutomationProperties.SetName(button, label);
        button.Click += (_, _) => { try { action(); } catch (Exception ex) { Dialogs.Error(button, ex.Message); } };
        return button;
    }
    public static Button AsyncButton(string label, Func<Task> action, bool primary = false, bool enabled = true, bool plain = false)
    {
        var button = new Button { Content = label, Tag = primary ? "primary" : plain ? "plain" : null, IsEnabled = enabled };
        System.Windows.Automation.AutomationProperties.SetName(button, label);
        button.Click += async (_, _) => { try { await action(); } catch (Exception ex) { Dialogs.Error(button, ex.Message); } };
        return button;
    }
    public static ComboBox DomainPicker(AppModel model)
    {
        var combo = new ComboBox { ItemsSource = model.Domains, SelectedItem = model.Selected, FontSize = 15.4, IsEnabled = !model.Busy, Height = 34 };
        var factory = new FrameworkElementFactory(typeof(TextBlock));
        factory.SetBinding(TextBlock.TextProperty, new System.Windows.Data.Binding(nameof(DomainRecord.Hostname)));
        factory.SetValue(TextBlock.FontWeightProperty, FontWeights.SemiBold);
        factory.SetValue(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis);
        combo.ItemTemplate = new DataTemplate { VisualTree = factory };
        combo.ToolTip = model.Selected?.Hostname;
        combo.DropDownOpened += (_, _) => PopupDepth++;
        combo.DropDownClosed += (_, _) => PopupDepth = Math.Max(0, PopupDepth - 1);
        combo.SelectionChanged += (_, _) => { if (combo.SelectedItem is DomainRecord domain) model.Select(domain.Id); };
        System.Windows.Automation.AutomationProperties.SetName(combo, "节点域名");
        return combo;
    }
    public static string Protocol(ProbeSettings settings) => $"{(settings.Mode == ProbeMode.Websocket ? settings.Scheme == ProbeScheme.Https ? "WSS" : "WS" : settings.Scheme.ToString().ToUpperInvariant())} · {settings.Port} · {settings.Path}";
    public static string Source(Candidate candidate) => candidate.Source switch { CandidateSource.Cdn => "Cloudflare", CandidateSource.Dns => "DNS", CandidateSource.Manual => "手工", _ => "导入" };
    public static string Latency(Candidate candidate) => candidate.Result?.MedianFirstByte is { } value ? $"{value:0} ms" : "—";
    public static Grid Columns(params GridLength[] widths)
    { var grid = new Grid(); foreach (var width in widths) grid.ColumnDefinitions.Add(new ColumnDefinition { Width = width }); return grid; }
    public static void Cell(Grid grid, UIElement element, int column) { Grid.SetColumn(element, column); grid.Children.Add(element); }
    public static StackPanel Vertical(params UIElement[] children) { var panel = new StackPanel(); foreach (var item in children) panel.Children.Add(item); return panel; }
    public static StackPanel Horizontal(params UIElement[] children) { var panel = new StackPanel { Orientation = Orientation.Horizontal }; foreach (var item in children) panel.Children.Add(item); return panel; }
    public static void TrackMenu(ContextMenu menu) { menu.Opened += (_, _) => PopupDepth++; menu.Closed += (_, _) => PopupDepth = Math.Max(0, PopupDepth - 1); }
    public static MenuItem Menu(string title, Action action, bool enabled = true)
    { var item = new MenuItem { Header = title, IsEnabled = enabled }; item.Click += (_, _) => { try { action(); } catch (Exception ex) { Dialogs.Error(item, ex.Message); } }; return item; }
}
