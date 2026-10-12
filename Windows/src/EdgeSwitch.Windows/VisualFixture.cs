using System.Text.Json;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace EdgeSwitch.Windows;

internal static class VisualFixture
{
    public static void Render(string directory)
    {
        Directory.CreateDirectory(directory);
        using var model = AppModel.Fixture();
        var main = new MainWindow(model); var quick = new QuickPanel(model, () => { });
        // Only app-owned visual trees are measured/rendered. No Show, native UI input,
        // production model, system-file reads, elevation client or network request.
        var mainTree = (FrameworkElement)main.Content;
        mainTree.Width = 532; mainTree.Height = 420; mainTree.BackgroundIfPanel();
        var quickTree = (FrameworkElement)quick.Content; quickTree.Width = 294;
        RenderTree(mainTree, "main", 532, 420, directory);
        quickTree.Measure(new Size(294, 1000));
        RenderTree(quickTree, "tray", 294, Math.Ceiling(quickTree.DesiredSize.Height), directory);
        File.WriteAllText(Path.Combine(directory, "fixture.json"), JsonSerializer.Serialize(new { kind = "offline-wpf-component-render", productionServices = false, systemFileAccess = false, network = false, elevation = false, nativeWindowInteractionTested = false, mainDip = new[] {532,420}, trayWidthDip = 294, scales = new[] {1,1.25,1.5,2} }, new JsonSerializerOptions { WriteIndented = true }));
        main.Close(); quick.Close();
    }
    private static void BackgroundIfPanel(this FrameworkElement element) { if (element is System.Windows.Controls.Panel panel) panel.Background = Ui.Brush("Background"); }
    private static void RenderTree(FrameworkElement content, string name, double width, double height, string directory)
    {
        content.Measure(new Size(width, height)); content.Arrange(new Rect(0, 0, width, height)); content.UpdateLayout();
        foreach (var scale in new[] { 1d, 1.25, 1.5, 2d })
        {
            var bitmap = new RenderTargetBitmap((int)Math.Ceiling(width * scale), (int)Math.Ceiling(height * scale), 96 * scale, 96 * scale, PixelFormats.Pbgra32);
            bitmap.Render(content); var encoder = new PngBitmapEncoder(); encoder.Frames.Add(BitmapFrame.Create(bitmap));
            using var file = File.Create(Path.Combine(directory, $"{name}-{scale * 100:0}.png")); encoder.Save(file);
        }
    }
}
