using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;

namespace SecureTunnel.Desktop;

public partial class App : System.Windows.Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        // Visual QA hook: SECURETUNNEL_CAPTURE=<path> renders the live window
        // to a PNG and exits. It never runs in normal use and touches nothing
        // outside the file it is given.
        var capture = Environment.GetEnvironmentVariable("SECURETUNNEL_CAPTURE");
        if (string.IsNullOrWhiteSpace(capture)) return;
        if (int.TryParse(Environment.GetEnvironmentVariable("SECURETUNNEL_CAPTURE_TAB"), out var tab))
            EventManager.RegisterClassHandler(typeof(Window), FrameworkElement.LoadedEvent,
                new RoutedEventHandler((sender, _) =>
                {
                    if (sender is MainWindow window)
                        window.Tabs.SelectedIndex = Math.Clamp(tab, 0, window.Tabs.Items.Count - 1);
                }));
        EventManager.RegisterClassHandler(typeof(Window), FrameworkElement.LoadedEvent,
            new RoutedEventHandler((sender, _) => Capture(sender as Window, capture)));
    }

    private static void Capture(Window? window, string path)
    {
        if (window is null) return;
        Dispatcher.CurrentDispatcher.InvokeAsync(async () =>
        {
            await Task.Delay(1200);
            try
            {
                var width = (int)Math.Ceiling(window.ActualWidth);
                var height = (int)Math.Ceiling(window.ActualHeight);
                if (width <= 0 || height <= 0) return;
                var bitmap = new RenderTargetBitmap(width, height, 96, 96, PixelFormats.Pbgra32);
                bitmap.Render(window);
                var encoder = new PngBitmapEncoder();
                encoder.Frames.Add(BitmapFrame.Create(bitmap));
                await using var stream = File.Create(path);
                encoder.Save(stream);
            }
            catch
            {
                // A capture failure must never affect the application.
            }
            finally
            {
                Current.Shutdown();
            }
        }, DispatcherPriority.ApplicationIdle);
    }
}
