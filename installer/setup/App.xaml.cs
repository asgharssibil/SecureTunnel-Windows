using System.IO;
namespace SecureTunnel.Setup;

public partial class App : System.Windows.Application
{
    protected override void OnStartup(System.Windows.StartupEventArgs e)
    {
        base.OnStartup(e);
        var uninstall = e.Args.Any(a => string.Equals(a, "--uninstall", StringComparison.OrdinalIgnoreCase));
        var silent = e.Args.Any(a => string.Equals(a, "--silent", StringComparison.OrdinalIgnoreCase));

        // Unattended mode for deployment and automated verification. The
        // outcome is written to the log path so a caller never has to guess.
        if (silent)
        {
            var logIndex = Array.FindIndex(e.Args, a => string.Equals(a, "--log", StringComparison.OrdinalIgnoreCase));
            var log = logIndex >= 0 && logIndex + 1 < e.Args.Length
                ? e.Args[logIndex + 1]
                : Path.Combine(Path.GetTempPath(), "SecureTunnel-setup.log");
            ShutdownMode = System.Windows.ShutdownMode.OnExplicitShutdown;
            Task.Run(() =>
            {
                var lines = new List<string>();
                var reporter = new Progress<string>(text => lines.Add(text));
                try
                {
                    if (uninstall) Installer.Uninstall(reporter);
                    else Installer.Install(reporter, null);
                    lines.Add("RESULT=OK");
                }
                catch (Exception ex)
                {
                    lines.Add("RESULT=FAILED");
                    lines.Add(ex.GetType().Name + ": " + ex.Message);
                }
                try { File.WriteAllLines(log, lines); } catch { }
                Current.Dispatcher.Invoke(() => Shutdown(0));
            });
            return;
        }

        // Interactive uninstall, so the binary also works from Apps & features.
        if (uninstall)
        {
            ShutdownMode = System.Windows.ShutdownMode.OnExplicitShutdown;
            var window = new MainWindow(uninstall: true);
            window.Show();
        }
    }
}
