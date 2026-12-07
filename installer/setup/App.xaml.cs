namespace SecureTunnel.Setup;

public partial class App : System.Windows.Application
{
    protected override void OnStartup(System.Windows.StartupEventArgs e)
    {
        base.OnStartup(e);
        // --uninstall makes the setup binary usable by scripts and by
        // Windows "Apps & features" without a separate uninstaller.
        if (e.Args.Any(a => string.Equals(a, "--uninstall", StringComparison.OrdinalIgnoreCase)))
        {
            ShutdownMode = System.Windows.ShutdownMode.OnExplicitShutdown;
            var window = new MainWindow(uninstall: true);
            window.Show();
        }
    }
}
