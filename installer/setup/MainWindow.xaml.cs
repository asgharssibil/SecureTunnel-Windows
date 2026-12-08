using System.IO;
using System.Diagnostics;
using System.Windows;

namespace SecureTunnel.Setup;

public partial class MainWindow : Window
{
    private readonly bool uninstall;
    private bool busy;

    public MainWindow() : this(uninstall: false) { }

    public MainWindow(bool uninstall)
    {
        InitializeComponent();
        this.uninstall = uninstall;
        Refresh();
    }

    private void Refresh()
    {
        var installed = Installer.IsInstalled;
        if (uninstall)
        {
            Headline.Text = "Remove SecureTunnel";
            Detail.Text = "The service will be stopped and removed, and the application files deleted. Saved profiles in your Windows user profile are not touched.";
            PrimaryButton.Content = "Uninstall";
            PrimaryButton.IsEnabled = installed;
            Status.Text = installed ? "Installed in " + Installer.InstallDir : "SecureTunnel is not installed.";
            return;
        }
        if (installed)
        {
            Headline.Text = "SecureTunnel is installed";
            Detail.Text = "The service is registered and the desktop application is ready.";
            PrimaryButton.Content = "Open SecureTunnel";
            PrimaryButton.IsEnabled = true;
            Status.Text = "Installed in " + Installer.InstallDir;
            return;
        }
        Headline.Text = "Ready to install";
        PrimaryButton.Content = "Install";
        PrimaryButton.IsEnabled = true;
        Status.Text = "Installation folder: " + Installer.InstallDir;
    }

    private async void PrimaryClick(object sender, RoutedEventArgs e)
    {
        if (busy) return;
        if (!uninstall && Installer.IsInstalled)
        {
            OpenApp();
            return;
        }
        busy = true;
        SetControls(false);
        Progress.IsIndeterminate = true;
        var reporter = new Progress<string>(text => Status.Text = text);
        try
        {
            if (uninstall)
            {
                if (MessageBox.Show(this,
                        "Remove SecureTunnel and delete its saved profiles?\n\nThis cannot be undone.",
                        "SecureTunnel setup", MessageBoxButton.YesNo, MessageBoxImage.Warning,
                        MessageBoxResult.No) != MessageBoxResult.Yes)
                {
                    return;
                }
                await Task.Run(() => Installer.Uninstall(reporter));
                Status.Text = "SecureTunnel was removed.";
                MessageBox.Show(this, "SecureTunnel was removed.", "SecureTunnel setup",
                    MessageBoxButton.OK, MessageBoxImage.Information);
                Close();
                return;
            }
            await Task.Run(() => Installer.Install(reporter, null));
            Progress.IsIndeterminate = false;
            Progress.Value = 100;
            Status.Text = "Installed successfully.";
            MessageBox.Show(this,
                "SecureTunnel is installed.\n\nOpen it from the Start menu, import a profile and press Connect.",
                "SecureTunnel setup", MessageBoxButton.OK, MessageBoxImage.Information);
            Close();
        }
        catch (Exception ex)
        {
            Progress.IsIndeterminate = false;
            Status.Text = "Setup failed.";
            MessageBox.Show(this, ex.Message, "SecureTunnel setup", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            busy = false;
            SetControls(true);
            Refresh();
        }
    }

    private void SecondaryClick(object sender, RoutedEventArgs e) => Close();

    private void SetControls(bool enabled)
    {
        PrimaryButton.IsEnabled = enabled;
        SecondaryButton.IsEnabled = enabled;
    }

    private static void OpenApp()
    {
        if (!File.Exists(Installer.DesktopExe)) return;
        Process.Start(new ProcessStartInfo(Installer.DesktopExe) { UseShellExecute = true });
    }
}
