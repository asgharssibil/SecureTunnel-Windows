using System.IO;
using System.Security.Principal;
using System.Text;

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
            ShutdownMode = System.Windows.ShutdownMode.OnExplicitShutdown;
            Task.Run(() =>
            {
                var code = RunSilent(e.Args, uninstall);
                Current.Dispatcher.Invoke(() => Shutdown(code));
            });
            return;
        }

        // Verifies the embedded payload against the pinned manifest without
        // touching the system. Runs unelevated and is the check used to prove
        // that the shipped archive is exactly the archive that was hashed.
        if (e.Args.Any(a => string.Equals(a, "--verify-payload", StringComparison.OrdinalIgnoreCase)))
        {
            ShutdownMode = System.Windows.ShutdownMode.OnExplicitShutdown;
            Task.Run(() =>
            {
                var bad = Installer.VerifyPayload(Console.Out);
                Current.Dispatcher.Invoke(() => Shutdown(bad == 0 ? 0 : 2));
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

    /// <summary>
    /// Runs unattended and returns the process exit code. A non-zero code and
    /// a FAILED line in the log mean the same thing, so neither a script that
    /// only checks the exit code nor one that only reads the log is misled.
    /// </summary>
    private static int RunSilent(string[] args, bool uninstall)
    {
        var lines = new List<string>();
        var exit = 2;
        string? log = null;
        try
        {
            log = LogPath(args);
            // Remove any previous result before doing anything else, so a
            // stale RESULT=OK can never be read as this run's outcome.
            TryDelete(log);

            var reporter = new Progress<string>(text => lines.Add(text));
            var userSid = UserArgument(args);
            if (uninstall)
            {
                if (!args.Any(a => string.Equals(a, "--confirm", StringComparison.OrdinalIgnoreCase)))
                    throw new InvalidOperationException(
                        "Unattended uninstall deletes the application and its protected data. " +
                        "Pass --confirm to proceed.");
                Installer.Uninstall(reporter);
            }
            else
            {
                Installer.Install(reporter, userSid);
            }
            lines.Add("RESULT=OK");
            exit = 0;
        }
        catch (Exception ex)
        {
            lines.Add("RESULT=FAILED");
            lines.Add(ex.GetType().Name + ": " + ex.Message);
            exit = 2;
        }
        finally
        {
            // A log that cannot be written is itself a failure: the caller
            // must not be left with a silent success it cannot verify.
            if (log is null || !TryWrite(log, lines))
                exit = exit == 0 ? 3 : exit;
            Environment.ExitCode = exit;
        }
        return exit;
    }

    private static string LogPath(string[] args)
    {
        var index = Array.FindIndex(args, a => string.Equals(a, "--log", StringComparison.OrdinalIgnoreCase));
        var path = index >= 0 && index + 1 < args.Length
            ? args[index + 1]
            : Path.Combine(Path.GetTempPath(), "SecureTunnel-setup.log");
        var full = Path.GetFullPath(path);
        if (full.Length < 4 || full.Length > 260)
            throw new InvalidOperationException("The log path is not a usable absolute path.");
        return full;
    }

    private static string? UserArgument(string[] args)
    {
        var index = Array.FindIndex(args, a => string.Equals(a, "--user", StringComparison.OrdinalIgnoreCase));
        if (index < 0) return null;
        if (index + 1 >= args.Length) throw new InvalidOperationException("--user requires a SID.");
        var sid = args[index + 1];
        try
        {
            // Validate the shape before it is written into a SYSTEM-readable
            // configuration file.
            var parsed = new SecurityIdentifier(sid);
            if (!parsed.Value.StartsWith("S-1-", StringComparison.Ordinal)) throw new FormatException();
        }
        catch (Exception)
        {
            throw new InvalidOperationException("--user must be a Windows SID such as S-1-5-21-...-1001.");
        }
        return sid;
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch
        {
            // Deleting a stale log is best effort; the atomic write below is
            // what actually prevents a stale or forged result.
        }
    }

    /// <summary>
    /// Writes the log without ever following a link. The content is written to
    /// a new file in the same directory and then moved over the target, so a
    /// symlink or junction planted at the log path is replaced, never written
    /// through, even though this process runs as administrator.
    /// </summary>
    private static bool TryWrite(string path, List<string> lines)
    {
        var directory = Path.GetDirectoryName(path);
        if (string.IsNullOrEmpty(directory) || !Directory.Exists(directory)) return false;
        var temp = Path.Combine(directory, "SecureTunnel-setup-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            using (var writer = new StreamWriter(stream, new UTF8Encoding(false)))
            {
                foreach (var line in lines) writer.WriteLine(line);
                writer.Flush();
                stream.Flush(true);
            }
            File.Move(temp, path, overwrite: true);
            return true;
        }
        catch
        {
            try { if (File.Exists(temp)) File.Delete(temp); } catch { }
            return false;
        }
    }
}
