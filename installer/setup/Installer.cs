using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace SecureTunnel.Setup;

/// <summary>
/// Installs the SecureTunnel service, engine binaries and desktop application.
/// The installer owns every trust decision the service later depends on:
/// protected directory ACLs, engine paths and their SHA-256 digests.
/// </summary>
internal static class Installer
{
    internal const string ServiceName = "SecureTunnelWindows";
    private const string ServiceDisplayName = "SecureTunnel for Windows";
    private const string ProgramDirName = "SecureTunnel";
    private const string DataDirName = "SecureTunnel";
    // Exact owner + protected DACL the Go service re-validates on every open.
    private const string RootSddl = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    private const string ConfigSddl = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";

    internal static string InstallDir => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), ProgramDirName);
    internal static string DataDir => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), DataDirName);
    internal static string ConfigPath => Path.Combine(DataDir, "service.json");

    internal static string DesktopExe => Path.Combine(InstallDir, "SecureTunnel.Desktop.exe");

    internal static bool IsInstalled =>
        File.Exists(DesktopExe) && Service.IsRegistered(ServiceName);

    internal static void Install(IProgress<string> progress, string? userSid)
    {
        progress.Report("Preparing installation directory…");
        Directory.CreateDirectory(InstallDir);

        progress.Report("Extracting application files…");
        ExtractPayload(InstallDir);

        progress.Report("Creating protected data directories…");
        Directory.CreateDirectory(DataDir);
        Native.Acl.Apply(DataDir, RootSddl);
        foreach (var name in new[] { "plans", "sessions", "journal" })
        {
            var dir = Path.Combine(DataDir, name);
            Directory.CreateDirectory(dir);
            Native.Acl.Apply(dir, RootSddl);
        }

        progress.Report("Verifying engine binaries…");
        var wfp = Path.Combine(InstallDir, "SecureTunnelWfp.dll");
        var singBox = Path.Combine(InstallDir, "engines", "sing-box.exe");
        var wireGuard = Path.Combine(InstallDir, "engines", "wireguard.exe");
        var awgHost = Path.Combine(InstallDir, "engines", "SecureTunnel.AwgWorker.exe");
        var awgDll = Path.Combine(InstallDir, "engines", "tunnel.dll");
        var wintun = Path.Combine(InstallDir, "engines", "wintun.dll");
        if (!File.Exists(wfp)) throw new InvalidOperationException("Missing native policy library.");
        if (!File.Exists(singBox)) throw new InvalidOperationException("Missing sing-box engine.");
        if (!File.Exists(wireGuard)) throw new InvalidOperationException("Missing WireGuard engine.");
        if (!File.Exists(awgHost) || !File.Exists(awgDll) || !File.Exists(wintun))
            throw new InvalidOperationException("Missing AmneziaWG engine.");
        // The AWG adapter is our own c-shared build; Wintun is the signed
        // kernel driver it loads.
        if (!WinTrust.IsSignedBy(wintun, "WireGuard LLC"))
            throw new InvalidOperationException("Wintun driver signature could not be verified.");
        // Refuse to package an engine whose publisher cannot be verified.
        VerifyPublisher(wireGuard, "WireGuard LLC");

        var config = new
        {
            version = 1,
            userSid = userSid ?? CurrentUserSid(),
            planRoot = Path.Combine(DataDir, "plans"),
            sessionRoot = Path.Combine(DataDir, "sessions"),
            journalRoot = Path.Combine(DataDir, "journal"),
            wfpDll = wfp,
            wfpDllSha256 = Sha256(wfp),
            singBox,
            singBoxSha256 = Sha256(singBox),
            wireGuard,
            wireGuardSha256 = Sha256(wireGuard),
            amneziaHost = awgHost,
            amneziaHostSha256 = Sha256(awgHost),
            amneziaDll = awgDll,
            amneziaDllSha256 = Sha256(awgDll),
            tunnelDns = "1.1.1.1",
            monitorSeconds = 20,
            transitionSeconds = 45,
        };

        progress.Report("Writing service configuration…");
        var json = JsonSerializer.Serialize(config, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(ConfigPath, json, new UTF8Encoding(false));
        Native.Acl.Apply(ConfigPath, ConfigSddl);

        progress.Report("Registering Windows service…");
        Service.Install(ServiceName, ServiceDisplayName,
            Path.Combine(InstallDir, "SecureTunnel.Service.exe"),
            $"--serve \"{ConfigPath}\"");

        progress.Report("Creating Start menu shortcut…");
        Shortcut.Create(DesktopExe, InstallDir);

        progress.Report("Starting service…");
        Service.Start(ServiceName);
    }

    internal static void Uninstall(IProgress<string> progress)
    {
        progress.Report("Stopping and removing service…");
        Service.Uninstall(ServiceName);

        progress.Report("Removing application files…");
        foreach (var process in System.Diagnostics.Process.GetProcessesByName("SecureTunnel.Desktop"))
        {
            try { process.Kill(entireProcessTree: true); process.WaitForExit(5000); } catch { }
        }
        Shortcut.Remove();
        TryDeleteTree(InstallDir);
        TryDeleteTree(DataDir);
    }

    private static void TryDeleteTree(string path)
    {
        if (!Directory.Exists(path)) return;
        try { Directory.Delete(path, recursive: true); }
        catch (Exception e) { throw new IOException($"Could not remove {path}: {e.Message}"); }
    }

    private static void ExtractPayload(string target)
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload.zip")
            ?? throw new InvalidOperationException("Installer payload is missing.");
        using var zip = new ZipArchive(stream, ZipArchiveMode.Read);
        var root = Path.GetFullPath(target) + Path.DirectorySeparatorChar;
        foreach (var entry in zip.Entries)
        {
            if (entry.FullName.EndsWith('/')) continue;
            // Zip-slip guard: every entry must stay inside the install root.
            var destination = Path.GetFullPath(Path.Combine(target, entry.FullName));
            if (!destination.StartsWith(root, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Installer payload contains an unsafe path.");
            Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
            entry.ExtractToFile(destination, overwrite: true);
        }
    }

    /// <summary>
    /// The WireGuard for Windows tunnel client is GPLv2 and signed by its
    /// publisher, not by us. Before the service is ever pointed at it we
    /// require a valid Authenticode signature and the expected signer subject.
    /// </summary>
    private static void VerifyPublisher(string path, string expectedSubject)
    {
        if (!WinTrust.IsSignedBy(path, expectedSubject))
            throw new InvalidOperationException(
                $"Engine publisher could not be verified: {path}");
    }

    internal static string CurrentUserSid()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.User?.Value ?? throw new InvalidOperationException("User SID unavailable.");
    }

    internal static string Sha256(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
    }
}
