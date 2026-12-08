using System.ComponentModel;
using System.Runtime.InteropServices;

namespace SecureTunnel.Setup;

/// <summary>Windows Service Control Manager operations used by the installer.</summary>
internal static class Service
{
    private const uint ScManagerAllAccess = 0xF003F;
    private const uint ServiceAllAccess = 0xF01FF;
    private const uint ServiceWin32OwnProcess = 0x00000010;
    private const uint ServiceAutoStart = 0x00000002;
    private const uint ServiceErrorNormal = 0x00000001;
    private const uint ServiceNoChange = 0xFFFFFFFF;
    private const uint ServiceControlStop = 0x00000001;
    private const uint ServiceStopped = 0x00000001;
    private const uint ServiceRunning = 0x00000004;

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public uint ServiceType, CurrentState, ControlsAccepted, Win32ExitCode,
            ServiceSpecificExitCode, CheckPoint, WaitHint;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess
    {
        public uint ServiceType, CurrentState, ControlsAccepted, Win32ExitCode,
            ServiceSpecificExitCode, CheckPoint, WaitHint, ProcessId, ServiceFlags;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManager(string? machine, string? database, uint access);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateService(IntPtr manager, string name, string displayName,
        uint access, uint serviceType, uint startType, uint errorControl,
        string binaryPath, string? loadOrderGroup, IntPtr tagId, string? dependencies,
        string? account, string? password);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenService(IntPtr manager, string name, uint access);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool StartService(IntPtr service, uint argumentCount, IntPtr arguments);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool ControlService(IntPtr service, uint control, ref ServiceStatus status);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DeleteService(IntPtr service);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr handle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceStatusEx(IntPtr service, int level,
        out ServiceStatusProcess info, uint size, out uint needed);

    private const int ErrorServiceExists = 1073;
    private const int ErrorServiceDoesNotExist = 1060;

    internal static bool IsRegistered(string name)
    {
        var manager = OpenSCManager(null, null, 0x0001);
        if (manager == IntPtr.Zero) return false;
        try
        {
            var service = OpenService(manager, name, 0x0004);
            if (service == IntPtr.Zero) return false;
            CloseServiceHandle(service);
            return true;
        }
        finally { CloseServiceHandle(manager); }
    }

    internal static void Install(string name, string displayName, string binaryPath, string arguments)
    {
        var manager = OpenSCManager(null, null, ScManagerAllAccess);
        if (manager == IntPtr.Zero) throw Win32("Could not open the service control manager");
        try
        {
            if (OpenService(manager, name, ServiceAllAccess) is var existing && existing != IntPtr.Zero)
            {
                // An upgrade reinstalls over an existing service; never delete
                // a service we did not create with this exact image.
                CloseServiceHandle(existing);
                throw new InvalidOperationException(
                    "SecureTunnel is already installed. Uninstall it first, then run setup again.");
            }
            var commandLine = $"\"{binaryPath}\" {arguments}";
            var service = CreateService(manager, name, displayName, ServiceAllAccess,
                ServiceWin32OwnProcess, ServiceAutoStart, ServiceErrorNormal,
                commandLine, null, IntPtr.Zero, null, null, null);
            if (service == IntPtr.Zero)
            {
                var error = Marshal.GetLastWin32Error();
                if (error == ErrorServiceExists)
                    throw new InvalidOperationException("SecureTunnel service already exists.");
                throw Win32($"Could not create service (error {error})");
            }
            CloseServiceHandle(service);
        }
        finally { CloseServiceHandle(manager); }
    }

    internal static void Start(string name)
    {
        var manager = OpenSCManager(null, null, ScManagerAllAccess);
        if (manager == IntPtr.Zero) throw Win32("Could not open the service control manager");
        try
        {
            var service = OpenService(manager, name, ServiceAllAccess);
            if (service == IntPtr.Zero) throw Win32("Could not open the SecureTunnel service");
            try
            {
                if (!StartService(service, 0, IntPtr.Zero))
                {
                    var error = Marshal.GetLastWin32Error();
                    if (error != 1056) throw Win32($"Could not start the service (error {error})");
                }
                // A registered service is not an installed one. Wait for it to
                // reach Running so setup never reports success for a service
                // that crashed on its configuration.
                for (var i = 0; i < 40; i++)
                {
                    if (!QueryServiceStatusEx(service, 0, out var info,
                            (uint)Marshal.SizeOf<ServiceStatusProcess>(), out _))
                        throw Win32("Could not query the service state");
                    if (info.CurrentState == ServiceRunning) return;
                    if (info.CurrentState == ServiceStopped)
                        throw new InvalidOperationException(
                            $"The SecureTunnel service stopped immediately (exit code {info.Win32ExitCode}). " +
                            "Run 'SecureTunnelSetup.exe --uninstall', then check " + Installer.DataDir + " and try again.");
                    Thread.Sleep(500);
                }
                throw new InvalidOperationException(
                    "The SecureTunnel service did not reach the running state in 20 seconds.");
            }
            finally { CloseServiceHandle(service); }
        }
        finally { CloseServiceHandle(manager); }
    }

    internal static void Uninstall(string name)
    {
        var manager = OpenSCManager(null, null, ScManagerAllAccess);
        if (manager == IntPtr.Zero) throw Win32("Could not open the service control manager");
        try
        {
            var service = OpenService(manager, name, ServiceAllAccess | 0x10000);
            if (service == IntPtr.Zero)
            {
                if (Marshal.GetLastWin32Error() == ErrorServiceDoesNotExist) return;
                throw Win32("Could not open the SecureTunnel service");
            }
            try
            {
                var status = new ServiceStatus();
                if (ControlService(service, ServiceControlStop, ref status))
                {
                    // Give the service its declared 30 s shutdown budget.
                    for (var i = 0; i < 60; i++)
                    {
                        if (!QueryServiceStatusEx(service, 0, out var info,
                                (uint)Marshal.SizeOf<ServiceStatusProcess>(), out _)) break;
                        if (info.CurrentState == ServiceStopped) break;
                        Thread.Sleep(500);
                    }
                }
                if (!DeleteService(service))
                {
                    var error = Marshal.GetLastWin32Error();
                    if (error != ErrorServiceDoesNotExist)
                        throw Win32($"Could not delete the service (error {error})");
                }
            }
            finally { CloseServiceHandle(service); }
        }
        finally { CloseServiceHandle(manager); }
    }

    private static InvalidOperationException Win32(string message) =>
        new($"{message} (Win32 error {Marshal.GetLastWin32Error()}). Run setup as administrator.");
}
