using System.IO.Pipes;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
namespace SecureTunnel.Desktop;
internal static class ServiceIdentity
{
    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess {
        public uint ServiceType, CurrentState, ControlsAccepted, Win32ExitCode, ServiceSpecificExitCode, CheckPoint, WaitHint, ProcessId, ServiceFlags;
    }
    [DllImport("kernel32.dll",SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe,out uint id);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    private static extern IntPtr OpenSCManager(string? machine,string? database,uint access);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    private static extern IntPtr OpenService(IntPtr manager,string name,uint access);
    [DllImport("advapi32.dll",SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatusEx(IntPtr service,int level,out ServiceStatusProcess info,uint size,out uint needed);
    [DllImport("advapi32.dll",SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr handle);
    public static bool? QueryRunning(string name)
    {
        var manager=OpenSCManager(null,null,1);
        if(manager==IntPtr.Zero)return null;
        try{
            var service=OpenService(manager,name,4);
            if(service==IntPtr.Zero)return null;
            try{
                if(!QueryServiceStatusEx(service,0,out var info,(uint)Marshal.SizeOf<ServiceStatusProcess>(),out _))return null;
                return info.CurrentState==4;
            }finally{CloseServiceHandle(service);}
        }finally{CloseServiceHandle(manager);}
    }
    public static bool IsExpectedServer(NamedPipeClientStream pipe)
    {
        // Bind the local pipe endpoint to the live SCM-registered service PID.
        // Installer ACLs and service binary signature remain trust prerequisites.
        if(!GetNamedPipeServerProcessId(pipe.SafePipeHandle,out uint pid)||pid==0)return false;
        IntPtr manager=OpenSCManager(null,null,1);if(manager==IntPtr.Zero)return false;
        try{
            IntPtr service=OpenService(manager,"SecureTunnelWindows",4);if(service==IntPtr.Zero)return false;
            try{
                return QueryServiceStatusEx(service,0,out var info,(uint)Marshal.SizeOf<ServiceStatusProcess>(),out _)
                    && info.CurrentState==4 && info.ProcessId==pid;
            }finally{CloseServiceHandle(service);}
        }finally{CloseServiceHandle(manager);}
    }
}
