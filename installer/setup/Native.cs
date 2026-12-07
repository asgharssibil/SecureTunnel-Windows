using System.Runtime.InteropServices;

namespace SecureTunnel.Setup;

/// <summary>Minimal Windows ACL helper: sets owner plus a protected DACL from SDDL.</summary>
internal static class Native
{
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string sddl, uint revision, out IntPtr descriptor, out uint size);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetSecurityDescriptorOwner(IntPtr descriptor, out IntPtr owner, out bool defaulted);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetSecurityDescriptorDacl(
        IntPtr descriptor, out bool present, out IntPtr dacl, out bool defaulted);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint SetNamedSecurityInfoW(
        string name, int objectType, uint info, IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr memory);

    private const int SeFileObject = 1;
    private const uint OwnerSecurityInformation = 0x00000001;
    private const uint DaclSecurityInformation = 0x00000004;
    private const uint ProtectedDaclSecurityInformation = 0x80000000;

    internal static class Acl
    {
        internal static void Apply(string path, string sddl)
        {
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out var descriptor, out _))
                throw new InvalidOperationException($"Could not parse security descriptor for {path}.");
            try
            {
                if (!GetSecurityDescriptorOwner(descriptor, out var owner, out _) ||
                    !GetSecurityDescriptorDacl(descriptor, out var present, out var dacl, out _) || !present)
                    throw new InvalidOperationException($"Invalid security descriptor for {path}.");
                var result = SetNamedSecurityInfoW(path, SeFileObject,
                    OwnerSecurityInformation | DaclSecurityInformation | ProtectedDaclSecurityInformation,
                    owner, IntPtr.Zero, dacl, IntPtr.Zero);
                if (result != 0)
                    throw new InvalidOperationException(
                        $"Could not secure {path} (Win32 error {result}). Administrator rights are required.");
            }
            finally { LocalFree(descriptor); }
        }
    }
}
