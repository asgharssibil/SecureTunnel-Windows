using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace SecureTunnel.Setup;

/// <summary>Authenticode verification through WinVerifyTrust.</summary>
internal static class WinTrust
{
    [StructLayout(LayoutKind.Sequential)]
    private struct FileInfo
    {
        public uint StructSize;
        public IntPtr FilePath;
        public IntPtr FileHandle;
        public IntPtr KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        public uint StructSize;
        public IntPtr PolicyCallbackData;
        public IntPtr SipClientData;
        public uint UiChoice;
        public uint RevocationChecks;
        public uint UnionChoice;
        public IntPtr File;
        public uint StateAction;
        public IntPtr StateData;
        public IntPtr UrlReference;
        public uint ProviderFlags;
        public uint UiContext;
        public IntPtr SignatureSettings;
    }

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid action,
        IntPtr data);

    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    private const uint UiNone = 2;
    private const uint RevokeNone = 0;
    private const uint ChoiceFile = 1;
    private const uint StateActionVerify = 1;
    private const uint StateActionClose = 2;

    /// <summary>
    /// True only when the file carries a valid Authenticode signature and the
    /// signing certificate names the expected publisher.
    /// </summary>
    internal static bool IsSignedBy(string path, string expectedSubject)
    {
        var pathPtr = Marshal.StringToHGlobalUni(path);
        var file = Marshal.AllocHGlobal(Marshal.SizeOf<FileInfo>());
        var data = Marshal.AllocHGlobal(Marshal.SizeOf<TrustData>());
        try
        {
            Marshal.StructureToPtr(new FileInfo
            {
                StructSize = (uint)Marshal.SizeOf<FileInfo>(),
                FilePath = pathPtr,
            }, file, false);
            var trust = new TrustData
            {
                StructSize = (uint)Marshal.SizeOf<TrustData>(),
                UiChoice = UiNone,
                RevocationChecks = RevokeNone,
                UnionChoice = ChoiceFile,
                File = file,
                StateAction = StateActionVerify,
                ProviderFlags = 0,
            };
            Marshal.StructureToPtr(trust, data, false);
            var result = WinVerifyTrust(IntPtr.Zero, GenericVerifyV2, data);
            // Always close the verification state, even on failure.
            trust = Marshal.PtrToStructure<TrustData>(data);
            trust.StateAction = StateActionClose;
            Marshal.StructureToPtr(trust, data, false);
            _ = WinVerifyTrust(IntPtr.Zero, GenericVerifyV2, data);
            if (result != 0) return false;

            // X509CertificateLoader cannot read an Authenticode blob out of a
            // PE image; the legacy signed-file API can, and its result is only
            // trusted because WinVerifyTrust already validated the chain.
#pragma warning disable SYSLIB0057
            using var certificate = X509Certificate.CreateFromSignedFile(path);
#pragma warning restore SYSLIB0057
            // Require the certificate's own common name, not a substring
            // anywhere in the subject: "CN=WireGuard LLC, O=..." starts with
            // it, a certificate that merely mentions the name elsewhere does
            // not.
            return certificate.Subject.StartsWith("CN=" + expectedSubject + ",", StringComparison.OrdinalIgnoreCase)
                || certificate.Subject.Equals("CN=" + expectedSubject, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
        finally
        {
            Marshal.FreeHGlobal(data);
            Marshal.FreeHGlobal(file);
            Marshal.FreeHGlobal(pathPtr);
        }
    }
}
