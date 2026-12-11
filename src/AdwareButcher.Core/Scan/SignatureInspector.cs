using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AdwareButcher.Core.Scan;

public sealed record SignatureInfo(
    bool HasSignature,
    string? Thumbprint,
    string? Subject,
    string? Issuer,
    string Status,
    bool Trusted);

/// <summary>
/// Authenticode inspection. Certificate extraction uses the managed X509 reader;
/// trust is decided by WinVerifyTrust with cache-only, no-revocation flags so that
/// scanning never blocks on the network.
/// </summary>
public static class SignatureInspector
{
    private static readonly Guid WinTrustActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    public static SignatureInfo Inspect(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            return new SignatureInfo(false, null, null, null, "Missing", false);

        string? thumbprint = null;
        string? subject = null;
        string? issuer = null;
        try
        {
            using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
            thumbprint = cert.Thumbprint?.ToLowerInvariant();
            subject = cert.Subject;
            issuer = cert.Issuer;
        }
        catch (CryptographicException)
        {
            // unsigned or unreadable signature
        }
        catch (Exception)
        {
            // never fail a scan because one file cannot be read
        }

        if (thumbprint is null)
            return new SignatureInfo(false, null, null, null, "Unsigned", false);

        int hr = VerifyTrust(path);
        string status = hr switch
        {
            0 => "Valid",
            unchecked((int)0x800B0100) => "NoSignature",
            unchecked((int)0x800B0109) => "UntrustedRoot",
            unchecked((int)0x800B0101) => "Expired",
            unchecked((int)0x800B010C) => "Revoked",
            unchecked((int)0x800B0003) => "SubjectFormUnknown",
            _ => "Invalid",
        };

        return new SignatureInfo(true, thumbprint, subject, issuer, status, hr == 0);
    }

    private static int VerifyTrust(string path)
    {
        IntPtr fileInfoPtr = IntPtr.Zero;
        try
        {
            var fileInfo = new WinTrustFileInfo
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
                pcwszFilePath = path,
                hFile = IntPtr.Zero,
                pgKnownSubject = IntPtr.Zero,
            };

            fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

            var data = new WinTrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                pPolicyCallbackData = IntPtr.Zero,
                pSIPClientData = IntPtr.Zero,
                dwUIChoice = 2,               // WTD_UI_NONE
                fdwRevocationChecks = 0,      // WTD_REVOKE_NONE
                dwUnionChoice = 1,            // WTD_CHOICE_FILE
                pFile = fileInfoPtr,
                dwStateAction = 1,            // WTD_STATEACTION_VERIFY
                hWVTStateData = IntPtr.Zero,
                pwszURLReference = IntPtr.Zero,
                dwProvFlags = 0x100 | 0x10 | 0x1000, // SAFER | REVOCATION_CHECK_NONE | CACHE_ONLY_URL_RETRIEVAL
                dwUIContext = 0,
                pSignatureSettings = IntPtr.Zero,
            };

            Guid action = WinTrustActionGenericVerifyV2;
            int result = WinVerifyTrust(IntPtr.Zero, ref action, ref data);

            data.dwStateAction = 2; // WTD_STATEACTION_CLOSE
            _ = WinVerifyTrust(IntPtr.Zero, ref action, ref data);

            return result;
        }
        catch (Exception)
        {
            return unchecked((int)0x80004005);
        }
        finally
        {
            if (fileInfoPtr != IntPtr.Zero)
            {
                Marshal.DestroyStructure<WinTrustFileInfo>(fileInfoPtr);
                Marshal.FreeHGlobal(fileInfoPtr);
            }
        }
    }

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, ref WinTrustData pWVTData);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustFileInfo
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustData
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }
}
