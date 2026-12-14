using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Web.WebView2.Core;

namespace WinPCInfo;

internal enum RuntimeState { Missing, TooOld, Unsupported, Unverified, Unreadable, Ready }

internal sealed record Requirements(Version Version, RuntimeState Runtime, bool Viewer, string UntrustedSigner, bool ScriptApproval = false)
{
    internal bool Ready => Runtime == RuntimeState.Ready && Viewer && UntrustedSigner.Length == 0;
    internal static bool HasViewer()
    {
        try { return !string.IsNullOrWhiteSpace(CoreWebView2Environment.GetAvailableBrowserVersionString()); }
        catch (Exception) { return false; }
    }
}

// A missing private trust anchor is the only trust error with a setup path.
// Never use the certificate in a loose file, install a root, or relax the final
// PowerShell Authenticode checks. Windows owns the viewer and import prompts.
internal static class PrivatePublisher
{
    private const int UntrustedRoot = unchecked((int)0x800B0109);

    [StructLayout(LayoutKind.Sequential)]
    private struct FileInfoNative
    {
        internal uint Size;
        internal IntPtr Path, File, Subject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        internal uint Size;
        internal IntPtr Policy, Client;
        internal uint UI, Revocation, Choice;
        internal IntPtr File;
        internal uint StateAction;
        internal IntPtr State, Url;
        internal uint Flags, Context;
        internal IntPtr SignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int WinVerifyTrust(IntPtr owner, ref Guid policy, ref TrustData data);

    [DllImport("cryptui.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CryptUIDlgViewContext(uint type, IntPtr certificate, IntPtr owner,
        IntPtr title, uint flags, IntPtr reserved);

    [StructLayout(LayoutKind.Sequential)]
    private struct ProviderCertificateHeader
    {
        internal uint Size;
        internal IntPtr Certificate;
    }

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr provider, uint index, bool counter, uint counterIndex);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer, uint index);

    // CRYPT_PROVIDER_SGNR. Use the chain that WinVerifyTrust verified, including
    // its signing-time decision, instead of building another chain for the leaf.
    [StructLayout(LayoutKind.Sequential)]
    private struct ProviderSigner
    {
        internal uint Size, TimeLow, TimeHigh, CertificateCount;
        internal IntPtr Certificates;
        internal uint Type;
        internal IntPtr Signer;
        internal uint Error, CounterSignerCount;
        internal IntPtr CounterSigners, Chain;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ChainPolicy
    {
        internal uint Size, Flags;
        internal IntPtr Extra;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ChainResult
    {
        internal uint Size, Error;
        internal int ChainIndex, ElementIndex;
        internal IntPtr Extra;
    }

    [DllImport("crypt32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CertVerifyCertificateChainPolicy(IntPtr policy, IntPtr chain,
        ref ChainPolicy options, ref ChainResult result);

    private static bool HasMicrosoftRoot(IntPtr signer)
    {
        if (Marshal.ReadInt32(signer) < Marshal.SizeOf<ProviderSigner>()) return false;
        var chain = Marshal.PtrToStructure<ProviderSigner>(signer).Chain;
        // CERT_CHAIN_POLICY_MICROSOFT_ROOT, application root, no flight/test roots.
        var options = new ChainPolicy { Size = (uint)Marshal.SizeOf<ChainPolicy>(), Flags = 0x20000 | 0x40000 };
        var result = new ChainResult { Size = (uint)Marshal.SizeOf<ChainResult>() };
        return chain != IntPtr.Zero && CertVerifyCertificateChainPolicy(new IntPtr(7), chain,
            ref options, ref result) && result.Error == 0;
    }

    internal static void RequireMicrosoftSignature(string path)
    {
        using var cert = VerifyFile(path, out _, microsoft: true);
        if (cert.GetNameInfo(X509NameType.SimpleName, false) != "Microsoft Corporation")
            throw new InvalidDataException();
    }

    private static X509Certificate2 VerifyFile(string path, out int status, bool microsoft = false)
    {
        var policy = new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
        var file = new FileInfoNative { Size = (uint)Marshal.SizeOf<FileInfoNative>() };
        var data = new TrustData
        {
            Size = (uint)Marshal.SizeOf<TrustData>(),
            UI = 2, Choice = 1, StateAction = 1, Flags = 0x1000 // No UI, file subject, cache-only retrieval.
        };
        try
        {
            file.Path = Marshal.StringToCoTaskMemUni(path);
            data.File = Marshal.AllocHGlobal((int)file.Size);
            Marshal.StructureToPtr(file, data.File, false);
            status = WinVerifyTrust(new IntPtr(-1), ref policy, ref data);
            if (status != 0 && status != UntrustedRoot) throw new InvalidDataException();
            // Keep the provider state until the signer of the verified file has
            // been copied. Do not infer it from a second, unrelated signature.
            var provider = WTHelperProvDataFromStateData(data.State);
            if (provider == IntPtr.Zero) throw new InvalidDataException();
            var signer = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
            if (signer == IntPtr.Zero) throw new InvalidDataException();
            if (microsoft && (status != 0 || !HasMicrosoftRoot(signer))) throw new InvalidDataException();
            var leaf = WTHelperGetProvCertFromChain(signer, 0);
            if (leaf == IntPtr.Zero) throw new InvalidDataException();
            var entry = Marshal.PtrToStructure<ProviderCertificateHeader>(leaf);
            if (entry.Size < Marshal.SizeOf<ProviderCertificateHeader>() || entry.Certificate == IntPtr.Zero)
                throw new InvalidDataException();
            return new X509Certificate2(entry.Certificate);
        }
        finally
        {
            if (data.State != IntPtr.Zero)
            {
                data.StateAction = 2; // WTD_STATEACTION_CLOSE
                WinVerifyTrust(new IntPtr(-1), ref policy, ref data);
            }
            Marshal.FreeHGlobal(data.File);
            Marshal.FreeCoTaskMem(file.Path);
        }
    }

    internal static bool NeedsTrust(string path, string expected)
    {
        using var cert = VerifyFile(path, out int status);
        if (cert.GetCertHashString(HashAlgorithmName.SHA256) != expected ||
            DateTime.Now < cert.NotBefore || DateTime.Now > cert.NotAfter)
            throw new InvalidDataException();
        if (status == 0) return false;
        // Enterprise chain errors must go to IT. Only the self-issued private
        // signing leaf can be reviewed in this flow.
        if (!cert.SubjectName.RawData.AsSpan().SequenceEqual(cert.IssuerName.RawData) ||
            cert.Extensions["2.5.29.19"] is X509BasicConstraintsExtension { CertificateAuthority: true } ||
            cert.Extensions["2.5.29.37"] is not X509EnhancedKeyUsageExtension purposes ||
            purposes.EnhancedKeyUsages.Count != 1 || purposes.EnhancedKeyUsages[0].Value != "1.3.6.1.5.5.7.3.3")
            throw new InvalidDataException();
        return true;
    }

    internal static X509Certificate2 CurrentSigner(string expected, bool scriptApproval)
    {
        var path = Environment.ProcessPath ?? throw new InvalidDataException();
        using var held = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (expected.Length != 64 || NeedsTrust(path, expected) == scriptApproval) throw new InvalidDataException();
        return VerifyFile(path, out _);
    }

    internal static void Review(IntPtr window, string expected, bool scriptApproval)
    {
        using var cert = CurrentSigner(expected, scriptApproval);
        // CERT_STORE_CERTIFICATE_CONTEXT. Windows presents the actual public
        // certificate and keeps its own installation and confirmation flow.
        if (!CryptUIDlgViewContext(1, cert.Handle, window, IntPtr.Zero, 0, IntPtr.Zero))
            throw new InvalidOperationException();
        GC.KeepAlive(cert);
    }
}
