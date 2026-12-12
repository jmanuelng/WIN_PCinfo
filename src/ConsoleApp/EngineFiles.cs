using System;
using System.Collections.Generic;
using System.IO;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;

namespace WinPCInfo;

// The private evaluation pins the build machine's verified Microsoft runtime.
// File identity protects against accidental mixing of unsigned evaluation builds.
// Only the signed release can establish publisher trust.
internal sealed class EngineFiles : IDisposable
{
    internal sealed record Entry(string Path, string Hash);
    private sealed record Inventory(string RuntimeHash, string Application, Entry[] Entries);
    private readonly List<FileStream> held = new();
    internal string Runtime { get; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PowerShell", "7", "pwsh.exe");
    internal string Root { get; } = Path.Combine(Path.GetDirectoryName(typeof(EngineFiles).Assembly.Location)!, "engine");
    internal string Bridge => Path.Combine(Root, "Bridge.ps1");
    internal string Application { get; private set; } = "";
    internal string ApplicationHash { get; private set; } = "";

    private void Check(string path, string expected)
    {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException();
        var file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        held.Add(file);
        if (!string.Equals(Convert.ToHexString(SHA256.HashData(file)), expected, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException();
    }

    internal string Verify()
    {
        string reason = "Integrity";
        try
        {
            using var stream = typeof(EngineFiles).Assembly.GetManifestResourceStream("Engine.inventory");
            if (stream == null) return reason;
            var data = JsonSerializer.Deserialize<Inventory>(stream);
            if (data == null || data.Entries.Length == 0) return reason;
            Application = Path.Combine(Root, data.Application);
            var bridge = false;
            if ((File.GetAttributes(Root) & FileAttributes.ReparsePoint) != 0) return reason;
            foreach (var item in data.Entries)
            {
                var file = Path.GetFullPath(item.Path, Root);
                if (!file.StartsWith(Root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) return reason;
                Check(file, item.Hash);
                if (file == Bridge) bridge = true;
                if (file == Application) ApplicationHash = item.Hash;
            }
            if (!bridge || ApplicationHash.Length != 64) return reason;
            reason = "Runtime";
            Check(Runtime, data.RuntimeHash);
#if SYNTHETIC_ONLY
            return "";
#else
            reason = "Integrity";
            return VerifyPrivatePublisher();
#endif
        }
        catch (Exception) { return reason; }
    }

#if !SYNTHETIC_ONLY
    // The private host, managed entry, bridge and generated application must
    // each carry a trusted signature from the same publisher. The bridge also
    // enforces its own admission and normal generated package verification.
    private string VerifyPrivatePublisher()
    {
        var dll = typeof(EngineFiles).Assembly.Location;
        var exe = Path.ChangeExtension(dll, ".exe");
        foreach (var path in new[] { exe, dll })
            held.Add(File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read));
        var start = new ProcessStartInfo(Runtime)
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        start.Environment["PSModulePath"] = Path.Combine(Path.GetDirectoryName(Runtime)!, "Modules");
        start.Environment["POWERSHELL_TELEMETRY_OPTOUT"] = "1";
        start.Environment["POWERSHELL_UPDATECHECK"] = "Off";
        start.Environment["WINPCINFO_EXE"] = exe;
        start.Environment["WINPCINFO_DLL"] = dll;
        start.Environment["WINPCINFO_BRIDGE"] = Bridge;
        start.Environment["WINPCINFO_SCRIPT"] = Application;
        const string check = """
            $ErrorActionPreference = 'Stop'
            $publisher = $null
            foreach ($file in @($env:WINPCINFO_EXE,$env:WINPCINFO_DLL,$env:WINPCINFO_BRIDGE,$env:WINPCINFO_SCRIPT)) {
                $signature = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $file
                if ($signature.Status -eq 'NotSigned') { exit 20 }
                if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate) { exit 21 }
                if ($null -eq $publisher) { $publisher = $signature.SignerCertificate.Thumbprint }
                if ($publisher -cne $signature.SignerCertificate.Thumbprint) { exit 21 }
            }
            [Console]::WriteLine('Verified')
            """;
        foreach (var arg in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", check })
            start.ArgumentList.Add(arg);
        using var probe = Process.Start(start) ?? throw new InvalidOperationException();
        var output = probe.StandardOutput.ReadToEndAsync();
        var error = probe.StandardError.ReadToEndAsync();
        if (!probe.WaitForExit(15000))
        {
            probe.Kill();
            probe.WaitForExit(5000);
            return "Integrity";
        }
        if (!output.Wait(2000) || !error.Wait(2000) || error.Result.Length != 0) return "Integrity";
        if (probe.ExitCode == 20) return "Unsigned";
        return probe.ExitCode == 0 && output.Result.Trim() == "Verified" &&
            string.Equals(Environment.ProcessPath, exe, StringComparison.OrdinalIgnoreCase) ? "" : "Integrity";
    }
#endif

    public void Dispose()
    {
        foreach (var stream in held) stream.Dispose();
        held.Clear();
    }
}
