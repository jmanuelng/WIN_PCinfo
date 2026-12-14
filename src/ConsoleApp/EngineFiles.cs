using System;
using System.Collections.Generic;
using System.IO;
using System.Diagnostics;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text.Json;

namespace WinPCInfo;

// The inventory binds application files exactly and sets a minimum for the external runtime.
// File identity protects against accidental mixing of unsigned evaluation builds.
// Only the signed release can establish publisher trust.
internal sealed class EngineFiles : IDisposable
{
    internal sealed record Entry(string Path, string Hash);
    private sealed record Inventory(string MinimumRuntimeVersion, string PublisherHash,
        string Application, Entry[] Entries);
    internal Requirements? Setup { get; private set; }
    private readonly List<FileStream> held = new();
    internal string Runtime { get; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PowerShell", "7", "pwsh.exe");
    internal string Root { get; } = Path.Combine(Path.GetDirectoryName(typeof(EngineFiles).Assembly.Location)!, "engine");
    internal string Bridge => Path.Combine(Root, "Bridge.ps1");
    internal string Application { get; private set; } = "";
    internal string ApplicationHash { get; private set; } = "";

    private FileStream Hold(string path)
    {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw new IOException();
        var file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        held.Add(file);
        return file;
    }

    private void Check(string path, string expected)
    {
        var file = Hold(path);
        if (!string.Equals(Convert.ToHexString(SHA256.HashData(file)), expected, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException();
    }

    internal static RuntimeState ClassifyVersion(string product, bool prerelease, Version minimum)
    {
        // ProductVersion includes the release followed by build provenance.
        // Never compare the servicing patch lexically (7.6.10 is newer than 7.6.7).
        var release = product.Split(' ', 2)[0].Split('+', 2)[0];
        if (prerelease || !Version.TryParse(release, out var version) || version.Build < 0 ||
            version.Revision >= 0 || version.ToString() != release || version.Major != 7)
            return RuntimeState.Unsupported;
        return version < minimum ? RuntimeState.TooOld : RuntimeState.Ready;
    }

    private string CheckComponent(string path, string original, Version minimum, out RuntimeState state, bool host = false)
    {
        var file = Hold(path);
        PrivatePublisher.RequireMicrosoftSignature(path);
        var info = FileVersionInfo.GetVersionInfo(path);
        if (info.ProductName != "PowerShell" || info.OriginalFilename != original ||
            string.IsNullOrEmpty(info.ProductVersion)) throw new InvalidDataException();
        state = ClassifyVersion(info.ProductVersion, info.IsPreRelease, minimum);
        if (host)
        {
            using var pe = new PEReader(file, PEStreamOptions.LeaveOpen);
            if (pe.PEHeaders.CoffHeader.Machine != Machine.Amd64 ||
                pe.PEHeaders.CorHeader != null || pe.PEHeaders.IsDll) state = RuntimeState.Unsupported;
        }
        return info.ProductVersion;
    }

    internal RuntimeState CheckRuntime(string path, Version minimum)
    {
        try
        {
            var folder = Path.GetDirectoryName(path)!;
            if ((File.GetAttributes(folder) & FileAttributes.ReparsePoint) != 0) return RuntimeState.Unverified;
            // Validate before any code runs. Keep the host, entry assembly and
            // engine read-locked together until the session ends.
            var product = CheckComponent(path, "pwsh.dll", minimum, out var state, host: true);
            if (state != RuntimeState.Ready) return state;
            foreach (var name in new[] { "pwsh.dll", "System.Management.Automation.dll" })
            {
                if (CheckComponent(Path.Combine(folder, name), name, minimum, out var component) != product ||
                    component != RuntimeState.Ready) return RuntimeState.Unverified;
            }
            return RuntimeState.Ready;
        }
        catch (FileNotFoundException) { return RuntimeState.Missing; }
        catch (DirectoryNotFoundException) { return RuntimeState.Missing; }
        catch (InvalidDataException) { return RuntimeState.Unverified; }
        catch (Exception) { return RuntimeState.Unreadable; }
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
            var version = Version.Parse(data.MinimumRuntimeVersion);
            if (version.Major != 7 || version.Minor < 6 || version.Build < 0 || version.Revision >= 0) return reason;
            string untrusted = "";
#if !SYNTHETIC_ONLY
            if (data.PublisherHash == "") return "Unsigned";
            var dll = typeof(EngineFiles).Assembly.Location;
            var exe = Path.ChangeExtension(dll, ".exe");
            if (!string.Equals(Environment.ProcessPath, exe, StringComparison.OrdinalIgnoreCase)) return reason;
            foreach (var path in new[] { exe, dll })
                held.Add(File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read));
            var needsTrust = PrivatePublisher.NeedsTrust(exe, data.PublisherHash);
            if (needsTrust != PrivatePublisher.NeedsTrust(dll, data.PublisherHash)) return reason;
            if (needsTrust) untrusted = data.PublisherHash;
#endif
            Setup = new Requirements(version, CheckRuntime(Runtime, version),
                Requirements.HasViewer(), untrusted);
            if (!Setup.Ready) return "Setup";
#if SYNTHETIC_ONLY
            return "";
#else
            reason = "Integrity";
            var publisher = VerifyPrivatePublisher();
            if (publisher == "Publisher")
            {
                Setup = Setup with { UntrustedSigner = data.PublisherHash, ScriptApproval = true };
                return "Setup";
            }
            return publisher;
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
            $policy = Microsoft.PowerShell.Security\Get-ExecutionPolicy
            if ($policy -eq 'Restricted') { exit 22 }
            $needsPublisher = $policy -eq 'AllSigned'
            if ($policy -eq 'RemoteSigned') {
                foreach ($scriptPath in $env:WINPCINFO_BRIDGE,$env:WINPCINFO_SCRIPT) {
                    $zone = Get-Content -LiteralPath $scriptPath -Stream Zone.Identifier -ErrorAction SilentlyContinue
                    if ($zone -match '^ZoneId=[34]$') { $needsPublisher = $true }
                }
            }
            if ($needsPublisher -and !(Test-Path -LiteralPath ("Cert:\CurrentUser\TrustedPublisher\"+$publisher)) -and
                !(Test-Path -LiteralPath ("Cert:\LocalMachine\TrustedPublisher\"+$publisher))) { exit 23 }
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
        if (probe.ExitCode == 22) return "ScriptPolicy";
        if (probe.ExitCode == 23) return "Publisher";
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
