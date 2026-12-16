using System;
using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace WinPCInfo;

public sealed record EngineUpdate(string Kind, string Message = "", int Percent = -1, string Package = "", bool Gaps = false, string Binding = "")
{
    public long Milestone { get; init; }
}

// Only new work can renew the transport guard and clear the operator warning.
// Keep the high-water mark across phases, including when updates are coalesced.
internal sealed class AssessmentProgress
{
    internal static readonly TimeSpan TransportSilence = TimeSpan.FromMinutes(45);
    private int highest;
    private long completed;

    internal bool Advance(string phase, long milestone)
    {
        int rank = phase switch
        {
            "Preparing" => 1, "Collecting" => 2, "Privilege" => 3, "WorkerLaunch" => 4,
            "WorkerConnect" => 5, "WorkerHandshake" => 6, "WorkerChecks" => 7, "WorkerSystem" => 8,
            "Identity" => 9, "Resources" => 10, "Topology" => 11, "Software" => 12,
            "Certificates" => 13, "LocalEvidence" or "Services" => 14,
            "Protecting" => 15, "Verifying" => 16, _ => 0
        };
        if (rank == 0 || rank < highest || milestone < 0 ||
            (rank == highest && milestone <= completed)) return false;
        highest = rank;
        completed = Math.Max(completed, milestone);
        return true;
    }
}

public sealed class ConsoleEngine
{
    private static readonly JsonSerializerOptions Json = new() { PropertyNameCaseInsensitive = true, MaxDepth = 4 };
    public event Action<EngineUpdate>? Updated;
#if SYNTHETIC_ONLY
    public bool IsDemo => true;
#else
    public bool IsDemo => false;
#endif
#if LOCAL_ONLY_PILOT
    public bool IsLocalOnlyPilot => true;
#else
    public bool IsLocalOnlyPilot => false;
#endif
    public string Blocker { get; private set; } = "Integrity";
    internal Requirements? Setup { get; private set; }
    public string DefaultFolder { get; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "WIN-PCInfo", "Evaluations");
    private Process? process;
    private CancellationTokenSource? assessmentDeadline;
    private ReportWindow? viewer;
    private bool busy, opening, inspecting, stopping, cancel, closing;

    public ConsoleEngine() => RefreshRequirements();

    internal void RefreshRequirements()
    {
        if (busy) return;
        using var files = new EngineFiles();
        Blocker = files.Verify();
        Setup = files.Setup;
    }

    public void Start(bool localOnly, string language, string folder, bool demoDenied, bool windowsDiscovery = false) =>
        Begin(null, localOnly, language, folder, demoDenied, windowsDiscovery: windowsDiscovery);
    public void Open(string package) => Begin(package, true, "en", Path.GetDirectoryName(package) ?? "");
    internal void Inspect() => Begin(null, true, "en", DefaultFolder, inspection: "Inspect");
    internal void Recover(bool finish, string binding) => Begin(null, true, "en", DefaultFolder,
        inspection: finish ? "FinishRecovery" : "PrepareRestart", binding: binding);
    public void Cancel()
    {
        if (!busy || opening || inspecting || cancel) return;
        cancel = true;
        // Restore the silence guard even when Windows still owns the permission prompt.
        assessmentDeadline?.CancelAfter(AssessmentProgress.TransportSilence);
        Send("Cancel");
    }

    public void CloseReport()
    {
        if (!busy || !opening || closing) return;
        closing = true;
        viewer?.Close();
        Send("Close");
    }

    public void Shutdown()
    {
        if (!busy) { Updated?.Invoke(new("Stopped")); return; }
        stopping = true;
        if (opening) CloseReport(); else Cancel();
    }

    private void Send(string command)
    {
        try { process?.StandardInput.WriteLine(command); }
        catch (Exception ex) when (ex is IOException or InvalidOperationException)
        {
            // Exit and the required terminal message decide the result, never a successful pipe write.
        }
    }

    private async void Begin(string? package, bool local, string language, string folder, bool demoDenied = false,
        string inspection = "", string binding = "", bool windowsDiscovery = false)
    {
        if (busy) return;
        busy = true;
        opening = package != null;
        inspecting = inspection.Length > 0;
        stopping = cancel = closing = false;
        var result = new EngineUpdate("Failed", opening ? "Open" : "Engine");
        try
        {
            if (IsLocalOnlyPilot && (!local || windowsDiscovery)) result = new("Failed", "LocalOnlyPilot");
            else if (Blocker != "") result = new("Failed", Blocker);
            else if (!inspecting && !CheckFolder(folder, package)) result = new("Failed", opening ? "Open" : "Folder");
            else result = await ExecuteAsync(package, local, language, folder, demoDenied, inspection, binding, windowsDiscovery);
        }
        catch (Exception)
        {
            // Failure after handoff cannot establish that no plaintext or owned work remains.
            if (process != null) result = new("Failed", "Cleanup HOST.TRANSPORT");
        }
        finally
        {
            assessmentDeadline?.Dispose();
            assessmentDeadline = null;
            if (viewer != null) { viewer.Close(); viewer = null; }
            if (process != null)
            {
                try
                {
                    if (!process.HasExited) process.StandardInput.Close();
                    await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(30));
                }
                catch (Exception)
                {
                    result = new("Failed", "Cleanup HOST.EXIT");
                    try { if (!process.HasExited) process.Kill(); } catch (Exception) { }
                }
                process.Dispose();
                process = null;
            }
            busy = false;
        }
        if (inspecting && result.Kind == "Failed" && (result.Message == "Engine" ||
            result.Message.StartsWith("Cleanup ", StringComparison.Ordinal)))
            result = new("Inspected", "CHECK_UNAVAILABLE");
        if (stopping && result.Kind != "Failed") result = new("Stopped");
        Updated?.Invoke(result);
    }

    private bool CheckFolder(string folder, string? package)
    {
        try
        {
            if (!Path.IsPathFullyQualified(folder) || folder.StartsWith(@"\\") ||
                new DriveInfo(folder).DriveType != DriveType.Fixed) return false;
            for (var dir = new DirectoryInfo(folder); dir != null; dir = dir.Parent)
                if (dir.Exists && (dir.Attributes & FileAttributes.ReparsePoint) != 0) return false;
            if (package != null)
                return File.Exists(package) && Path.GetExtension(package).Equals(".winpcinfo", StringComparison.OrdinalIgnoreCase)
                    && (File.GetAttributes(package) & FileAttributes.ReparsePoint) == 0;
            if (folder == DefaultFolder) Directory.CreateDirectory(folder);
            return Directory.Exists(folder);
        }
        catch (Exception) { return false; }
    }

    private async Task<EngineUpdate> ExecuteAsync(string? package, bool local, string language, string folder, bool demoDenied,
        string inspection, string binding, bool windowsDiscovery)
    {
        using var files = new EngineFiles();
        var reason = await Task.Run(files.Verify);
        if (reason == "Setup")
        {
            Blocker = reason;
            Setup = files.Setup;
        }
        if (reason.Length != 0) return new("Failed", reason);
        if (cancel || closing) return opening ? new("Closed") : new("Cancelled");

        using var identity = WindowsIdentity.GetCurrent();
        var start = new ProcessStartInfo(files.Runtime) {
            WorkingDirectory = files.Root, UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(false), StandardOutputEncoding = new UTF8Encoding(false, true)
        };
        start.Environment["WINPCINFO_PARENT_SID"] = identity.User!.Value;
        start.Environment["POWERSHELL_TELEMETRY_OPTOUT"] = "1";
        start.Environment["POWERSHELL_UPDATECHECK"] = "Off";
        start.Environment["PSModulePath"] = Path.Combine(Path.GetDirectoryName(files.Runtime)!, "Modules");
        foreach (var arg in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-File", files.Bridge,
            "-Application", files.Application, "-ApplicationSha256", files.ApplicationHash,
            "-Action", inspecting ? inspection : opening ? "Open" : "Run" }) start.ArgumentList.Add(arg);
        if (IsDemo)
        {
            start.ArgumentList.Add("-Demo");
            if (demoDenied) start.ArgumentList.Add("-DemoDenied");
        }
        if (package != null)
        {
            start.ArgumentList.Add("-Package");
            start.ArgumentList.Add(package);
        }
        else if (!inspecting) foreach (var arg in new[] { "-Folder", folder, "-Language", language,
            "-Network", local ? "LocalOnly" : "MicrosoftConnectivityEnabled" }) start.ArgumentList.Add(arg);

        if (windowsDiscovery && !local && !IsDemo && !inspecting && package == null)
            start.ArgumentList.Add("-WindowsDiscovery");
        process = Process.Start(start) ?? throw new InvalidOperationException();
        var errorTask = process.StandardError.ReadToEndAsync();
        if (inspecting)
        {
            if (inspection != "Inspect") Send(binding);
            process.StandardInput.Close();
        }
        else if (!opening) Send("Approve");
        EngineUpdate? terminal = null;
        bool presented = false, viewFailure = false;
        // Inspection and viewing retain their existing limits. During a run
        // the worker owns check timeouts. This guard detects a silent bridge.
        using var auxiliaryDeadline = opening || inspecting
            ? new CancellationTokenSource(inspecting ? TimeSpan.FromSeconds(45) : TimeSpan.FromMinutes(45)) : null;
        var deadline = auxiliaryDeadline ?? (assessmentDeadline = new CancellationTokenSource(AssessmentProgress.TransportSilence));
        var progress = new AssessmentProgress();
        bool mayPrompt = !IsDemo && !opening && !inspecting &&
            !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        while (await process.StandardOutput.ReadLineAsync(deadline.Token) is string line)
        {
            if (line.Length > 32768 || terminal != null) throw new InvalidDataException();
            var item = JsonSerializer.Deserialize<EngineUpdate>(line, Json) ?? throw new InvalidDataException();
            if (inspecting && item.Kind != "Failed")
            {
                if (item.Kind != "Inspected" || item.Package != "" ||
                    (item.Binding != "" && !System.Text.RegularExpressions.Regex.IsMatch(item.Binding, @"\A[A-F0-9]{64}\z")) ||
                    !System.Text.RegularExpressions.Regex.IsMatch(item.Message, @"\A[A-Z_]{2,48}\z"))
                    throw new InvalidDataException();
                terminal = item;
                continue;
            }
            switch (item.Kind)
            {
                case "Progress" when !opening:
                    if (!cancel && progress.Advance(item.Message, item.Milestone))
                    {
                        deadline.CancelAfter(mayPrompt && item.Message == "WorkerLaunch"
                            ? Timeout.InfiniteTimeSpan : AssessmentProgress.TransportSilence);
                        Updated?.Invoke(item);
                    }
                    break;
                case "Opened" when opening && !presented:
                    presented = true;
                    if (closing) break;
                    viewer = new ReportWindow();
                    viewer.Closed += (_, _) => { viewer = null; CloseReport(); };
                    try
                    {
                        await viewer.PresentAsync(item.Package, item.Message).WaitAsync(TimeSpan.FromSeconds(45));
                        if (!closing)
                        {
                            deadline.CancelAfter(Timeout.InfiniteTimeSpan);
                            viewer.Closed += (_, _) =>
                            {
                                // The bridge may have exited first, disposing the timer.
                                if (process != null && !process.HasExited)
                                    try { deadline.CancelAfter(TimeSpan.FromSeconds(90)); } catch (ObjectDisposedException) { }
                            };
                            Updated?.Invoke(new("Opened"));
                        }
                    }
                    catch (Exception)
                    {
                        viewFailure = true;
                        CloseReport();
                    }
                    break;
                case "Closed" when opening && presented && closing:
                    terminal = viewFailure ? new("Failed", "Viewer") : item;
                    break;
                case "Completed" when !opening:
                case "Cancelled" when !opening && !string.IsNullOrEmpty(item.Package):
                    if (!string.Equals(Path.GetDirectoryName(item.Package),
                        Path.TrimEndingDirectorySeparator(folder), StringComparison.OrdinalIgnoreCase)
                        || !item.Package.EndsWith(".winpcinfo", StringComparison.OrdinalIgnoreCase)
                        || !File.Exists(item.Package) || (File.GetAttributes(item.Package) & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException();
                    terminal = item;
                    break;
                case "Cancelled" when !opening:
                case "Failed":
                    terminal = item;
                    break;
                default: throw new InvalidDataException();
            }
            if (terminal != null && !opening) deadline.CancelAfter(TimeSpan.FromSeconds(90));
        }
        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(15));
        string error = await errorTask.WaitAsync(TimeSpan.FromSeconds(5));
        if (terminal == null && error.Contains("SecurityError", StringComparison.OrdinalIgnoreCase))
            return new("Failed", "Policy");
        if (terminal?.Kind == "Failed") return terminal;
        return terminal != null && process.ExitCode == 0 && error.Length == 0 ? terminal : new("Failed", "Cleanup HOST.TERMINAL");
    }
}
