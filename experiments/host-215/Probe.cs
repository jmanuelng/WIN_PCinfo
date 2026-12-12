using System;
using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;

// Test-only neutral surface. Every decision is scripted by the comparison driver.
internal static class Probe
{
    private static readonly bool Replay = Environment.GetEnvironmentVariable("PROBE_REPLAY") == "1";

    [STAThread]
    private static int Main()
    {
        var status = new TextBlock { Text = "Starting" };
        var button = new Button();
        var panel = new StackPanel();
        panel.Children.Add(status);
        panel.Children.Add(button);
        var window = new Window {
            Title = "Synthetic host comparison", Width = 430, Height = 150,
            ShowActivated = false, ShowInTaskbar = false, Opacity = Replay ? 1 : 0, Content = panel
        };
        button.Click += (_, _) => button.Tag = button.Content;
        int exitCode = 1;
        window.ContentRendered += async (_, _) =>
        {
            Console.WriteLine("Rendered");
            try
            {
                await RunAsync(status, button);
                exitCode = 0;
            }
            catch (Exception e) { Console.Error.WriteLine(e.GetType().Name); }
            finally { window.Close(); }
        };
        window.ShowDialog();
        return exitCode;
    }

    private static async Task RunAsync(TextBlock status, Button button)
    {
        var runtime = Environment.GetEnvironmentVariable("PROBE_RUNTIME");
        var local = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "runtime", "pwsh.exe"));
        if (Environment.GetEnvironmentVariable("PROBE_CASE") == "Staged")
            runtime = local;
        if (!File.Exists(runtime))
        {
            status.Text = "MissingRuntime";
            Console.WriteLine(status.Text);
            return;
        }
        var start = new ProcessStartInfo(runtime)
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardInput = true, RedirectStandardError = true
        };
        using var user = WindowsIdentity.GetCurrent();
        start.Environment["PROBE_PARENT_USER"] = user.User.Value;
        foreach (var arg in new[] { "-NoProfile", "-NoLogo", "-NonInteractive", "-STA", "-File",
                                     Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "Host.ps1")), "-Pipe" })
            start.ArgumentList.Add(arg);

        using var engine = Process.Start(start);
        var errors = engine.StandardError.ReadToEndAsync();
        var scenario = Environment.GetEnvironmentVariable("PROBE_CASE");
        try
        {
            while (await engine.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(60)) is string line)
            {
                var fields = line.Split('|');
                if (fields.Length != 3) throw new InvalidDataException();
                var options = fields[1].Split(',');
                status.Text = fields[0] + (fields[2].Length == 0 ? "" : " " + fields[2]);
                button.Content = (status.Text == "Plan" && scenario == "Decline") ||
                                 (status.Text == "Progress" && scenario == "Cancel") ? options[1] : options[0];
                await System.Windows.Threading.Dispatcher.Yield(System.Windows.Threading.DispatcherPriority.ApplicationIdle);
                if (Replay) await Task.Delay(1200);
                button.Tag = null;
                button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Console.WriteLine(fields[0]);
                await engine.StandardInput.WriteLineAsync((string)button.Tag);
            }
        }
        finally
        {
            engine.StandardInput.Close();
            try { await engine.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(30)); }
            catch (TimeoutException)
            {
                // Only the process opened here. Never claim successful cleanup after forced exit.
                if (!engine.HasExited) engine.Kill();
                await engine.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
                throw;
            }
        }
        var error = await errors.WaitAsync(TimeSpan.FromSeconds(5));
        if (scenario == "Staged" && engine.ExitCode != 0 && error.Contains("SecurityError:") &&
            error.Contains("Host.ps1") && error.Contains("running scripts is disabled"))
        {
            status.Text = "ScriptRefused";
            Console.WriteLine(status.Text);
            return;
        }
        if (engine.ExitCode != 0 || error.Length != 0) throw new InvalidOperationException();
    }
}
