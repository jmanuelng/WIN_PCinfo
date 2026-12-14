using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading.Tasks;
using System.Windows;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.Wpf;

namespace WinPCInfo;

// Render one verified, journal-owned .view in an InPrivate WebView.
// No listening socket, external navigation, extra HTML file or file: origin.
internal sealed class ReportWindow : Window
{
    private const string Address = "https://report.invalid/index.html";
    private readonly WebView2 browser = new();
    private bool closed;
    private bool requested;
    private byte[]? report;

    internal ReportWindow()
    {
        Title = "WIN-PCInfo  ·  HTML";
        Width = Math.Min(1320, SystemParameters.WorkArea.Width * .94);
        Height = Math.Min(900, SystemParameters.WorkArea.Height * .94);
        Owner = Application.Current.MainWindow;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        Content = browser;
        Closed += (_, _) =>
        {
            closed = true;
            try { browser.Dispose(); }
            finally
            {
                if (report != null) CryptographicOperations.ZeroMemory(report);
                report = null;
            }
        };
    }

    internal async Task PresentAsync(string file, string digest)
    {
        var target = new FileInfo(file);
        if (target.Extension != ".view" || target.Directory?.Name != "evidence-viewing" ||
            target.Length is < 1 or > 134217728 || (target.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException();
        var content = await File.ReadAllBytesAsync(file);
        if (closed) { CryptographicOperations.ZeroMemory(content); return; }
        report = content;
        if (!string.Equals(Convert.ToHexString(SHA256.HashData(content)), digest, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException();

        var profile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "WIN-PCInfo", "Viewer");
        var options = new CoreWebView2EnvironmentOptions("--disable-background-networking --disable-sync --disable-component-update");
        var environment = await CoreWebView2Environment.CreateAsync(null, profile, options);
        var controller = environment.CreateCoreWebView2ControllerOptions();
        controller.IsInPrivateModeEnabled = true;
        if (closed) return;
        ShowActivated = Owner.IsActive;
        Show();
        await browser.EnsureCoreWebView2Async(environment, controller);
        if (closed) return;
        var web = browser.CoreWebView2;
        var settings = web.Settings;
        settings.IsBuiltInErrorPageEnabled = false;
        settings.AreDevToolsEnabled = false;
        settings.AreDefaultContextMenusEnabled = false;
        settings.AreHostObjectsAllowed = false;
        settings.IsWebMessageEnabled = false;
        settings.AreDefaultScriptDialogsEnabled = false;
        settings.IsPasswordAutosaveEnabled = false;
        settings.IsGeneralAutofillEnabled = false;
        web.PermissionRequested += (_, e) => e.State = CoreWebView2PermissionState.Deny;
        web.DownloadStarting += (_, e) => e.Cancel = true;
        web.NewWindowRequested += (_, e) => e.Handled = true;
        web.NavigationStarting += (_, e) =>
        {
            if (e.Uri != Address && !e.Uri.StartsWith(Address + "#", StringComparison.Ordinal)) e.Cancel = true;
            if (requested && e.Uri == Address) e.Cancel = true;
        };
        web.AddWebResourceRequestedFilter("*", CoreWebView2WebResourceContext.All);
        web.WebResourceRequested += (_, e) =>
        {
            if (!requested && e.Request.Uri == Address && e.Request.Method == "GET" &&
                e.ResourceContext == CoreWebView2WebResourceContext.Document)
            {
                requested = true;
                e.Response = environment.CreateWebResourceResponse(new MemoryStream(content, writable: false), 200, "OK",
                    "Content-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer");
            }
            else e.Response = environment.CreateWebResourceResponse(null, 403, "Forbidden", "");
        };
        var loaded = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        web.NavigationCompleted += (_, e) => loaded.TrySetResult(e.IsSuccess && requested);
        Closed += (_, _) => loaded.TrySetResult(false);
        web.Navigate(Address);
        if (!await loaded.Task.WaitAsync(TimeSpan.FromSeconds(25)) && !closed) throw new InvalidDataException();
        if (closed) return;
        // Keep focus in the report unless the user switched to another application.
        if (Owner.IsActive) Activate();
        if (IsActive) browser.Focus();
    }
}
