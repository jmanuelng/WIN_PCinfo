using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Markup;
using System.Windows.Threading;
using Microsoft.Win32;

namespace WinPCInfo;

public partial class MainWindow : Window
{
    private enum Page
    {
        Welcome, Options, Review, Running, ConfirmCancel, Cancelling, Declined, Cancelled,
        Results, Opening, Viewing, ClosingReport, Setup, Inspection, Failure, ShuttingDown
    }

    private readonly ConsoleEngine engine;
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(1) };
    private readonly Stopwatch duration = new();
    private TimeSpan lastAdvance;
    private readonly List<string> names = new();
    private readonly Border session = new();
    private readonly List<string> phases = new();
    private Page page;
    private string inspection = "", recoveryBinding = "", inventoryStatus = "";
    private readonly bool elevatedLaunch;
    private bool spanish = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "es";
    private bool reportSpanish;
    private bool localOnly;
    private bool windowsDiscovery;
    private bool demoDenied;
    private bool gaps;
    private bool partialResult;
    private bool viewed;
    private bool existing;
    private bool shutdownComplete;
    private string folder;
    private string package = "";
    private string failure = "";
    private int percent = -1;
    private string phase = "Preparing";

    public MainWindow(ConsoleEngine engine)
    {
        this.engine = engine;
        localOnly = engine.IsLocalOnlyPilot;
        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        elevatedLaunch = !engine.IsDemo && new System.Security.Principal.WindowsPrincipal(identity)
            .IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        folder = engine.DefaultFolder;
        reportSpanish = spanish;
        InitializeComponent();
        MinWidth = Math.Min(MinWidth, SystemParameters.WorkArea.Width);
        MinHeight = Math.Min(MinHeight, SystemParameters.WorkArea.Height);
        Width = Math.Min(Width, SystemParameters.WorkArea.Width);
        Height = Math.Min(Height, SystemParameters.WorkArea.Height);
        SizeChanged += (_, _) => ArrangeColumns();
        ArrangeColumns();
        AppLanguage.SelectedIndex = spanish ? 1 : 0;
        AppLanguage.SelectionChanged += (_, _) =>
        {
            spanish = AppLanguage.SelectedIndex == 1;
            Render();
        };
        engine.Updated += OnUpdate;
        Closing += OnClosing;
        Closed += (_, _) =>
        {
            engine.Updated -= OnUpdate;
            timer.Stop();
        };
        timer.Tick += (_, _) => UpdateProgress();
        if (engine.Blocker.Length != 0)
        {
            page = engine.Blocker == "Setup" ? Page.Setup : Page.Failure;
            failure = engine.Blocker;
        }
        Render();
    }

    private void ArrangeColumns()
    {
        double width = ActualWidth == 0 ? Width : ActualWidth;
        bool compact = width < 1000;
        RailColumn.Width = new GridLength(width < 760 ? 0 : Math.Clamp(width * .21, 188, 254));
        DetailsColumn.Width = new GridLength(compact ? 0 : Math.Clamp(width * .23, 225, 306));
        Body.Margin = new Thickness(width < 840 ? 20 : 34, 30, width < 840 ? 20 : 34, 16);
        ResultActions.Margin = new Thickness(Body.Margin.Left, 8, Body.Margin.Right, 14);
        var slot = compact ? CompactSlot : DetailsSlot;
        if (session.Parent != slot)
        {
            (session.Parent as Panel)?.Children.Remove(session);
            slot.Children.Add(session);
        }
        session.Margin = new Thickness(0, compact ? 20 : 0, 0, 0);
    }

    private string T(string en, string es) => spanish ? es : en;

    // Only the view owns navigation. Collection and viewing outcomes are engine events.
    private void Go(Page next)
    {
        page = next;
        Render();
        BodyScroll.ScrollToTop();
        Headline.Focusable = true;
        if (next != Page.Viewing) Headline.Focus();
    }

    private TControl Identify<TControl>(TControl element, string id, string label) where TControl : FrameworkElement
    {
        element.Name = id;
        RegisterName(id, element);
        names.Add(id);
        AutomationProperties.SetAutomationId(element, id);
        AutomationProperties.SetName(element, label);
        return element;
    }

    private void Render()
    {
        Language = XmlLanguage.GetLanguage(spanish ? "es" : "en");
        AutomationProperties.SetName(AppLanguage, T("App language", "Idioma de la aplicación"));
        foreach (var name in names) UnregisterName(name);
        names.Clear();
        PageContent.Children.Clear();
        Actions.Children.Clear();
        ResultActions.Children.Clear();
        ResultActions.Visibility = page == Page.Results ? Visibility.Visible : Visibility.Collapsed;
        BuildFrame();
        switch (page)
        {
            case Page.Welcome: Welcome(); break;
            case Page.Options: Options(); break;
            case Page.Review: Review(); break;
            case Page.Running:
            case Page.Cancelling:
            case Page.ConfirmCancel: Running(); break;
            case Page.Results:
            case Page.Viewing:
            case Page.Opening:
            case Page.ClosingReport: Results(); break;
            case Page.Setup: ShowRequirements(); break;
            case Page.Inspection: ShowInspection(); break;
            case Page.Failure: Failure(); break;
            default: Stopped(); break;
        }
    }

    private void Restart()
    {
        failure = package = inventoryStatus = "";
        gaps = partialResult = viewed = existing = false;
        localOnly = engine.IsLocalOnlyPilot;
        windowsDiscovery = demoDenied = false;
        reportSpanish = spanish;
        folder = engine.DefaultFolder;
        Go(Page.Welcome);
    }

    private void Approve()
    {
        if (page != Page.Review || engine.Blocker.Length != 0) return;
        if (elevatedLaunch && MessageBox.Show(this,
            T("This run will skip applications, resources, local network and certificates. For those inventories, choose No, close the app and double-click WIN-PCInfo.exe normally. Approve Windows permission later. Start the limited run anyway?",
              "Esta ejecución omitirá aplicaciones, recursos, red local y certificados. Para recopilarlos, elige No, cierra la aplicación y abre WIN-PCInfo.exe con doble clic. Acepta el permiso de Windows después. ¿Iniciar la evaluación limitada?"),
            T("Limited assessment", "Evaluación limitada"), MessageBoxButton.YesNo,
            MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        phase = "Preparing";
        percent = -1;
        phases.Clear();
        lastAdvance = TimeSpan.Zero;
        duration.Restart();
        timer.Start();
        Go(Page.Running);
        engine.Start(localOnly, reportSpanish ? "es" : "en", folder, demoDenied, !localOnly && windowsDiscovery);
    }

    private void RequestCancel()
    {
        if (page != Page.ConfirmCancel) return;
        Go(Page.Cancelling);
        engine.Cancel();
    }

    private static bool IsPrivateCandidate(string path)
    {
        // Preflight obvious path mistakes. The engine owns final workspace admission.
        try
        {
            if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal)) return false;
            if (new DriveInfo(path).DriveType != DriveType.Fixed) return false;
            for (DirectoryInfo? part = new DirectoryInfo(path); part != null; part = part.Parent)
                if ((part.Attributes & FileAttributes.ReparsePoint) != 0) return false;
            return true;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return false;
        }
    }

    private void ChooseFolder()
    {
        var picker = new OpenFolderDialog
        {
            Title = T("Choose a private local folder", "Seleccionar una carpeta local privada"),
            InitialDirectory = folder,
            Multiselect = false
        };
        if (picker.ShowDialog(this) == true)
        {
            if (!IsPrivateCandidate(picker.FolderName))
            {
                MessageBox.Show(this, T("Choose a private folder on a fixed local drive without links.",
                    "Elige una carpeta privada sin vínculos en una unidad local fija."), "WIN-PCInfo");
                return;
            }
            folder = picker.FolderName;
            Render();
            ((Button)FindName("Browse")).Focus();
        }
    }

    private void OpenExisting()
    {
        var picker = new OpenFileDialog
        {
            Title = T("Open a protected report", "Abrir un informe protegido"),
            Filter = "WIN-PCInfo (*.winpcinfo)|*.winpcinfo",
            InitialDirectory = folder,
            Multiselect = false
        };
        if (picker.ShowDialog(this) != true) return;
        var parent = Path.GetDirectoryName(picker.FileName);
        if (parent == null || !IsPrivateCandidate(parent))
        {
            MessageBox.Show(this, T("Choose a package in a private local folder without links.",
                "Elige un paquete en una carpeta local privada sin vínculos."), "WIN-PCInfo");
            return;
        }
        existing = true;
        package = picker.FileName;
        OpenReport();
    }

    private void OpenReport()
    {
        if (package.Length == 0 || engine.Blocker.Length != 0) return;
        failure = "";
        Go(Page.Opening);
        engine.Open(package);
    }

    private void OnUpdate(EngineUpdate update)
    {
        if (update.Kind == "Stopped")
        {
            shutdownComplete = true;
            Dispatcher.BeginInvoke(new Action(Close));
            return;
        }
        if (update.Kind == "Progress")
        {
            if (page is not (Page.Running or Page.ConfirmCancel or Page.Cancelling)) return;
            lastAdvance = duration.Elapsed;
            percent = update.Percent;
            phase = update.Message;
            if (phases.Count == 0 || phases[^1] != phase) phases.Add(phase);
            UpdateProgress();
            return;
        }
        timer.Stop();
        duration.Stop();
        if (page == Page.ShuttingDown && update.Kind != "Failed") return;
        switch (update.Kind)
        {
            case "Inspected":
                inspection = update.Message;
                recoveryBinding = update.Binding;
                Go(Page.Inspection);
                break;
            case "Completed":
                inventoryStatus = update.Message;
                package = update.Package;
                gaps = update.Gaps;
                Go(Page.Results);
                break;
            case "Cancelled":
                package = update.Package;
                partialResult = !string.IsNullOrEmpty(package);
                Go(partialResult ? Page.Results : Page.Cancelled);
                break;
            case "Opened": Go(Page.Viewing); break;
            case "Closed":
                inventoryStatus = update.Message;
                viewed = true;
                Go(Page.Results);
                break;
            default:
                failure = update.Kind == "Failed" ? update.Message : "Engine";
                if (failure == "Setup") { Go(Page.Setup); break; }
                Go((failure is "Open" or "Viewer") && package.Length > 0 ? Page.Results : Page.Failure);
                break;
        }
    }

    private void OnClosing(object? sender, CancelEventArgs args)
    {
        if (shutdownComplete) return;
        if (page is not (Page.Running or Page.ConfirmCancel or Page.Cancelling or
            Page.Opening or Page.Viewing or Page.ClosingReport or Page.ShuttingDown) &&
            !(page == Page.Inspection && inspection.Length == 0)) return;
        args.Cancel = true;
        if (page == Page.ShuttingDown) return;
        Go(Page.ShuttingDown);
        engine.Shutdown();
    }
}
