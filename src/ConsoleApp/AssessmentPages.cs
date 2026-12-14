using System;
using System.Linq;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace WinPCInfo;

public partial class MainWindow
{
    private void TitleAndLead(string heading, string intro)
    {
        Headline.Text = heading;
        Lead.Text = intro;
        Lead.Margin = new Thickness(0, 0, 0, page == Page.Review ? 7 : 20);
        Actions.Margin = new Thickness(0, page == Page.Review ? 9 : 23, 0, 0);
        Lead.Visibility = intro.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void Detail(string icon, string title, string text, bool warning = false)
    {
        var stack = new StackPanel();
        stack.Children.Add(Label(title, 15, warning ? Amber : Ink, true));
        var description = Label(text, 14, Muted);
        description.Margin = new Thickness(0, 4, 0, 0);
        description.LineHeight = 20;
        stack.Children.Add(description);
        PageContent.Children.Add(new Border
        {
            Child = WithIcon(stack, icon, warning ? Amber : Accent, 22, top: true),
            BorderBrush = Line, BorderThickness = new Thickness(0, 1, 0, 0), Padding = new Thickness(0, 8, 0, 8)
        });
    }

    private void Welcome()
    {
        TitleAndLead(T("Assessment overview", "Resumen de la evaluación"), engine.IsDemo
            ? T("Try the full workflow with a fictional PC. You can create and reopen an encrypted sample report.",
                "Prueba el proceso con un equipo ficticio. Puedes crear y volver a abrir un informe de ejemplo cifrado.")
            : engine.IsLocalOnlyPilot
            ? T("This pilot reads real data on this PC. Only your Windows account can reopen the result here. Keep the report private.",
                "Este piloto lee datos reales del equipo. Solo tu cuenta de Windows podrá volver a abrir el resultado aquí. Mantén el informe en privado.")
            : T("See what’s on this PC and create a private report for your IT team. Review the plan before anything starts.",
                "Conoce este equipo y crea un informe privado para TI. Revisa el plan antes de iniciar."));
        if (elevatedLaunch)
            Detail("warning", T("Administrator mode limits this assessment", "El modo administrador limita la evaluación"),
                T("For a full inventory, close this window and double-click WIN-PCInfo.exe normally. Approve the Windows prompt during the assessment. You can still check a previous run here.",
                  "Para obtener el inventario completo, cierra esta ventana y abre WIN-PCInfo.exe con doble clic. Acepta el permiso durante la evaluación. Aquí puedes revisar la ejecución anterior."), true);
        var inventory = new StackPanel();
        foreach (var (icon, label) in new[]
        {
            ("screen", T("Device & Windows", "Equipo y Windows")),
            ("user", T("Identity & management", "Identidad y administración")),
            ("shield", T("Endpoint protection", "Protección del equipo")),
            ("apps", T("Apps & resources", "Aplicaciones y recursos")),
            ("wifi", T("Network & certificates", "Red y certificados"))
        })
        {
            bool skipped = elevatedLaunch && icon is "apps" or "wifi";
            bool limited = elevatedLaunch && icon == "user";
            var included = Label(skipped ? T("Skipped", "Omitido") : limited ? T("Limited", "Limitado")
                : T("Included", "Incluido"), 13, skipped || limited ? Amber : Accent);
            DockPanel.SetDock(included, Dock.Right);
            inventory.Children.Add(new Border
            {
                BorderBrush = Line, BorderThickness = new Thickness(0, inventory.Children.Count > 0 ? 1 : 0, 0, 0),
                Padding = new Thickness(14, 15, 14, 15),
                Child = new DockPanel { Children = { included, WithIcon(Label(label, 15, Ink, true), icon, Accent) } }
            });
        }
        PageContent.Children.Add(Frame(inventory));
        if (elevatedLaunch)
            Actions.Children.Add(ActionButton("CloseElevated", T("Close", "Cerrar"), Close, true));
        Actions.Children.Add(ActionButton("GetStarted", elevatedLaunch ? T("Review limited run", "Revisar opciones limitadas")
            : T("Get started", "Comenzar"), () => Go(Page.Options), !elevatedLaunch, "arrow"));
        Actions.Children.Add(ActionButton("OpenExisting", T("Open saved report", "Abrir informe guardado"), OpenExisting, symbol: "folder"));
        if (!engine.IsDemo) AddPreviousRunCheck();
    }

    private void AddPreviousRunCheck()
    {
        Actions.Children.Add(ActionButton("CheckPrevious", T("Check previous run", "Revisar ejecución anterior"), () =>
        {
            inspection = recoveryBinding = "";
            Go(Page.Inspection);
            engine.Inspect();
        }));
    }

    private void Options()
    {
        TitleAndLead(T("Choose your options", "Elegir opciones"),
            elevatedLaunch ? T("Limited assessment. Applications, resources, local network and certificates will be skipped.",
                "Evaluación limitada. Se omitirán aplicaciones, recursos, red local y certificados.") :
            T("All local categories are included. You’ll review the plan next.",
                "Se incluyen todas las categorías locales. A continuación revisarás el plan."));
        var network = Identify(new CheckBox
        {
            IsEnabled = !engine.IsLocalOnlyPilot,
            IsChecked = !localOnly, FontWeight = FontWeights.SemiBold, VerticalContentAlignment = VerticalAlignment.Center,
            Content = Label(T("Check Microsoft connectivity", "Probar conectividad de Microsoft"), 15, Ink, true)
        }, "Connectivity", T("Check Microsoft connectivity", "Probar conectividad de Microsoft"));
        var discoveryLabel = T("Allow Windows to discover the proxy (WPAD)", "Permitir que Windows detecte el proxy (WPAD)");
        var discovery = Identify(new CheckBox {
            IsChecked = windowsDiscovery && !localOnly, VerticalContentAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 10, 0, 0), Content = Label(discoveryLabel, 14, Ink, true)
        }, "WindowsDiscovery", discoveryLabel);
        discovery.Checked += (_, _) => windowsDiscovery = !localOnly;
        discovery.Unchecked += (_, _) => windowsDiscovery = false;
        var hint = Label("", 14, Muted);
        hint.Margin = new Thickness(0, 5, 0, 0);
        void RefreshChoice()
        {
            localOnly = engine.IsLocalOnlyPilot || network.IsChecked != true;
            if (localOnly || engine.IsDemo) discovery.IsChecked = windowsDiscovery = false;
            discovery.Visibility = localOnly || engine.IsDemo ? Visibility.Collapsed : Visibility.Visible;
            hint.Text = engine.IsLocalOnlyPilot
                ? T("Local Only is fixed for this pilot. No assessment network requests.",
                    "El piloto solo permite el modo Solo local. Sin solicitudes de red de evaluación.")
                : localOnly
                ? T("Local Only. No assessment network requests.", "Solo local. Sin solicitudes de red de evaluación.")
                : T("Turn off for Local Only.", "Desactiva para usar Solo local.");
        }
        RefreshChoice();
        network.Checked += (_, _) => { RefreshChoice(); BuildSession(); };
        network.Unchecked += (_, _) => { RefreshChoice(); BuildSession(); };
        PageContent.Children.Add(Frame(new StackPanel { Children = { network, hint, discovery } }, Pale, 15));

        if (engine.IsDemo)
        {
            var label = T("Simulate declining administrator access", "Simular el rechazo de permisos de administrador");
            var decline = Identify(new CheckBox
            {
                IsChecked = demoDenied, VerticalContentAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 18, 0, 0), Content = Label(label, 15, Ink, true)
            }, "DemoDenied", label);
            decline.Checked += (_, _) => { demoDenied = true; BuildSession(); };
            decline.Unchecked += (_, _) => { demoDenied = false; BuildSession(); };
            PageContent.Children.Add(decline);
        }

        var caption = T("Report language", "Idioma del informe");
        var language = Identify(new ComboBox
        {
            Width = 150, ItemsSource = new[] { "English", "Español" }, SelectedIndex = reportSpanish ? 1 : 0
        }, "ReportLanguage", caption);
        language.SelectionChanged += (_, _) => { reportSpanish = language.SelectedIndex == 1; BuildSession(); };
        DockPanel.SetDock(language, Dock.Right);
        PageContent.Children.Add(new DockPanel
        {
            Margin = new Thickness(0, 20, 0, 20),
            Children = { language, WithIcon(Label(caption, 15, Ink, true), "report", Accent) }
        });
        Detail("lock", T("Save protected results in", "Guardar resultados protegidos en"), folder);
        PageContent.Children.Add(ActionButton("Browse", T("Choose folder", "Elegir carpeta"), ChooseFolder, symbol: "folder"));
        var hintAccess = Label(T("Only your Windows account can open the encrypted package. Keep it in a private local folder.",
            "Solo tu cuenta de Windows puede abrir el paquete cifrado. Guárdalo en una carpeta local privada."), 14, Muted);
        hintAccess.Margin = new Thickness(0, 12, 0, 0);
        PageContent.Children.Add(hintAccess);
        Actions.Children.Add(ActionButton("Back", T("Back", "Atrás"), () => Go(Page.Welcome)));
        Actions.Children.Add(ActionButton("Continue", T("Continue", "Continuar"), () => Go(Page.Review), true, "arrow"));
    }

    private string DescribeServices()
    {
        // The builder extracts this resource from the exact engine in this package.
        using var stream = typeof(MainWindow).Assembly.GetManifestResourceStream("Microsoft.services")
            ?? throw new InvalidOperationException("The service catalog is missing.");
        using var catalog = JsonDocument.Parse(stream);
        var root = catalog.RootElement;
        var targets = root.GetProperty("endpoints").EnumerateArray()
            .GroupBy(item => item.GetProperty("serviceGroup").GetString());
        string Field(JsonElement item, string key) => item.GetProperty(key).GetString()!;
        var lines = targets.SelectMany(group => group.Select(item =>
            $"{group.Key} · {T(Field(item, "purpose"), Field(item, "purposeEs"))}\n{Field(item, "uri")}"));
        return T("Standard user · DNS, TCP, TLS and HTTPS HEAD on port 443. No sign-in or redirects. Catalog ",
                 "Usuario estándar · DNS, TCP, TLS y HTTPS HEAD por el puerto 443. Sin inicio de sesión ni redirecciones. Catálogo ") +
            Field(root, "catalogVersion") + "\n" + string.Join("\n", lines);
    }

    private void Review()
    {
        TitleAndLead(T("Review before starting", "Revisar antes de iniciar"),
            T("Check your plan before approval.", "Revisa el plan antes de aprobarlo."));
        Detail("steps", engine.IsDemo ? T("Fictional data", "Datos ficticios") : T("Read-only checks", "Comprobaciones de solo lectura"),
            elevatedLaunch ? T("Device, Windows and available administrator checks. No passwords or document contents.",
                "Equipo, Windows y comprobaciones de administrador disponibles. Sin contraseñas ni contenido de documentos.") :
            T("Device, accounts, policies, security, apps, shared resources, network and certificate details. No passwords or document contents.",
                "Equipo, cuentas, directivas, seguridad, aplicaciones, recursos compartidos, red y certificados. Sin contraseñas ni contenido de documentos."));
        Detail("wifi", Connection, localOnly
            ? T("No assessment network requests. Access to Microsoft services will remain untested.",
                "Sin solicitudes de red de evaluación. No se probará el acceso a los servicios de Microsoft.")
            : (engine.IsDemo ? T("Simulated only. ", "Solo simulación. ") : "") +
              DescribeServices());
        if (!localOnly && windowsDiscovery)
            Detail("wifi", T("Windows proxy discovery", "Detección del proxy de Windows"),
                T("On a trusted network, Windows may use DHCP and DNS, retrieve a proxy script and evaluate it for the listed addresses. The network chooses the script server and proxy. No automatic sign-in. If discovery fails, HTTP is skipped.",
                  "En una red de confianza, Windows puede usar DHCP y DNS, descargar un script de proxy y evaluarlo para las direcciones indicadas. La red elige el servidor y el proxy. Sin inicio de sesión automático. Si falla la detección, se omite HTTP."));
        if (elevatedLaunch)
        {
            Detail("warning", T("Already running as administrator", "La aplicación ya se ejecuta como administrador"),
                T("Windows won’t prompt again. App, resource, network and certificate inventories will be unavailable. For full user checks, start in a standard Windows session.",
                    "Windows no volverá a pedir permiso. No se recopilarán aplicaciones, recursos, redes ni certificados. Para comprobar estos datos, inicia la aplicación en una sesión estándar de Windows."), true);
        }
        else
        {
            Detail("shield", T("Administrator access", "Acceso de administrador"), engine.IsDemo
                ? demoDenied ? T("Simulated as declined. The report will show gaps in protected checks.",
                    "Se simula el rechazo. El informe mostrará las pruebas protegidas pendientes.")
                : T("Simulated as granted. Windows won’t request permission.", "Se simula el permiso concedido. Windows no solicitará permisos.")
                : T("Windows may request permission to check security and MSIX apps for all users. Declining limits coverage. SYSTEM checks the MDM provider.",
                    "Windows puede solicitar permiso para revisar la seguridad y las aplicaciones MSIX de todos los usuarios. Rechazarlo limita la cobertura. SYSTEM revisa el proveedor MDM."));
        }
        Detail("lock", T("Encrypted for your Windows account", "Cifrado para tu cuenta de Windows"), ReportLocale + " · HTML + JSON\n" + folder);
        Actions.Children.Add(ActionButton("Back", T("Back", "Atrás"), () => Go(Page.Options)));
        Actions.Children.Add(ActionButton("Decline", T("Decline", "Rechazar"), () => Go(Page.Declined)));
        Actions.Children.Add(ActionButton("Approve", elevatedLaunch ? T("Start limited run…", "Iniciar evaluación limitada…")
            : T("Approve & start", "Aprobar e iniciar"), Approve, true));
    }

    private string PhaseLabel(string key) => key switch
    {
        "Preparing" => T("Preparing the session", "Preparando la sesión"),
        "Collecting" => T("Processing assessment data", "Procesando datos de evaluación"),
        "Privilege" => T("Checking privileged access and policy", "Revisando permisos y directivas"),
        "WorkerLaunch" => T("Starting administrator checks · Look for a Windows prompt", "Iniciando comprobaciones · Revisa el aviso de Windows"),
        "WorkerConnect" => T("Waiting for the administrator process", "Esperando el proceso de administrador"),
        "WorkerHandshake" => T("Verifying the administrator process", "Verificando el proceso de administrador"),
        "WorkerChecks" => T("Checking firmware, administrators and policies", "Comprobando firmware, administradores y directivas"),
        "WorkerSystem" => T("Checking device management as SYSTEM", "Comprobando la administración como SYSTEM"),
        "Identity" => T("Checking accounts and enrollment", "Comprobando cuentas e inscripción"),
        "Resources" => T("Reviewing shared resources and peripherals", "Revisando recursos compartidos y periféricos"),
        "Topology" => T("Reading local network settings", "Leyendo la configuración de red local"),
        "Software" => T("Reviewing installed apps", "Revisando aplicaciones instaladas"),
        "Certificates" => T("Checking certificate metadata", "Comprobando metadatos de certificados"),
        "LocalEvidence" => T("Reviewing device evidence · Local Only", "Revisando datos del equipo · Solo local"),
        "Services" => T("Reviewing connectivity and device evidence", "Revisando conectividad y datos del equipo"),
        "Protecting" => T("Preparing and encrypting results", "Preparando y cifrando resultados"),
        "Verifying" => T("Verifying results", "Verificando resultados"),
        "Cancelling" => T("Stopping and checking cleanup", "Deteniendo y comprobando la limpieza"),
        _ => T("Assessment in progress", "Evaluación en curso")
    };

    private void UpdateProgress() => ShowProgress(duration.Elapsed);

    private void ShowProgress(TimeSpan elapsed)
    {
        if (FindName("Activity") is not TextBlock activity) return;
        activity.Text = PhaseLabel(page == Page.Cancelling ? "Cancelling" : phase);
        ((TextBlock)FindName("Elapsed")).Text = T("Elapsed ", "Tiempo ") + elapsed.ToString(@"hh\:mm\:ss");
        var idle = elapsed - lastAdvance;
        var notice = (TextBlock)FindName("IdleNotice");
        string message = page != Page.Running || idle.TotalMinutes < 1 ? ""
            : phase == "WorkerLaunch" && !engine.IsDemo && !elevatedLaunch
                ? T("Check for a Windows permission prompt. Take the time you need to review it.",
                    "Busca la solicitud de permisos de Windows. Tómate el tiempo necesario para revisarla.")
            : idle.TotalMinutes < 3
                ? T("Taking longer than expected. No new progress reported in the last minute.",
                    "Esto está tardando más de lo esperado. No hay avances registrados en el último minuto.")
            : T("No new progress reported for at least three minutes. Keep waiting or select Cancel assessment. You’ll be asked to confirm before stopping.",
                "No hay avances registrados desde hace al menos tres minutos. Puedes esperar o seleccionar Cancelar evaluación. Se te pedirá confirmación antes de detenerla.");
        if (notice.Text != message)
        {
            notice.Text = message;
            notice.Visibility = message.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
            System.Windows.Automation.AutomationProperties.SetName(notice, message);
        }
        var progress = (ProgressBar)FindName("Progress");
        progress.IsIndeterminate = percent < 0 || page == Page.Cancelling;
        progress.Value = Math.Clamp(percent, 0, 100);
        ((TextBlock)FindName("Log")).Text = string.Join(Environment.NewLine, phases.ConvertAll(PhaseLabel));
    }

    private void Running()
    {
        bool stopping = page == Page.Cancelling;
        bool confirm = page == Page.ConfirmCancel;
        TitleAndLead(stopping ? T("Stopping assessment", "Deteniendo la evaluación")
            : confirm ? T("Stop the assessment?", "¿Detener la evaluación?")
            : engine.IsDemo ? T("Running the example", "Ejecutando el ejemplo") : T("Checking your PC", "Evaluando el equipo"),
            stopping ? T("Please wait for the final status.", "Espera al resultado final.")
            : confirm ? T("Work continues until you confirm. The final status will show what was saved.",
                "El proceso continúa hasta que confirmes. El resultado final indicará qué se guardó.")
            : T("Keep this window open until your results are ready.", "Mantén la ventana abierta hasta que se guarden los resultados."));
        var status = Identify(Label("", 16, Ink, true), "Activity", T("Current activity", "Actividad actual"));
        var elapsed = Identify(Label("", 14, Muted), "Elapsed", T("Elapsed time", "Tiempo transcurrido"));
        DockPanel.SetDock(elapsed, Dock.Right);
        var bar = Identify(new ProgressBar { Height = 8, Margin = new Thickness(0, 16, 0, 14), Foreground = Accent, BorderThickness = new Thickness(0) },
            "Progress", T("Progress", "Progreso"));
        var notice = Identify(Label("", 14, Amber, true), "IdleNotice", "");
        notice.Margin = new Thickness(0, 0, 0, 14);
        notice.Visibility = Visibility.Collapsed;
        System.Windows.Automation.AutomationProperties.SetLiveSetting(notice, System.Windows.Automation.AutomationLiveSetting.Polite);
        var log = Identify(Label("", 14, Muted), "Log", T("Activity", "Actividad"));
        log.Margin = new Thickness(22, 9, 0, 0);
        PageContent.Children.Add(Frame(new StackPanel { Children =
        {
            new DockPanel { Children = { elapsed, status } }, bar, notice,
            new Expander { Header = T("Activity log", "Registro de actividad"), Content = log }
        } }, padding: 18));
        UpdateProgress();
        if (confirm)
        {
            Actions.Children.Add(ActionButton("KeepRunning", T("Keep running", "Continuar"), () => Go(Page.Running), true));
            Actions.Children.Add(ActionButton("ConfirmCancel", T("Stop assessment", "Detener evaluación"), RequestCancel));
        }
        else if (!stopping)
            Actions.Children.Add(ActionButton("CancelRun", T("Cancel assessment", "Cancelar evaluación"), () => Go(Page.ConfirmCancel)));
    }
}
