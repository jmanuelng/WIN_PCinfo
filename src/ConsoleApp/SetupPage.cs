using System;
using System.Diagnostics;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;

namespace WinPCInfo;

public partial class MainWindow
{
    private void ShowRequirements()
    {
        var checks = engine.Setup ?? throw new InvalidOperationException();
        TitleAndLead(T("Set up this PC", "Preparar este equipo"),
            T("Complete the checks below, then select Check again. No assessment has started.",
              "Completa los pasos pendientes y pulsa Volver a comprobar. La evaluación aún no ha comenzado."));

        void Row(bool ready, string name, string description)
        {
            Detail(ready ? "check" : "warning", name, ready ? T("Ready", "Listo") : description, !ready);
        }
        void Offer(string id, string label, Action action)
        {
            var button = ActionButton(id, label, action, symbol: "arrow");
            button.Margin = new Thickness(32, 0, 0, 12);
            PageContent.Children.Add(button);
        }

        var version = checks.Version;
        Row(checks.Runtime == RuntimeState.Ready, T($"PowerShell {version} or later (7.x) · x64",
            $"PowerShell {version} o posterior (7.x) · x64"), checks.Runtime switch
        {
            RuntimeState.Missing => T(
                "PowerShell is missing or incomplete in Program Files. With IT approval, install the latest stable PowerShell 7 x64 MSI from Microsoft.",
                "Falta PowerShell en Archivos de programa o está incompleto. Con autorización de TI, instala el MSI de Microsoft de la última versión estable de PowerShell 7 x64."),
            RuntimeState.TooOld => T(
                "Update PowerShell 7 to a supported stable x64 version, then select Check again.",
                "Actualiza PowerShell 7 a una versión estable x64 compatible y pulsa Volver a comprobar."),
            RuntimeState.Unsupported => T(
                "Use a stable PowerShell 7 x64 installation. Preview builds and other major versions are unsupported.",
                "Usa una versión estable de PowerShell 7 x64. No se admiten versiones preliminares ni otras versiones principales."),
            RuntimeState.Unverified => T(
                "The Microsoft signature or PowerShell files could not be verified. Ask IT to check the installation.",
                "No se pudo verificar la firma de Microsoft o los archivos de PowerShell. Pide a TI que compruebe la instalación."),
            _ => T("Windows could not read the required file. Ask IT to verify the installation and access.",
                "Windows no pudo leer el archivo necesario. Pide a TI que compruebe la instalación y los permisos.")
        });
        if (checks.Runtime is RuntimeState.Missing or RuntimeState.TooOld)
            Offer("GetPowerShell", T("Get PowerShell", "Obtener PowerShell"),
                () => OpenMicrosoftPage("https://learn.microsoft.com/powershell/scripting/install/install-powershell-on-windows"));

        Row(checks.Viewer, "Microsoft Edge WebView2",
            T("The report viewer is unavailable. Ask IT to install or repair the Evergreen Runtime.",
              "El visor de informes no está disponible. Pide a TI que instale o repare Evergreen Runtime."));
        if (!checks.Viewer)
            Offer("GetWebView", T("Get WebView2", "Obtener WebView2"),
                () => OpenMicrosoftPage("https://developer.microsoft.com/en-us/microsoft-edge/webview2/"));

        Row(checks.UntrustedSigner == "", T("Application publisher", "Editor de la aplicación"),
            checks.ScriptApproval
            ? T("PowerShell requires a trusted script publisher. Confirm the signer separately with IT.",
                "PowerShell requiere un editor de scripts de confianza. Confirma el firmante con TI por separado.")
            : T("Windows does not trust this private signer. Verify its fingerprint with the sender before approving trust.",
              "Windows no confía en este firmante privado. Verifica su huella con el remitente antes de aprobar la confianza."));
        if (checks.UntrustedSigner != "")
            Offer("ReviewPublisher", T("Review certificate", "Revisar certificado"),
                () => ReviewPublisher(checks.UntrustedSigner));

        Actions.Children.Add(ActionButton("RetrySetup", T("Check again", "Volver a comprobar"), Recheck, true));
        Actions.Children.Add(ActionButton("Exit", T("Close", "Cerrar"), Close));
    }

    private void OpenMicrosoftPage(string url)
    {
        if (MessageBox.Show(this, T("Open this Microsoft download in your browser? Nothing will be installed automatically.",
            "¿Abrir esta descarga de Microsoft en el navegador? No se instalará nada automáticamente.") + "\n\n" + url,
            "WIN-PCInfo", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); }
        catch (Exception) { MessageBox.Show(this, T("Ask IT for help opening this page.", "Pide ayuda a TI para abrir esta página.") + "\n" + url); }
    }

    private void ReviewPublisher(string expected)
    {
        try
        {
            bool scripts = engine.Setup?.ScriptApproval == true;
            using var cert = PrivatePublisher.CurrentSigner(expected, scripts);
            string store = scripts ? T("Trusted Publishers", "Editores de confianza")
                : T("Trusted Root Certification Authorities", "Entidades de certificación raíz de confianza");
            var message = cert.Subject + "\nSHA-256\n" + expected + "\n\n" +
                T("Confirm this fingerprint with the sender through a separate channel. Windows thumbprint",
                  "Confirma esta huella con el remitente por otro medio. Huella de Windows") + "\n" + cert.Thumbprint + "\n\n" +
                T($"Trust applies to other code signed with this key. Only with IT approval, choose Install Certificate in Windows, then Current User and {store}. Never select Local Machine. To undo, remove only this new entry from the same store in certmgr.msc.",
                  $"La confianza se extiende a otro código firmado con esta clave. Solo con autorización de TI, elige Instalar certificado en Windows, Usuario actual y {store}. Nunca elijas Equipo local. Para revertir el cambio, quita solo esta entrada nueva del mismo almacén en certmgr.msc.") +
                "\n\n" + T("Open the Windows certificate viewer? You can cancel without installing.",
                    "¿Abrir el visor de certificados de Windows? Puedes cancelar sin instalar.");
            if (MessageBox.Show(this, message, T("Review publisher", "Revisar editor"),
                MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes)
                PrivatePublisher.Review(new WindowInteropHelper(this).Handle, expected, scripts);
        }
        catch (Exception)
        {
            MessageBox.Show(this, T("Cannot review this certificate. Check again or contact IT.",
                "No se puede revisar este certificado. Vuelve a comprobarlo o contacta con TI."));
        }
    }

    private async void Recheck()
    {
        if (page != Page.Setup || !IsEnabled) return;
        IsEnabled = false;
        Lead.Text = T("Checking this PC…", "Comprobando este equipo…");
        try { await Task.Run(engine.RefreshRequirements); }
        finally { IsEnabled = true; }
        if (!IsLoaded) return;
        failure = engine.Blocker;
        if (failure == "") Restart();
        else Go(failure == "Setup" ? Page.Setup : Page.Failure);
    }
}
