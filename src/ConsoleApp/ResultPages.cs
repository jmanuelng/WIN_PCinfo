using System.Windows;
using System.Windows.Controls;

namespace WinPCInfo;

public partial class MainWindow
{
    private void Results()
    {
        if (page is Page.Opening or Page.ClosingReport)
        {
            TitleAndLead(page == Page.Opening ? T("Opening report", "Abriendo el informe")
                : T("Closing report", "Cerrando el informe"),
                T("Keep this window open while the report is being processed.", "Mantén la ventana abierta mientras se procesa el informe."));
            return;
        }
        if (page == Page.Viewing)
        {
            TitleAndLead(T("Report open", "Informe abierto"),
                T("Read the report in the separate window. Close it here when you finish to remove the temporary viewing copy.",
                    "Lee el informe en la ventana independiente. Al terminar, ciérralo aquí para eliminar la copia temporal."));
            Detail("lock", T("Protected package", "Paquete protegido"), package);
            Actions.Children.Add(ActionButton("CloseReport", T("Close report", "Cerrar informe"), () =>
            {
                Go(Page.ClosingReport);
                engine.CloseReport();
            }, true));
            return;
        }

        TitleAndLead(existing ? T("Saved report", "Informe guardado")
            : partialResult ? T("Assessment cancelled", "Evaluación cancelada")
            : T("Your results are ready", "Resultados disponibles"),
            existing ? T("Keep the package in a private folder.", "Conserva el paquete en una carpeta privada.")
            : T("Your Windows account can open the encrypted report and assessment record. Keep the package private.",
                "Tu cuenta de Windows puede abrir el informe y el registro cifrados. Mantén el paquete en privado."));
        if (failure == "Viewer")
            Detail("warning", T("Report viewer unavailable", "Visor de informes no disponible"),
                T("Ask IT to check Microsoft Edge WebView2 before reopening this protected package.",
                    "Pide a TI que revise Microsoft Edge WebView2 antes de volver a abrir este paquete protegido."), true);
        else if (failure == "Open")
            Detail("warning", T("Report could not be opened", "No se pudo abrir el informe"),
                T("Check that this is the original package and that you’re using the Windows account that created it.",
                    "Comprueba que el paquete sea el original y que estés usando la cuenta de Windows que lo creó."), true);
        else if (viewed)
            Detail("check", T("Viewing closed", "Vista cerrada"),
                T("The temporary viewing copy was removed.", "Se eliminó la copia temporal de lectura."));
        if (partialResult)
            Detail("warning", T("Partial report saved", "Informe parcial guardado"),
                T("The assessment stopped before all checks finished. See the report for available results and gaps.",
                    "La evaluación se detuvo antes de terminar las pruebas. Consulta los resultados disponibles y los datos pendientes en el informe."), true);
        else if (!existing)
        {
            string coverage = localOnly
                ? T("Local Only. No assessment network requests.", "Solo local. Sin solicitudes de red de evaluación.")
                : engine.IsDemo ? T("Connectivity results are simulated.", "Los resultados de conectividad son simulados.")
                : T("See the report for connectivity details.", "Consulta la conectividad en el informe.");
            if (gaps) coverage += T(" Some checks were incomplete. See the report for limits.",
                " Algunas comprobaciones quedaron incompletas. Consulta los límites en el informe.");
            Detail(gaps ? "warning" : "check", gaps ? T("Completed with gaps", "Completado con áreas pendientes")
                : T("Completed", "Completado"), coverage, gaps);
        }
        Detail("lock", T("Package location", "Ubicación del paquete"), package);
        if (failure is not ("Open" or "Viewer"))
            Actions.Children.Add(ActionButton("OpenReport", viewed ? T("Reopen report", "Volver a abrir")
                : T("Open report", "Abrir informe"), OpenReport, true, "report"));
        Actions.Children.Add(ActionButton("Restart", T("Start again", "Empezar de nuevo"), Restart));
    }

    private void ShowInspection()
    {
        TitleAndLead(T("Previous run", "Ejecución anterior"),
            T("This check reads recovery information in the default folder. It does not open reports or start an assessment.",
              "Se revisan los datos de recuperación de la carpeta predeterminada. No se abren informes ni se inicia una evaluación."));
        if (inspection.Length == 0)
        {
            Detail("steps", T("Checking…", "Revisando…"), T("No changes are made.", "No se realizan cambios."));
            return;
        }
        string message = inspection switch
        {
            "NO_FOLDER" or "NO_JOURNAL" => T("No recovery record was found here. This check cannot confirm cleanup.",
                "No se encontró un registro de recuperación aquí. No se puede confirmar la limpieza."),
            "MULTIPLE_JOURNALS" => T("Several recovery records were found. No run was selected.",
                "Se encontraron varios registros de recuperación. No se eligió ninguna ejecución."),
            "OWNER_ACTIVE" => T("The application that owns this run is still active.",
                "La aplicación responsable de esta ejecución sigue activa."),
            "TASK_PRESENT" => T("Windows still lists a task with the recorded name.",
                "Windows aún muestra una tarea con el nombre registrado."),
            "TASK_PROOF_MISSING" => T("The task was not found. The record does not confirm its worker stopped.",
                "No se encontró la tarea. El registro no confirma que su proceso se haya detenido."),
            "TASK_QUERY_UNVERIFIED" => T("Windows could not confirm the status of the recorded task.",
                "Windows no pudo confirmar el estado de la tarea registrada."),
            "CHECK_UNAVAILABLE" or "JOURNAL_INVALID" or "ACCESS_UNVERIFIED" or "OWNER_UNVERIFIED" or "JOURNAL_INCOMPLETE" =>
                T("The recovery record could not be verified.", "No se pudo verificar el registro de recuperación."),
            _ => T("A recovery record remains. Cleanup is unconfirmed.",
                "Queda un registro de recuperación. La limpieza no está confirmada.")
        };
        Detail("warning", T("What we found", "Resultado"), message, true);
        Detail("shield", T("Reference for support", "Referencia de soporte"), "CHECK." + inspection);
        Detail("steps", T("Next step", "Siguiente paso"),
            T("If a run stopped, share only the reference with support before trying again. Keep the results private and unchanged.",
              "Si una ejecución se detuvo, comparte solo la referencia con soporte antes de reintentar. Mantén los resultados privados y sin cambios."));
        Actions.Children.Add(ActionButton("InspectionBack", T("Back", "Atrás"), () => Go(Page.Welcome)));
        Actions.Children.Add(ActionButton("Exit", T("Close", "Cerrar"), Close, true));
    }

    private void Failure()
    {
        bool timeout = failure.StartsWith("Assessment FIRMWARE.PRIVILEGE_TIMED_OUT ", System.StringComparison.Ordinal);
        bool earlyExit = failure.StartsWith("Assessment FIRMWARE.PRIVILEGE_INTEGRITY_FAILED WorkerExit", System.StringComparison.Ordinal);
        var (title, reason) = failure switch
        {
            _ when earlyExit => (T("Administrator process closed", "Se cerró el proceso de administrador"),
                T("The process exited before it connected. Ask IT to check Windows application and script policy. Keep security settings in place.",
                    "El proceso terminó antes de conectarse. Pide a TI que revise las directivas de aplicaciones y scripts sin cambiar la seguridad.")),
            _ when timeout => (T("Administrator checks timed out", "Se agotó el tiempo de las comprobaciones de administrador"),
                PrivilegeTimeoutMessage()),
            "Unsigned" => (T("This copy is unsigned", "Esta copia no está firmada"),
                T("Ask the person who supplied WIN-PCInfo for the signed private build. Extract the complete ZIP before opening it.",
                    "Pide a quien te entregó WIN-PCInfo la versión privada firmada. Extrae todo el ZIP antes de abrirlo.")),
            "Integrity" => (T("Cannot verify this copy", "No se pudo verificar esta copia"),
                T("Obtain a verified package from your IT team and extract all files together into a new folder.",
                    "Solicita un paquete verificado a TI y extrae todos los archivos juntos en una carpeta nueva.")),
            "ScriptPolicy" => (T("PowerShell scripts are restricted", "La ejecución de scripts está restringida"),
                T("Windows policy prevents the assessment engine from running. Ask IT for an approved way to run this signed build. Keep security settings in place.",
                    "La directiva de Windows impide ejecutar el motor. Solicita a TI un método autorizado para esta versión firmada. Conserva la configuración de seguridad.")),
            "Policy" => (T("Windows blocked the application", "Windows bloqueó la aplicación"),
                T("Ask your IT team for an approved copy that can run under your organization’s policy.",
                    "Solicita a TI una copia aprobada que cumpla las directivas de tu organización.")),
            "Folder" => (T("Choose another folder", "Elige otra carpeta"),
                T("Select a writable, private folder on a fixed local drive. Review and approve the updated plan before starting.",
                    "Selecciona una carpeta privada con permiso de escritura en una unidad local fija. Revisa y aprueba el plan antes de iniciar.")),
            _ when failure == "Cleanup" || failure.StartsWith("Cleanup ", System.StringComparison.Ordinal) => (T("Cleanup needs attention", "La limpieza requiere atención"),
                T("Temporary files or processes may remain. Keep the folder private and contact IT before starting another assessment.",
                    "Pueden quedar archivos temporales o procesos. Mantén la carpeta en privado y contacta con TI antes de volver a iniciar.")),
            _ => (T("The session stopped", "La sesión se detuvo"),
                T("The final result could not be confirmed. Keep the folder private and ask IT to check the session.",
                    "No se pudo confirmar el resultado final. Mantén la carpeta en privado y pide a TI que revise la sesión."))
        };
        TitleAndLead(title, engine.Blocker.Length > 0 ? T("No assessment started.", "No se inició ninguna evaluación.") : "");
        Detail("warning", T("What to do next", "Siguiente paso"), reason, true);
        if (failure.StartsWith("Assessment ", System.StringComparison.Ordinal))
            Detail("shield", T("Reference for support", "Referencia de soporte"), failure[11..]);
        if (failure.StartsWith("Cleanup ", System.StringComparison.Ordinal))
            Detail("shield", T("Reference for support", "Referencia de soporte"), failure[8..]);
        if (timeout && engine.Blocker.Length == 0)
            Actions.Children.Add(ActionButton("ReviewLocalOnly", T("Review Local Only", "Revisar Solo local"),
                () => { failure = ""; localOnly = true; Go(Page.Options); }, true));
        if (failure == "Folder" && engine.Blocker.Length == 0)
            Actions.Children.Add(ActionButton("ChangeOptions", T("Change options", "Editar opciones"),
                () => { failure = ""; Go(Page.Options); }, true));
        Actions.Children.Add(ActionButton("Exit", T("Close", "Cerrar"), Close, !timeout && failure != "Folder"));
    }

    private string PrivilegeTimeoutMessage()
    {
        string stage = failure.Split(' ')[2] switch
        {
            "WorkerConnect" => T("The administrator process did not connect in time.",
                "El proceso de administrador no se conectó a tiempo."),
            "WorkerHandshake" => T("The administrator process did not finish verification in time.",
                "El proceso de administrador no terminó la verificación a tiempo."),
            "WorkerChecks" => T("The process started but did not return the firmware, administrator and policy results in time.",
                "El proceso se inició, pero no devolvió a tiempo los datos de firmware, administradores y directivas."),
            "WorkerSystem" => T("The SYSTEM phase did not finish in time.",
                "La fase de SYSTEM no terminó a tiempo."),
            _ => T("The administrator phase did not finish in time.",
                "La fase de administrador no terminó a tiempo.")
        };
        return stage + " " + T("Review a new Local Only run. To collect with limited access, decline the Windows administrator prompt. Share the reference below with IT if the problem repeats.",
            "Revisa una nueva evaluación Solo local. Para recopilar con acceso limitado, rechaza la solicitud de administrador de Windows. Si se repite el problema, comparte la referencia con TI.");
    }

    private void Stopped()
    {
        if (page == Page.ShuttingDown)
        {
            TitleAndLead(T("Closing safely", "Cerrando de forma segura"),
                T("Waiting for the session to stop.", "Esperando a que se detenga la sesión."));
            return;
        }
        bool declined = page == Page.Declined;
        TitleAndLead(declined ? T("Assessment declined", "Evaluación rechazada")
            : T("Assessment cancelled", "Evaluación cancelada"),
            declined ? T("No checks ran. No report was created.", "No se realizaron pruebas ni se creó ningún informe.")
            : T("The session stopped. No report was saved.", "La sesión se detuvo. No se guardó ningún informe."));
        Actions.Children.Add(ActionButton("Restart", T("Start again", "Empezar de nuevo"), Restart, true));
    }
}
