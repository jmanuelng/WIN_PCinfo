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
                T("Close the report window or select Close report here to remove the temporary viewing copy.",
                    "Cierra la ventana del informe o selecciona Cerrar informe aquí para eliminar la copia temporal."));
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
        if (!partialResult && failure == "") ShowInventoryStatus();
        Detail("lock", T("Package location", "Ubicación del paquete"), package);
        if (failure is not ("Open" or "Viewer"))
            ResultActions.Children.Add(ActionButton("OpenReport", viewed ? T("Reopen report", "Volver a abrir")
                : T("Open report", "Abrir informe"), OpenReport, true, "report"));
        ResultActions.Children.Add(ActionButton("Restart", T("Start again", "Empezar de nuevo"), Restart));
        ResultActions.Children.Add(ActionButton("Exit", T("Close", "Cerrar"), Close));
    }

    private void ShowInventoryStatus()
    {
        if (!System.Text.RegularExpressions.Regex.IsMatch(inventoryStatus,
            @"\AInventory (Elevated|Timeout|Denied|Context|Partial|Complete) [0-9]{1,5}(?: (?:[0-9]{1,4}/[0-9]{1,4}|-)){4}\z")) return;
        var fields = inventoryStatus.Split(' ');
        var reason = fields[1];
        string explanation = reason switch
        {
            "Elevated" => T("This run started with elevated access. Close the app and double-click WIN-PCInfo.exe normally. Approve the Windows prompt during the assessment.",
                "Esta ejecución comenzó con privilegios elevados. Cierra la aplicación y abre WIN-PCInfo.exe con doble clic. Acepta el permiso durante la evaluación."),
            "Timeout" => T("User verification timed out before the inventory could run.",
                "La verificación de usuario agotó el tiempo antes del inventario."),
            "Denied" => T("Windows denied a user verification check. See Identity & access for the recorded reason.",
                "Windows denegó una comprobación del usuario. Consulta Identidad y acceso para ver el motivo."),
            "Context" => T("The interactive Windows user could not be verified. See Identity & access before retrying.",
                "No se pudo verificar al usuario interactivo. Consulta Identidad y acceso antes de reintentar."),
            "Partial" when fields[2] == "0" => T("The application checks were incomplete. An empty list is inconclusive.",
                "Las comprobaciones de aplicaciones quedaron incompletas. Una lista vacía no es concluyente."),
            _ => T($"Software registrations observed · {fields[2]}", $"Registros de software observados · {fields[2]}")
        };
        string counts = T($"Apps {fields[3]} · Resources {fields[4]} · Network {fields[5]} · Certificates {fields[6]}",
            $"Aplicaciones {fields[3]} · Recursos {fields[4]} · Red {fields[5]} · Certificados {fields[6]}");
        bool unavailable = reason is "Elevated" or "Context" or "Timeout" or "Denied";
        Detail(unavailable ? "warning" : "apps", unavailable
            ? T("User inventory unavailable", "Inventario de usuario no disponible")
            : T("Local inventory", "Inventario local"),
            explanation + "\n" + T("Checks complete", "Comprobaciones completas") + " · " + counts, unavailable);
    }

    private void ShowInspection()
    {
        TitleAndLead(T("Previous run", "Ejecución anterior"),
            T("This check reads recovery information in the default folder. It does not open reports or start an assessment.",
              "Se revisan los datos de recuperación de la carpeta predeterminada. No se abren informes ni se inicia una evaluación."));
        if (inspection.Length == 0)
        {
            if (recoveryBinding == "")
                Detail("steps", T("Checking…", "Revisando…"), T("No changes are made.", "No se realizan cambios."));
            else
                Detail("steps", T("Rechecking the run…", "Verificando la ejecución…"),
                    T("Please wait while the app completes the approved step.", "Espera mientras la aplicación completa el paso autorizado."));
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
            "RESTART_REQUIRED" => T("A private checkpoint is saved. Windows restart has not yet been verified.",
                "Se guardó un registro privado. Aún no se ha verificado el reinicio de Windows."),
            "ADMIN_REQUIRED" => T("Windows restarted. Administrator access is needed to check SYSTEM tasks.",
                "Windows se reinició. Se requiere acceso de administrador para revisar las tareas de SYSTEM."),
            "READY_TO_FINISH" => T("Restart verified. The old task and its running instances are absent. The run folder is empty.",
                "Reinicio verificado. No quedan la tarea ni instancias activas. La carpeta de ejecución está vacía."),
            "RECOVERED" => T("Cleanup verified. No assessment was started.",
                "Limpieza verificada. No se inició ninguna evaluación."),
            "CHECKPOINT_INVALID" => T("The saved checkpoint could not be verified. Recovery is blocked.",
                "No se pudo verificar el registro guardado. La recuperación está bloqueada."),
            "RECOVERY_UNVERIFIED" => T("The app could not confirm that cleanup finished.",
                "La aplicación no pudo confirmar que la limpieza se completara."),
            "WORKSPACE_UNVERIFIED" => T("The run folder could not be verified as empty and owned by this run.",
                "No se pudo confirmar que la carpeta esté vacía y pertenezca a esta ejecución."),
            "TASK_INSTANCE_PRESENT" => T("Windows still lists a running instance of this task.",
                "Windows aún muestra una instancia activa de esta tarea."),
            "REVIEW_CHANGED" => T("The run or its recovery status changed. Check again before continuing.",
                "La ejecución o su estado cambió. Vuelve a revisar antes de continuar."),
            "TASK_QUERY_UNVERIFIED" => T("Windows could not confirm the status of the recorded task.",
                "Windows no pudo confirmar el estado de la tarea registrada."),
            "CHECK_UNAVAILABLE" or "JOURNAL_INVALID" or "ACCESS_UNVERIFIED" or "OWNER_UNVERIFIED" or "JOURNAL_INCOMPLETE" =>
                T("The recovery record could not be verified.", "No se pudo verificar el registro de recuperación."),
            _ => T("A recovery record remains. Cleanup is unconfirmed.",
                "Queda un registro de recuperación. La limpieza no está confirmada.")
        };
        bool done = inspection == "RECOVERED";
        Detail(done ? "shield" : "warning", T("What we found", "Resultado"), message, !done);
        Detail("shield", T("Reference for support", "Referencia de soporte"), "CHECK." + inspection);
        string next = inspection switch
        {
            "TASK_PROOF_MISSING" when recoveryBinding != "" => T(
                "Save a private checkpoint before restarting Windows. This keeps an encrypted copy of the recovery record. The app will not restart your PC.",
                "Guarda un registro privado antes de reiniciar Windows. Se conservará una copia cifrada del registro de recuperación. La aplicación no reiniciará el equipo."),
            "RESTART_REQUIRED" => T(
                "Save your work and choose Restart in Windows. Soon after signing back in, run this app as administrator with the same account and check the previous run. If you already restarted, refresh the checkpoint first and restart again.",
                "Guarda tu trabajo y elige Reiniciar en Windows. Al volver, abre esta aplicación como administrador con la misma cuenta y revisa la ejecución anterior. Si ya reiniciaste, actualiza primero el registro y vuelve a reiniciar."),
            "ADMIN_REQUIRED" => T("Close the app. Right-click WIN-PCInfo.exe, choose Run as administrator with this same account and check the previous run again. If that requires a different account, contact IT.",
                "Cierra la aplicación. Haz clic derecho en WIN-PCInfo.exe, elige Ejecutar como administrador con la misma cuenta y vuelve a revisar. Si se requiere otra cuenta, consulta a TI."),
            "READY_TO_FINISH" => T("Finish cleanup removes only this run’s empty working folder and active recovery record. The encrypted checkpoint is retained.",
                "Finalizar la limpieza elimina solo la carpeta de trabajo vacía y el registro activo de esta ejecución. Se conserva la copia cifrada."),
            "RECOVERED" => T("Close this window. Open the app normally to review a new Local Only assessment.",
                "Cierra la ventana. Abre la aplicación normalmente para revisar una nueva evaluación Solo local."),
            _ => T("If a run stopped, share only the reference with support before trying again. Keep the results private and unchanged.",
                "Si una ejecución se detuvo, comparte solo la referencia con soporte antes de reintentar. Mantén los resultados privados y sin cambios.")
        };
        Detail("steps", T("Next step", "Siguiente paso"), next);
        if (recoveryBinding != "" && inspection is "TASK_PROOF_MISSING" or "RESTART_REQUIRED" or "READY_TO_FINISH")
        {
            bool finish = inspection == "READY_TO_FINISH";
            var label = finish ? T("Finish cleanup", "Finalizar limpieza") :
                inspection == "RESTART_REQUIRED" ? T("Refresh checkpoint", "Actualizar registro") :
                T("Save checkpoint", "Guardar registro");
            Actions.Children.Add(ActionButton("RecoveryAction", label, () =>
            {
                string confirm = finish ? T("Remove the verified empty work folder and retire its recovery record? No report, task or process will be removed.",
                    "¿Eliminar la carpeta de trabajo vacía verificada y retirar su registro? No se eliminarán informes, tareas ni procesos.") :
                    T("Save an encrypted recovery checkpoint on this PC? You decide when to restart Windows.",
                    "¿Guardar un registro de recuperación cifrado en este equipo? Tú decides cuándo reiniciar Windows.");
                if (MessageBox.Show(this, confirm, label, MessageBoxButton.YesNo, MessageBoxImage.Question,
                    MessageBoxResult.No) != MessageBoxResult.Yes) return;
                inspection = "";
                Go(Page.Inspection);
                engine.Recover(finish, recoveryBinding);
            }, true));
        }
        if (!done) Actions.Children.Add(ActionButton("InspectionBack", T("Back", "Atrás"), () => Go(Page.Welcome)));
        Actions.Children.Add(ActionButton("Exit", T("Close", "Cerrar"), Close, recoveryBinding == ""));
    }

    private void Failure()
    {
        bool timeout = failure.StartsWith("Assessment FIRMWARE.PRIVILEGE_TIMED_OUT ", System.StringComparison.Ordinal);
        bool connectivity = !localOnly &&
            failure.StartsWith("Assessment DEVICE_READINESS.MICROSOFT_CONNECTIVITY_FAILED ", System.StringComparison.Ordinal);
        bool systemIntegrity = failure.StartsWith("Assessment IDENTITY.SYSTEM_INTEGRITY_FAILED ", System.StringComparison.Ordinal);
        bool interrupted = failure.StartsWith("Assessment FIRMWARE.PRIVILEGE_INTEGRITY_FAILED WorkerInterrupted", System.StringComparison.Ordinal);
        bool earlyExit = failure.StartsWith("Assessment FIRMWARE.PRIVILEGE_INTEGRITY_FAILED WorkerExit", System.StringComparison.Ordinal);
        bool inspectSystem = !engine.IsDemo && engine.Blocker.Length == 0 &&
            failure.StartsWith("Cleanup SYSTEM.", System.StringComparison.Ordinal) &&
            string.Equals(folder, engine.DefaultFolder, System.StringComparison.OrdinalIgnoreCase);
        var (title, reason) = failure switch
        {
            _ when connectivity => (T("Microsoft connectivity check stopped", "Se detuvo la comprobación de conectividad de Microsoft"),
                T("The app could not finish the connectivity check. Review Local Only to start a new assessment without network requests. You will be asked to approve it again.",
                  "La aplicación no pudo completar la comprobación de conectividad. Revisa Solo local para iniciar una evaluación sin solicitudes de red. Tendrás que aprobarla de nuevo.")),
            _ when systemIntegrity => (T("SYSTEM verification failed", "Falló la verificación de SYSTEM"),
                SystemIntegrityMessage()),
            _ when interrupted => (T("Administrator checks interrupted", "Comprobaciones de administrador interrumpidas"),
                T("Communication with the administrator process was interrupted. The assessment stopped. Share the support reference with IT before trying again.",
                  "Se interrumpió la comunicación con el proceso de administrador. La evaluación se detuvo. Comparte la referencia con TI antes de volver a intentarlo.")),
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
            _ when inspectSystem => (T("Cleanup needs attention", "La limpieza requiere atención"),
                T("Windows could not confirm that the SYSTEM task and its worker stopped. Keep the folder private. Check the previous run before trying again. The check does not start an assessment.",
                    "No se pudo confirmar que se detuvieran la tarea de SYSTEM y su proceso. Mantén la carpeta en privado. Revisa la ejecución anterior antes de reintentar. La revisión no inicia una evaluación.")),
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
        if (inspectSystem) AddPreviousRunCheck();
        if ((timeout || connectivity) && engine.Blocker.Length == 0)
            Actions.Children.Add(ActionButton("ReviewLocalOnly", T("Review Local Only", "Revisar Solo local"),
                () => { failure = ""; localOnly = true; Go(Page.Options); }, true));
        if (failure == "Folder" && engine.Blocker.Length == 0)
            Actions.Children.Add(ActionButton("ChangeOptions", T("Change options", "Editar opciones"),
                () => { failure = ""; Go(Page.Options); }, true));
        Actions.Children.Add(ActionButton("Exit", T("Close", "Cerrar"), Close, !timeout && !connectivity && failure != "Folder"));
    }

    private string SystemIntegrityMessage()
    {
        string stage = failure.Split(' ')[2] switch
        {
            "Plan" or "Operation" or "Parameters" or "Payload" or "Executable" =>
                T("The app could not verify the approved SYSTEM check.",
                  "La aplicación no pudo verificar la comprobación aprobada de SYSTEM."),
            "Setup" or "Broker" or "TaskIntent" or "TaskStart" or "Connection" =>
                T("The app could not verify startup of the SYSTEM check.",
                  "La aplicación no pudo verificar el inicio de la comprobación de SYSTEM."),
            "PeerOpen" or "PeerProcess" or "PeerImage" =>
                T("Windows could not provide the process information needed to verify the SYSTEM worker.",
                  "Windows no pudo proporcionar los datos necesarios para verificar el proceso de SYSTEM."),
            "PeerPath" or "PeerDigest" =>
                T("The app could not verify the SYSTEM executable.",
                  "La aplicación no pudo verificar el ejecutable de SYSTEM."),
            "Hello" or "Peer" or "PeerPipe" or "PeerPid" or "PeerJob" or "PeerIdentify" or "PeerToken" or "PeerSid" =>
                T("The app could not verify the identity of the SYSTEM process.",
                  "La aplicación no pudo verificar la identidad del proceso de SYSTEM."),
            "Request" or "Read" or "Checkpoint" =>
                T("The app could not verify a message from the SYSTEM process.",
                  "La aplicación no pudo verificar un mensaje del proceso de SYSTEM."),
            _ => T("The app could not verify the SYSTEM result.",
                   "La aplicación no pudo verificar el resultado de SYSTEM.")
        };
        return stage + " " + T("The assessment stopped. Keep the folder private and share only the support reference below with IT.",
            "La evaluación se detuvo. Mantén la carpeta privada y comparte solo la referencia de soporte con TI.");
    }

    private string PrivilegeTimeoutMessage()
    {
        string stage = failure.Split(' ')[2] switch
        {
            "WorkerConnect" => T("The administrator process did not connect within five minutes of starting.",
                "El proceso de administrador no se conectó en los cinco minutos posteriores al inicio."),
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
        Actions.Children.Add(ActionButton("Exit", T("Close", "Cerrar"), Close));
    }
}
