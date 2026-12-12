function assessment({native,net,admin,place,language}) {
  const t=words(language), names=areas(t)
  const status=[t('Ready','Listo'),t('Attention required','Requiere atención'),t('Potential blocker','Posible bloqueo'),t('Investigate','Investigar'),t('Not assessed','Sin evaluar'),t('Not applicable','No aplica')]
  const pc=native?t('Studio laptop','Portátil de diseño'):t('Finance laptop','Portátil de finanzas')
  const os=native?'Windows 11 Enterprise · 24H2':'Windows 10 Enterprise · 22H2'
  const join=native?t('Microsoft Entra joined','Unido a Microsoft Entra'):t('Microsoft Entra hybrid joined','Unión híbrida a Microsoft Entra')
  const device=t('Device','Equipo'),user=t('User','Usuario'),it=t('Endpoint team','Equipo de dispositivos')
  const rows=[]
  function add(area,kind,title,observed,impact,check,owner,source,context=device){
    rows.push({area,kind,title,observed,impact,check,owner,source,context,id:'E'+String(rows.length+1).padStart(2,'0')})
  }
  if(!native){
    add(6,2,t('Prove access to Finance before a wipe','Comprobar el acceso a Finanzas antes del borrado'),
      t('F: maps to the Finance share. The VPN client uses a device certificate.','F: apunta al recurso de Finanzas. La VPN usa un certificado del dispositivo.'),
      t('A new profile may lack both the tunnel and the drive mapping. A configured mapping does not prove reachability.','Un perfil nuevo podría carecer del túnel y la unidad. La configuración no confirma el acceso.'),
      t('Provision a pilot certificate and VPN. Sign in from home and open a test file on F: before retiring the original PC.','Aprovisionar certificado y VPN piloto. Iniciar sesión desde casa y abrir un archivo de prueba en F: antes de retirar el equipo original.'),
      t('Network + Finance','Redes y Finanzas'),t('Drive mappings · VPN profile','Unidades asignadas · Perfil VPN'),user)
  }else{
    add(6,3,t('Verify the creative team’s backup','Comprobar la copia de seguridad de diseño'),
      t('OneDrive is registered. The Desktop folder still resolves to local storage.','OneDrive está registrado. El Escritorio aún apunta al almacenamiento local.'),
      t('The local folder path alone cannot prove cloud backup.','La ruta local no confirma la copia en la nube.'),
      t('Verify folder redirection and restore a test file with the owner. Keep the current join.','Verificar la redirección y restaurar un archivo de prueba con el responsable. Conservar la unión actual.'),t('Workspace team','Equipo de colaboración'),t('Known folders · sync registration','Carpetas conocidas · Registro de sincronización'),user)
  }
  add(2,native?0:1,native?t('Keep the existing Entra join','Conservar la unión a Entra'):t('Plan a new Entra join','Planificar una nueva unión a Entra'),
    join+'. '+(native?t('No local domain join observed.','Sin unión local a dominio.'):t('The device also belongs to Active Directory.','El equipo también pertenece a Active Directory.')),
    native?t('The device already has the target identity. Cloud assignments still require verification.','El dispositivo ya tiene la identidad deseada. Queda por verificar la asignación en la nube.'):t('An in-place identity switch is not a supported conversion. Windows Autopilot Reset cannot convert this hybrid device.','Un cambio directo de identidad no es una conversión admitida. Windows Autopilot Reset no convierte este equipo híbrido.'),
    native?t('Verify device ownership, sign-in and assigned access policies in the tenant.','Verificar propiedad, inicio de sesión y directivas de acceso en el inquilino.'):t('Confirm backup and Autopilot profile assignment. Pilot a replacement or a full wipe and Autopilot provisioning to native Entra join.','Confirmar la copia y el perfil de Autopilot. Probar un equipo de reemplazo o borrado completo y aprovisionamiento con Autopilot para la unión nativa a Entra.'),
    t('Identity team','Equipo de identidad'),t('Windows join APIs','API de unión de Windows'))
  add(3,native?0:1,native?t('Validate the Intune policy set','Validar las directivas de Intune'):t('Resolve competing update policies','Resolver directivas de actualización en conflicto'),
    native?t('A local MDM sync succeeded 2 h ago.','Sincronización local de MDM correcta hace 2 h.'):t('Cached domain policy points to WSUS. MDM also reports a quality update deferral.','La directiva de dominio indica WSUS. MDM también aplaza actualizaciones de calidad.'),
    native?t('Local sync cannot confirm every assigned profile.','La sincronización local no confirma todos los perfiles asignados.'):t('Update ownership after reprovisioning is uncertain.','La autoridad de actualización tras el aprovisionamiento es incierta.'),
    native?t('Confirm the assigned update ring and validate its next check-in.','Confirmar el anillo de actualización asignado y verificar la próxima sincronización.'):t('Map GPO settings to Intune. Verify the pilot update source before retiring WSUS policy.','Asignar los ajustes GPO a Intune y validar el origen de actualización piloto antes de retirar la directiva WSUS.'),it,t('MDM result · applied policy','Resultado MDM · Directiva aplicada'))
  add(4,admin?3:4,admin?t('Confirm Defender telemetry','Confirmar telemetría de Defender'):t('Sensor check skipped','Verificación del sensor omitida'),
    admin?(native?t('Defender Antivirus is active. The endpoint sensor is running.','Antivirus de Defender activo. Sensor de endpoint en ejecución.'):t('Defender Antivirus is passive. A third-party AV is registered. The endpoint sensor is running.','Antivirus de Defender pasivo. Antivirus externo registrado. Sensor de endpoint en ejecución.')):t('Administrator access was declined.','Se denegó el acceso de administrador.'),
    admin?t('Local service state cannot establish recent reporting to Defender XDR.','El estado local no confirma el envío reciente de datos a Defender XDR.'):t('Sensor and antivirus state are unknown.','Se desconoce el estado del sensor y del antivirus.'),
    t('Verify onboarding and last contact in Defender XDR before changing endpoint protection.','Verificar incorporación y último contacto en Defender XDR antes de cambiar la protección.'),t('Security operations','Operaciones de seguridad'),admin?t('AV status · sensor service','Estado del antivirus · Servicio del sensor'):t('Access denied','Acceso denegado'),t('Administrator','Administrador'))
  add(7,net?0:4,t('User sign-in path','Ruta de inicio de sesión'),
    net?t('DNS and TLS succeeded for the Microsoft sign-in service via the user proxy.','DNS y TLS correctos para el servicio de inicio de sesión de Microsoft mediante el proxy del usuario.'):t('Local Only. No network checks approved or attempted.','Solo local. No se aprobaron ni realizaron pruebas de red.'),
    net?t('This confirms transport only. Authentication was not tested.','Solo se confirma el transporte. No se probó la autenticación.'):t('Reachability is unknown.','Se desconoce la conectividad.'),
    t('Verify sign-in with an authorized pilot account.','Verificar el acceso con una cuenta piloto autorizada.'),t('Identity team','Equipo de identidad'),net?'DNS · TLS':t('Local Only','Solo local'),user)
  add(7,!net||!admin?4:native?0:2,t('Device service path','Ruta de servicio del dispositivo'),
    !net?t('Local Only. No service requests.','Solo local. Sin solicitudes de servicio.'):!admin?t('SYSTEM checks skipped after access was declined.','Se omitieron las pruebas de SYSTEM por falta de acceso.'):native?t('The enrollment service completed a TLS handshake under SYSTEM.','El servicio de inscripción completó la negociación TLS con SYSTEM.'):t('The enrollment service returned a proxy challenge (407) under SYSTEM.','El servicio de inscripción devolvió un desafío del proxy (407) con SYSTEM.'),
    !net||!admin?t('No conclusion about device connectivity.','No hay conclusión sobre la conectividad del equipo.'):native?t('TLS alone cannot confirm enrollment.','TLS no confirma la inscripción.'):t('Enrollment may fail even if user sign-in works. The service and sign-in targets differ.','La inscripción podría fallar aunque el inicio de sesión funcione. Los destinos de ambas pruebas difieren.'),
    t('Validate proxy policy for device traffic and repeat the approved enrollment test.','Validar la directiva del proxy del equipo y repetir la prueba autorizada de inscripción.'),t('Network team','Equipo de redes'),!net?t('Local Only','Solo local'):!admin?t('Access denied','Acceso denegado'):'WinHTTP · TLS','SYSTEM')
  add(5,1,native?t('Confirm design app licensing','Confirmar la licencia de diseño'):t('Repackage the finance client','Empaquetar la aplicación de finanzas'),
    native?'Canvas Studio 8.1 · x64 · MSIX':'Ledger Desktop 5.2 · x86 · MSI',
    t('Local registration proves neither entitlement nor reinstall success.','El registro local no confirma la licencia ni la reinstalación.'),
    t('Assign a pilot package and validate launch with a standard user.','Asignar un paquete piloto y validar la ejecución con un usuario estándar.'),t('App owner','Responsable de aplicaciones'),t('Application registrations','Registro de aplicaciones'))
  add(8,native?5:1,native?t('VPN certificate dependency','Dependencia del certificado VPN'):t('Replace the VPN certificate','Sustituir el certificado VPN'),
    native?t('No certificate-based VPN is configured in the sample profile.','El perfil de ejemplo no tiene una VPN con certificado.'):t('The VPN profile references a machine certificate that expires in 28 days.','El perfil VPN requiere un certificado del equipo que caduca en 28 días.'),
    native?t('The VPN certificate step does not apply to this profile.','El certificado VPN no aplica a este perfil.'):t('The current credential will not follow a wipe.','La credencial actual no se conserva tras un borrado.'),
    native?t('Recheck if the access method changes.','Revisar si cambia el método de acceso.'):t('Test certificate delivery and renewal on the pilot device. Do not copy private keys.','Probar entrega y renovación en el piloto. No copiar claves privadas.'),'PKI',t('VPN profile · certificate metadata','Perfil VPN · Metadatos del certificado'))
  add(1,0,t('Review the device baseline','Revisar la base del equipo'),os+' · x64 · 16 GB RAM · TPM 2.0',
    t('The observed TPM meets this pilot prerequisite. Autopilot registration remains unknown.','El TPM cumple este requisito del piloto. Se desconoce el registro en Autopilot.'),
    t('Verify OS lifecycle, firmware and model eligibility before rollout.','Verificar el ciclo de vida, firmware y elegibilidad del modelo antes del despliegue.'),it,t('Windows · hardware inventory','Windows · Inventario físico'))
  const steps=native?[
    t('Keep the native Entra join. Verify OneDrive recovery and application licensing.','Conservar la unión nativa a Entra. Verificar la recuperación en OneDrive y las licencias.'),
    t('Confirm Intune assignments and recent Defender telemetry.','Confirmar asignaciones de Intune y telemetría reciente de Defender.')
  ]:[
    t('Preserve a fallback device. Test Finance access, data restore and certificate delivery on a replacement.','Conservar un equipo de respaldo. Probar Finanzas, restauración y entrega de certificados en un reemplazo.'),
    t('Verify Autopilot assignment before any full wipe. Test native Entra sign-in, VPN and app launch.','Verificar la asignación de Autopilot antes de borrar. Probar el acceso nativo a Entra, VPN y aplicaciones.')
  ]
  steps.push(t('Pilot Conditional Access in report-only mode. Confirm recovery access, device compliance and Defender reporting before enforcement.','Probar el acceso condicional en modo de solo informe. Confirmar el acceso de recuperación, el cumplimiento y la telemetría de Defender antes de exigirlo.'))
  return {rows,t,names,status,pc,os,join,steps,placeText:circumstances(t)[place]}
}
