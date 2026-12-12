# Console B keeps every canonical finding, observation and discovery task
# available offline. All evidence enters text nodes through HTML encoding.
# No record data, dynamic selectors or script URLs enter the program below.
function Get-ConsoleReportScript {
    $program = @'
(() => {
  'use strict';
  const byId = id => document.getElementById(id);
  const rows = Array.from(byId('rows').children);
  const links = Array.from(document.querySelectorAll('#areas a'));
  const query = byId('search'), status = byId('status'), sort = byId('sort');
  const spanish = document.documentElement.lang === 'es';
  const normalize = s => s.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g,'');
  let area = '';
  function refresh(){
    const needle = normalize(query.value.trim());
    let shown = 0;
    rows.forEach(row => {
      row.hidden = !!((area && area !== row.id) ||
        (status.value && status.value !== row.dataset.kind) ||
        !normalize(row.textContent).includes(needle));
      if (!row.hidden) shown++;
    });
    byId('count').textContent = spanish ? shown+' de '+rows.length+' áreas' : shown+' of '+rows.length+' areas';
    byId('empty').hidden = !!shown;
    links.forEach(a => {
      if ((a.hash === '#top' && !area) || a.hash === '#'+area) a.setAttribute('aria-current','location');
      else a.removeAttribute('aria-current');
    });
  }
  function reset(){ area = ''; query.value = ''; status.value = ''; refresh() }
  function jump(el){
    el.focus({preventScroll:true});
    el.scrollIntoView({block:'start'});
  }
  query.addEventListener('input',refresh);
  status.addEventListener('change',refresh);
  sort.addEventListener('change',()=>{
    const ordered = rows.slice();
    if (sort.value) ordered.sort((a,b)=>Number(a.dataset[sort.value])-Number(b.dataset[sort.value]));
    for (const row of ordered) byId('rows').append(row);
  });
  byId('clear').addEventListener('click',()=>{reset();query.focus()});
  byId('expand').addEventListener('click',()=>{
    const groups=rows.filter(r=>!r.hidden).map(r=>r.querySelector('details'));
    const open=groups.some(d=>!d.open);
    groups.forEach(d=>d.open=open);
  });
  links.forEach(a=>a.addEventListener('click',e=>{
    const dest=byId(a.hash.slice(1));
    if (!dest) return;
    e.preventDefault(); reset();
    if (rows.includes(dest)) {
      area=dest.id; refresh(); dest.querySelector('details').open=true; jump(byId('tools'));
    } else {
      if (dest.tagName==='DETAILS') dest.open=true;
      jump(dest);
      links.forEach(b=>b.removeAttribute('aria-current'));
      a.setAttribute('aria-current','location');
    }
  }));
  document.addEventListener('click',e=>{
    const link=e.target.closest('a');
    if (!link || e.defaultPrevented || !link.hash) return;
    const target=byId(link.hash.slice(1));
    if (!target) return;
    if(rows.includes(target)) reset();
    for(let el=target;el;el=el.parentElement) if(el.tagName==='DETAILS') el.open=true;
  });
  function print(summary){
    const groups=Array.from(document.querySelectorAll('details'));
    const state=groups.map(g=>g.open);
    document.body.classList.toggle('summary',summary);
    groups.forEach(g=>g.open=true);
    window.addEventListener('afterprint',()=>{
      document.body.classList.remove('summary');
      groups.forEach((g,i)=>g.open=state[i]);
    },{once:true});
    window.print();
  }
  byId('short').addEventListener('click',()=>print(true));
  byId('all').addEventListener('click',()=>print(false));
  rows.forEach(row=>row.querySelector('details').open=false);
  byId('technical').open=false;
  byId('actions').hidden=byId('tools').hidden=false;
  refresh();
})();
'@
    '<script>' + $program.Replace("`r`n","`n") + '</script>'
}

function Get-ConsoleReportPolicy {
    $tag = Get-ConsoleReportScript
    $source = $tag.Substring(8,$tag.Length-17)
    $hash = [Convert]::ToBase64String([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($source)))
    '<meta http-equiv="Content-Security-Policy" content="default-src ''none''; base-uri ''none''; form-action ''none''; style-src ''unsafe-inline''; script-src ''sha256-' + $hash + '''">'
}

function Test-ConsoleReportInteraction {
    param([string]$Html)
    $tag = Get-ConsoleReportScript
    $policy = Get-ConsoleReportPolicy
    # Check actual tag attributes, never the escaped evidence text between
    # tags. Diagnostic strings may legitimately contain "src=" or "onerror=".
    if ($Html -match '(?is)<body>.*<style\b') { return $false }
    $Html.Contains($policy) -and $Html.Contains($tag) -and
        $Html.IndexOf($policy,[StringComparison]::Ordinal) -lt $Html.IndexOf('</head>',[StringComparison]::Ordinal) -and
        [regex]::Matches($Html,'(?i)<script\b').Count -eq 1 -and
        [regex]::Matches($Html,'(?i)</script\s*>').Count -eq 1 -and
        $Html -notmatch '(?i)<(?:base|link|object|embed|svg|form)\b|<[^>]*\s(?:http-equiv\s*=\s*["'']?refresh|(?:src|srcset|style)\s*=|href\s*=\s*(?!"#))'
}

function Test-ConsoleReportBinding {
    # Reopen only the deterministic projection of the full console record.
    # Legacy static reports keep the existing viewing path.
    param([Parameter(Mandatory)] $Record, [Parameter(Mandatory)][byte[]] $ReportBytes,
        [ValidateSet('','en','es')][string] $Language = '')
    try {
        if ($ReportBytes.Length -gt 262144) { return $false }
        $text = [Text.UTF8Encoding]::new($false,$true).GetString($ReportBytes)
        if ($text -cnotmatch '^<!doctype html>\n<html lang="(en|es)" data-review="console-b">') { return $false }
        if ($Language -and $Matches[1] -cne $Language) { return $false }
        $Language = $Matches[1]
        if (-not (Test-ConsoleReportInteraction -Html $text)) { return $false }
        $convert = $ExecutionContext.InvokeCommand.GetCommand('ConvertFrom-Json',[Management.Automation.CommandTypes]::Cmdlet)
        $inputs = @{
            FirmwarePolicy = Get-FirmwareReadinessPolicy -ConvertFromJsonCommand $convert
            IdentityEnrollmentPolicy = Get-IdentityEnrollmentPolicy -ConvertFromJsonCommand $convert
            AdministratorExposurePolicy = Get-AdministratorExposurePolicy -ConvertFromJsonCommand $convert
            EffectivePolicyPolicy = Get-EffectivePolicyPolicy -ConvertFromJsonCommand $convert
            ResourceDependenciesPolicy = Get-ResourceDependenciesPolicy -ConvertFromJsonCommand $convert
            NetworkTopologyPolicy = Get-NetworkTopologyPolicy -ConvertFromJsonCommand $convert
            SoftwareInventoryPolicy = Get-SoftwareInventoryPolicy -ConvertFromJsonCommand $convert
            CertificateTrustPolicy = Get-CertificateTrustPolicy -ConvertFromJsonCommand $convert
            MicrosoftConnectivityPolicy = Get-MicrosoftConnectivityPolicy -ConvertFromJsonCommand $convert
        }
        $expected = New-DeviceReadinessReportBytes -Record $Record -ConsoleReportLanguage $Language @inputs
        try { Test-AssessmentReportBytesEqual -Left $expected -Right $ReportBytes }
        finally { [Security.Cryptography.CryptographicOperations]::ZeroMemory($expected) }
    } catch { return $false }
}

function Get-ConsoleReportStyle {
    @'
<style>
*{box-sizing:border-box}
:root{font:16px/1.5 "Segoe UI",system-ui,sans-serif;color:#142d4b;background:white;scroll-padding-top:7rem;--blue:#075bc8;--dim:#425d80;--line:#d6e1ef}
body{max-width:1470px;margin:0 auto;padding:0 3% 3rem;overflow-wrap:anywhere;background:white}
a{color:#064da7;text-underline-offset:3px}
a:focus-visible,summary:focus-visible,select:focus-visible,input:focus-visible,button:focus-visible{outline:3px solid #b15400;outline-offset:2px}
:target{outline:3px solid #b15400;background:#fff4da}
button,input,select{font:inherit;font-size:.935rem;background:white;color:#163e72;border:1px solid #b8cee9;border-radius:7px;min-height:2.65rem;padding:.45rem .8rem;max-width:100%}
button,summary,select{cursor:pointer}button:hover,button.main{color:white;background:var(--blue);border-color:var(--blue)}
[hidden]{display:none!important}
#top,.row,.controls,#actions{display:flex;align-items:center;gap:.65rem;flex-wrap:wrap}
#top,.row{justify-content:space-between}
#top{padding:1rem 0;border-bottom:1px solid var(--line)}
#top strong{font-size:1.1rem;letter-spacing:-.03em}
#top strong:before{content:"W";display:inline-block;font-weight:700;text-align:center;width:2rem;line-height:2rem;color:white;background:var(--blue);border-radius:8px;margin-right:.65rem}
.badge{color:#0754b9;background:#e3efff;display:inline-block;border-radius:6px;padding:.23rem .55rem;font-size:.8rem;font-weight:600}
[data-kind="0"] .badge{color:#a31b26;background:#ffe7eb}
[data-kind="1"] .badge{color:#794000;background:#fff0d7}
[data-kind="3"] .badge{color:#116146;background:#e0f6ec}
#areas{position:sticky;top:0;z-index:1;background:white;display:flex;flex-wrap:wrap;border:0;border-bottom:1px solid var(--line);padding:.35rem 0;margin:0 0 1.25rem}
#areas a{color:#29466c;text-decoration:none;font-size:.875rem;font-weight:550;border-radius:6px;padding:.42rem .68rem;white-space:nowrap}
#areas a[aria-current],#areas a:hover{color:#0050aa;background:#dfedff}
#brief{background:#eaf2fc;border-radius:.65rem;padding:clamp(1rem,2vw,2rem)}
#brief p{margin:.4rem 0;color:#324e72;max-width:80ch}
#brief small{display:block;margin-top:.6rem;color:#324e72}
#brief h1{font-size:clamp(1.8rem,3vw,2.6rem);line-height:1.13;letter-spacing:-.04em;margin:.7rem 0}
#brief .caption,#plan small{font-size:.8rem;font-weight:700;letter-spacing:.09em;text-transform:uppercase;color:#104986}
#brief .controls{border-top:1px solid #c7d9ef;margin-top:1rem;padding-top:.8rem;gap:1rem;font-size:.94rem}
#tools{padding:1.2rem 0;color:var(--dim);font-size:.88rem}
#tools input{flex:1;min-width:min(15rem,100%)}
#tools .row{margin-top:.85rem}
#tools button{min-height:2.1rem;padding:.22rem .65rem;font-size:.86rem}
#rows{border:1px solid var(--line);border-radius:9px}
article{padding:1.15rem;display:grid;grid-template-columns:18% 25% 1fr;gap:.38rem 1rem;align-items:start;font-size:.95rem}
article+article{border-top:1px solid var(--line)}
article:nth-child(even){background:#f6f9fd}
article h2,article p{font-size:1rem;margin:0}
article h2{line-height:1.3;letter-spacing:-.015em}
article p{color:var(--dim)}
article small{display:block;margin-top:.28rem;color:var(--dim)}
article details{border:0;padding:0;background:none;grid-column:2/-1;margin:0}
article details p{margin-top:.45rem}
article details b{display:block;color:#163256}
article summary{font-size:.9rem;font-weight:600;color:#095cbe}
#plan,#technical{margin:1.5rem 0;padding:1.2rem;border:1px solid var(--line);border-radius:9px}
#plan h2{margin:.35rem 0}#plan li{margin-bottom:.4rem}
#technical summary{color:#075bc8}#technical div,#technical li{max-width:100%}
#technical details{border-color:var(--line);border-radius:6px}
#technical h1{font-size:1.5rem}#technical h2{font-size:1.2rem}
@media(max-width:1050px){
 #areas{flex-wrap:nowrap;overflow-x:auto}article{grid-template-columns:11rem 1fr}article p{grid-column:2}
}
@media(max-width:680px){
 article{display:block}article h2,article p,article details{margin:.7rem 0}
 #tools input{flex:1 1 100%}#tools select{flex:1 1 8rem}
 #technical{padding:.6rem}#technical dd{margin-left:.65rem}
}
@media print {
 :root{font-size:10pt}
 #areas,#actions,#tools,#empty,.summary #technical,.summary article details{display:none!important}
 #rows article[hidden],article{display:block!important;break-inside:avoid;background:white}
 #brief,#technical,#plan{background:white;border:0;padding:0}
 article details::details-content,#technical::details-content,#technical details::details-content{display:block;content-visibility:visible}
 article summary{display:none}
}
</style>
'@
}
function New-ConsoleReportHtml {
    param([Parameter(Mandatory)]$Record,[string]$TechnicalHtml,[ValidateSet('en','es')]$Language)

    function Label([string]$English,[string]$Spanish) {
        if ($Language -eq 'es') { $Spanish } else { $English }
    }
    function Enc([string]$Value) { [Net.WebUtility]::HtmlEncode($Value) }
    $facts = @{}
    $origins = @{}
    foreach ($source in $Record.provenance) { $origins[$source.provenanceId] = $source }
    foreach ($item in $Record.observations) {
        if ($item.valueState -ne 'ObservedValue') { continue }
        if (-not $facts.ContainsKey($item.fieldId)) {
            $facts[$item.fieldId] = [Collections.Generic.List[object]]::new()
        }
        $facts[$item.fieldId].Add($item)
    }
    function Fact([string]$Field) {
        if ($facts.ContainsKey($Field)) { [string] $facts[$Field][0].value }
    }
    function ShowValue([string]$Value) {
        if ($Value) { Enc $Value } else { Label 'Unknown' 'Desconocido' }
    }

    $mode = Get-AssessmentReportNetworkMode -Record $Record
    $network = switch ($mode) {
        'LocalOnly' { Label 'Local Only · 0 network checks' 'Solo local · 0 pruebas de red' }
        'MicrosoftConnectivityEnabled' { Label 'Microsoft connectivity enabled' 'Conectividad de Microsoft habilitada' }
        default { Label 'Network approval unverified' 'Autorización de red sin verificar' }
    }
    $outcome = Get-AssessmentReportOutcomeLabel $Record.run.outcome
    if ($Language -eq 'es') {
        $outcome = switch ($Record.run.outcome) {
            'CompletedWithGaps' { 'Completado con áreas pendientes' }
            'Completed' { 'Completado' }
            'Cancelled' { 'Cancelado' }
            'TimedOut' { 'Tiempo agotado' }
            default { $outcome }
        }
    }
    $classification = if ($Record.run.validationFixture) {
        Label 'Synthetic data · No PC assessed' 'Datos ficticios · Sin evaluar ningún equipo'
    } else { Label 'Restricted evidence' 'Evidencia restringida' }
    $domain = Fact 'field:device.domain-join.state'
    $entra = Fact 'field:device.entra-registration.type'
    $native = $domain -eq 'Workgroup' -and $entra -eq 'EntraJoined'
    $hybrid = $domain -eq 'DomainJoined' -and $entra -eq 'EntraJoined'
    $join = if ($native) { Label 'Microsoft Entra joined' 'Unido a Microsoft Entra' }
        elseif ($hybrid) { Label 'Microsoft Entra hybrid joined' 'Unión híbrida a Microsoft Entra' }
        elseif ($domain -eq 'DomainJoined') { Label 'Domain joined' 'Unido al dominio' }
        elseif ($entra -eq 'EntraRegistered') { Label 'Microsoft Entra registered' 'Registrado en Microsoft Entra' }
        elseif ($domain -eq 'Workgroup' -and $entra -eq 'None') { Label 'Workgroup' 'Grupo de trabajo' }
        else { Label 'Join state unresolved' 'Unión sin confirmar' }
    $ed = Fact 'field:device.windows.edition'
    $build = Fact 'field:device.windows.build'
    $drive = Fact 'field:resource.mapped-drive.local-name'
    $vpn = Fact 'field:network.vpn.name'
    $av = Fact 'field:policy.defender.running-mode'
    $mdm = Fact 'field:device.mdm-bridge.provider-available'
    $apps = 0
    $certs = 0
    $http = 0
    $completedHttp = 0
    foreach ($item in $Record.observations) {
        if ($item.valueState -ne 'ObservedValue') { continue }
        if ($item.fieldId -like 'field:software.*.display-name') { $apps++ }
        if ($item.fieldId -eq 'field:certificate.presence' -and $item.value -eq $true) { $certs++ }
        if ($item.fieldId -eq 'field:connectivity.http.state') {
            $http++
            if ($item.value -eq 'Succeeded') { $completedHttp++ }
        }
    }
    $denied = @($Record.coverage | Where-Object state -eq 'Denied').Count
    $gaps = @($Record.coverage | Where-Object state -notin @('Complete','NotApplicable')).Count
    $heading = if ($native) { Label 'Keep the Entra join. Verify management.' 'Conservar la unión a Entra y validar la administración' }
        elseif ($drive) { Label 'Test remote access before a wipe' 'Probar el acceso remoto antes del borrado' }
        elseif ($domain -eq 'DomainJoined') { Label 'Plan a native Entra pilot' 'Planificar un piloto de unión nativa a Entra' }
        else { Label 'Confirm identity before provisioning' 'Confirmar la identidad antes de aprovisionar' }
    $lead = if ($native) {
        Label 'Check Intune ownership and Defender reporting before widening access policies.' 'Comprobar la administración de Intune y la telemetría de Defender antes de ampliar las directivas.'
    } elseif ($drive -and $vpn) {
        Label 'A mapped drive and VPN profile coexist. Test whether the user needs the tunnel to work on a replacement PC.' 'Hay una unidad asignada y un perfil VPN. Probar si la persona necesita el túnel para trabajar en un equipo de reemplazo.'
    } else {
        Label 'Verify sign-in and first-day resources on a replacement before retiring the original PC.' 'Comprobar el acceso y los recursos del primer día en otro equipo antes de retirar el original.'
    }
    $statusLabels = @(
        (Label 'Potential blocker' 'Posible bloqueo')
        (Label 'Attention required' 'Requiere atención')
        (Label 'Investigate' 'Investigar')
        (Label 'Ready' 'Listo')
        (Label 'Not assessed' 'Sin evaluar')
    )
    $areas = @(
        (Label 'Overview' 'Resumen')
        (Label 'Device & Windows' 'Dispositivo y Windows')
        (Label 'Identity & access' 'Identidad y acceso')
        (Label 'Management' 'Administración')
        (Label 'Endpoint security' 'Seguridad del equipo')
        (Label 'Applications' 'Aplicaciones')
        (Label 'Resources' 'Recursos')
        (Label 'Connectivity' 'Conectividad')
        (Label 'Certificates' 'Certificados')
        (Label 'Migration plan' 'Plan de migración')
        (Label 'Evidence' 'Evidencia')
    )
    $destinations = @('top','area1','area2','area3','area4','area5','area6','area7','area8','plan','technical')
    $nav = for ($i=0;$i -lt $areas.Count;$i++) {
        '<a href="#'+$destinations[$i]+'">'+$areas[$i]+'</a>'
    }
    $options = for ($i=0;$i -lt $statusLabels.Count;$i++) {
        '<option value="'+$i+'">'+$statusLabels[$i]+'</option>'
    }
    function Row($Index,$Kind,$Title,$Observed,$Impact,$Owner,$Check,$Fields,$Anchor) {
        $sourceLinks = foreach ($field in $Fields) {
            if (-not $facts.ContainsKey($field)) { continue }
            $item = $facts[$field][0]
            $source = $origins[$item.provenanceId]
            if ($null -eq $source) { continue }
            $target = $Anchor
            # The existing appendix assigns compact oN IDs only to
            # referenced observations, in canonical record order.
            $number = [array]::IndexOf($Record.observations,$item)
            if ($number -ge 0 -and $TechnicalHtml.Contains('id="o'+$number+'"')) { $target='o'+$number }
            '<a href="#'+$target+'">'+(Enc $source.sourceId)+' · '+(Enc $source.executionContext)+' · '+(Enc $field)+'</a>'
        }
        if (-not $sourceLinks) {
            $sourceLinks = '<a href="#diagnostics">'+(Label 'Review scope states and reasons' 'Revisar los estados y motivos de cobertura')+'</a>'
        }
        @"
<article id="area$Index" data-kind="$Kind" data-area="$Index" tabindex="-1">
<div><span class="badge">$($statusLabels[$Kind])</span><small>E0$Index · $($areas[$Index])</small></div>
<h2>$Title</h2><p>$Observed</p>
<details open><summary>$(Label 'Impact, owner & verification' 'Impacto, responsable y verificación')</summary>
<p><b>$(Label 'Impact' 'Impacto')</b>$Impact</p>
<p><b>$Owner · $(Label 'Next check' 'Próxima verificación')</b>$Check</p>
<p>$($sourceLinks -join '<br>')</p></details></article>
"@
    }
    $rows = @(
        Row 6 $(if ($drive) {0} else {2}) `
            (Label 'Prove first-day access' 'Verificar el acceso del primer día') `
            "$(Label 'Mapped drive' 'Unidad asignada') · $(ShowValue $drive) &nbsp; · &nbsp; VPN · $(ShowValue $vpn)" `
            (Label 'A mapping cannot prove access. VPN and certificate dependencies need a separate test.' 'La asignación no confirma el acceso. Hay que probar por separado las dependencias de VPN y certificados.') `
            (Label 'Network team + user' 'Redes y usuario') `
            (Label 'Sign in from home on a pilot PC. Open a test file from the required share and test any required printer. Keep a fallback device.' 'Iniciar sesión desde casa en un equipo piloto. Abrir un archivo de prueba en el recurso requerido y probar las impresoras necesarias. Conservar un equipo de respaldo.') `
            @('field:resource.mapped-drive.local-name','field:network.vpn.name') 'family-resource'
        Row 2 $(if ($native) {3} elseif ($domain) {1} else {4}) `
            $join "AD · $(ShowValue $domain). Entra · $(ShowValue $entra)." `
            $(if ($native) { Label 'The observed join already matches the target. It does not establish management.' 'La unión observada ya corresponde al objetivo. No confirma la administración.' }
            else { Label 'A hybrid device cannot convert to native join through Windows Autopilot Reset.' 'Windows Autopilot Reset no convierte una unión híbrida en nativa.' }) `
            (Label 'Identity team' 'Equipo de identidad') `
            $(if ($native) { Label 'Verify ownership and sign-in policies in the tenant.' 'Verificar la propiedad y las directivas de inicio de sesión en el inquilino.' }
            else { Label 'Confirm backup, recovery and Autopilot assignment. Test native Entra join on a replacement or after a full wipe.' 'Confirmar respaldo, recuperación y asignación de Autopilot. Probar la unión nativa a Entra en otro equipo o tras un borrado completo.' }) `
            @('field:device.domain-join.state','field:device.entra-registration.type') 'family-identity'
        Row 3 $(if ($mdm) {2} else {4}) `
            (Label 'Verify Intune authority' 'Verificar la autoridad de Intune') `
            "$(Label 'Local MDM provider available' 'Proveedor MDM local disponible') · $(ShowValue $mdm)." `
            (Label 'Provider availability alone cannot establish enrollment or policy ownership.' 'La disponibilidad del proveedor no confirma inscripción ni autoridad sobre las directivas.') `
            (Label 'Endpoint team' 'Equipo de dispositivos') `
            (Label 'Confirm the latest Intune check-in and compare the assigned update ring with applied Group Policy.' 'Validar la última sincronización de Intune y comparar el anillo asignado con las directivas de grupo aplicadas.') `
            @('field:device.mdm-bridge.provider-available') 'family-identity'
        Row 4 $(if ($av) {2} else {4}) `
            (Label 'Confirm Defender telemetry' 'Confirmar la telemetría de Defender') "Defender Antivirus · $(ShowValue $av)." `
            (Label 'Local antivirus state cannot establish Defender for Endpoint onboarding or recent reporting.' 'El estado del antivirus local no confirma incorporación a Defender for Endpoint ni telemetría reciente.') `
            (Label 'Security operations' 'Operaciones de seguridad') `
            (Label 'Verify onboarding and last contact in Defender XDR before changing protection.' 'Verificar incorporación y último contacto en Defender XDR antes de cambiar la protección.') `
            @('field:policy.defender.running-mode') 'family-policy'
        Row 7 $(if ($mode -ne 'MicrosoftConnectivityEnabled' -or !$http) {4} elseif ($completedHttp -lt $http) {0} else {2}) `
            (Label 'Check service access' 'Comprobar el acceso a servicios') `
            $(if ($http) { "$network · HTTP $completedHttp/$http $(Label 'succeeded' 'correctas')." } else { "$network." }) `
            (Label 'A user connection cannot establish SYSTEM access, authentication or enrollment.' 'La conexión del usuario no confirma acceso de SYSTEM, autenticación ni inscripción.') `
            (Label 'Network team' 'Equipo de redes') `
            (Label 'With separate approval, compare DNS, proxy and TLS results for user and device traffic.' 'Con autorización independiente, comparar DNS, proxy y TLS para tráfico de usuario y equipo.') `
            @('field:connectivity.http.state') 'family-connectivity'
        Row 5 $(if ($apps) {1} else {2}) `
            (Label 'Test application delivery' 'Probar la distribución de aplicaciones') `
            (Label "Observed software display names · $apps" "Nombres de aplicaciones observados · $apps") `
            (Label 'Registrations can overlap and do not prove entitlement or reinstall success.' 'Los registros pueden solaparse y no demuestran derechos de uso ni reinstalación correcta.') `
            (Label 'Application owner' 'Responsable de aplicaciones') `
            (Label 'Reinstall a required application on the pilot and test launch as a standard user.' 'Reinstalar una aplicación necesaria en el piloto y probarla como usuario estándar.') `
            @('field:software.registry.display-name','field:software.msi.display-name','field:software.msix.display-name') 'family-software'
        Row 8 2 (Label 'Verify certificate delivery' 'Verificar la distribución de certificados') `
            (Label "Observed certificate matches · $certs" "Coincidencias de certificados observadas · $certs") `
            (Label 'A local certificate does not establish a VPN dependency or prove that renewal will work.' 'Un certificado local no confirma una dependencia de VPN ni garantiza la renovación.') `
            'PKI' (Label 'Identify required credentials and test fresh enrollment and renewal. Never copy private keys.' 'Identificar las credenciales necesarias y probar la inscripción y renovación. No copiar claves privadas.') `
            @('field:certificate.presence') 'family-certificate'
        Row 1 2 (Label 'Review the device baseline' 'Revisar el equipo') `
            "Windows · $(ShowValue $ed) · $(ShowValue $build)." `
            (Label 'Local hardware evidence cannot establish Autopilot registration or profile assignment.' 'El hardware local no confirma el registro ni la asignación de perfil de Autopilot.') `
            (Label 'Endpoint team' 'Equipo de dispositivos') `
            (Label 'Check firmware, TPM, OS lifecycle and assignment before provisioning.' 'Validar firmware, TPM, ciclo de vida de Windows y asignación antes de aprovisionar.') `
            @('field:device.windows.edition','field:device.windows.build') 'evidence'
    )
    $appendix = $TechnicalHtml.Substring($TechnicalHtml.IndexOf('<body>')+6)
    $appendix = $appendix.Substring(0,$appendix.IndexOf('</body>'))
    $style = [regex]::Match($TechnicalHtml,'(?s)<style>.*?</style>').Value
    $next = if ($native) {
        Label 'Keep the native Entra join. Verify recovery, application licensing and user access.' 'Conservar la unión nativa a Entra. Verificar recuperación, licencias y acceso.'
    } else {
        Label 'Preserve a fallback PC and confirm data recovery. Check the Windows Autopilot profile before considering a full wipe.' 'Conservar un equipo de respaldo y confirmar la recuperación de datos. Revisar el perfil de Windows Autopilot antes de considerar un borrado completo.'
    }
    $html = @"
<!doctype html>
<html lang="$Language" data-review="console-b">
<head>
<meta charset="utf-8">
$(Get-ConsoleReportPolicy)
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WIN-PCInfo · $(Label 'Assessment report' 'Informe de evaluación')</title>
$style
$(Get-ConsoleReportStyle)
</head>
<body>
<a class="skip-link" href="#brief">$(Label 'Skip to findings' 'Ir a los resultados')</a>
<div id="top" tabindex="-1"><div class="controls"><strong>WIN-PCInfo</strong><span class="badge">$classification</span></div>
<div id="actions" hidden><button id="short">$(Label 'Print summary' 'Imprimir resumen')</button><button id="all" class="main">$(Label 'Print all' 'Imprimir todo')</button></div></div>
<nav id="areas" aria-label="$(Label 'Report areas' 'Áreas del informe')">$($nav -join '')</nav>
<section id="brief" tabindex="-1">
<div class="caption">$(Label 'Assessment report' 'Informe de evaluación') · $(Enc $outcome)</div>
<h1>$heading</h1><p>$lead</p>
<div class="controls"><b>$(ShowValue (Fact 'field:device.model'))</b><span>Windows · $(ShowValue $ed) · $(ShowValue $build)</span><span>$join</span></div>
<small>$network · $(Label "Incomplete scopes $gaps · Denied $denied" "Ámbitos incompletos $gaps · Denegados $denied") · <a href="#diagnostics">$(Label 'Reasons' 'Motivos')</a></small>
<small>$(Label 'One device. Tenant assignments and cloud reporting remain unverified.' 'Un equipo. Las asignaciones del inquilino y la telemetría en la nube siguen sin verificar.')</small>
</section>
<div id="tools" hidden tabindex="-1">
<div class="controls">
<input id="search" type="search" placeholder="$(Label 'Search findings, owners, evidence…' 'Buscar hallazgos, responsables, evidencia…')" aria-label="$(Label 'Search findings' 'Buscar hallazgos')">
<select id="status" aria-label="$(Label 'Status' 'Estado')"><option value="">$(Label 'All statuses' 'Todos los estados')</option>$($options -join '')</select>
<select id="sort" aria-label="$(Label 'Sort' 'Ordenar')"><option value="">$(Label 'Review order' 'Orden de revisión')</option><option value="kind">$(Label 'Priority' 'Prioridad')</option><option value="area">$(Label 'Area' 'Área')</option></select>
</div><div class="row"><span id="count" aria-live="polite"></span><div class="controls"><button id="clear">$(Label 'Clear filters' 'Quitar filtros')</button><button id="expand">$(Label 'Expand / collapse' 'Expandir / contraer')</button></div></div>
</div>
<p id="empty" hidden>$(Label 'No matching areas. Clear the filters to see every finding.' 'Sin coincidencias. Quitar los filtros para ver todas las áreas.')</p>
<div id="rows">$($rows -join '')</div>
<section id="plan" tabindex="-1"><small>$($areas[9])</small>
<h2>$(Label 'Sequence the Zero Trust pilot' 'Secuencia del piloto Zero Trust')</h2>
<ol><li>$next</li>
<li>$(Label 'Prove daily access, application delivery and device protection on the pilot. Resolve missing checks with the responsible teams.' 'Validar acceso diario, distribución de aplicaciones y protección en el piloto. Resolver las comprobaciones pendientes con los responsables.')</li>
<li>$(Label 'Pilot Conditional Access in report-only mode. Verify recovery access, Intune compliance and Defender reporting before enforcing it.' 'Probar el acceso condicional en modo de solo informe. Validar el acceso de recuperación, cumplimiento de Intune y telemetría de Defender antes de exigirlo.')</li></ol>
<small>$(Label 'Microsoft Learn · reviewed 12 Dec 2026' 'Microsoft Learn · revisión del 12 dic 2026')</small>
<p>learn.microsoft.com/intune/solutions/cloud-native-endpoints/entra-join-types<br>learn.microsoft.com/windows/deployment/windows-autopilot/windows-autopilot-reset</p>
</section>
<details id="technical" tabindex="-1" open><summary>$(Label 'Technical evidence, sources and diagnostics' 'Evidencia técnica, fuentes y diagnósticos en inglés')</summary>
<div lang="en">$appendix</div></details>
<a href="#top">$(Label 'Back to overview' 'Volver al resumen')</a>
$(Get-ConsoleReportScript)
</body>
</html>
"@
    $html.Replace("`r`n","`n")
}
