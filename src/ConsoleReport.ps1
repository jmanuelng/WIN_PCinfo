# Console B keeps every canonical finding, observation and discovery task
# available offline. All evidence enters text nodes through HTML encoding.
# No record data, dynamic selectors or script URLs enter the program below.
function Get-ConsoleReportScript {
    param([switch]$Prior, [switch]$InlineInventory)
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
  const inventory=byId('inventory'), body=inventory.tBodies[0];
  const filters=[[byId('scopeFilter'),3],[byId('techFilter'),4]];
  const cell=(row,i)=>row.cells[i].textContent;
  const collator=new Intl.Collator(document.documentElement.lang,{numeric:true,sensitivity:'base'});
  for (const [select,i] of filters) {
    for (const value of new Set(Array.from(body.rows,r=>cell(r,i)))) {
      select.add(new Option(value,value));
    }
    select.addEventListener('change',refresh);
  }
  const headings=Array.from(inventory.tHead.rows[0].cells);
  headings.forEach((th,i)=>{
    const button=document.createElement('button');
    button.textContent=th.textContent;
    button.addEventListener('click',()=>{
      const ascending=th.getAttribute('aria-sort')!=='ascending';
      headings.forEach(h=>h.removeAttribute('aria-sort'));
      th.setAttribute('aria-sort',ascending?'ascending':'descending');
      const sorted=Array.from(body.rows).sort((a,b)=>collator.compare(cell(a,i),cell(b,i))*(ascending?1:-1));
      for (const row of sorted) body.append(row);
    });
    th.replaceChildren(button);
  });
  byId('filters').hidden=false;
  function refresh(){
    const needle=normalize(query.value.trim());
    const match=el=>!needle || normalize(el.textContent).includes(needle);
    let shown=0;
    document.body.classList.toggle('focused',!!area);
    status.hidden=sort.hidden=!!area;
    for (const row of rows) {
      row.hidden=area ? area!==row.id : !!((status.value && status.value!==row.dataset.kind)||!match(row));
      if (row.hidden) continue;
      if (!area) { shown++; continue }
      for (const group of row.querySelectorAll('.observations tbody,.checks tbody')) {
        const all=group.closest('.observations') && match(group.rows[0]);
        let hits=0;
        for (const tr of group.querySelectorAll('[data-o],[data-c]')) {
          tr.hidden=!all && !match(tr);
          if (!tr.hidden) hits++;
        }
        group.hidden=!hits;
        shown+=hits;
      }
    }
    let items=0;
    for (const row of body.rows) {
      row.hidden=!!(area && (!match(row) || filters.some(([s,i])=>s.value && s.value!==cell(row,i))));
      if (!row.hidden) items++;
    }
    byId('matches').textContent=items+' / '+body.rows.length;
    byId('noApps').hidden=!!items;
    byId('count').textContent=area ? shown+(spanish?' observaciones y comprobaciones':' observations and checks') :
      (spanish ? shown+' de '+rows.length+' áreas' : shown+' of '+rows.length+' areas');
    byId('empty').hidden=!!(area||shown);
    links.forEach(a=>{
      if ((a.hash==='#top' && !area) || a.hash==='#'+area) a.setAttribute('aria-current','location');
      else a.removeAttribute('aria-current');
    });
  }
  function reset(id=''){
    area=id; query.value=''; status.value='';
    filters.forEach(([s])=>s.value='');
    refresh();
  }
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
  byId('clear').addEventListener('click',()=>{reset(area);query.focus()});
  byId('expand').addEventListener('click',()=>{
    const groups=rows.filter(r=>!r.hidden).map(r=>r.querySelector('details'));
    const open=groups.some(d=>!d.open);
    groups.forEach(d=>d.open=open);
  });
  function navigate(dest){
    if (dest.closest('article') && !rows.includes(dest)) {
      reset(dest.closest('article').id);
      if (dest.tagName==='DETAILS') dest.open=true;
      jump(dest);
      return;
    }
    const selected=rows.includes(dest);
    reset(selected?dest.id:'');
    rows.forEach(r=>r.querySelector('details').open=r===dest);
    for(let el=dest;el;el=el.parentElement) if(el.tagName==='DETAILS') el.open=true;
    if (dest.id==='plan' || dest.closest('#technical')) {
      links.forEach(a=>a.removeAttribute('aria-current'));
      links.find(a=>a.hash===(dest.id==='plan'?'#plan':'#technical')).setAttribute('aria-current','location');
    }
    jump(selected?byId('tools'):dest);
  }
  document.addEventListener('click',e=>{
    const link=e.target.closest('a');
    if (!link || !link.hash) return;
    const dest=byId(link.hash.slice(1));
    if (!dest) return;
    e.preventDefault();
    navigate(dest);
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
  document.body.classList.add('interactive');
  const target=byId(location.hash.slice(1));
  if (target) navigate(target); else refresh();
})();
'@
    # Preserve the exact script and CSP of earlier protected reports.
    if (!$Prior) {
        $program += @'
document.getElementById('consultant').addEventListener('click',()=>window.print());
document.getElementById('all').addEventListener('click',()=>{
  document.body.classList.add('evidence');
  window.addEventListener('afterprint',()=>document.body.classList.remove('evidence'),{once:true});
},true);
'@
    }
    if (!$Prior -and !$InlineInventory) {
        # Move the same complete table for printing. Preserve filters, sorting,
        # handlers and the screen position even if the dialog is cancelled.
        $program += @'
(() => {
  const slot = document.getElementById('inventorySlot');
  if (!slot) return;
  const list = document.getElementById('registrations');
  const appendix = document.getElementById('appAppendix');
  window.addEventListener('beforeprint', () => {
    if (!document.body.matches('.summary,.evidence')) appendix.append(list);
  });
  window.addEventListener('afterprint', () => {
    if (list.parentNode === appendix) slot.append(list);
  });
})();
'@
    }
    '<script>' + $program.Replace("`r`n","`n") + '</script>'
}

function Get-ConsoleReportPolicy {
    param([switch]$Prior, [switch]$InlineInventory)
    $tag = Get-ConsoleReportScript -Prior:$Prior -InlineInventory:$InlineInventory
    $source = $tag.Substring(8,$tag.Length-17)
    $hash = [Convert]::ToBase64String([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($source)))
    '<meta http-equiv="Content-Security-Policy" content="default-src ''none''; base-uri ''none''; form-action ''none''; style-src ''unsafe-inline''; script-src ''sha256-' + $hash + '''">'
}

function Test-ConsoleReportInteraction {
    param([string]$Html)
    $prior = $Html.Contains((Get-ConsoleReportScript -Prior))
    $inline = $Html.Contains((Get-ConsoleReportScript -InlineInventory))
    $tag = Get-ConsoleReportScript -Prior:$prior -InlineInventory:$inline
    $policy = Get-ConsoleReportPolicy -Prior:$prior -InlineInventory:$inline
    # Check actual tag attributes, never the escaped evidence text between
    # tags. Diagnostic strings may legitimately contain "src=" or "onerror=".
    if ($Html -match '(?is)<body>.*<style\b') { return $false }
    $Html.Contains($policy) -and $Html.Contains($tag) -and
        $Html.IndexOf($policy,[StringComparison]::Ordinal) -lt $Html.IndexOf('</head>',[StringComparison]::Ordinal) -and
        [regex]::Matches($Html,'(?i)<script\b').Count -eq 1 -and
        [regex]::Matches($Html,'(?i)</script\s*>').Count -eq 1 -and
        $Html -notmatch '(?i)<(?:base|link|object|embed|svg|form)\b|<[^>]*\s(?:http-equiv\s*=\s*["'']?refresh|(?:src|srcset|style)\s*=|href\s*=\s*(?!"#))'
}

function Restore-ConsoleReportInventoryDefinitions {
    # Only for the view-only copies passed to the 1.1.1 renderer. The old
    # digest includes the exact ordered JSON, even for offline assessments.
    param([Parameter(Mandatory)]$Network, [Parameter(Mandatory)]$Software)
    foreach ($collector in @($Network.collector, $Software.collector)) {
        $cleanup = $collector.cleanup
        $collector.PSObject.Properties.Remove('projectedMaximumBytes')
        $collector.PSObject.Properties.Remove('cleanup')
        if ($collector -eq $Network.collector) {
            $collector | Add-Member NoteProperty resultBoundDerivation ([pscustomobject][ordered]@{
                maximumAdmittedPayloadUtf8Bytes = 160196
                fixtureShape = 'EveryClosedCollectionAtEightItemsEveryFreeTextAtItsMaximumUtf8LengthControlCharactersAtSixByteJsonEscapeExpansion'
                serialization = 'ConvertToJsonCompressDepth10Utf8NoBom'
                computedWorstCaseUtf8Bytes = 160196
                ceilingRounding = 'NextPowerOfTwo'
            })
            $collector | Add-Member NoteProperty maximumItemsPerScope 8
        } else {
            $collector | Add-Member NoteProperty maximumEntriesPerScope 64
            $collector | Add-Member NoteProperty maximumTotalEntries 128
        }
        $collector | Add-Member NoteProperty cleanup $cleanup
    }
    $Network.rules[0].maximumInputObservations = 384
    $Network.rules[1].maximumInputObservations = 64
    $Software.rules[0].maximumInputObservations = 4096
    $Software.rules[1].maximumInputObservations = 4096
    $Software.rules[2].maximumInputObservations = 8192
}

function Test-ConsoleReportBinding {
    # Reopen only the deterministic projection of the full console record.
    # Legacy static reports keep the existing viewing path.
    param([Parameter(Mandatory)] $Record, [Parameter(Mandatory)][byte[]] $ReportBytes,
        [ValidateSet('','en','es')][string] $Language = '')
    try {
        if ($ReportBytes.Length -gt (Get-ProtectedPackagePolicy).innerPackage.artifacts[1].maximumBytes) { return $false }
        $text = [Text.UTF8Encoding]::new($false,$true).GetString($ReportBytes)
        if ($text -cnotmatch '^<!doctype html>\n<html lang="(en|es)" data-review="console-b">') { return $false }
        if ($Language -and $Matches[1] -cne $Language) { return $false }
        $Language = $Matches[1]
        if (-not (Test-ConsoleReportInteraction -Html $text)) { return $false }
        $convert = $ExecutionContext.InvokeCommand.GetCommand('ConvertFrom-Json',[Management.Automation.CommandTypes]::Cmdlet)
        # This marker only selects the historical renderer. Admission still
        # requires a byte-for-byte match of the entire report and record.
        $legacy = $text.Contains('<summary>Report derivation</summary><p>Original; renderer assessment-report/1.1.1, English.')
        $inputs = @{
            LegacyCoverageText = $legacy
            PriorInlineInventory = $text.Contains('<summary>Report derivation</summary><p>Original; renderer assessment-report/1.1.4, English.')
            PriorEvidenceLabels = $text.Contains('<summary>Report derivation</summary><p>Original; renderer assessment-report/1.1.3, English.')
            PriorPrintLayout = $text.Contains('<summary>Report derivation</summary><p>Original; renderer assessment-report/1.1.2, English.')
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
        try { if (Test-AssessmentReportBytesEqual -Left $expected -Right $ReportBytes) { return $true } }
        finally { [Security.Cryptography.CryptographicOperations]::ZeroMemory($expected) }

        # Earlier reports bind the 100 ms rule deadlines into their digest.
        # Replay only on these fresh, view-only policies and require exact bytes.
        foreach ($key in 'FirmwarePolicy','AdministratorExposurePolicy','EffectivePolicyPolicy',
            'ResourceDependenciesPolicy','NetworkTopologyPolicy','CertificateTrustPolicy','MicrosoftConnectivityPolicy') {
            foreach ($rule in $inputs[$key].rules) { $rule.deadlineMilliseconds = 100 }
        }
        $expected = New-DeviceReadinessReportBytes -Record $Record -ConsoleReportLanguage $Language @inputs
        try { if (Test-AssessmentReportBytesEqual -Left $expected -Right $ReportBytes) { return $true } }
        finally { [Security.Cryptography.CryptographicOperations]::ZeroMemory($expected) }

        if (!$legacy) { return $false }

        # Reconstruct the frozen, three-target preview for verification only.
        # It can never supply destinations for the preparation or live probe.
        $previous = $inputs.MicrosoftConnectivityPolicy
        $previous.catalogVersion = '2026-08-14'
        $previous.collector.deadlineMilliseconds = 45000
        $previous.collector.maximumEndpoints = 3
        foreach ($op in $previous.operations) {
            if ($op.maximumEndpoints -eq 6) { $op.maximumEndpoints = 3 }
        }
        $previous.endpoints = @($previous.endpoints[0..2])
        foreach ($target in $previous.endpoints) {
            foreach ($key in 'serviceGroup','purpose','purposeEs') { $target.PSObject.Properties.Remove($key) }
        }
        $expected = New-DeviceReadinessReportBytes -Record $Record -ConsoleReportLanguage $Language @inputs
        try { if (Test-AssessmentReportBytesEqual -Left $expected -Right $ReportBytes) { return $true } }
        finally { [Security.Cryptography.CryptographicOperations]::ZeroMemory($expected) }

        Restore-ConsoleReportInventoryDefinitions -Network $inputs.NetworkTopologyPolicy -Software $inputs.SoftwareInventoryPolicy
        $expected = New-DeviceReadinessReportBytes -Record $Record -ConsoleReportLanguage $Language @inputs
        try { if (Test-AssessmentReportBytesEqual -Left $expected -Right $ReportBytes) { return $true } }
        finally { [Security.Cryptography.CryptographicOperations]::ZeroMemory($expected) }

        # The render digest includes offline timings. Reconstruct the previous
        # signed definitions only on these fresh, view-only policy copies.
        # Require the entire historical projection to match byte for byte.
        foreach ($collector in $inputs.IdentityEnrollmentPolicy.collectors) { $collector.deadlineMilliseconds = 5000 }
        foreach ($rule in $inputs.IdentityEnrollmentPolicy.rules) { $rule.deadlineMilliseconds = 2000 }
        $inputs.ResourceDependenciesPolicy.collector.deadlineMilliseconds = 5000
        $inputs.NetworkTopologyPolicy.collector.deadlineMilliseconds = 30000
        $inputs.SoftwareInventoryPolicy.collector.deadlineMilliseconds = 10000
        foreach ($rule in $inputs.SoftwareInventoryPolicy.rules) { $rule.deadlineMilliseconds = 100 }
        $inputs.CertificateTrustPolicy.collector.deadlineMilliseconds = 30000
        $expected = New-DeviceReadinessReportBytes -Record $Record -ConsoleReportLanguage $Language @inputs
        try { Test-AssessmentReportBytesEqual -Left $expected -Right $ReportBytes }
        finally { [Security.Cryptography.CryptographicOperations]::ZeroMemory($expected) }
    } catch { return $false }
}

function Get-ConsoleInventoryStatus {
    # Return only fixed classifications and counts. Never send observation
    # values, names, identifiers or diagnostic text across the UI channel.
    param([Parameter(Mandatory)] $Record)
    $groups = foreach ($prefix in 'software','resource','network','certificate') {
        $scopes = @($Record.coverage | Where-Object { $_.scopeId -like "scope:$prefix.*" })
        $complete = @($scopes | Where-Object { $_.state -eq 'Complete' }).Count
        if ($prefix -eq 'software') { $apps = $scopes }
        if ($scopes.Count) { "$complete/$($scopes.Count)" } else { '-' }
    }
    if (!$apps.Count) { return '' }
    $missing = @($apps | Where-Object {
        $_.state -ne 'Complete' -and $_.PSObject.Properties['reasonCode'] -and
        $_.reasonCode -in @('SOFTWARE.ASSESSMENT_USER_CONTEXT_UNAVAILABLE','SOFTWARE.ASSESSMENT_USER_CONTEXT_MISMATCH')
    })
    $identity = @($Record.coverage | Where-Object { $_.scopeId -eq 'scope:identity.assessment-user-context' })
    $reason = if ($missing.Count -eq $apps.Count) {
        if ($identity.Count -eq 1 -and $identity[0].PSObject.Properties['reasonCode'] -and
            $identity[0].reasonCode -eq 'COLLECTION.IDENTITY_PROCESS_CONTEXT_PROHIBITED') { 'Elevated' }
        elseif ($identity.Count -eq 1 -and $identity[0].state -eq 'TimedOut') { 'Timeout' }
        elseif ($identity.Count -eq 1 -and $identity[0].state -eq 'Denied') { 'Denied' }
        else { 'Context' }
    } elseif (@($apps | Where-Object { $_.state -ne 'Complete' }).Count) { 'Partial' }
    else { 'Complete' }
    $registrations = @($Record.observations | Where-Object {
        $_.fieldId -like 'field:software.*' -and $_.subjectId -like 'subject:software:*'
    } | ForEach-Object { $_.subjectId } | Sort-Object -Unique).Count
    "Inventory $reason $registrations " + ($groups -join ' ')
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
article{padding:1.15rem;font-size:.95rem}
article+article{border-top:1px solid var(--line)}
article:nth-child(even){background:#f6f9fd}
article h2,article p{margin:0}
article h2{font-size:1.35rem;letter-spacing:-.02em}
article p,article small,.sheet td:last-child{color:var(--dim)}
article .intro{display:grid;grid-template-columns:23% 1fr auto;align-items:center;gap:.5rem 1.3rem}
article .intro a{font-weight:600;text-decoration:none}
article .intro a:hover{text-decoration:underline}
article h3{font-size:1rem;margin:1.15rem 0 .55rem}
article details{border:0;border-top:1px solid var(--line);padding:.9rem 0 0;background:none;margin:1rem 0 0}
article details p{margin-top:.45rem}
article details b{display:block;color:#163256}
article summary{font-size:.95rem;font-weight:600;color:#095cbe}
article summary .badge{margin-right:.5rem}
.book{margin-top:1rem}
.book .note{font-size:.875rem;margin:.55rem 0}
.gap{color:#8f3911}
.inventory{margin-bottom:.55rem}
.inventory h3{margin:0}
#filters select{min-height:2.2rem;padding:.25rem .5rem}
.sheet{overflow:auto;border:1px solid var(--line);border-radius:7px;background:white}
.sheet table{border-collapse:collapse;width:100%;text-align:left;font-size:.9rem;table-layout:fixed}
.sheet th,.sheet td{padding:.55rem .75rem;vertical-align:top;border-bottom:1px solid #e2eaf4}
.sheet thead th{background:#e7f0fc;color:#214572;font-size:.85rem}
.sheet tbody th{font-weight:500}
.sheet th[colspan]{font-weight:650;background:#f2f6fc;color:#214572}
.sheet td{white-space:pre-wrap}
.sheet em{color:#526985}
#inventory{min-width:57rem;table-layout:auto}
#inventory td{max-width:18rem}
#inventory td:first-child{font-weight:650}
#inventory button{min-height:0;padding:0;color:inherit;background:none;border:none;font:inherit;text-align:left}
#inventory button:after{content:" ↕"}
#inventory [aria-sort="ascending"] button:after{content:" ↑"}
#inventory [aria-sort="descending"] button:after{content:" ↓"}
@media screen{
 .interactive:not(.focused) .book,.focused #brief,.focused .intro a{display:none}
 .interactive:not(.focused) article h2{font-size:1rem}
 .interactive:not(.focused) article details{border:0;padding:0;margin:.45rem 0 0 calc(23% + 1.3rem)}
 .interactive:not(.focused) article summary{font-size:.875rem}
 .focused .intro{grid-template-columns:auto 1fr}
 .focused article{background:white}
}
.jump{font-size:.88rem;gap:1.2rem;margin-bottom:1rem}
.jump a{text-decoration:none;font-weight:600}
.jump a:hover{text-decoration:underline}
@media print{.jump{display:none}}
#plan,#technical{margin:1.5rem 0;padding:1.2rem;border:1px solid var(--line);border-radius:9px}
#plan h2{margin:.35rem 0}#plan li{margin-bottom:.4rem}
#technical summary{color:#075bc8}#technical div,#technical li{max-width:100%}
#technical details{border-color:var(--line);border-radius:6px}
#technical h1{font-size:1.5rem}#technical h2{font-size:1.2rem}
@media(max-width:1050px){
 #areas{flex-wrap:nowrap;overflow-x:auto}
}
@media(max-width:680px){
 article .intro,.focused .intro{display:block}article h2,article p,article details{margin:.7rem 0}
 .interactive:not(.focused) article details{margin:.6rem 0 0}
 #tools input{flex:1 1 100%}#tools select{flex:1 1 8rem}
 #technical{padding:.6rem}#technical dd{margin-left:.65rem}
}
@media print {
 :root{font-size:10pt}
 #areas,#actions,#tools,#empty,.summary #technical,.summary article details{display:none!important}
 #rows article[hidden],article{display:block!important;background:white}
 .summary .book,#filters,#noApps,.intro a{display:none!important}
 .sheet{overflow:visible}#inventory{min-width:0;table-layout:fixed}
 .sheet table{font-size:8pt}.sheet th,.sheet td{padding:.25rem}
 .sheet tr{break-inside:avoid}.sheet tr[hidden]{display:table-row!important}
 .sheet tbody[hidden]{display:table-row-group!important}
 #inventory button:after{display:none}
 #brief,#technical,#plan{background:white;border:0;padding:0}
 article details::details-content,#technical::details-content,#technical details::details-content{display:block;content-visibility:visible}
 article summary{display:none}
}
</style>
'@
}
function New-ConsoleReportHtml {
    param([Parameter(Mandatory)]$Record,[string]$TechnicalHtml,[ValidateSet('en','es')][string]$Language,$ServicePolicy,
        [switch]$LegacyCoverageText,[switch]$PriorPrintLayout,[switch]$PriorEvidenceLabels,[switch]$PriorInlineInventory)
    $prior = $LegacyCoverageText -or $PriorPrintLayout
    $clarify = !$prior -and !$PriorEvidenceLabels
    $decisionLayout = $clarify -and !$PriorInlineInventory
    $decisionFields = @{}

    function Label([string]$English,[string]$Spanish) {
        if ($Language -eq 'es') { $Spanish } else { $English }
    }
    function Enc([string]$Value) { [Net.WebUtility]::HtmlEncode($Value) }
    $facts = @{}
    $absentFields = @{}
    $unindexed = 0
    $origins = @{}
    foreach ($source in $Record.provenance) { $origins[$source.provenanceId] = $source }
    foreach ($item in $Record.observations) {
        if ($decisionLayout -and $item.fieldId -match '^field:(device|policy|certificate|resource\.printer)\.') {
            if (!$decisionFields.ContainsKey($item.fieldId)) {
                $decisionFields[$item.fieldId] = [Collections.Generic.List[object]]::new()
            }
            $decisionFields[$item.fieldId].Add($item)
        }
        if ($item.valueState -eq 'ObservedAbsent') { $absentFields[$item.fieldId] = $true }
        if ($item.fieldId -eq 'field:network.adapter.interface-index' -and $item.valueState -eq 'SourceReportedUnknown') { $unindexed++ }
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
    function ResourceSummary($Value, $Field, $Scope) {
        if ($clarify -and !$Value -and $absentFields[$Field] -and
            @($Record.coverage | Where-Object { $_.scopeId -eq $Scope -and $_.state -eq 'Complete' }).Count -eq 1) {
            return Label 'None observed' 'No se observó ninguno'
        }
        ShowValue $Value
    }
    $driveSummary = ResourceSummary $drive 'field:resource.mapped-drive.local-name' 'scope:resource.mapped-drives'
    $vpnSummary = ResourceSummary $vpn 'field:network.vpn.name' 'scope:network.vpn-components'
    $av = Fact 'field:policy.defender.running-mode'
    $mdm = Fact 'field:device.mdm-bridge.provider-available'

    $certs = 0
    $http = 0
    $completedHttp = 0
    foreach ($item in $Record.observations) {
        if ($item.valueState -ne 'ObservedValue') { continue }

        if ($item.fieldId -eq 'field:certificate.presence' -and $item.value -eq $true) { $certs++ }
        if ($item.fieldId -eq 'field:connectivity.http.state') {
            $http++
            if ($item.value -eq 'Succeeded') { $completedHttp++ }
        }
    }
    # Join only observations for the same endpoint subject. The frozen
    # catalog supplies labels, never evidence for an unobserved service.
    $serviceRows = [Collections.Generic.List[string]]::new()
    $serviceLabels = @{}
    $skippedHttp = 0
    $missingProxy = 0
    $bySubject = @{}
    $byEndpoint = @{}
    $serviceView = $null -ne $ServicePolicy -and $ServicePolicy.catalogVersion -ne '2026-08-14' -and
        $mode -eq 'MicrosoftConnectivityEnabled'
    if ($serviceView) {
        foreach ($item in $Record.observations) {
            if ($item.fieldId -notlike 'field:connectivity.*' -or $item.valueState -ne 'ObservedValue') { continue }
            $sid = [string]$item.subjectId
            if (!$bySubject.ContainsKey($sid)) { $bySubject[$sid] = @{} }
            $key = $item.fieldId.Substring('field:connectivity.'.Length)
            $bySubject[$sid][$key] = [string]$item.value
            if ($key -eq 'endpoint-id') { $byEndpoint[[string]$item.value] = $sid }
        }
        function StageValue($Value) {
            switch ($Value) {
                'Succeeded' { Label 'Succeeded' 'Correcto' }
                'Trusted' { Label 'Trusted' 'De confianza' }
                'Used' { Label 'Via proxy' 'Con proxy' }
                'Bypassed' { Label 'Direct' 'Directa' }
                'Unavailable' { Label 'Unavailable' 'No disponible' }
                'NotAttempted' { Label 'Not attempted' 'Sin intentar' }
                'RedirectRejected' { Label 'Redirect not followed' 'Redirección sin seguir' }
                'Blocked' { Label 'Blocked' 'Bloqueado' }
                'Failed' { Label 'Failed' 'Error' }
                'TimedOut' { Label 'Timed out' 'Tiempo agotado' }
                default { ShowValue $Value }
            }
        }
        foreach ($family in @('Microsoft 365','Microsoft Entra','Microsoft 365 Apps','Intune','Microsoft Defender')) {
            foreach ($target in $ServicePolicy.endpoints) {
                if ($target.serviceGroup -cne $family -or !$byEndpoint.ContainsKey($target.endpointId)) { continue }
                $sid = $byEndpoint[$target.endpointId]
                $data = $bySubject[$sid]
                if ($data['service'] -cne $target.service) { throw 'Unexpected service identity.' }
                $purpose = Label $target.purpose $target.purposeEs
                $serviceLabels[$sid] = "$family · $purpose · $($target.dnsName)"
                $httpValue = StageValue $data['http.state']
                if ($data['http.status-code']) { $httpValue += ' (' + (Enc $data['http.status-code']) + ')' }
                if ($data['http.state'] -eq 'NotAttempted') {
                    $skippedHttp++
                    if ($data['proxy.state'] -eq 'Unavailable' -and $data['tls.state'] -eq 'Succeeded') { $missingProxy++ }
                }
                $serviceRows.Add(
                    '<tr><th scope="row"><strong>' + (Enc $family) + '</strong><br>' + (Enc $purpose) +
                    '<br><small>' + (Enc $target.dnsName) + '</small></th><td>DNS · ' + (StageValue $data['dns.state']) +
                    '<br>TCP · ' + (StageValue $data['tcp.state']) + '<br>TLS · ' + (StageValue $data['tls.state']) +
                    '<br>' + (Label 'Chain' 'Cadena') + ' · ' + (StageValue $data['certificate-chain.state']) +
                    '</td><td>Proxy · ' + (StageValue $data['proxy.state']) + '<br>HTTP · ' + $httpValue + '</td></tr>')
            }
        }
    }
    $httpSummary = "$network."
    if ($http) {
        $attempted = $http - $skippedHttp
        $httpSummary = if ($attempted) { "$network · HTTP $completedHttp/$attempted $(Label 'succeeded' 'correctas')." }
            else { "$network · $(Label 'HTTP not attempted.' 'Sin intentos HTTP.')" }
        if ($skippedHttp) {
            $httpSummary += " $skippedHttp $(Label 'skipped.' 'omitidas.')"
        }
    }

    # Attribute skipped HTTP to WPAD only for a uniform, recorded route failure.
    $wpadGap = $clarify -and $serviceView -and $http -gt 0 -and $http -eq $missingProxy -and
        @($Record.coverage | Where-Object {
            $_.scopeId -eq 'scope:connectivity.proxy' -and $_.PSObject.Properties['reasonCode'] -and
            $_.reasonCode -ceq 'CONNECTIVITY.PROXY_WPAD_NOT_FOUND'
        }).Count -eq 1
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
    # Map both fields and scope checks. Keep new fields visible even when
    # their family has no dedicated panel yet.
    function AreaFor([string]$Key) {
        switch -Regex ($Key) {
            '^(device\.(registration|domain-join|entra-registration|work-school|local-administrators)|identity\.|principal\.)' { return 2 }
            '^(device\.mdm|policy\.(applied|mdm|windows-update))' { return 3 }
            '^policy\.' { return 4 }
            '^software\.' { return 5 }
            '^(resource\.|network\.vpn)' { return 6 }
            '^(network\.|connectivity\.)' { return 7 }
            '^certificate\.' { return 8 }
            default { return 1 }
        }
    }
    function Readable([string]$Name) {
        $words = foreach ($word in ($Name -split '[-.]')) {
            switch -Regex ($word) {
                '^(ad|asr|bios|csp|dns|gp|http|id|ip|mdm|msi|msix|ntlm|rdp|sam|sid|smb|smbios|tcp|tls|tpm|unc|vbs|vpn|wdac)$' { $word.ToUpperInvariant() }
                '^bitlocker$' { 'BitLocker' }
                '^winrm$' { 'WinRM' }
                '^applocker$' { 'AppLocker' }
                '^smartscreen$' { 'SmartScreen' }
                default { if ($word) { $word.Substring(0,1).ToUpperInvariant() + $word.Substring(1) } }
            }
        }
        Enc ($words -join ' ')
    }
    $panels = @{}
    foreach ($n in 1..8) {
        $panels[$n] = @{
            groups = [ordered]@{}
            checks = [Collections.Generic.List[string]]::new()
            count = 0
            gaps = 0
            absent = 0
        }
    }
    $registrations = [ordered]@{}
    $unknown = Label 'Unknown' 'Desconocido'
    $absent = Label 'Observed absent' 'Ausencia observada'
    $ordinal = 0
    foreach ($item in $Record.observations) {
        $key = $item.fieldId -replace '^field:', ''
        $index = AreaFor $key
        $panel = $panels[$index]
        $panel.count++
        $source = $origins[$item.provenanceId]
        $origin = if ($source) {
            (Enc ($source.sourceId -replace '^source:', '')) + ' · ' + (Enc $source.executionContext)
        } else { $unknown }
        $value = switch ($item.valueState) {
            'ObservedValue' { Enc ([string]$item.value) }
            'ObservedAbsent' { '<em>' + $absent + '</em>' }
            default { Enc $item.valueState }
        }
        $subject = $item.subjectId -replace '^subject:', ''
        $family,$field = $key -split '\.(?=[^.]+$)',2
        if ($serviceLabels.ContainsKey($item.subjectId)) {
            $subject = $serviceLabels[$item.subjectId] + ' · ' + $subject
        }
        $group = $family + ' · ' + $subject
        if (-not $panel.groups.Contains($group)) {
            $panel.groups[$group] = [Collections.Generic.List[string]]::new()
        }
        $panel.groups[$group].Add('<tr data-o="' + $ordinal + '"><th scope="row">' +
            (Readable $field) + '</th><td>' + $value + '</td><td>' + $origin + '</td></tr>')
        $ordinal++
        # Absence observations belong to the device. Never manufacture a
        # registration from these or merge records by display name.
        if ($index -eq 5 -and $subject -like 'software:*') {
            if (-not $registrations.Contains($group)) {
                $registrations[$group] = @{ technology = (Readable ($family -replace '^software\.','')) }
            }
            if (!$clarify -or $item.valueState -eq 'ObservedValue') {
                $registrations[$group][$field] = $value
            }
        }
    }
    $ordinal = 0
    $policyAbsences = 0
    foreach ($scope in $Record.coverage) {
        $key = $scope.scopeId -replace '^scope:', ''
        $panel = $panels[(AreaFor $key)]
        $state = Enc $scope.state
        if ($scope.state -notin 'Complete','NotApplicable') {
            $state = '<strong class="gap">' + $state + '</strong>'
            $panel.gaps++
        }
        $reason = if ($scope.PSObject.Properties['reasonCode']) { Enc $scope.reasonCode } else { '—' }
        # These reads found no configured value. Keep the canonical coverage
        # state and never infer an effective default, denial or disabled service.
        if (!$prior -and (Test-ReportPolicyAbsent -State $scope.state -Reason $reason)) {
            $policyAbsences++
            $panel.absent++
            $state = '<strong class="absent">' + (Label 'No explicit policy' 'Sin directiva explícita') +
                '</strong><br><small>' + (Enc $scope.state) + '</small>'
        }
        # The preceding renderer exposed some reasons only as diagnostic codes.
        $detail = switch -Exact ($reason) {
            'CONNECTIVITY.PROXY_AUTODETECT' { Label 'Automatic proxy discovery is enabled. HTTP was skipped.' 'La detección automática del proxy está activada. Se omitió HTTP.' }
            'CONNECTIVITY.PROXY_SCRIPT' { Label 'Windows has a proxy script configured. HTTP was skipped.' 'Windows tiene configurado un script de proxy. Se omitió HTTP.' }
            'CONNECTIVITY.PROXY_SCRIPT_AND_AUTODETECT' { Label 'Windows has both proxy discovery and a proxy script configured. HTTP was skipped.' 'Windows tiene configurados la detección automática y un script de proxy. Se omitió HTTP.' }
            'CONNECTIVITY.PROXY_SETTINGS_UNREADABLE' { Label 'Windows connection settings were missing or unreadable.' 'Faltaba la configuración de conexión de Windows o no se pudo leer.' }
            'CONNECTIVITY.PROXY_SETTINGS_MALFORMED' { Label 'The proxy settings could not be interpreted safely.' 'No se pudo interpretar la configuración del proxy de forma segura.' }
            'CONNECTIVITY.PROXY_SETTINGS_CONFLICT' { Label 'Windows settings disagree about whether to use a manual proxy.' 'Las opciones de Windows no coinciden sobre el uso de un proxy manual.' }
            'CONNECTIVITY.PROXY_STATIC_UNSUPPORTED' { Label 'The manual proxy settings did not identify a supported route.' 'La configuración manual del proxy no identificó una ruta compatible.' }
            'POLICY.USER_RIGHTS_DENIED' { Label 'Windows denied access to local user rights.' 'Windows denegó el acceso a los derechos de usuario locales.' }
            'POLICY.USER_RIGHTS_PARTIAL_DENIAL' { Label 'Windows denied access to some local user rights.' 'Windows denegó el acceso a algunos derechos de usuario locales.' }
            'POLICY.WINRM_POLICY_ABSENT' { Label 'No explicit policy for unencrypted traffic was found.' 'No se encontró una directiva explícita para el tráfico sin cifrar.' }
            'POLICY.WINRM_AUTH_VALUES_ABSENT' { Label 'No explicit authentication settings were found in the checked locations.' 'No se encontró configuración explícita de autenticación en las ubicaciones consultadas.' }
            'POLICY.WINRM_LISTENER_KEY_ABSENT' { Label 'No local listener key was found. Runtime state is unknown.' 'No se encontró la clave de escucha local. Se desconoce el estado en ejecución.' }
            'POLICY.WINRM_LISTENER_LIST_EMPTY' { Label 'The local listener list was empty. Runtime state is unknown.' 'La lista de escucha local estaba vacía. Se desconoce el estado en ejecución.' }
            { $_ -cmatch '^POLICY\.SMARTSCREEN_(SHELL|APP_INSTALL)_(KEY|VALUE)_ABSENT$' } {
                Label 'No explicit policy was found. SmartScreen may still be active.' 'No se encontró una directiva explícita. SmartScreen podría seguir activo.'
            }
        }
        if (!$LegacyCoverageText -and !$detail) {
            $detail = switch -Exact ($reason) {
                'CONNECTIVITY.PROXY_DISCOVERY_FAILED' { Label 'Windows could not determine the proxy route automatically. HTTP was skipped.' 'Windows no pudo determinar la ruta del proxy de forma automática. Se omitió HTTP.' }
                'CONNECTIVITY.PROXY_DISCOVERY_TIMEOUT' { Label 'Automatic proxy discovery timed out. HTTP was skipped.' 'Se agotó el tiempo de detección automática del proxy. Se omitió HTTP.' }
                'CONNECTIVITY.PROXY_ROUTE_UNSUPPORTED' { Label 'The route returned by Windows could not be used safely. HTTP was skipped.' 'La ruta que devolvió Windows no se pudo usar de forma segura. Se omitió HTTP.' }
                'POLICY.WINRM_LISTENER_CONFIG_UNAVAILABLE' { Label 'The listener configuration could not be read. Whether WinRM accepts connections remains unknown.' 'No se pudo leer la configuración de escucha. Se desconoce si WinRM acepta conexiones.' }
                'POLICY.WDAC_DEPLOYMENT_CHANNEL_UNKNOWN' { Label 'Windows did not identify how the application control policies were deployed.' 'Windows no indicó cómo se implementaron las directivas de control de aplicaciones.' }
                'NETWORK.ADAPTER_INDEX_UNAVAILABLE' {
                    if (!$prior) {
                        Label 'At least one adapter lacks a usable interface index. Its IP and DNS settings cannot be linked by index.' 'Falta un índice de interfaz válido para al menos un adaptador. No se pueden vincular sus ajustes de IP y DNS por índice.'
                    } else { Label 'A missing interface index limits which network settings can be linked to an adapter.' 'Falta un índice de interfaz. Esto limita la asociación de la configuración de red con un adaptador.' }
                }
                'NETWORK.SECURITY_COMPONENT_OFFLINE_SOURCE_UNAVAILABLE' { Label 'This check has no offline source for network security components. Their presence remains unknown.' 'Esta comprobación no tiene una fuente local para los componentes de seguridad de red. Se desconoce si están presentes.' }
                'SOFTWARE.ALL_USERS_ACCESS_DENIED' { Label 'Windows denied access to MSIX registrations for all users. The assessed user has a separate check.' 'Windows denegó el acceso a los registros MSIX de todos los usuarios. El usuario evaluado tiene una comprobación independiente.' }
                { $key -eq 'certificate.service-connectivity' -and $_ -in 'CERTIFICATE.SERVICE_TARGET_ABSENT','CERTIFICATE.PURPOSE_NOT_SELECTED' } {
                    if ($mode -eq 'MicrosoftConnectivityEnabled') {
                        Label 'No local certificate is attributed to a service. See Connectivity for the direct TLS chain result per destination.' 'No se atribuye ningún certificado local a un servicio. Consulta en Conectividad el resultado de la cadena TLS directa de cada destino.'
                    } elseif ($mode -eq 'LocalOnly') {
                        Label 'Local Only excludes service requests.' 'Solo local excluye las solicitudes a servicios.'
                    } else {
                        Label 'No local certificate is attributed to a service.' 'No se atribuye ningún certificado local a un servicio.'
                    }
                }
                'CERTIFICATE.PURPOSE_ATTRIBUTION_UNAVAILABLE' { Label 'No local root certificate could be attributed to TLS inspection.' 'No se pudo atribuir ningún certificado raíz local a la inspección TLS.' }
            }
        }
        if (!$prior -and !$detail) {
            $detail = switch -CaseSensitive -Exact ($reason) {
                'CONNECTIVITY.PROXY_WPAD_NOT_FOUND' { Label 'Windows could not discover a proxy configuration URL. HTTP was skipped.' 'Windows no pudo detectar una URL de configuración del proxy. Se omitió HTTP.' }
                'CONNECTIVITY.PROXY_SCRIPT_DOWNLOAD_FAILED' { Label 'Windows could not retrieve the proxy script. HTTP was skipped.' 'Windows no pudo descargar el script de proxy. Se omitió HTTP.' }
                'CONNECTIVITY.PROXY_SCRIPT_INVALID' { Label 'Windows could not interpret the proxy script. HTTP was skipped.' 'Windows no pudo interpretar el script de proxy. Se omitió HTTP.' }
                'CONNECTIVITY.PROXY_SERVICE_ERROR' { Label 'The Windows proxy service reported an error. HTTP was skipped.' 'El servicio de proxy de Windows informó de un error. Se omitió HTTP.' }
                'CONNECTIVITY.PROXY_AUTH_FAILED' { Label 'Proxy discovery could not authenticate. HTTP was skipped.' 'La detección del proxy no pudo autenticarse. Se omitió HTTP.' }
                'CONNECTIVITY.PROXY_SETUP_FAILED' { Label 'Windows could not initialize proxy discovery. HTTP was skipped.' 'Windows no pudo iniciar la detección del proxy. Se omitió HTTP.' }
                'CONNECTIVITY.PROXY_REQUEST_FAILED' { Label 'Windows could not start the proxy lookup. HTTP was skipped.' 'Windows no pudo iniciar la consulta del proxy. Se omitió HTTP.' }
                'CONNECTIVITY.PROXY_CALLBACK_FAILED' { Label 'The Windows proxy lookup failed before returning a route. HTTP was skipped.' 'La consulta del proxy de Windows falló antes de devolver una ruta. Se omitió HTTP.' }
                'CONNECTIVITY.PROXY_RESULT_FAILED' { Label 'The route returned by Windows could not be read. HTTP was skipped.' 'No se pudo leer la ruta devuelta por Windows. Se omitió HTTP.' }
                'CONNECTIVITY.PROXY_NO_ROUTE' { Label 'Windows returned no proxy route. HTTP was skipped.' 'Windows no devolvió una ruta de proxy. Se omitió HTTP.' }
                'POLICY.WINRM_LISTENER_PORT_ABSENT' { Label 'At least one listener has no explicit port. Its runtime port is unknown.' 'Se detectó al menos una escucha sin puerto explícito. Se desconoce el puerto en uso.' }
                'POLICY.WINRM_LISTENER_ENABLED_ABSENT' { Label 'At least one listener has no explicit enabled state. Runtime status is unknown.' 'Al menos una escucha carece de estado de habilitación explícito. Se desconoce su estado en ejecución.' }
                'POLICY.WINRM_LISTENER_VALUES_ABSENT' { Label 'Listener settings are missing. The port or enabled state could not be confirmed.' 'Faltan ajustes de escucha. No se pudo confirmar el puerto o el estado de habilitación.' }
                'POLICY.WINRM_LISTENER_ENUM_CHANGED' { Label 'The listener list changed during collection. Verify it again.' 'La lista de escuchas cambió durante la recopilación. Vuelve a comprobarla.' }
                'POLICY.WINRM_LISTENER_READ_FAILED' { Label 'Windows could not read the listener configuration. Runtime status is unknown.' 'Windows no pudo leer la configuración de escucha. Se desconoce su estado en ejecución.' }
            }
        }
        if ($clarify) {
            if ($wpadGap -and $key -eq 'connectivity.http' -and $reason -eq 'CONNECTIVITY.PREREQUISITE_NOT_COMPLETED') {
                $detail = Label 'HTTP was skipped because Windows could not discover a proxy configuration URL. Service access remains unverified.' 'Se omitió HTTP porque Windows no pudo detectar una URL de configuración del proxy. Falta verificar el acceso a los servicios.'
            }
            if ($key -eq 'device.work-school-registration-context' -and $entra -eq 'EntraJoined' -and
                $reason -eq 'COLLECTION.IDENTITY_SOURCE_UNAVAILABLE') {
                $detail = Label 'The Entra device join cannot establish whether this user has separate work or school accounts. Verify them in Windows Settings under Accounts.' 'La unión del dispositivo a Entra no confirma si el usuario tiene otras cuentas profesionales o educativas. Verifícalas en Cuentas en la configuración de Windows.'
            }
            if ($key -eq 'network.adapters' -and $reason -eq 'NETWORK.ADAPTER_INDEX_UNAVAILABLE' -and $unindexed) {
                $indexed = if ($facts.ContainsKey('field:network.adapter.interface-index')) { $facts['field:network.adapter.interface-index'].Count } else { 0 }
                $detail = (Label "Adapters with an index · $indexed of $($indexed+$unindexed). " "Adaptadores con índice · $indexed de $($indexed+$unindexed). ") + $detail
            }
            if ($key -eq 'policy.winrm.listener' -and $reason -eq 'POLICY.WINRM_LISTENER_ENABLED_ABSENT') {
                $port = Fact 'field:policy.winrm.listener-port'
                $transport = Fact 'field:policy.winrm.listener-transport'
                if ($port -and $transport) {
                    $detail = (Label "Local configuration · $transport · $port. " "Configuración local · $transport · $port. ") + $detail
                }
            }
        }
        if ($detail) { $reason = (Enc $detail) + '<br><small>' + $reason + '</small>' }
        $panel.checks.Add('<tr data-c="' + $ordinal + '"><th scope="row">' + (Readable $key) +
            '</th><td>' + $state + '</td><td>' + $reason + '</td></tr>')
        $ordinal++
    }
    # An unavailable user context cannot establish an empty inventory.
    $appsUnavailable = !$panels[5].count -and $panels[5].gaps -gt 0
    $appSummary = if ($appsUnavailable) {
        Label 'Application inventory unavailable' 'Inventario de aplicaciones no disponible'
    } else { (Label "Software registrations · $($registrations.Count)" "Registros de software · $($registrations.Count)") }
    $certificateSummary = if (!$panels[8].count -and $panels[8].gaps -gt 0) {
        Label 'Certificate inventory unavailable' 'Inventario de certificados no disponible'
    } else { (Label "Observed certificate matches · $certs" "Coincidencias de certificados observadas · $certs") }
    # Only summarize recorded fields. Count repeated values in record order,
    # keep each firewall profile separate and retain negative Boolean values.
    function DecisionValue([string]$Field, [string]$Subject, [switch]$Tally) {
        $id = 'field:' + $Field
        $counts = [ordered]@{}
        foreach ($item in $decisionFields[$id]) {
            if ($Subject -and $item.subjectId -cne $Subject) { continue }
            $value = if ($item.valueState -eq 'ObservedValue') {
                if ($item.value -is [bool]) {
                    if ($item.value) { Label 'Yes' 'Sí' } else { Label 'No' 'No' }
                } else { ShowValue ([string]$item.value) }
            } elseif ($item.valueState -eq 'ObservedAbsent') {
                # Per-purpose certificate absence is covered in the checks.
                if ($Field.StartsWith('certificate.')) { continue }
                $absent
            } else { $unknown }
            $counts[$value] = 1 + [int]$counts[$value]
        }
        if (!$counts.Count) { return $unknown }
        $parts = foreach ($key in $counts.Keys) {
            if ($key -eq $absent -or $key -eq $unknown) { $key }
            elseif ($Tally -or $counts.Count -gt 1) { "$key × $($counts[$key])" } else { $key }
        }
        $parts -join ', '
    }
    function DecisionRow([string]$Title, [string[]]$Values) {
        '<tr><th scope="row">' + $Title + '</th><td>' + ($Values -join ' &nbsp;·&nbsp; ') + '</td></tr>'
    }
    function DecisionBrief {
        $lines = @(
            DecisionRow (Label 'Provisioning' 'Aprovisionamiento') @(
                "Firmware · $(DecisionValue device.firmware.type)"
                "Secure Boot · $(DecisionValue device.secure-boot.enabled)"
                "$(Label 'TPM present' 'TPM presente') · $(DecisionValue device.tpm.present)"
                "$(Label 'TPM enabled' 'TPM habilitado') · $(DecisionValue device.tpm.enabled)"
                "$(Label 'Specification' 'Especificación') · $(DecisionValue device.tpm.specification)"
            )
            DecisionRow (Label 'Identity and access' 'Identidad y acceso') @(
                $join
                "$(Label 'Direct local admin members' 'Miembros directos de administradores locales') · $(DecisionValue device.local-administrators.direct-member-count)"
                "$(Label 'Enumeration complete' 'Enumeración completa') · $(DecisionValue device.local-administrators.enumeration-complete)"
            )
            DecisionRow (Label 'Management' 'Administración') @(
                "$(Label 'Local MDM provider available' 'Proveedor MDM disponible') · $(DecisionValue device.mdm-bridge.provider-available)"
                "$(Label 'Group Policy origins' 'Orígenes de directivas de grupo') · $(DecisionValue policy.applied.origin -Tally)"
                "$(Label 'Applicable' 'Aplicables') · $(DecisionValue policy.applied.applicable -Tally)"
            )
            DecisionRow (Label 'Update deferral (days)' 'Aplazamiento (días)') @(
                "$(Label 'Feature / quality' 'Características / calidad')"
                "Windows · $(DecisionValue policy.windows-update.defer-feature-updates-days) / $(DecisionValue policy.windows-update.defer-quality-updates-days)"
                "MDM · $(DecisionValue policy.mdm.update.defer-feature-updates-days) / $(DecisionValue policy.mdm.update.defer-quality-updates-days)"
            )
            DecisionRow 'Defender Antivirus' @(
                (DecisionValue policy.defender.running-mode)
                "$(Label 'Real-time protection' 'Protección en tiempo real') · $(DecisionValue policy.defender.real-time-protection-enabled)"
                "$(Label 'Tamper protection' 'Protección contra alteraciones') · $(DecisionValue policy.defender.tamper-protected)"
            )
            DecisionRow (Label 'Attack prevention' 'Prevención de ataques') @(
                "$(Label 'ASR rule actions' 'Acciones de reglas ASR') · $(DecisionValue policy.defender.asr.action -Tally)"
                "$(Label 'Network protection' 'Protección de red') · $(DecisionValue policy.defender.network-protection)"
            )
            DecisionRow (Label 'Firewall enabled' 'Firewall habilitado') @(
                "$(Label 'Domain' 'Dominio') · $(DecisionValue policy.firewall.enabled subject:policy-firewall-profile:domain)"
                "$(Label 'Private' 'Privado') · $(DecisionValue policy.firewall.enabled subject:policy-firewall-profile:private)"
                "$(Label 'Public' 'Público') · $(DecisionValue policy.firewall.enabled subject:policy-firewall-profile:public)"
            )
            DecisionRow (Label 'OS volume' 'Volumen del sistema') @(
                "$(Label 'BitLocker protection' 'Protección BitLocker') · $(DecisionValue policy.bitlocker.protection-status)"
                "$(Label 'Conversion' 'Conversión') · $(DecisionValue policy.bitlocker.conversion-status)"
                "$(Label 'Method' 'Método') · $(DecisionValue policy.bitlocker.encryption-method)"
            )
            DecisionRow (Label 'First-day access' 'Acceso inicial') @(
                "$(Label 'Mapped drive' 'Unidad asignada') · $driveSummary"
                "VPN · $vpnSummary"
                "$(Label 'Network printer' 'Impresora de red') · $(DecisionValue resource.printer.network -Tally)"
            )
            DecisionRow (Label 'Certificates' 'Certificados') @(
                $certificateSummary
                "$(Label 'Purpose' 'Uso') · $(DecisionValue certificate.purpose -Tally)"
                "$(Label 'Validity' 'Vigencia') · $(DecisionValue certificate.validity-state -Tally)"
                "$(Label 'Trust' 'Confianza') · $(DecisionValue certificate.trust-state -Tally)"
            )
            DecisionRow (Label 'Service access' 'Acceso a servicios') @(
                $httpSummary
                if ($wpadGap) { Label 'WPAD discovery failed. Confirm the approved route.' 'Falló la detección WPAD. Confirma la ruta autorizada.' }
            )
        )
        '<section id="decision"><h2>' + $heading + '</h2><p>' + $lead + '</p><h3>' +
            (Label 'Recorded on this PC' 'Datos observados en este equipo') + '</h3><table><tbody>' +
            ($lines -join '') + '</tbody></table><p>' +
            (Label 'Complete describes collection only. Unknown does not mean disabled. Counts refer to observations. Check coverage and source records before acting.' 'Completa describe solo la recopilación. Desconocido no significa deshabilitado. Los recuentos corresponden a observaciones. Revisa la cobertura y las fuentes antes de actuar.') +
            '</p><p>' + (Label 'Local MDM and antivirus signals cannot confirm Intune enrollment or Defender for Endpoint reporting.' 'Los datos locales de MDM y antivirus no confirman la inscripción en Intune ni el envío de datos a Defender para punto de conexión.') +
            '</p></section>'
    }
    function Inventory {
        $unnamed = 0
        $columns = @(
            (Label 'Application' 'Aplicación')
            (Label 'Version' 'Versión')
            (Label 'Publisher / ID' 'Editor / ID')
            (Label 'Scope' 'Ámbito')
            (Label 'Technology' 'Tecnología')
            (Label 'Architecture' 'Arquitectura')
            (Label 'Registry view' 'Vista del registro')
        )
        $headers = foreach ($column in $columns) { '<th scope="col">' + $column + '</th>' }
        $entries = foreach ($entry in $registrations.Values) {
            $cells = foreach ($property in 'display-name','version','publisher','registration-context','technology','architecture','registry-view') {
                $v = $entry[$property]
                if ($clarify -and $property -eq 'display-name' -and !$v) {
                    $unnamed++
                    # IDs are encoded observation text, never inferred product names.
                    if ($entry['registration-id']) { $v = (Label 'Registry ID' 'ID de registro') + ' · ' + $entry['registration-id'] }
                    elseif ($entry['product-code']) { $v = (Label 'Product code' 'Código de producto') + ' · ' + $entry['product-code'] }
                    elseif ($entry['package-full-name']) { $v = (Label 'Package' 'Paquete') + ' · ' + $entry['package-full-name'] }
                }
                if ($property -eq 'publisher' -and !$v -and $entry['publisher-id']) {
                    $v = 'ID · ' + $entry['publisher-id']
                }
                if (!$v) { $v = $unknown }
                '<td>' + $v + '</td>'
            }
            '<tr>' + ($cells -join '') + '</tr>'
        }
        @"
<div class="row inventory"><h3>$appSummary</h3>$(if ($unnamed) { '<small>' + (Label "Without a display name · $unnamed. Identifiers are shown where available." "Sin nombre para mostrar · $unnamed. Se muestran los identificadores disponibles.") + '</small>' })
<div id="filters" class="controls" hidden>
<select id="scopeFilter" aria-label="$($columns[3])"><option value="">$(Label 'All scopes' 'Todos los ámbitos')</option></select>
<select id="techFilter" aria-label="$($columns[4])"><option value="">$(Label 'All technologies' 'Todas las tecnologías')</option></select>
<span id="matches" role="status"></span></div></div>
<div class="sheet"><table id="inventory"><thead><tr>$($headers -join '')</tr></thead><tbody>$($entries -join '')</tbody></table></div>
<p id="noApps" hidden>$(Label 'No matching registrations.' 'No hay registros coincidentes.')</p>
<p class="note">$(Label 'One row per registration. Registry view does not establish application architecture. A registration cannot confirm usage or licensing.' 'Una fila por registro. La vista del registro no confirma la arquitectura de la aplicación. El registro no demuestra el uso ni la licencia.')</p>
"@
    }
    function EvidencePanel([int]$Index) {
        $panel = $panels[$Index]
        $blocks = foreach ($group in $panel.groups.Keys) {
            '<tbody><tr><th colspan="3" scope="rowgroup">' + (Readable (($group -split ' · ')[0])) + ' · ' + (Enc (($group -split ' · ',2)[1])) + '</th></tr>' +
                ($panel.groups[$group] -join '') + '</tbody>'
        }
        $observations = if ($blocks) {
            '<div class="sheet"><table class="observations"><thead><tr><th>' + (Label 'Field' 'Campo') +
                '</th><th>' + (Label 'Recorded value' 'Valor registrado') + '</th><th>' +
                (Label 'Source · context' 'Origen · contexto') + '</th></tr></thead>' + ($blocks -join '') + '</table></div>'
        } else {
            '<p>' + (Label 'No observations recorded.' 'No se registraron observaciones.') + '</p>'
        }
        $coverage = if ($panel.checks.Count) {
            '<div class="sheet"><table class="checks"><thead><tr><th>' + (Label 'Scope' 'Ámbito') +
                '</th><th>' + (Label 'State' 'Estado') + '</th><th>' + (Label 'Reason' 'Motivo') +
                '</th></tr></thead><tbody>' + ($panel.checks -join '') + '</tbody></table></div>'
        } else {
            '<p>' + (Label 'No scope checks recorded.' 'No se registraron comprobaciones.') + '</p>'
        }
        $checks = '<h3 tabindex="-1" id="checks' + $Index + '">' + (Label 'Collection coverage' 'Cobertura de recopilación') + ' · ' + $panel.checks.Count +
            '</h3>' + $coverage
        $values = '<h3 tabindex="-1" id="values' + $Index + '">' + (Label 'Observations' 'Observaciones') + ' · ' + $panel.count + '</h3>' + $observations
        $jump = '<div class="controls jump"><a href="#values' + $Index + '">' + (Label 'Observations' 'Observaciones') +
            ' · ' + $panel.count + '</a><a href="#checks' + $Index + '">' + $(if ($panel.absent) { Label 'Other gaps' 'Otras comprobaciones incompletas' } else { Label 'Incomplete scopes' 'Ámbitos incompletos' }) +
            ' · ' + ($panel.gaps - $panel.absent) + '</a><a href="#advice' + $Index + '">' + (Label 'Interpretation and next steps' 'Interpretación y próximos pasos') + '</a></div>'
        $jump
        if ($panel.absent) {
            '<p class="note">' + (Label "No explicit policy · $($panel.absent). Effective settings remain unknown." "Sin directiva explícita · $($panel.absent). Se desconoce la configuración efectiva.") + '</p>'
        }
        if ($Index -eq 7 -and $serviceRows.Count) {
            '<h3>' + (Label 'Microsoft services' 'Servicios de Microsoft') + ' · ' +
                (Label 'Standard user' 'Usuario estándar') + ' · ' + (Enc $ServicePolicy.catalogVersion) + '</h3>'
            '<div class="sheet"><table id="services"><thead><tr><th>' + (Label 'Service and destination' 'Servicio y destino') +
                '</th><th>' + (Label 'Direct connection' 'Conexión directa') +
                '</th><th>' + (Label 'Windows route and HTTP' 'Ruta de Windows y HTTP') +
                '</th></tr></thead><tbody>' + ($serviceRows -join '') + '</tbody></table></div>'
            if ($missingProxy) {
                if ($wpadGap) {
                    '<p class="note gap">' + (Label 'Windows could not discover a proxy configuration URL (WPAD). No HTTP request was sent. Confirm with the network team whether this network uses automatic discovery or another approved route.' 'Windows no pudo detectar una URL de configuración del proxy (WPAD). No se enviaron solicitudes HTTP. Confirma con el equipo de redes si se usa la detección automática u otra ruta autorizada.') + '</p>'
                } elseif ($LegacyCoverageText) {
                    '<p class="note gap">' + (Label 'HTTP skipped where the Windows proxy route could not be confirmed. Automatic discovery and proxy scripts are not run.' 'Se omitió HTTP donde no se pudo confirmar la ruta del proxy de Windows. No se ejecutan la detección automática ni los scripts de proxy.') + '</p>'
                } else {
                    '<p class="note gap">' + (Label 'HTTP skipped where the Windows proxy route could not be confirmed. See collection coverage for details.' 'Se omitió HTTP donde no se pudo confirmar la ruta del proxy de Windows. Consulta los detalles en la cobertura de recopilación.') + '</p>'
                }
            }
            '<p class="note">' + (Label 'Each row covers one destination. A portal response cannot verify SYSTEM access, Defender sensor reporting, enrollment or application delivery.' 'Cada fila cubre un destino. Una respuesta del portal no confirma el acceso de SYSTEM, los informes del sensor de Defender, la inscripción ni la distribución de aplicaciones.') + '</p>'
        }
        if ($Index -eq 5) {
            foreach ($finding in $Record.findings) {
                if ($finding.PSObject.Properties['reasonCode'] -and $finding.reasonCode -eq 'FINDING.SOFTWARE_RULE_TIMED_OUT') {
                    '<p class="gap">' + (Label 'Software interpretation timed out. Review the collected registrations and coverage below before planning migration.' 'Se agotó el tiempo para interpretar el software. Revisa los registros y la cobertura antes de planificar la migración.') + '</p>'
                    break
                }
            }
            if ($appsUnavailable) {
                # Keep the reviewed script's table targets but hide empty filters.
                $hint = if (@($Record.coverage | Where-Object {
                    $_.PSObject.Properties['reasonCode'] -and $_.reasonCode -eq 'SOFTWARE.ASSESSMENT_USER_CONTEXT_UNAVAILABLE'
                }).Count) {
                    Label 'Run from the assessed user''s standard Windows session to collect the list.' 'Para obtener la lista, usa la sesión estándar de Windows del usuario evaluado.'
                } else {
                    Label 'Review the incomplete checks below before drawing conclusions about installed software.' 'Revisa las comprobaciones incompletas antes de sacar conclusiones sobre el software instalado.'
                }
                '<p class="gap"><strong>' + $appSummary + '</strong></p><p>' + $hint + '</p><div hidden>' +
                    (Inventory) + '</div>' + $checks + $values
            } elseif ($decisionLayout -and $registrations.Count) {
                '<div id="inventorySlot"><div id="registrations">' + (Inventory) + '</div></div>' + $checks + $values
            } else { (Inventory) + $checks + $values }
        } elseif (!$panel.count) {
            $checks + $values
        } else { $values + $checks }
    }    function Row($Index,$Kind,$Title,$Observed,$Impact,$Owner,$Check,$Fields,$Anchor) {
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
<div class="intro"><h2>$($areas[$Index])</h2><p>$Observed</p>
<a href="#area$Index">$(Label 'View observations' 'Ver observaciones') · $($panels[$Index].count) →</a></div>
<div class="book">$(EvidencePanel $Index)</div>
<details open tabindex="-1" id="advice$Index"><summary><span class="badge">$($statusLabels[$Kind])</span>$Title</summary>
<p><b>$(Label 'Impact' 'Impacto')</b>$Impact</p>
<p><b>$Owner · $(Label 'Next check' 'Próxima verificación')</b>$Check</p>
<p>$($sourceLinks -join '<br>')</p></details></article>
"@
    }
    $rows = @(
        Row 6 $(if ($drive) {0} else {2}) `
            (Label 'Prove first-day access' 'Verificar el acceso del primer día') `
            "$(Label 'Mapped drive' 'Unidad asignada') · $driveSummary &nbsp; · &nbsp; VPN · $vpnSummary" `
            (Label 'A mapping cannot prove access. VPN and certificate dependencies need a separate test.' 'La asignación no confirma el acceso. Hay que probar por separado las dependencias de VPN y certificados.') `
            (Label 'Network team + user' 'Redes y usuario') `
            (Label 'Sign in from home on a pilot PC. Open a test file from the required share and test any required printer. Keep a fallback device.' 'Iniciar sesión desde casa en un equipo piloto. Abrir un archivo de prueba en el recurso requerido y probar las impresoras necesarias. Conservar un equipo de respaldo.') `
            @('field:resource.mapped-drive.local-name','field:network.vpn.name') 'family-resource'
        Row 2 $(if ($native) {3} elseif ($domain) {1} else {4}) `
            $join "AD · $(ShowValue $domain). Entra · $(ShowValue $entra)." `
            $(if ($native) { Label 'The observed join already matches the target. It does not establish management.' 'La unión observada ya corresponde al objetivo. No confirma la administración.' }
            elseif ($hybrid) { Label 'A hybrid device cannot convert to native join through Windows Autopilot Reset.' 'Windows Autopilot Reset no convierte una unión híbrida en nativa.' }
            else { Label 'Confirm device join and user registration separately before choosing a provisioning path.' 'Confirmar por separado la unión del equipo y el registro del usuario antes de elegir el aprovisionamiento.' }) `
            (Label 'Identity team' 'Equipo de identidad') `
            $(if ($native) { Label 'Verify ownership and sign-in policies in the tenant.' 'Verificar la propiedad y las directivas de inicio de sesión en el inquilino.' }
            elseif (!$domain -or !$entra) { Label 'Establish the current join state with the device owner and verify the tenant record before planning a reset.' 'Determinar el estado de unión con el responsable y verificar el registro en el inquilino antes de planificar un restablecimiento.' }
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
        Row 7 $(if ($mode -ne 'MicrosoftConnectivityEnabled' -or !$http -or $skippedHttp -eq $http) {4} elseif ($completedHttp -lt $http) {0} else {2}) `
            (Label 'Check service access' 'Comprobar el acceso a servicios') `
            $httpSummary `
            (Label 'A user connection cannot establish SYSTEM access, authentication or enrollment.' 'La conexión del usuario no confirma acceso de SYSTEM, autenticación ni inscripción.') `
            (Label 'Network team' 'Equipo de redes') `
            (Label 'With separate approval, compare DNS, proxy and TLS results for user and device traffic.' 'Con autorización independiente, comparar DNS, proxy y TLS para tráfico de usuario y equipo.') `
            @('field:connectivity.http.state') 'family-connectivity'
        Row 5 $(if ($registrations.Count) {1} else {2}) `
            (Label 'Test application delivery' 'Probar la distribución de aplicaciones') `
            $appSummary `
            (Label 'Registrations can overlap and do not prove entitlement or reinstall success.' 'Los registros pueden solaparse y no demuestran derechos de uso ni reinstalación correcta.') `
            (Label 'Application owner' 'Responsable de aplicaciones') `
            (Label 'Confirm required apps and licenses. Verify the installer type and detection rule in Intune. Test installation, launch and updates as a standard user after Autopilot provisioning.' 'Confirmar aplicaciones y licencias. Verificar el instalador y la regla de detección en Intune. Probar la instalación, el inicio y la actualización como usuario estándar tras el aprovisionamiento con Autopilot.') `
            @('field:software.registry.display-name','field:software.msi.display-name','field:software.msix.display-name') 'family-software'
        Row 8 2 (Label 'Verify certificate delivery' 'Verificar la distribución de certificados') `
            $certificateSummary `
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
    $coverageSummary = Label "Incomplete scopes $gaps · Denied $denied" "Ámbitos incompletos $gaps · Denegados $denied"
    $reasonsLink = ' · <a href="#diagnostics">' + (Label 'Reasons' 'Motivos') + '</a>'
    $printOptions = '<button id="all" class="main">' + (Label 'Print all' 'Imprimir todo') + '</button>'
    if (!$prior) {
        $coverageSummary = Label "No explicit policy · $policyAbsences · Other gaps · $($gaps-$policyAbsences) (Denied $denied)" "Sin directiva explícita · $policyAbsences · Otras comprobaciones incompletas · $($gaps-$policyAbsences) (Denegados $denied)"
        $reasonsLink = '<span class="diagnostic-link">' + $reasonsLink + '</span>'
        $printOptions = '<button id="consultant" class="main">' + (Label 'Print consultant report' 'Imprimir informe de consultoría') +
            '</button><button id="all">' + (Label 'Print all evidence' 'Imprimir toda la evidencia') + '</button>'
        $style += @'
<style>
.absent{color:#315a72}
.print-note{display:none}
@media print {
 body:not(.evidence) #technical,body:not(.evidence) .book [id^="values"],
 body:not(.evidence) .book [id^="values"] + *,body:not(.evidence) article details p:last-child,
 body > a[href="#top"],body:not(.evidence) #brief .diagnostic-link{display:none!important}
 body:not(.summary):not(.evidence) .print-note{display:block}
 body:not(.evidence) article{break-inside:auto;padding:.6rem 0;margin:.6rem 0}
 body:not(.evidence) .book{margin-top:.5rem}
 body:not(.evidence) .sheet{border:0;border-radius:0}
 body:not(.evidence) .sheet th,body:not(.evidence) .sheet td{padding:.2rem}
 body:not(.evidence) h2,body:not(.evidence) h3,body:not(.evidence) .intro{break-after:avoid}
 body:not(.evidence) article details,#plan{break-inside:avoid}
 body:not(.evidence) .sheet td,body:not(.evidence) .sheet th{overflow-wrap:anywhere}
 /* Chromium repeats plain table headings across pages when sort controls have no print box. */
 #inventory button{display:contents}
 body:not(.evidence) #inventory th:first-child{width:22%}
 body:not(.evidence) #inventory th:nth-child(3){width:18%}
}
</style>
'@
    }
    if ($clarify) {
        # Match the specificity of the overview's small-text rule on screen and in print.
        $style += @'
<style>
#brief .print-note,#brief .print-mode{display:none}
@media print {
 body:not(.summary):not(.evidence) #brief .print-note{display:block}
 body.summary #brief .short-label,body.evidence #brief .full-label{display:block}
 /* The summary has no evidence tables to keep with a section heading. */
 body.summary #rows article{margin:0;padding:.42rem .6rem;break-inside:avoid}
 body.summary #rows .intro,body.summary #rows h2{break-after:auto}
 body.summary #rows h2{font-size:1.05rem}
 body.summary #plan{margin:.9rem 0 0}
 body.summary #plan p,body.summary #plan ol,body.summary #plan h3{margin-block:.45rem}
}
</style>
'@
    }
    if ($decisionLayout) {
        if ($mode -eq 'LocalOnly') {
            $skipped = @($Record.coverage | Where-Object scopeId -like 'scope:connectivity.*').Count
            $other = $gaps - $policyAbsences - $skipped
            $coverageSummary = Label "Skipped by choice · $skipped · No explicit policy · $policyAbsences · Other gaps · $other (Denied $denied)" "Omitidas por elección · $skipped · Sin directiva explícita · $policyAbsences · Otras comprobaciones incompletas · $other (Denegados $denied)"
        }
        $style += @'
<style>
#decision,#appAppendix{display:none}
@media print {
 body:not(.summary):not(.evidence) #decision{display:block;break-after:page}
 #decision h2,#decision h3{margin:1rem 0 .3rem;color:#123666}
 #decision p{margin:.4rem 0;color:#334f75}
 #decision table{width:100%;font-size:9pt;border-collapse:collapse;line-height:1.35}
 #decision th,#decision td{padding:.43rem .35rem;text-align:left;vertical-align:top;border-bottom:1px solid #bed1eb}
 #decision th{width:26%;color:#143c70}
 #decision tr{break-inside:avoid}
 body:not(.summary):not(.evidence) #appAppendix:has(#registrations){display:block;break-before:page}
 #appAppendix h2{color:#123666}
}
</style>
'@
    }
    $html = @"
<!doctype html>
<html lang="$Language" data-review="console-b">
<head>
<meta charset="utf-8">
$(Get-ConsoleReportPolicy -Prior:$prior -InlineInventory:(!$decisionLayout))
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WIN-PCInfo · $(Label 'Assessment report' 'Informe de evaluación')</title>
$style
$(Get-ConsoleReportStyle)
</head>
<body>
<a class="skip-link" href="#brief">$(Label 'Skip to findings' 'Ir a los resultados')</a>
<div id="top" tabindex="-1"><div class="controls"><strong>WIN-PCInfo</strong><span class="badge">$classification</span></div>
<div id="actions" hidden><button id="short">$(Label 'Print summary' 'Imprimir resumen')</button>$printOptions</div></div>
<nav id="areas" aria-label="$(Label 'Report areas' 'Áreas del informe')">$($nav -join '')</nav>
<section id="brief" tabindex="-1">
<div class="caption">$(Label 'Assessment report' 'Informe de evaluación') · $(Enc $outcome)</div>
<h1>$(ShowValue (Fact 'field:device.manufacturer')) $(ShowValue (Fact 'field:device.model'))</h1><p>Windows · $(ShowValue $ed) · $(ShowValue $build) &nbsp; · &nbsp; $join</p>
<div class="controls"><b>$(Label 'Observations' 'Observaciones') · $($Record.observations.Count)</b><span>$(Label 'Collection scopes' 'Ámbitos de recopilación') · $($Record.coverage.Count)</span><a href="#area5">$appSummary</a></div>
<small>$network · $coverageSummary$reasonsLink</small>
<small>$(Label 'One device. Tenant assignments and cloud reporting remain unverified.' 'Un equipo. Las asignaciones del inquilino y la telemetría en la nube siguen sin verificar.')</small>$(if (!$prior) { '<small class="print-note">' + (Label 'Consultant report · For individual fields and source records, open the protected report and select Print all evidence.' 'Informe de consultoría · Para consultar los campos y las fuentes, abre el informe protegido y selecciona Imprimir toda la evidencia.') + '</small>' })$(if ($clarify) {
    '<small class="print-mode short-label">' + (Label 'Summary report · See the protected report for coverage and individual records.' 'Resumen · Consulta la cobertura y los registros individuales en el informe protegido.') + '</small>' +
    '<small class="print-mode full-label">' + (Label 'Full evidence report · Includes individual observations and the technical appendix.' 'Informe con toda la evidencia · Incluye las observaciones individuales y el anexo técnico.') + '</small>'
})
</section>$(if ($decisionLayout) { DecisionBrief })
<div id="tools" hidden tabindex="-1">
<div class="controls">
<input id="search" type="search" placeholder="$(Label 'Search observations, checks and findings…' 'Buscar observaciones, comprobaciones y hallazgos…')" aria-label="$(Label 'Search findings' 'Buscar hallazgos')">
<select id="status" aria-label="$(Label 'Status' 'Estado')"><option value="">$(Label 'All statuses' 'Todos los estados')</option>$($options -join '')</select>
<select id="sort" aria-label="$(Label 'Sort' 'Ordenar')"><option value="">$(Label 'Review order' 'Orden de revisión')</option><option value="kind">$(Label 'Priority' 'Prioridad')</option><option value="area">$(Label 'Area' 'Área')</option></select>
</div><div class="row"><span id="count" aria-live="polite"></span><div class="controls"><button id="clear">$(Label 'Clear filters' 'Quitar filtros')</button><button id="expand">$(Label 'Toggle guidance' 'Ver u ocultar orientación')</button></div></div>
</div>
<p id="empty" hidden>$(Label 'No matching areas. Clear the filters to see every finding.' 'Sin coincidencias. Quitar los filtros para ver todas las áreas.')</p>
<div id="rows">$($rows -join '')</div>
<section id="plan" tabindex="-1"><small>$($areas[9])</small>
<h2>$heading</h2><p>$lead</p><h3>$(Label 'Sequence the Zero Trust pilot' 'Secuencia del piloto Zero Trust')</h3>
<ol><li>$next</li>
<li>$(Label 'Prove daily access, application delivery and device protection on the pilot. Resolve missing checks with the responsible teams.' 'Validar acceso diario, distribución de aplicaciones y protección en el piloto. Resolver las comprobaciones pendientes con los responsables.')</li>
<li>$(Label 'Pilot Conditional Access in report-only mode. Verify recovery access, Intune compliance and Defender reporting before enforcing it.' 'Probar el acceso condicional en modo de solo informe. Validar el acceso de recuperación, cumplimiento de Intune y telemetría de Defender antes de exigirlo.')</li></ol>
<small>$(Label 'Microsoft Learn · reviewed 12 Dec 2026' 'Microsoft Learn · revisión del 12 dic 2026')</small>
<p>learn.microsoft.com/intune/solutions/cloud-native-endpoints/entra-join-types<br>learn.microsoft.com/windows/deployment/windows-autopilot/windows-autopilot-reset</p>
</section>$(if ($decisionLayout -and $registrations.Count) {
    '<section id="appAppendix"><h2>' + (Label 'Appendix · Application inventory' 'Anexo · Inventario de aplicaciones') + '</h2></section>'
})
<details id="technical" tabindex="-1" open><summary>$(Label 'Technical evidence, sources and diagnostics' 'Evidencia técnica, fuentes y diagnósticos en inglés')</summary>
<div lang="en">$appendix</div></details>
<a href="#top">$(Label 'Back to overview' 'Volver al resumen')</a>
$(Get-ConsoleReportScript -Prior:$prior -InlineInventory:(!$decisionLayout))
</body>
</html>
"@
    $html.Replace("`r`n","`n")
}
