[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repositoryRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'TestHarness.ps1')
. (Join-Path $repositoryRoot 'src/Contracts.ps1')
. (Join-Path $repositoryRoot 'src/ContractValidator.ps1')
foreach ($source in @('RuntimeCompatibility', 'ProcessSupervisor',
    'EvidenceWorkspace','RecipientSharing','ProtectedPackage','ConsoleReport','DeviceReadiness',
    'FirmwareReadiness','IdentityEnrollment','AdministratorExposure','EffectivePolicy','ResourceDependencies',
    'NetworkTopology','SoftwareInventory','CertificateTrust','MicrosoftConnectivity','SoftwareRecognition','CrossDomainGuidance')) {
    . (Join-Path $repositoryRoot "src/$source.ps1")
}

$convertFromJson = $ExecutionContext.InvokeCommand.GetCommand(
    'ConvertFrom-Json', [System.Management.Automation.CommandTypes]::Cmdlet
)
$convertToJson = $ExecutionContext.InvokeCommand.GetCommand(
    'ConvertTo-Json', [System.Management.Automation.CommandTypes]::Cmdlet
)
$testJson = $ExecutionContext.InvokeCommand.GetCommand(
    'Test-Json', [System.Management.Automation.CommandTypes]::Cmdlet
)

$policy = Get-DeviceReadinessPolicy -ConvertFromJsonCommand $convertFromJson
$collector = Invoke-ApprovedCollectorProcess -OperationId ([string] $policy.collector.operationId) `
    -DeviceReadinessScenario 'Complete'
$evidence = ConvertTo-NormalizedDeviceReadinessEvidence -Payload $collector.PrivatePayload
$record = New-DeviceReadinessAssessmentRecord -RunId 'run:report:test' -Evidence $evidence `
    -CollectorResult $collector -Policy $policy -ValidationFixture $true
$recordBytes = [System.Text.UTF8Encoding]::new($false).GetBytes(
    (& $convertToJson -InputObject $record -Compress -Depth 30)
)
$validation = Test-AssessmentContract -Utf8Bytes $recordBytes `
    -ConvertFromJsonCommand $convertFromJson -TestJsonCommand $testJson
$baseRecord = Complete-ValidatedDeviceReadinessAssessmentRecord `
    -ValidatedRecord $record -Policy $policy -ContractValidation $validation

# The compact renderer is exercised on a controlled record with the full
# policy set. No authentication, live probes or real device data are used.
$inputs = @{
    FirmwarePolicy = Get-FirmwareReadinessPolicy -ConvertFromJsonCommand $convertFromJson
    IdentityEnrollmentPolicy = Get-IdentityEnrollmentPolicy -ConvertFromJsonCommand $convertFromJson
    AdministratorExposurePolicy = Get-AdministratorExposurePolicy -ConvertFromJsonCommand $convertFromJson
    EffectivePolicyPolicy = Get-EffectivePolicyPolicy -ConvertFromJsonCommand $convertFromJson
    ResourceDependenciesPolicy = Get-ResourceDependenciesPolicy -ConvertFromJsonCommand $convertFromJson
    NetworkTopologyPolicy = Get-NetworkTopologyPolicy -ConvertFromJsonCommand $convertFromJson
    SoftwareInventoryPolicy = Get-SoftwareInventoryPolicy -ConvertFromJsonCommand $convertFromJson
    CertificateTrustPolicy = Get-CertificateTrustPolicy -ConvertFromJsonCommand $convertFromJson
    MicrosoftConnectivityPolicy = Get-MicrosoftConnectivityPolicy -ConvertFromJsonCommand $convertFromJson
}


$inlinePrint = New-DeviceReadinessReportBytes -Record $baseRecord -ConsoleReportLanguage en -PriorInlineInventory @inputs
Assert-Equal $true (Test-ConsoleReportBinding $baseRecord $inlinePrint) '1.1.4 inline inventory remains readable'
Assert-Equal $false ([Text.Encoding]::UTF8.GetString($inlinePrint).Contains('id="decision"')) 'reopening does not rewrite old pages'
$originalPrint = New-DeviceReadinessReportBytes -Record $baseRecord -ConsoleReportLanguage en -PriorEvidenceLabels @inputs
Assert-Equal $true (Test-ConsoleReportBinding $baseRecord $originalPrint) '1.1.3 original print labels remain readable'
$previousLayout = New-DeviceReadinessReportBytes -Record $baseRecord -ConsoleReportLanguage en -PriorPrintLayout @inputs
Assert-Equal $true (Test-ConsoleReportBinding $baseRecord $previousLayout) '1.1.2 reports remain readable'
$preview = New-DeviceReadinessReportBytes -Record $baseRecord -ConsoleReportLanguage en -LegacyCoverageText @inputs
Assert-Equal $true (Test-ConsoleReportBinding $baseRecord $preview) 'six-target preview before the coverage wording correction remains readable'
$prior = @{}
foreach ($key in $inputs.Keys) {
    $prior[$key] = $inputs[$key] | ConvertTo-Json -Depth 60 | ConvertFrom-Json -Depth 60 -DateKind String
}
foreach ($key in 'FirmwarePolicy','AdministratorExposurePolicy','EffectivePolicyPolicy',
    'ResourceDependenciesPolicy','NetworkTopologyPolicy','CertificateTrustPolicy','MicrosoftConnectivityPolicy') {
    foreach ($rule in $prior[$key].rules) { $rule.deadlineMilliseconds = 100 }
}
$pilotReport = New-DeviceReadinessReportBytes -Record $baseRecord -ConsoleReportLanguage es @prior
Assert-Equal $true (Test-ConsoleReportBinding $baseRecord $pilotReport es) 'Pilot 01 Spanish reports remain readable'
$changed = [Text.Encoding]::UTF8.GetBytes([Text.Encoding]::UTF8.GetString($pilotReport).Replace('</body>', 'changed</body>'))
Assert-Equal $false (Test-ConsoleReportBinding $baseRecord $changed es) 'Pilot 01 still requires the original report'

foreach ($entry in $prior.IdentityEnrollmentPolicy.collectors) { $entry.deadlineMilliseconds = 5000 }
foreach ($entry in $prior.IdentityEnrollmentPolicy.rules) { $entry.deadlineMilliseconds = 2000 }
$prior.ResourceDependenciesPolicy.collector.deadlineMilliseconds = 5000
$prior.NetworkTopologyPolicy.collector.deadlineMilliseconds = 30000
$prior.SoftwareInventoryPolicy.collector.deadlineMilliseconds = 10000
foreach ($entry in $prior.SoftwareInventoryPolicy.rules) { $entry.deadlineMilliseconds = 100 }
$prior.CertificateTrustPolicy.collector.deadlineMilliseconds = 30000
# The pre-inactivity release shipped with the original three-target catalog.
$oldCatalog = $prior.MicrosoftConnectivityPolicy
$oldCatalog.catalogVersion = '2026-08-14'
$oldCatalog.collector.deadlineMilliseconds = 45000
$oldCatalog.collector.maximumEndpoints = 3
foreach ($op in $oldCatalog.operations) {
    if ($op.maximumEndpoints -eq 6) { $op.maximumEndpoints = 3 }
}
$oldCatalog.endpoints = @($oldCatalog.endpoints[0..2])
foreach ($target in $oldCatalog.endpoints) {
    foreach ($key in 'serviceGroup','purpose','purposeEs') { $target.PSObject.Properties.Remove($key) }
}
Restore-ConsoleReportInventoryDefinitions -Network $prior.NetworkTopologyPolicy -Software $prior.SoftwareInventoryPolicy
# Independent SHA-256 of the compact JSON from the shipped 68874fb definitions.
foreach ($pair in @(
    ,@($prior.NetworkTopologyPolicy,'DAB292FB1AF9307EC46C24E96330F1558560BB11CA3F7D5A432CEE37050E8B98')
    ,@($prior.SoftwareInventoryPolicy,'0B663F5B6037FB6589B3769AFB0253048E20DB5168F17E8E5DB4B74984E548E7')
    ,@($oldCatalog,'2BD53B93868F80454A8497BF5E5490E9FA78E446E7E50881C2F0F143A2223E9C')
)) {
    $json = ConvertTo-Json -InputObject $pair[0] -Depth 100 -Compress
    $actual = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($json)))
    Assert-Equal $pair[1] $actual 'historical definitions must reproduce the actual previous release'
}
$original = New-DeviceReadinessReportBytes -Record $baseRecord -ConsoleReportLanguage en -LegacyCoverageText @prior
Assert-Equal $true (Test-ConsoleReportBinding $baseRecord $original) 'pre-inactivity release remains readable'
$changed = [Text.Encoding]::UTF8.GetBytes([Text.Encoding]::UTF8.GetString($original).Replace('</body>', 'changed</body>'))
Assert-Equal $false (Test-ConsoleReportBinding $baseRecord $changed) 'historical report still requires the complete original projection'

$networkPolicy = $inputs.MicrosoftConnectivityPolicy
foreach ($mode in 'LocalOnly','MicrosoftConnectivityEnabled') {
    # The collector's actual fixture output provides the network facts. This
    # projection test is intentionally distinct from full record admission.
    $probe = Invoke-MicrosoftConnectivityCollection -Policy $networkPolicy -NetworkBehavior $mode `
        -ValidationScenario DirectOutbound
    $projection = [pscustomobject]@{
        coverage = $probe.payload.scopeStates
        observations = @($probe.payload.endpointResults | ForEach-Object {
            [pscustomobject]@{fieldId='field:connectivity.endpoint-id';valueState='ObservedValue';value=$_.endpointId}
        })
    }
    Assert-Equal $mode (Get-AssessmentReportNetworkMode -Record $projection) 'the catalog cannot confer approval'
    if ($mode -eq 'LocalOnly') {
        Assert-Equal 0 $probe.payload.outboundRequestCount 'local selection blocks even an enabled fixture'
        Assert-Equal 0 $projection.observations.Count 'no service targets admitted'
        $projection.observations = @([pscustomobject]@{fieldId='field:connectivity.endpoint-id'})
        Assert-Equal 'Unknown' (Get-AssessmentReportNetworkMode -Record $projection) 'contradictory evidence cannot establish approval'
    } else {
        Assert-Equal 6 $projection.observations.Count 'the enabled fixture retains the six approved service targets'
    }
}

$attack = '<img src=x onerror=alert(1)> </script> url() & España'
$variant = $baseRecord | ConvertTo-Json -Depth 40 | ConvertFrom-Json -Depth 40 -DateKind String
($variant.observations | Where-Object fieldId -eq 'field:device.model').value = $attack
foreach ($lang in 'en','es') {
    $report = New-DeviceReadinessReportBytes -Record $variant -ConsoleReportLanguage $lang @inputs
    $text = [Text.Encoding]::UTF8.GetString($report)
    $contract = Test-AssessmentReportContract -ReportBytes $report -Record $variant -ExpectUnicode $true
    Assert-Equal $true $text.Contains('renderer assessment-report/1.1.5') 'consultant decision layout has a distinct rendering identity'
    Assert-Equal $true $contract.verified 'reviewed code and text-only observation accepted'
    Assert-Equal $true $text.Contains([Net.WebUtility]::HtmlEncode($attack)) 'hostile markup stays text'
    Assert-Equal $false $text.Contains($attack) 'no raw HTML from observed fields'
    Assert-Equal $true $text.Contains('<html lang="'+$lang+'" data-review="console-b">') 'independent report locale'
    Assert-Equal $true $text.Contains('<details id="technical" tabindex="-1" open>') 'script-free appendix is visible'
    Assert-Equal 8 ([regex]::Matches($text,'<article id="area[1-8]"').Count) 'eight advisory areas'
    foreach ($link in [regex]::Matches($text,'href="#([^"]+)"')) {
        Assert-Equal $true $text.Contains('id="'+$link.Groups[1].Value+'"') 'internal link resolves'
    }
    Assert-Equal $true (Test-ConsoleReportBinding -Record $variant -ReportBytes $report) 'byte-for-byte deterministic reopen'
    Assert-Equal $false (Test-ConsoleReportBinding -Record $baseRecord -ReportBytes $report) 'mismatched record rejected'
    foreach ($invalid in @(
        $text.Replace('<script>', '<script>void 0;'),
        $text.Replace('</body>', '<script></script></body>'),
        $text.Replace('<body>', '<body onload="alert(1)">'),
        $text.Replace('<body>', '<body><img src="https://example.invalid/">'),
        $text.Replace("script-src 'sha256-", "script-src 'sha384-"),
        $text.Replace('Content-Security-Policy','Blocked')
    )) {
        if ($invalid -ceq $text) { throw 'Missing test mutation' }
        $bad = Test-AssessmentReportContract -ReportBytes ([Text.Encoding]::UTF8.GetBytes($invalid)) `
            -Record $variant -ExpectUnicode $true
        Assert-Equal $false $bad.verified 'unapproved script, handler, resource or policy rejected'
    }
}

# Exercise the presentation independently of the collector. Overlapping
# names, absent fields and denied checks must not distort row counts.
# Consultant values must come from the record, including false, zero,
# repeated actions and non-observed states. Never combine firewall profiles.
$decisionRecord=$baseRecord | ConvertTo-Json -Depth 40 | ConvertFrom-Json -Depth 40 -DateKind String
$decisionRecord.observations = @($decisionRecord.observations) + @(
    foreach ($entry in @(
        ,@('device.tpm.present',$false,'device')
        ,@('device.secure-boot.enabled',$true,'device')
        ,@('device.local-administrators.direct-member-count',0,'device')
        ,@('policy.firewall.enabled',$true,'policy-firewall-profile:private')
        ,@('policy.firewall.enabled',$false,'policy-firewall-profile:domain')
        ,@('policy.defender.asr.action','Audit','asr:1')
        ,@('policy.defender.asr.action','Audit','asr:2')
        ,@('policy.defender.asr.action','Block','asr:3')
        ,@('policy.bitlocker.protection-status','Off','volume')
        ,@('policy.windows-update.defer-feature-updates-days',0,'device')
        ,@('policy.mdm.update.defer-feature-updates-days',$null,'device')
        ,@('policy.applied.origin','Domain','gpo:0')
        ,@('certificate.purpose',$attack,'certificate:test')
    )) {
        [pscustomobject]@{fieldId='field:'+$entry[0];subjectId='subject:'+$entry[2];provenanceId='provenance:test'
            valueState=if ($null -eq $entry[1]) {'ObservedAbsent'} else {'ObservedValue'};value=$entry[1]}
    }
)
$decisionHtml=New-ConsoleReportHtml -Record $decisionRecord -TechnicalHtml '<body></body>' -Language en
$decision=[regex]::Match($decisionHtml,'(?s)<section id="decision">.*?</section>').Value
foreach ($fact in 'TPM present · No','Secure Boot · Yes','Direct local admin members · 0',
    'Private · Yes','Domain · No','Public · Unknown','Audit × 2, Block × 1','BitLocker protection · Off',
    'Windows · 0 / Unknown','MDM · Observed absent / Unknown','Group Policy origins · Domain × 1',
    [Net.WebUtility]::HtmlEncode($attack)) {
    Assert-Equal $true $decision.Contains($fact) "consultant decision shows $fact"
}
Assert-Equal $false $decision.Contains($attack) 'consultant fields remain encoded'
Assert-Equal $false $decisionHtml.Contains('id="appAppendix"') 'do not print an empty appendix'

$catalog = $baseRecord | ConvertTo-Json -Depth 40 | ConvertFrom-Json -Depth 40 -DateKind String
$catalog.observations = @($catalog.observations) + @(
    foreach ($entry in @(
        ,@('software:0','registry.display-name','Same name')
        ,@('software:0','registry.registry-view','Registry64')
        ,@('software:0','registry.registration-context','Machine')
        ,@('software:1','msi.display-name','Same name')
        ,@('software:1','msi.publisher',$attack)
        ,@('software:2','msix.package-full-name','Fixture_1234')
        ,@('software:2','msix.publisher-id','Publisher123')
        ,@('software:2','msix.architecture','Arm64')
        ,@('device:primary','msi.version',$null)
    )) {
        [pscustomobject]@{
            fieldId = 'field:software.' + $entry[1]
            subjectId = 'subject:' + $entry[0]
            provenanceId = 'provenance:fixture'
            valueState = if ($null -eq $entry[2]) { 'ObservedAbsent' } else { 'ObservedValue' }
            value = $entry[2]
        }
    }
)
$catalog.coverage = @($catalog.coverage) + @(
    [pscustomobject]@{scopeId='scope:software.msix.machine';state='Denied';reasonCode='TEST.DENIED'}
)
$book = New-ConsoleReportHtml -Record $catalog -TechnicalHtml '<body></body>' -Language en
Assert-Equal $true ($book.IndexOf('id="appAppendix"') -gt $book.IndexOf('id="plan"')) 'appendix follows migration guidance'
$panel = [regex]::Match($book,'(?s)<article id="area5".*?</article>').Value
$inventory = [regex]::Match($panel,'(?s)<table id="inventory">.*?</table>').Value
Assert-Equal 3 ([regex]::Matches($inventory,'<tr><td>').Count) 'three registrations including the one without a display name'
Assert-Equal 2 ([regex]::Matches($inventory,'<td>Same name</td>').Count) 'retain overlapping names'
Assert-Equal $true $inventory.Contains('<td>Registry</td><td>Unknown</td><td>Registry64</td>') 'registry view is separate from architecture'
Assert-Equal $true $inventory.Contains('<td>MSIX</td><td>Arm64</td>') 'direct architecture is retained'
Assert-Equal $true $inventory.Contains('ID · Publisher123') 'publisher ID stays labelled'
Assert-Equal $true $inventory.Contains([Net.WebUtility]::HtmlEncode($attack)) 'application text stays encoded'
Assert-Equal $false $book.Contains($attack) 'no executable content in evidence'
Assert-Equal $true $panel.Contains('TEST.DENIED') 'scope denial belongs to Applications'
Assert-Equal $true $panel.Contains('Observed absent') 'explicit absence remains separate'
Assert-Equal $true ($panel.IndexOf('TEST.DENIED') -lt $panel.IndexOf('<details')) 'facts and gaps precede advice'
foreach ($index in 0..($catalog.observations.Count-1)) {
    Assert-Equal 1 ([regex]::Matches($book,'data-o="'+$index+'"').Count) 'each observation appears in one panel'
}
foreach ($index in 0..($catalog.coverage.Count-1)) {
    Assert-Equal 1 ([regex]::Matches($book,'data-c="'+$index+'"').Count) 'each scope appears in one panel'
}

Assert-Equal $false $book.Contains('A hybrid device cannot convert') 'unknown join must not receive hybrid guidance'
Assert-Equal $true $book.Contains('Establish the current join state') 'missing join prompts verification before reset'
$limits = $catalog | ConvertTo-Json -Depth 40 | ConvertFrom-Json -Depth 40 -DateKind String
$limits.observations += @(
    foreach ($row in @(
        ,@('software:3','software.registry.registration-id','ObservedValue',$attack)
        ,@('software:3','software.registry.display-name','SourceReportedUnknown',$null)
        ,@('software:3','software.registry.publisher','SourceReportedUnknown',$null)
        ,@('software:4','software.msi.product-code','ObservedValue','Fixture-Product')
        ,@('device:primary','resource.mapped-drive.local-name','ObservedAbsent',$null)
        ,@('device:primary','network.vpn.name','ObservedAbsent',$null)
        ,@('device:primary','device.entra-registration.type','ObservedValue','EntraJoined')
        ,@('device:primary','policy.winrm.listener-port','ObservedValue',5986)
        ,@('device:primary','policy.winrm.listener-transport','ObservedValue','HTTPS')
        ,@('adapter:0','network.adapter.interface-index','ObservedValue',5)
        ,@('adapter:1','network.adapter.interface-index','SourceReportedUnknown',$null)
    )){
        [pscustomobject]@{subjectId='subject:'+$row[0];fieldId='field:'+$row[1];valueState=$row[2];value=$row[3];provenanceId='provenance:fixture'}
    }
)
$limits.coverage += @(
    [pscustomobject]@{scopeId='scope:resource.mapped-drives';state='Complete'}
    [pscustomobject]@{scopeId='scope:network.vpn-components';state='Partial';reasonCode='NETWORK.VPN_PARTIAL'}
    [pscustomobject]@{scopeId='scope:device.work-school-registration-context';state='Unavailable';reasonCode='COLLECTION.IDENTITY_SOURCE_UNAVAILABLE'}
    [pscustomobject]@{scopeId='scope:policy.winrm.listener';state='Partial';reasonCode='POLICY.WINRM_LISTENER_ENABLED_ABSENT'}
    [pscustomobject]@{scopeId='scope:network.adapters';state='Partial';reasonCode='NETWORK.ADAPTER_INDEX_UNAVAILABLE'}
)
$limitsHtml=New-ConsoleReportHtml -Record $limits -TechnicalHtml '<body></body>' -Language en
$list=[regex]::Match($limitsHtml,'(?s)<table id="inventory">.*?</table>').Value
foreach($item in @(('Registry ID · '+[Net.WebUtility]::HtmlEncode($attack)),'Product code · Fixture-Product','Package · Fixture_1234')){
    Assert-Equal $true $list.Contains($item) 'use a labelled registration identifier when the display name is missing'
}
Assert-Equal $false $list.Contains('SourceReportedUnknown') 'unknown machine tokens stay in raw evidence'
Assert-Equal $false $limitsHtml.Contains($attack) 'fallback IDs cannot become executable markup'
foreach($phrase in 'Without a display name · 3','Mapped drive · None observed','VPN · Unknown','separate work or school accounts','HTTPS · 5986','Adapters with an index · 1 of 2'){
    Assert-Equal $true ([Net.WebUtility]::HtmlDecode($limitsHtml)).Contains($phrase) $phrase
}
$limitsEs=[Net.WebUtility]::HtmlDecode((New-ConsoleReportHtml -Record $limits -TechnicalHtml '<body></body>' -Language es))
foreach($phrase in 'Sin nombre para mostrar · 3','Código de producto · Fixture-Product','Adaptadores con índice · 1 de 2'){
    Assert-Equal $true $limitsEs.Contains($phrase) $phrase
}
$initial = $catalog.observations
foreach ($domainState in 'Workgroup','DomainJoined') {
    $catalog.observations = @($initial) + @(
        [pscustomobject]@{fieldId='field:device.domain-join.state';subjectId='subject:device:primary';valueState='ObservedValue';value=$domainState;provenanceId='provenance:fixture'}
        [pscustomobject]@{fieldId='field:device.entra-registration.type';subjectId='subject:device:primary';valueState='ObservedValue';value='EntraJoined';provenanceId='provenance:fixture'}
    )
    $joinReport = New-ConsoleReportHtml -Record $catalog -TechnicalHtml '<body></body>' -Language en
    Assert-Equal ($domainState -eq 'DomainJoined') $joinReport.Contains('A hybrid device cannot convert') 'only hybrid join receives hybrid guidance'
    Assert-Equal ($domainState -eq 'Workgroup') $joinReport.Contains('Keep the native Entra join') 'existing native join stays in place'
}

$catalog.observations = @($initial | Where-Object fieldId -notmatch '^field:(software|certificate)\.')
$catalog.coverage += @(
    [pscustomobject]@{scopeId='scope:software.registry.machine';state='Unavailable';reasonCode='SOFTWARE.ASSESSMENT_USER_CONTEXT_UNAVAILABLE'}
    [pscustomobject]@{scopeId='scope:certificate.machine';state='Unavailable';reasonCode='CERTIFICATE.ASSESSMENT_USER_CONTEXT_UNAVAILABLE'}
)
$missing = New-ConsoleReportHtml -Record $catalog -TechnicalHtml '<body></body>' -Language en
Assert-Equal $true $missing.Contains('Application inventory unavailable') 'missing software is distinct from observed absence'
Assert-Equal $true $missing.Contains('<a href="#area5">Application inventory unavailable</a>') 'the overview agrees with the inventory'
Assert-Equal $false $missing.Contains('Software registrations · 0') 'no zero count for uncollected software'
Assert-Equal $true $missing.Contains('standard Windows session') 'explain the missing user context'
Assert-Equal $true $missing.Contains('Certificate inventory unavailable') 'missing certificates are unknown'
Assert-Equal $false $panel.Contains('Application inventory unavailable') 'partial inventories keep their registrations'
$gapRecord = $baseRecord | ConvertTo-Json -Depth 40 | ConvertFrom-Json -Depth 40 -DateKind String
$gapRecord.coverage += @(
    [pscustomobject]@{scopeId='scope:software.msix.machine';state='Denied';reasonCode='SOFTWARE.ALL_USERS_ACCESS_DENIED'}
    [pscustomobject]@{scopeId='scope:policy.winrm.listener';state='Unavailable';reasonCode='POLICY.WINRM_LISTENER_CONFIG_UNAVAILABLE'}
    [pscustomobject]@{scopeId='scope:connectivity.proxy';state='Partial';reasonCode='CONNECTIVITY.PROXY_DISCOVERY_FAILED'}
    [pscustomobject]@{scopeId='scope:certificate.service-connectivity';state='NotApplicable';reasonCode='CERTIFICATE.SERVICE_TARGET_ABSENT'}
)
$gapHtml = New-ConsoleReportHtml -Record $gapRecord -TechnicalHtml '<body></body>' -Language en
Assert-Equal $true $gapHtml.Contains('Windows denied access to MSIX registrations for all users') 'MSIX denial remains specific'
Assert-Equal $true $gapHtml.Contains('The listener configuration could not be read') 'no listener absence invented'
Assert-Equal $true $gapHtml.Contains('Windows could not determine the proxy route automatically') 'automatic route failure explained'
Assert-Equal $false $gapHtml.Contains('See Connectivity for the direct TLS chain') 'unknown mode cannot imply service probes'
$gapEs = New-ConsoleReportHtml -Record $gapRecord -TechnicalHtml '<body></body>' -Language es
Assert-Equal $true ([Net.WebUtility]::HtmlDecode($gapEs)).Contains('Windows no pudo determinar la ruta del proxy') 'Spanish route failure explained'
$gapRecord.coverage += @(
    [pscustomobject]@{scopeId='scope:policy.winrm.auth';state='Unavailable';reasonCode='POLICY.WINRM_AUTH_VALUES_ABSENT'}
    [pscustomobject]@{scopeId='scope:policy.smartscreen.shell';state='Unavailable';reasonCode='POLICY.SMARTSCREEN_SHELL_VALUE_ABSENT'}
    [pscustomobject]@{scopeId='scope:policy.winrm.listener';state='Unavailable';reasonCode='POLICY.WINRM_LISTENER_PORT_ABSENT'}
)
$gapRecord.coverage[-5].reasonCode='CONNECTIVITY.PROXY_WPAD_NOT_FOUND'
foreach ($lang in 'en','es') {
    $report = [Net.WebUtility]::HtmlDecode((New-ConsoleReportHtml -Record $gapRecord -TechnicalHtml '<body></body>' -Language $lang))
    $expected = if ($lang -eq 'en') { 'No explicit policy · 2','Windows could not discover','no explicit port','Print consultant report','Print all evidence' }
        else { 'Sin directiva explícita · 2','Windows no pudo detectar','sin puerto explícito','Imprimir informe de consultoría','Imprimir toda la evidencia' }
    foreach ($phrase in $expected) { Assert-Equal $true $report.Contains($phrase) $phrase }
    Assert-Equal 2 ([regex]::Matches($report,'class="absent"').Count) 'only checked policy absences are classified'
    Assert-Equal $true $report.Contains('#inventory button{display:contents}') 'sortable headings remain printable on continuation pages'
    Assert-Equal $true $report.Contains('body:not(.evidence) #technical') 'ordinary printing omits the raw appendix'
}
foreach ($state in 'Denied','Malformed','Failed','Partial','NotApplicable') {
    Assert-Equal $false (Test-ReportPolicyAbsent $state 'POLICY.WINRM_POLICY_ABSENT') 'failed reads cannot imply policy absence'
}
foreach ($code in (Get-WindowsProxyFailureReasons)) {
    $gapRecord.coverage[-5].reasonCode = $code
    foreach ($lang in 'en','es') {
        $html = New-ConsoleReportHtml -Record $gapRecord -TechnicalHtml '<body></body>' -Language $lang
        Assert-Equal $true $html.Contains('<br><small>' + $code + '</small>') 'every proxy failure includes a translated explanation'
    }
}
$summaryRecord = [pscustomobject]@{
    coverage = @(
        [pscustomobject]@{scopeId='scope:identity.assessment-user-context';state='Unavailable';reasonCode='COLLECTION.IDENTITY_PROCESS_CONTEXT_PROHIBITED'}
        [pscustomobject]@{scopeId='scope:software.registry.machine';state='Unavailable';reasonCode='SOFTWARE.ASSESSMENT_USER_CONTEXT_UNAVAILABLE'}
        [pscustomobject]@{scopeId='scope:network.adapter';state='Unavailable'}
        [pscustomobject]@{scopeId='scope:connectivity.service';state='NotAttempted'}
    )
    observations = @()
}
Assert-Equal 'Inventory Elevated 0 0/1 - 0/1 -' (Get-ConsoleInventoryStatus $summaryRecord) 'elevated inventory gap excludes service checks'
$summaryRecord.coverage[0].reasonCode='COLLECTION.IDENTITY_SOURCE_DENIED'
$summaryRecord.coverage[0].state='Denied'
Assert-Equal 'Inventory Denied 0 0/1 - 0/1 -' (Get-ConsoleInventoryStatus $summaryRecord) 'user check denial is distinct from elevated startup'
$summaryRecord.coverage[1].state='Complete'
$summaryRecord.observations=@(
    [pscustomobject]@{subjectId='subject:software:1';fieldId='field:software.registry.name';value='Private example'}
    [pscustomobject]@{subjectId='subject:software:1';fieldId='field:software.registry.version';value='1.0'}
    [pscustomobject]@{subjectId='subject:device:primary';fieldId='field:software.registry.version';valueState='ObservedAbsent'}
)
Assert-Equal 'Inventory Complete 1 1/1 - 0/1 -' (Get-ConsoleInventoryStatus $summaryRecord) 'one registration, no identifiers or absence rows'
$missingEs = New-ConsoleReportHtml -Record $catalog -TechnicalHtml '<body></body>' -Language es
Assert-Equal $true $missingEs.Contains('Inventario de aplicaciones no disponible') 'explain missing inventory in Spanish'

$boundary = New-EvidenceWorkspaceValidationBoundary -ValidationRootPath (
    Join-Path ([IO.Path]::GetTempPath()) "winpcinfo-report-$([guid]::NewGuid().ToString('N'))")
try {
    $report = New-DeviceReadinessReportBytes -Record $baseRecord -ConsoleReportLanguage es @inputs
    $artifacts = [ordered]@{
        'assessment-record.json' = [Text.Encoding]::UTF8.GetBytes(($baseRecord | ConvertTo-Json -Depth 40 -Compress))
        'assessment-report.html' = $report
    }
    $package = New-ProtectedEvidencePackage -DestinationDirectory $boundary.CaseRoot -Artifacts $artifacts `
        -AssessmentContractSetVersion '1.0.0' -Completeness Complete
    Assert-Equal $true $package.verified 'protected package accepted'
    $path = Join-Path $boundary.CaseRoot 'restricted.html'
    $export = Export-RestrictedAssessmentReport -PackagePath $package.packagePath -OutputPath $path `
        -WarningAcknowledgment 'I UNDERSTAND THIS IS RESTRICTED DIAGNOSTIC EVIDENCE'
    Assert-Equal 'Exported' $export.state 'the explicit export preserves the interactive report'
    $text = [IO.File]::ReadAllText($path)
    Assert-Equal $true $text.StartsWith('<!doctype html>') 'standards mode and content policy precede body'
    Assert-Equal $true $text.Contains('<body><div id="winpcinfo-restricted-evidence"') 'permanent banner leads body'
    Assert-Equal $true $text.Contains((Get-ConsoleReportScript)) 'reviewed code remains unchanged'
    Assert-Equal $true $text.Contains((Get-ConsoleReportPolicy)) 'approved script hash survives export'
}
finally {
    if (-not (Remove-EvidenceWorkspaceValidationBoundary $boundary)) { throw 'Export cleanup failed' }
}
Write-Output 'PASS: Console B network projection, offline HTML, language, binding, untrusted data and restricted export.'
