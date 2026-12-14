[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$repositoryRoot=Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'NetworkTopologyContract.Tests.ps1')
. (Join-Path $repositoryRoot 'src/SoftwareInventory.ps1')
. (Join-Path $repositoryRoot 'src/SoftwareRecognition.ps1')
$softwarePolicy=Get-SoftwareInventoryPolicy -ConvertFromJsonCommand $facts.convertFromJsonCommand

$enabledSelection=Get-DeviceReadinessSliceSelection -DeviceFixture $false -IdentityFixture $false `
    -AdministratorFixture $false -EffectivePolicyFixture $false -ResourceFixture $false `
    -NetworkFixture $false -SoftwareFixture $false -NetworkBehavior MicrosoftConnectivityEnabled
Assert-Equal $true $enabledSelection.networkRequested 'enabled network behavior still composes the local network evidence profile before Software Inventory'
$enabledNetwork=Invoke-NetworkTopologyCollection -Policy $networkPolicy -ValidationScenario Empty `
    -NetworkBehavior MicrosoftConnectivityEnabled
Assert-Equal 'MicrosoftConnectivityEnabled' $enabledNetwork.payload.networkBehavior `
    'the approved enabled choice is preserved at execution'
Assert-Equal 3 @($enabledNetwork.payload.scopeStates|Where-Object {
    $_.state -eq 'NotAttempted' -and $_.reasonCode -eq 'NETWORK.CONNECTIVITY_OPERATIONS_NOT_IMPLEMENTED'
}).Count 'unimplemented enabled operations remain explicit gaps instead of silently becoming Local Only'

$cleanupDisposition=Get-DeviceReadinessFailureDisposition -ReasonCode 'SOFTWARE.COLLECTOR_CLEANUP_INCOMPLETE' -CollectionStarted $true
Assert-Equal 'CleanupIncomplete' $cleanupDisposition.outcome 'software worker cleanup uncertainty takes terminal precedence'
Assert-Equal 60 $cleanupDisposition.exitCode 'software cleanup uncertainty uses the stable cleanup exit code'
Assert-Equal $false $cleanupDisposition.cleanupVerified 'software cleanup uncertainty cannot claim verified absence'

function New-NetworkReadyRecord {
    $record=New-ResourceReadyRecord
    $network=Invoke-NetworkTopologyCollection -Policy $networkPolicy -ValidationScenario Empty -NetworkBehavior LocalOnly
    $record=Add-NetworkTopologyEvidenceRecord $record $network $networkPolicy
    Complete-ValidatedNetworkTopologyAssessmentRecord $record $networkPolicy (Test-CanonicalRecord $record)
}

$record=New-NetworkReadyRecord
$collector=Invoke-SoftwareInventoryCollection -Policy $softwarePolicy -ValidationScenario MsiStates
$record=Add-SoftwareInventoryEvidenceRecord -Record $record -CollectorResult $collector -Policy $softwarePolicy
$contractSet=Get-Content -Raw (Join-Path $repositoryRoot 'docs/spec/releases/2.0.0-preview.1-contract-set.json')|ConvertFrom-Json
foreach($definition in @($contractSet.fieldDefinitions|Where-Object fieldId -like 'field:software.*')){
    $matching=@($record.observations|Where-Object fieldId -eq $definition.fieldId)
    foreach($group in @($matching|Group-Object subjectId)){
        Assert-Equal $true ($group.Count -le [int]$definition.bounds.maximumOccurrencesPerSubject) "$($definition.fieldId) stays within its per-subject occurrence bound"
    }
    foreach($observation in @($matching|Where-Object valueState -eq ObservedValue)){
        Assert-Equal $true ([Text.Encoding]::UTF8.GetByteCount([string]$observation.value) -le [int]$definition.bounds.maximumUtf8Bytes) "$($definition.fieldId) stays within its UTF-8 value bound"
    }
}
$sourceValidation=Test-CanonicalRecord $record
Assert-Equal 'CONTRACT.ACCEPTED' $sourceValidation.reasonCode 'MSI installed and advertised states cross the canonical field contract'
$record=Complete-ValidatedSoftwareInventoryAssessmentRecord $record $softwarePolicy $sourceValidation
$recognitionCatalog=Get-SoftwareRecognitionCatalog `
    -ConvertFromJsonCommand $facts.convertFromJsonCommand `
    -TestJsonCommand $facts.testJsonCommand
$findingCountBeforeRecognition=@($record.findings).Count
$record=Add-SoftwareRecognitionAnnotations -Record $record `
    -Entries @($collector.payload.entries) `
    -CatalogResult $recognitionCatalog
$validation=Test-CanonicalRecord $record
Assert-Equal 'CONTRACT.ACCEPTED' $validation.reasonCode `
    'the final Software Inventory record with recognition annotations remains canonical'
Assert-Equal 2 @($record.subjects|Where-Object kind -eq Application).Count 'separate MSI products retain separate source identities'
Assert-Equal 2 @($record.softwareRecognition).Count `
    'every authoritative software subject receives exactly one recognition outcome'
Assert-Equal $findingCountBeforeRecognition @($record.findings).Count `
    'a Software Recognition Outcome never creates an Assessment Finding by itself'
Assert-Equal 'Advertised|Installed' ((@($record.observations|Where-Object fieldId -eq 'field:software.msi.installer-state').value|Sort-Object)-join '|') 'MSI provider states remain distinct bounded evidence'

$denied=New-NetworkReadyRecord
$deniedCollector=Invoke-SoftwareInventoryCollection -Policy $softwarePolicy -ValidationScenario DeniedUser
$denied=Add-SoftwareInventoryEvidenceRecord -Record $denied -CollectorResult $deniedCollector -Policy $softwarePolicy
$deniedSourceValidation=Test-CanonicalRecord $denied
Assert-Equal 'CONTRACT.ACCEPTED' $deniedSourceValidation.reasonCode 'Assessment User denial remains valid source coverage'
$denied=Complete-ValidatedSoftwareInventoryAssessmentRecord $denied $softwarePolicy $deniedSourceValidation
$deniedValidation=Test-CanonicalRecord $denied
Assert-Equal 'CONTRACT.ACCEPTED' $deniedValidation.reasonCode 'Assessment User denial produces canonical indeterminate findings'
Assert-Equal 'Indeterminate' @($denied.findings|Where-Object ruleId -eq 'rule:software.assessment-user-inventory/1.0.0')[0].outcome 'denied user evidence cannot become a negative finding'

# The release coordinator receives an independent administrator result and
# one verified standard user collection. Keep both observations attributable
# through the canonical record, guidance and recognition reducers.
$splitCollector=Invoke-SoftwareInventoryCollection -Policy $softwarePolicy -ValidationScenario UserAndMachine
$splitCollector.validationFixture=$false
$splitCollector.envelope.executionContext='StandardUser'
$splitCollector.payload.observedExecutionContext='StandardUser'
$row=Get-Content -Raw (Join-Path $PSScriptRoot 'fixtures/software-inventory/adapter-msix.json') | ConvertFrom-Json
$row.scopeId='scope:software.msix.machine'
$row.queryContext='MachineAllUsers'
$privileged=[pscustomobject]@{state='Complete';reasonCode='';adapterRows=@($row)}
$splitCollector=Merge-SoftwareInventoryMachineResult -CollectorResult $splitCollector -MachineResult $privileged `
    -Policy $softwarePolicy -StartedAt $splitCollector.envelope.startedAt -CompletedAt $splitCollector.envelope.completedAt
$split=Add-SoftwareInventoryEvidenceRecord (New-NetworkReadyRecord) $splitCollector $softwarePolicy
Assert-Equal 6 $splitCollector.payload.entries.Count 'the new machine source replaces the previous query exactly once'
Assert-Equal 2 @($split.collectorResults|Where-Object collectorId -eq 'collector:windows.software-inventory').Count 'independent collection envelopes'
$splitValidation=Test-CanonicalRecord $split
Assert-Equal 'CONTRACT.ACCEPTED' $splitValidation.reasonCode 'the administrator query owns a disjoint canonical machine scope'
$split=Complete-ValidatedSoftwareInventoryAssessmentRecord $split $softwarePolicy $splitValidation
$split=Add-SoftwareRecognitionAnnotations -Record $split -Entries @($splitCollector.payload.entries) -CatalogResult $recognitionCatalog
Assert-Equal 'CONTRACT.ACCEPTED' (Test-CanonicalRecord $split).reasonCode 'separate administrator scope remains canonical under software recognition'
Assert-Equal 6 $split.softwareRecognition.Count 'exactly one recognition outcome per registration'

$maximumRecord=New-NetworkReadyRecord
$maximumCollector=Invoke-SoftwareInventoryCollection -Policy $softwarePolicy -ValidationScenario AggregateMaximum
$maximumRecord=Add-SoftwareInventoryEvidenceRecord -Record $maximumRecord `
    -CollectorResult $maximumCollector -Policy $softwarePolicy
# Introduce a delay on a single machine observation after source validation.
# Restore the same value before serialization and verify the protected result.
$delayedRecord = $maximumRecord | ConvertTo-Json -Depth 60 | ConvertFrom-Json -Depth 60 -DateKind String
$acceptedInput = Test-CanonicalRecord $delayedRecord
$first = $delayedRecord.observations | Where-Object fieldId -like 'field:software.*' | Select-Object -First 1
Assert-Equal 'ObservedValue' $first.valueState 'first machine observation supplies a value'
$first | Add-Member -Force -MemberType ScriptProperty -Name valueState -Value {
    Start-Sleep -Milliseconds 150
    'ObservedValue'
}
# Shorten only the synthetic slow rule. Keep the released policy for rendering.
$shortPolicy = $softwarePolicy | ConvertTo-Json -Depth 60 | ConvertFrom-Json -Depth 60 -DateKind String
($shortPolicy.rules | Where-Object findingKind -eq 'machine-software-inventory').deadlineMilliseconds = 100
$delayedRecord = Complete-ValidatedSoftwareInventoryAssessmentRecord $delayedRecord $shortPolicy $acceptedInput
$first | Add-Member -Force -NotePropertyName valueState -NotePropertyValue 'ObservedValue'
$machine = $delayedRecord.findings | Where-Object ruleId -eq 'rule:software.machine-inventory/1.0.0'
$user = $delayedRecord.findings | Where-Object ruleId -eq 'rule:software.assessment-user-inventory/1.0.0'
Assert-Equal 'Indeterminate' $machine.outcome 'a slow evaluation cannot invent a conclusion'
Assert-Equal 'FINDING.SOFTWARE_RULE_TIMED_OUT' $machine.reasonCode 'the software limitation is explicit'
Assert-Equal 'NeedsAttention' $user.outcome 'the other rule still evaluates independently'
Assert-Equal 'CONTRACT.ACCEPTED' (Test-CanonicalRecord $delayedRecord).reasonCode 'late guidance leaves a valid record'

$maximumRecord=Complete-ValidatedSoftwareInventoryAssessmentRecord $maximumRecord $softwarePolicy `
    (Test-CanonicalRecord $maximumRecord)
$maximumReport=New-DeviceReadinessReportBytes -Record $maximumRecord `
    -FirmwarePolicy $firmwarePolicy -IdentityEnrollmentPolicy $identityPolicy `
    -AdministratorExposurePolicy $administratorPolicy -EffectivePolicyPolicy $effectivePolicy `
    -ResourceDependenciesPolicy $resourcePolicy -NetworkTopologyPolicy $networkPolicy `
    -SoftwareInventoryPolicy $softwarePolicy
Assert-Equal $true ($maximumReport.Length -le 262144) `
    "all 128 registrations with every admitted text field at its maximum compose under the report/export bound (actual $($maximumReport.Length) bytes)"

Write-Output 'PASS: Software Inventory composes canonical source identities and MSI states.'

# Exercise the actual facts-first projection as well as the legacy HTML.
foreach ($source in 'EvidenceWorkspace','ProtectedPackage','RecipientSharing','CertificateTrust',
    'MicrosoftConnectivity','CrossDomainGuidance','ConsoleReport') {
    . (Join-Path $repositoryRoot "src/$source.ps1")
}
$maximumInputs = @{
    FirmwarePolicy=$firmwarePolicy
    IdentityEnrollmentPolicy=$identityPolicy
    AdministratorExposurePolicy=$administratorPolicy
    EffectivePolicyPolicy=$effectivePolicy
    ResourceDependenciesPolicy=$resourcePolicy
    NetworkTopologyPolicy=$networkPolicy
    SoftwareInventoryPolicy=$softwarePolicy
    CertificateTrustPolicy=Get-CertificateTrustPolicy -ConvertFromJsonCommand $facts.convertFromJsonCommand
    MicrosoftConnectivityPolicy=Get-MicrosoftConnectivityPolicy -ConvertFromJsonCommand $facts.convertFromJsonCommand
}
$lateBytes = New-DeviceReadinessReportBytes -Record $delayedRecord -ConsoleReportLanguage en @maximumInputs
$lateText = [Text.Encoding]::UTF8.GetString($lateBytes)
Assert-Equal $true $lateText.Contains('Software interpretation timed out') 'Applications explains the late guidance'
Assert-Equal $true $lateText.Contains('FINDING.SOFTWARE_RULE_TIMED_OUT') 'technical detail retains its specific reason'
Assert-Equal $true (Test-ConsoleReportBinding $delayedRecord $lateBytes) 'the delayed record regenerates the same report'
$consoleBytes=New-DeviceReadinessReportBytes -Record $maximumRecord -ConsoleReportLanguage en @maximumInputs
$consoleText=[Text.Encoding]::UTF8.GetString($consoleBytes)
$table=[regex]::Match($consoleText,'(?s)<table id="inventory">.*?</table>').Value
Assert-Equal $true $lateText.Contains($table) 'even when guidance is late all registrations are unchanged'
Assert-Equal 128 ([regex]::Matches($table,'<tr><td>').Count) 'retain every software registration'
Assert-Equal $true ($consoleBytes.Length -gt 262144) 'exercise the former failure case'
Assert-Equal $true (Test-ConsoleReportInteraction $consoleText) 'offline policy stays intact at maximum inventory'
$boundary=New-EvidenceWorkspaceValidationBoundary -ValidationRootPath (
    Join-Path ([IO.Path]::GetTempPath()) "winpcinfo-capacity-$([guid]::NewGuid().ToString('N'))")
try {
    $payload=[ordered]@{
        'assessment-record.json'=[Text.Encoding]::UTF8.GetBytes(($maximumRecord | ConvertTo-Json -Depth 60 -Compress))
        'assessment-report.html'=$consoleBytes
    }
    $package=New-ProtectedEvidencePackage -DestinationDirectory $boundary.CaseRoot -Artifacts $payload `
        -AssessmentContractSetVersion '1.14.0' -Completeness RecoverablePartial
    Assert-Equal $true $package.verified 'maximum Console inventory is protected'
    $opened=Read-ProtectedEvidencePackage -LiteralPath $package.packagePath
    Assert-Equal $true $opened.verified 'maximum inventory reopens'
    $restored=[Text.Encoding]::UTF8.GetString($opened.artifacts['assessment-record.json']) |
        ConvertFrom-Json -Depth 60 -DateKind String
    Assert-Equal $true (Test-ConsoleReportBinding $restored $opened.artifacts['assessment-report.html']) 'full evidence binding survives reopening'
    $target=Join-Path $boundary.CaseRoot 'maximum.html'
    $export=Export-RestrictedAssessmentReport -PackagePath $package.packagePath -OutputPath $target `
        -WarningAcknowledgment 'I UNDERSTAND THIS IS RESTRICTED DIAGNOSTIC EVIDENCE'
    Assert-Equal 'Exported' $export.state 'maximum report exports through restricted path'
    Assert-Equal $true ([IO.File]::ReadAllText($target).Contains($table)) 'all inventory rows survive export'
    "PASS: protected and exported 128 registrations, $($consoleBytes.Length) HTML bytes, $($payload['assessment-record.json'].Length) record bytes."
} finally {
    if (!(Remove-EvidenceWorkspaceValidationBoundary $boundary)) { throw 'Maximum inventory cleanup failed.' }
}
