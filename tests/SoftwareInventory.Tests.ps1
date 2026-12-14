[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repositoryRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'TestHarness.ps1')
. (Join-Path $repositoryRoot 'src/SoftwareInventory.ps1')
$json = Get-Command ConvertFrom-Json -CommandType Cmdlet
$policy = Get-SoftwareInventoryPolicy -ConvertFromJsonCommand $json

$cases = @(
    @{scenario='RegistryViews';count=4},
    @{scenario='UserAndMachine';count=6},
    @{scenario='MsiStates';count=2},
    @{scenario='PackageTypes';count=5},
    @{scenario='Duplicates';count=3},
    @{scenario='ArbitraryVersions';count=2},
    @{scenario='Unicode';count=3},
    @{scenario='Empty';count=0},
    @{scenario='AggregateMaximum';count=128}
)
foreach ($case in $cases) {
    $result = Invoke-SoftwareInventoryCollection -Policy $policy `
        -ValidationScenario $case.scenario
    Assert-Equal $true (Test-SoftwareInventoryCollectorPayload `
        -Payload $result.payload -Policy $policy) `
        "$($case.scenario) satisfies the closed payload contract"
    Assert-Equal $case.count @($result.payload.entries).Count `
        "$($case.scenario) preserves the expected source registrations"
    Assert-Equal $true $result.cleanupVerified `
        "$($case.scenario) owns no surviving process or artifact"
}

$duplicates = (Invoke-SoftwareInventoryCollection -Policy $policy `
    -ValidationScenario Duplicates).payload
Assert-Equal 3 @($duplicates.entries).Count `
    'matching display names and publishers do not collapse distinct registrations'
Assert-Equal 3 @($duplicates.entries.registrationId | Sort-Object -Unique).Count `
    'source registration identities, not presentation text, preserve ambiguity'

$versions = (Invoke-SoftwareInventoryCollection -Policy $policy `
    -ValidationScenario ArbitraryVersions).payload
Assert-Equal 'release-2026.08+hotfix|vNext-preview_α' `
    (@($versions.entries.version) -join '|') `
    'desktop version evidence remains bounded text rather than assumed semantic versions'

$types = (Invoke-SoftwareInventoryCollection -Policy $policy `
    -ValidationScenario PackageTypes).payload
Assert-Equal 'Bundle|Framework|Main|Optional|Resource' `
    ((@($types.entries.packageType) | Sort-Object) -join '|') `
    'the five release-owned packaged application types remain distinct'

$upgradeAdapter = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot `
    'fixtures/software-inventory/adapter-registry-upgrade-code.json') | ConvertFrom-Json
$upgradeIdentity = ConvertFrom-SoftwareInventoryAdapterRow -Row $upgradeAdapter
Assert-Equal '{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}' $upgradeIdentity.upgradeCode `
    'an observed exact UpgradeCode survives the authoritative read-only registration entry'
Assert-Equal $true (Test-SoftwareInventoryEntry -Entry $upgradeIdentity -Policy $policy) `
    'strict authoritative-entry validation admits the bounded MSI UpgradeCode identity'

$allUsersDenied = (Invoke-SoftwareInventoryCollection -Policy $policy `
    -ValidationScenario DeniedAllUsers).payload
$allUsersState = @($allUsersDenied.scopeStates | Where-Object `
    scopeId -eq 'scope:software.msix.machine')[0]
Assert-Equal 'Denied' $allUsersState.state `
    'all-user package access denial stays in its declared scope'
Assert-Equal 7 @($allUsersDenied.scopeStates | Where-Object state -eq 'Complete').Count `
    'all-user denial cannot erase independently completed sources'

Assert-Equal 'SOFTWARE.ALL_USERS_ACCESS_DENIED' $allUsersState.reasonCode 'the fixture matches the worker denial reason'
$conflict = New-SoftwareInventorySyntheticPayload -Scenario UserAndMachine -Policy $policy
$machine = $conflict.scopeStates | Where-Object scopeId -eq 'scope:software.msix.machine'
$machine.state='Denied'
$machine.reasonCode=$allUsersState.reasonCode
$conflict.entries=@([pscustomobject]@{scopeId=$machine.scopeId})+$conflict.entries
$result=ConvertTo-SoftwareInventoryAttemptPayload $conflict $policy
Assert-Equal 'Denied' ($result.scopeStates | Where-Object scopeId -eq $machine.scopeId).state 'a rejected row cannot override an explicit denial'
Assert-Equal 0 @($result.entries | Where-Object scopeId -eq $machine.scopeId).Count 'denied data is never admitted'
Assert-Equal 5 $result.entries.Count 'the other observations remain intact'
foreach ($bad in @($null,[pscustomobject]@{},[pscustomobject]@{scopeId='scope:software.unknown'})) {
    $sample=New-SoftwareInventorySyntheticPayload -Scenario RegistryViews -Policy $policy
    $sample.entries+=@($bad)
    $final=ConvertTo-SoftwareInventoryAttemptPayload $sample $policy
    Assert-Equal 4 $final.entries.Count 'unidentifiable rows cannot abort previously verified observations'
    Assert-Equal 0 @($final.scopeStates|Where-Object state -eq Complete).Count 'unknown scope cannot establish absence'
    Assert-Equal $true (Test-SoftwareInventoryCollectorPayload $final $policy) 'the reduced payload is still valid'
}

$userDenied = (Invoke-SoftwareInventoryCollection -Policy $policy `
    -ValidationScenario DeniedUser).payload
Assert-Equal 4 @($userDenied.scopeStates | Where-Object state -eq 'Denied').Count `
    'verified-user source denial marks only the four user scopes'
Assert-Equal 4 @($userDenied.scopeStates | Where-Object state -eq 'Complete').Count `
    'verified-user denial preserves four machine scopes'

$oversize = (Invoke-SoftwareInventoryCollection -Policy $policy `
    -ValidationScenario Oversize).payload
Assert-Equal 65 @($oversize.entries | Where-Object `
    scopeId -eq 'scope:software.registry.machine.64').Count `
    'the sixty-fifth registration is retained'
Assert-Equal 'Complete' @($oversize.scopeStates | Where-Object `
    scopeId -eq 'scope:software.registry.machine.64')[0].state `
    'passing the obsolete row cap does not imply missing evidence'

$malformed = New-SoftwareInventorySyntheticPayload -Scenario RegistryViews -Policy $policy
$malformed.entries[0].displayName = 'x' * 600
$isolated = ConvertTo-SoftwareInventoryAttemptPayload -Payload $malformed -Policy $policy
Assert-Equal 3 @($isolated.entries).Count `
    'one malformed registration fabricates no evidence for that item'
Assert-Equal 'Malformed' @($isolated.scopeStates | Where-Object `
    scopeId -eq 'scope:software.registry.machine.32')[0].state `
    'malformation remains source-scope coverage rather than run-integrity failure'
Assert-Equal 7 @($isolated.scopeStates | Where-Object state -eq 'Complete').Count `
    'one malformed registration preserves independent source scopes'

foreach ($contradiction in @(
    @{verified=$false;relationship='SameUser';context='StandardUser'},
    @{verified=$true;relationship='DifferentStandardUser';context='StandardUser'},
    @{verified=$true;relationship='SameUser';context='Administrator'}
)) {
    $payload = New-SoftwareInventorySyntheticPayload -Scenario Empty -Policy $policy
    $payload.assessmentUserContextVerified = $contradiction.verified
    $payload.processRelationship = $contradiction.relationship
    $payload.observedExecutionContext = $contradiction.context
    Assert-Equal $false (Test-SoftwareInventoryCollectorPayload `
        -Payload $payload -Policy $policy) `
        'contradictory Assessment User tuples cannot authorize completed absence'
}

foreach ($mutation in @(
    @{property='registrationContext';value='AssessmentUser'},
    @{property='registryView';value='Registry64'},
    @{property='sourceKind';value='Msix'}
)) {
    $payload = New-SoftwareInventorySyntheticPayload -Scenario RegistryViews -Policy $policy
    $payload.entries[0].$($mutation.property) = $mutation.value
    Assert-Equal $false (Test-SoftwareInventoryCollectorPayload -Payload $payload -Policy $policy) `
        'source kind, scope, registration context, registry view, state, type, and identity must form one closed tuple'
}

$many = New-SoftwareInventorySyntheticPayload -Scenario Empty -Policy $policy
$many.entries = @(foreach($index in 1..260){
    New-SoftwareInventoryEntry -ScopeId 'scope:software.registry.machine.64' `
        -SourceKind Registry -RegistrationId "reg:total:$index" `
        -RegistrationContext Machine -RegistryView Registry64 `
        -InstallerState Registered -PackageType DesktopRegistration `
        -Architecture None
})
Assert-Equal $true (Test-SoftwareInventoryCollectorPayload -Payload $many -Policy $policy) 'one scope can exceed both historical row caps'
$expanded=ConvertTo-SoftwareInventoryAttemptPayload $many $policy
Assert-Equal 260 $expanded.entries.Count 'inventory keeps all valid rows'
$small=$policy|ConvertTo-Json -Depth 30|ConvertFrom-Json -Depth 30
$small.collector.projectedMaximumBytes=32000
$partial=ConvertTo-SoftwareInventoryAttemptPayload $many $small
Assert-Equal 'Partial' ($partial.scopeStates|Where-Object scopeId -eq 'scope:software.registry.machine.64').state 'actual exhaustion is explicit'
Assert-Equal $true ($partial.entries.Count -gt 0 -and $partial.entries.Count -lt 260) 'budget exhaustion preserves earlier rows'
Assert-Equal $true (Test-SoftwareInventoryCollectorPayload $partial $small) 'the retained prefix is valid'
$many.entries[1].sourceKind='Invalid'
$partial=ConvertTo-SoftwareInventoryAttemptPayload $many $policy
Assert-Equal 259 $partial.entries.Count 'one bad entry cannot erase valid siblings'
Assert-Equal 'Partial' ($partial.scopeStates|Where-Object scopeId -eq 'scope:software.registry.machine.64').state 'mixed source coverage supports recognition'

$projection = New-SoftwareInventoryPublicProjection -CollectorResult (
    Invoke-SoftwareInventoryCollection -Policy $policy -ValidationScenario Unicode
)
Assert-Equal 'win-pcinfo.software-inventory-validation' $projection.recordType `
    'public evidence has an explicit sanitized shape'
Assert-Equal $false $projection.softwareIdentitiesPublished `
    'public evidence excludes every exact software identity'
Assert-Equal $false $projection.pathsOrHashesCollected `
    'the contract excludes arbitrary filesystem and binary material'
Assert-Equal $false $projection.licenseMaterialCollected `
    'license and product-key material cannot enter the payload'

# A scheduling delay may invalidate guidance but must not discard validated facts.
$machineRule = $policy.rules | Where-Object findingKind -eq 'machine-software-inventory'
Assert-Equal 300000 $machineRule.deadlineMilliseconds 'the local software evaluation gets a full five-minute window'
$ordinary = Invoke-SoftwareInventoryRule $machineRule 1 {
    Start-Sleep -Milliseconds 150
    [pscustomobject]@{outcome='NeedsAttention'}
}
Assert-Equal 'NeedsAttention' $ordinary.outcome 'a normal scheduling delay preserves the conclusion'
$machineRule = $machineRule.PSObject.Copy()
$machineRule.deadlineMilliseconds = 100
$slow = Invoke-SoftwareInventoryRule $machineRule 1 {
    Start-Sleep -Milliseconds (30 + $machineRule.deadlineMilliseconds)
    [pscustomobject]@{outcome='NeedsAttention'}
}
Assert-Equal 'Indeterminate' $slow.outcome 'reject a late conclusion'
Assert-Equal 'FINDING.SOFTWARE_RULE_TIMED_OUT' $slow.reasonCode 'explain the missing interpretation'

foreach ($fault in 'ExcessInput','NoResult','Multiple','Invalid','LateInvalid') {
    $count = if ($fault -eq 'ExcessInput') { 1 + $machineRule.maximumInputObservations } else { 1 }
    $rejected = $false
    try {
        $null = Invoke-SoftwareInventoryRule $machineRule $count {
            if ($fault -eq 'LateInvalid') { Start-Sleep -Milliseconds (30 + $machineRule.deadlineMilliseconds) }
            if ($fault -in 'Invalid','LateInvalid') { return [pscustomobject]@{outcome='Invalid'} }
            if ($fault -ne 'NoResult') { [pscustomobject]@{outcome='Informational'} }
            if ($fault -eq 'Multiple') { [pscustomobject]@{outcome='Informational'} }
        }
    } catch { $rejected = $_.Exception.Message -like '*violated its finite result contract*' }
    Assert-Equal $true $rejected "$fault cannot turn a rule contract violation into a timeout"
}

Write-Output 'PASS: Software Inventory payloads preserve identity, context, bounds, and privacy.'
