[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repositoryRoot = Split-Path -Parent $PSScriptRoot
$policyPath = Join-Path $repositoryRoot 'docs/spec/releases/2.0.0-preview.1-device-readiness.json'
$schemaPath = Join-Path $repositoryRoot 'schemas/device-readiness.schema.json'
$catalogPath = Join-Path $repositoryRoot 'docs/spec/releases/2.0.0-preview.1-approved-collectors.json'
$sourcePath = Join-Path $repositoryRoot 'src/ProcessSupervisor.ps1'
. $sourcePath

if (-not (Test-Json -Json (Get-Content $policyPath -Raw) -SchemaFile $schemaPath)) {
    throw 'The release Device Readiness policy does not satisfy its schema.'
}
$policy = Get-Content $policyPath -Raw | ConvertFrom-Json -Depth 20
$policyJson = Get-Content $policyPath -Raw
foreach ($mutation in @(
    { param($value) $value.collector.source = 'caller supplied' },
    { param($value) $value.collector.dependencies = @('download') },
    { param($value) $value.collector.deadlineMilliseconds = 6000 },
    { param($value) $value.collector.sourceBounds.batteryRows = 2 },
    { param($value) $value.collector.standardOutputMaximumBytes = 32768 },
    { param($value) $value.collector.standardErrorMaximumBytes = 8192 },
    { param($value) $value.fieldIds = @('field:widened') },
    { param($value) $value.derivations[0].sourceId = 'source:caller-supplied' },
    { param($value) $value.derivations[1].maximumInputObservations = 99 },
    { param($value) $value.derivations[0].deadlineMilliseconds = 100 },
    { param($value) $value.rules[0].deadlineMilliseconds = 100 },
    { param($value) $value.rules[0].minimumWindowsBuild = 1 },
    { param($value) $value.rules[1].operationId = 'op:caller-supplied' },
    { param($value) $value.rules[2].maximumOutputFindings = 2 },
    { param($value) $value.validationScenarios = @('CallerSupplied') }
)) {
    $mutated = $policyJson | ConvertFrom-Json -Depth 20
    & $mutation $mutated
    $mutatedJson = $mutated | ConvertTo-Json -Compress -Depth 20
    if (Test-Json -Json $mutatedJson -SchemaFile $schemaPath -ErrorAction SilentlyContinue) {
        throw 'The public policy schema accepted widened post-approval device-context authority.'
    }
}
$catalog = Get-Content $catalogPath -Raw | ConvertFrom-Json -Depth 20
$deviceCollector = @($catalog.collectors | Where-Object collectorId -eq $policy.collector.collectorId)
if ($deviceCollector.Count -ne 1) { throw 'The real Device Readiness collector identity is not unique.' }
$operation = @($deviceCollector[0].operations | Where-Object operationId -eq $policy.collector.operationId)
if ($operation.Count -ne 1) { throw 'The approved catalog must contain the frozen Device Readiness operation exactly once.' }
if ($operation[0].deadlineMilliseconds -ne $policy.collector.deadlineMilliseconds -or
    $operation[0].standardOutputMaximumBytes -ne $policy.collector.standardOutputMaximumBytes -or
    $operation[0].standardErrorMaximumBytes -ne $policy.collector.standardErrorMaximumBytes) {
    throw 'The supervisor and Device Readiness policies have divergent bounds.'
}
$source = Get-Content $sourcePath -Raw
foreach ($projection in @(
    "'Manufacturer','Model','TotalPhysicalMemory','PCSystemType','HypervisorPresent'",
    '-Property $ComputerSystemProperties',
    'Win32_Processor -Property Name', 'OperatingSystemSKU, BuildNumber',
    'SoftwareLicensingProduct', '-Property LicenseStatus',
    'Win32_SystemEnclosure', '-Property ChassisTypes', 'Win32_Battery',
    'BatteryStatus, EstimatedChargeRemaining, EstimatedRunTime',
    'RuntimeInformation]::OSArchitecture'
)) {
    if (-not $source.Contains($projection)) { throw "The structured source projection is missing: $projection" }
}
if ($source -match '(?i)select\s+\*|Win32_OperatingSystem[^\r\n]+Caption|powercfg|slmgr|Set-CimInstance|Invoke-CimMethod|Enable-WindowsOptionalFeature|Disable-WindowsOptionalFeature|dism\.exe') {
    throw 'The collector contains a broad projection or localized Caption identifier.'
}
$collectorBytes = Get-SyntheticCollectorScriptBytes
$collectorText = [System.Text.UTF8Encoding]::new($false, $true).GetString($collectorBytes)
# Replay the exact compact child projection. The only CIM operation here is
# the controlled function below. No product identifiers or provider reads.
& {
    $start = $collectorText.IndexOf('$activationAvailability = ''Available''')
    $stop = $collectorText.IndexOf('$script:progressPipe.WriteByte(4)')
    if ($start -lt 0 -or $stop -le $start) { throw 'Activation projection not found.' }
    $projection = [scriptblock]::Create($collectorText.Substring($start, $stop - $start))
    $tokens=$null; $errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseInput($collectorText,[ref]$tokens,[ref]$errors)
    $access=$ast.Find({param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-DeviceSourceAccessState'
    },$true)
    . ([scriptblock]::Create($access.Extent.Text))
    function Get-CimInstance {
        param($ClassName, $Filter, $Property, $ErrorAction)
        if ($ClassName -cne 'SoftwareLicensingProduct' -or $Property -cne 'LicenseStatus' -or
            $Filter -cne "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f'" -or $ErrorAction -ne 'Stop') {
            throw 'Unexpected projection'
        }
        foreach ($status in $case.rows) { [pscustomobject]@{LicenseStatus=$status} }
        if ($case.state -eq 'Denied') { throw [UnauthorizedAccessException]::new('Synthetic denial') }
    }
    foreach ($case in @(
        @{rows=(@(0)*512 + [uint32]1); state='Available'; status=1},
        @{rows=(@(5)*128); state='Available'; status=5},
        @{rows=@(0,$null); state='Available'; status=$null},
        @{rows=@(); state='Available'; status=$null},
        @{rows=@($null,1,0); state='Available'; status=1},
        @{rows=@(1,0); state='Denied'; status=$null},
        @{rows=@(0,7); state='Malformed'; status=$null},
        @{rows=@('1'); state='Malformed'; status=$null}
    )) {
        . $projection
        if ($activationAvailability -ne $case.state -or $activationStatus -ne $case.status) {
            throw "Activation reduction failed for $($case.rows.Count) controlled rows. Received $activationAvailability / $activationStatus."
        }
    }
}

foreach ($prohibitedProjection in @('PartialProductKey', 'ProductKeyID', 'LicenseFamily')) {
    if ($collectorText.Contains($prohibitedProjection)) {
        throw "The executable collector projects prohibited licensing material: $prohibitedProjection"
    }
}
if ($collectorBytes.Length -gt 11264) {
    throw 'The compact, release-hashed collector exceeded its bounded command-line design size.'
}
if ($policy.collector.mayPrompt -or $policy.collector.mayInstall -or
    $policy.collector.mayDownload -or $policy.collector.maySelfElevate -or
    $policy.collector.networkBehavior -ne 'OfflineOnly') {
    throw 'The frozen operation gained authority after preparation.'
}
if (@($policy.rules).Count -ne 4) {
    throw 'The release must declare exactly one bounded rule for each canonical finding.'
}
if (@($policy.derivations).Count -ne 2) {
    throw 'The release must declare the virtualization and form classifier operations.'
}
# A scheduling pause longer than the original 100 ms must not discard a
# valid completed result. These are synthetic callbacks, with no live source.
. (Join-Path $repositoryRoot 'src/DeviceReadiness.ps1')
$sample=[pscustomobject]@{
    run=@{runId='run:delayed'}; subjects=@(@{subjectId='subject:device:primary'})
    coverage=@(@{scopeId='scope:device';coverageId='coverage:device';observationIds=@()})
    observations=@(); provenance=@(); collectorResults=@()
}
$derivedFields=@{}
foreach ($classifier in $policy.derivations) {
    $field = if ($classifier.derivedKind -eq 'virtualization') {
        'field:device.virtualization.detected'
    } else { 'field:device.form-factor' }
    Invoke-DeviceContextDerivation -Record $sample -Definition $classifier -InputObservations @() `
        -ByField $derivedFields -Evaluation {
            [Threading.Thread]::Sleep(160)
            [pscustomobject]@{fieldId=$field;value=$null}
        }
    if ($derivedFields[$field].valueState -ne 'SourceReportedUnknown') {
        throw 'A completed classifier must retain its unknown result after a short pause.'
    }
}
if ($sample.collectorResults.Count -ne 2) { throw 'Each classifier needs its own timed result.' }
$delayed = Invoke-DeviceContextRuleEvaluation -Rule $policy.rules[0] -Evaluation {
    [Threading.Thread]::Sleep(160)
    [pscustomobject]@{outcome='Indeterminate'}
}
if ($delayed.outcome -ne 'Indeterminate') { throw 'A completed rule result was lost.' }
# A small test-only limit exercises the same finite guard without a five-minute wait.
$shortRule = $policy.rules[0].PSObject.Copy()
$shortRule.deadlineMilliseconds = 1
try {
    $null = Invoke-DeviceContextRuleEvaluation -Rule $shortRule -Evaluation {
        [Threading.Thread]::Sleep(30)
        [pscustomobject]@{outcome='Informational'}
    }
    throw 'Expired evaluation accepted.'
} catch {
    if ($_.Exception.Message -notlike '*rule exceeded its finite deadline.') { throw }
}

$expectedDerivations = @{
    'virtualization' = @{op='op:device.virtualization.classify';inputs=2}
    'form-factor' = @{op='op:device.form-factor.classify';inputs=3}
}
foreach ($derivation in @($policy.derivations)) {
    $expected = $expectedDerivations[[string]$derivation.derivedKind]
    if ($null -eq $expected -or $derivation.collectorId -ne
        'collector:win-pcinfo.device-context-classifier' -or
        $derivation.operationId -ne $expected.op -or
        $derivation.maximumInputObservations -ne $expected.inputs -or
        $derivation.maximumOutputObservations -ne 1 -or
        $derivation.deadlineMilliseconds -ne 300000 -or
        $derivation.maximumAttempts -ne 1 -or $derivation.cleanup -ne 'NoArtifacts') {
        throw 'A classifier operation is not release-frozen to one bounded output.'
    }
}
$expectedRules = @{
    'device-readiness' = @{id='rule:device.readiness/1.0.0';op='op:rule.device-readiness.evaluate';inputs=3}
    'activation-context' = @{id='rule:windows.activation-context/1.0.0';op='op:rule.windows-activation-context.evaluate';inputs=1}
    'platform-context' = @{id='rule:device.platform-context/1.0.0';op='op:rule.device-platform-context.evaluate';inputs=6}
    'power-context' = @{id='rule:device.power-context/1.0.0';op='op:rule.device-power-context.evaluate';inputs=4}
}
foreach ($rule in @($policy.rules)) {
    $expected = $expectedRules[[string]$rule.findingKind]
    if ($null -eq $expected -or $rule.ruleId -ne $expected.id -or
        $rule.operationId -ne $expected.op -or
        $rule.executionContext -ne 'InProcessValidatedAssessmentRecord' -or
        $rule.networkBehavior -ne 'OfflineOnly' -or $rule.maximumAttempts -ne 1 -or
        $rule.deadlineMilliseconds -ne 300000 -or
        $rule.maximumInputObservations -ne $expected.inputs -or
        $rule.maximumOutputFindings -ne 1 -or $rule.cleanup -ne 'NoArtifacts' -or
        $rule.mayPrompt -or $rule.mayInstall -or $rule.mayDownload -or
        $rule.maySelfElevate -or $rule.writesAllowed) {
        throw 'A finding rule does not retain its closed, finite, one-output authority.'
    }
}

Write-Output 'PASS: Device Readiness sources, authority, and process bounds are release-defined and closed.'
