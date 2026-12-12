[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'EffectivePolicyPrivacy.ps1')
$pattern=$policyPrivacyPattern

function Assert-PolicyMetadataCollision([string] $PublicOutput) {
    if ($PublicOutput -notmatch $pattern) { throw 'The original privacy assertion did not reproduce the false positive.' }
    if (Test-EffectivePolicyPublicOutputPrivacy -StandardOutput $PublicOutput -Pattern $pattern) {
        throw 'Ownership-aware privacy assertion rejected legitimate public metadata.'
    }
}

function Get-PrivacyControlDefinition([string] $File, [string] $Name) {
    $controlErrors=$null; $controlTokens=$null
    $controlAst=[Management.Automation.Language.Parser]::ParseFile($File,[ref]$controlTokens,[ref]$controlErrors)
    if ($controlErrors.Count) { throw 'Public privacy control source does not parse.' }
    $functions=@($controlAst.FindAll({param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $Name
    }.GetNewClosure(),$true))
    if ($functions.Count -ne 1) { throw 'Public privacy control source definition is not unique.' }
    $functions[0].Extent.Text
}
$repositoryRoot=Split-Path -Parent $PSScriptRoot
$contracts=Join-Path $repositoryRoot 'src/Contracts.ps1'
. ([scriptblock]::Create((Get-PrivacyControlDefinition -File $contracts -Name 'Write-ContractRecord')))
$serializer=Get-Command Microsoft.PowerShell.Utility\ConvertTo-Json -CommandType Cmdlet
function Convert-PrivacyControlRecord($Record) {
    $previous=[Console]::Out
    $writer=[IO.StringWriter]::new([Globalization.CultureInfo]::InvariantCulture)
    try {
        [Console]::SetOut($writer)
        Write-ContractRecord -Record $Record -ConvertToJsonCommand $serializer
        $writer.ToString()
    }
    finally { [Console]::SetOut($previous); $writer.Dispose() }
}
$progressDefinition=Get-PrivacyControlDefinition -File $contracts -Name 'New-ProgressRecord'
$clockAnchor='[System.DateTimeOffset]::UtcNow'
if ([regex]::Matches($progressDefinition,[regex]::Escape($clockAnchor)).Count -ne 1) { throw 'Progress clock substitution anchor changed.' }
foreach ($fraction in @('5985000','5986000')) {
    # Exactly one clock expression changes; the real producer and serializer
    # retain their original public shape. This is a deterministic control, not
    # a replay of the historical failure's unavailable generated stdout.
    $fixedClock="[System.DateTimeOffset]::Parse('2026-10-06T00:00:00.$fraction+00:00', [Globalization.CultureInfo]::InvariantCulture)"
    . ([scriptblock]::Create($progressDefinition.Replace($clockAnchor,$fixedClock)))
    $progress=New-ProgressRecord -Sequence 7 -Phase Collection -State Started `
        -MessageId effective-policy.collection.started -CompletedUnits 0 -TotalUnits 1 -Unit EffectivePolicy
    $publicOutput=Convert-PrivacyControlRecord -Record $progress
    Assert-PolicyMetadataCollision $publicOutput
}
. ([scriptblock]::Create((Get-PrivacyControlDefinition -File $contracts -Name 'Get-BytesDigest')))
. ([scriptblock]::Create((Get-PrivacyControlDefinition -File $contracts -Name 'Get-ObjectDigest')))
. ([scriptblock]::Create((Get-PrivacyControlDefinition -File (Join-Path $repositoryRoot 'src/DeviceReadiness.ps1') -Name 'New-DeviceReadinessTerminalRecord')))
# The disclosed synthetic hash input produces a real SHA-256 containing 5986;
# only the terminal's admitted digest inputs are substituted, never its shape.
$controlDigest=Get-ObjectDigest -Value ([ordered]@{syntheticPrivacyControl=890}) -ConvertToJsonCommand $serializer
if ($controlDigest -cne '99a65490136fd90dc3b9a47c0a7fd4de8cac4624fbaf598661a44224ee8b87a3') { throw 'Deterministic hash control identity changed.' }
$terminal=New-DeviceReadinessTerminalRecord -Outcome Completed -ExitCode 0 -ReasonCode RUN.COMPLETED `
    -CollectionStarted $true -ValidationFixture $true -CleanupVerified $true -RequestDigest $controlDigest -PlanDigest $controlDigest
$publicOutput=Convert-PrivacyControlRecord -Record $terminal
Assert-PolicyMetadataCollision $publicOutput
foreach ($count in @(5985,5986)) {
    $progress=New-ProgressRecord -Sequence $count -Phase Collection -State Started `
        -MessageId effective-policy.collection.started -CompletedUnits $count -TotalUnits $count -Unit EffectivePolicy
    $publicOutput=Convert-PrivacyControlRecord -Record $progress
    Assert-PolicyMetadataCollision $publicOutput
}
$negativeControls=[Collections.Generic.List[object]]::new()
foreach ($port in @(5985,5986)) {
    # Inject restricted fields into the actual progress producer, retaining its
    # legitimate clock/counters. Metadata exceptions must not waive siblings.
    foreach ($restricted in @($port,[string]$port)) {
        $progress=New-ProgressRecord -Sequence $port -Phase Collection -State Started `
            -MessageId effective-policy.collection.started -CompletedUnits $port -TotalUnits $port -Unit EffectivePolicy
        $progress | Add-Member -NotePropertyName configuredPort -NotePropertyValue $restricted
        $negativeControls.Add($progress)
    }
    $negativeControls.Add([ordered]@{recordType='win-pcinfo.progress';contractVersion='1.0.0';sequence=[string]$port})
    $negativeControls.Add([ordered]@{recordType='win-pcinfo.progress';contractVersion='1.0.0';sequence=-$port})
    $negativeControls.Add([ordered]@{recordType='win-pcinfo.progress';contractVersion='1.0.0';sequence=([double]$port+0.5)})
    $negativeControls.Add([ordered]@{recordType='win-pcinfo.progress';contractVersion='1.0.0';elapsedMilliseconds=$port})
    $negativeControls.Add([ordered]@{recordType='win-pcinfo.progress';contractVersion='2.0.0';sequence=$port})
    $negativeControls.Add([ordered]@{recordType='synthetic.public-record';contractVersion='1.0.0';sequence=$port})
    $negativeControls.Add([ordered]@{recordType='win-pcinfo.effective-policy-validation';contractVersion='1.0.0';policyValues=@{port=$port}})
    $negativeControls.Add([ordered]@{recordType='win-pcinfo.progress';contractVersion='1.0.0';('port'+$port)='safe'})
}
foreach ($time in @('2026-99-06T00:00:00.5985000+00:00','2026-10-06T00:00:00.5986000','5985')) {
    $negativeControls.Add([ordered]@{recordType='win-pcinfo.progress';contractVersion='1.0.0';time=$time})
}
foreach ($digest in @('5985',('g'+$controlDigest.Substring(1)),($controlDigest+'x'))) {
    $negativeControls.Add([ordered]@{recordType='win-pcinfo.terminal';contractVersion='1.0.0';planDigest=$digest})
}
foreach ($type in @('win-pcinfo.progress','win-pcinfo.terminal')) {
    foreach ($version in @('2.0.0',$null)) {
        $negativeControls.Add([ordered]@{recordType=$type;contractVersion=$version;time='2026-10-06T00:00:00.5985000+00:00';planDigest=$controlDigest})
    }
}
$negativeControls.Add([ordered]@{recordType='synthetic.public-record';contractVersion='1.0.0';time='2026-10-06T00:00:00.5985000+00:00';planDigest=$controlDigest})
foreach ($template in @(
    @{recordType='win-pcinfo.progress';contractVersion='1.0.0';time='2026-10-06T00:00:00.5985000+00:00'},
    @{recordType='win-pcinfo.progress';contractVersion='1.0.0';sequence=5985},
    @{recordType='win-pcinfo.terminal';contractVersion='1.0.0';planDigest=$controlDigest}
)) {
    foreach ($wrongVersion in @(@('1.0.0','2.0.0'),[pscustomobject]@{value='1.0.0'},1)) {
        $typedControl=$template.Clone()
        $typedControl.contractVersion=$wrongVersion
        $negativeControls.Add($typedControl)
    }
    foreach ($wrongOwner in @(@($template.recordType),[pscustomobject]@{value=$template.recordType},1)) {
        $typedControl=$template.Clone()
        $typedControl.recordType=$wrongOwner
        $negativeControls.Add($typedControl)
    }
}
foreach ($record in $negativeControls) {
    if (-not (Test-EffectivePolicyPublicOutputPrivacy -StandardOutput (Convert-PrivacyControlRecord $record) -Pattern $pattern)) {
        throw 'Ownership-aware privacy assertion waived restricted, unknown or invalidly shaped output.'
    }
}
# Every original non-port alternative still rejects raw stdout, including
# substrings in otherwise valid, explicitly owned public digest metadata.
$restrictedValues=@('6ac1786c','7f7d1f60','LocalGPO','synthetic-domain-link','synthetic-user-link','synthetic-computer-link',
    'local-machine','bounded-link-1','registry:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee','registry:bounded-setting-1',
    'S-1-5-18','S-1-5-19','S-1-5-20','S-1-5-21-1-2-3','S-1-5-32-544','S-1-5-32-546',
    'RecoveryPassword','NumericalPassword','TpmPin','XtsAes','XtsAes128','XtsAes256','PolicyXml','RuleCollectionXml',
    'DisableDualScan','NtlmMinClientSec','NtlmMinServerSec')
foreach ($value in $restrictedValues) {
    $record=[ordered]@{recordType='win-pcinfo.progress';contractVersion='1.0.0';payload=$value}
    if (-not (Test-EffectivePolicyPublicOutputPrivacy -StandardOutput (Convert-PrivacyControlRecord $record) -Pattern $pattern)) {
        throw 'An original non-port privacy alternative no longer rejects public output.'
    }
}
$record=[ordered]@{recordType='win-pcinfo.terminal';contractVersion='1.0.0';planDigest=('6ac1786c'+('a'*56))}
if (-not (Test-EffectivePolicyPublicOutputPrivacy -StandardOutput (Convert-PrivacyControlRecord $record) -Pattern $pattern)) {
    throw 'A valid owned digest waived an original non-port raw alternative.'
}
foreach ($port in @(5985,5986)) {
    $record=[ordered]@{recordType='win-pcinfo.effective-policy-validation';contractVersion='1.0.0';auditCatalogCount=$port}
    if (Test-EffectivePolicyPublicOutputPrivacy -StandardOutput (Convert-PrivacyControlRecord $record) -Pattern $pattern) { throw 'Owned policy catalog count rejected.' }
}
$summary=[ordered]@{recordType='win-pcinfo.preparation-summary';contractVersion='1.0.0';requestDigest=$controlDigest;planDigest=$controlDigest;
    plan=@{requestDigest=$controlDigest;network=@{context=@{snapshotDigest=$controlDigest}};
        governingResources=@(@{path='synthetic-resource';sha256=$controlDigest});
        integrity=@{embeddedDefinitionSha256=$controlDigest;applicationManifestSha256=$controlDigest;
            applicationResources=@(@{path='synthetic-resource';sha256=$controlDigest})}}}
if (Test-EffectivePolicyPublicOutputPrivacy -StandardOutput (Convert-PrivacyControlRecord $summary) -Pattern $pattern) {
    throw 'Exact preparation metadata digest paths rejected.'
}
$summary.plan.integrity.applicationResources[0].port=5985
if (-not (Test-EffectivePolicyPublicOutputPrivacy -StandardOutput (Convert-PrivacyControlRecord $summary) -Pattern $pattern)) {
    throw 'Preparation digest exceptions waived restricted sibling fields.'
}
# Duplicate JSON members must be checked before PowerShell's projection can
# overwrite them. These are raw JSON strings, not hashtable serialization.
foreach ($port in @(5985,5986)) {
    foreach ($rawTemplate in @(
        '{"recordType":"synthetic.public-record","port":5985,"port":0}',
        '{"recordType":"synthetic.public-record","port":0,"port":5985}',
        '{"recordType":"synthetic.public-record","port":"5985","port":"safe"}',
        '{"recordType":"synthetic.public-record","port":"safe","port":"5985"}',
        '{"recordType":"synthetic.public-record","nested":{"port":5985,"port":0}}',
        '{"recordType":"synthetic.public-record","nested":{"port":0,"port":5985}}',
        '{"recordType":"synthetic.public-record","items":[{"port":5985,"port":0}]}',
        '{"recordType":"synthetic.public-record","items":[{"port":0,"port":5985}]}',
        '{"recordType":"synthetic.public-record","port":5985,"p\u006frt":0}',
        '{"recordType":"synthetic.public-record","p\u006frt":0,"port":5985}',
        '{"recordType":"synthetic.public-record","items":[{"p\u006frt":5985,"port":0}]}',
        '{"recordType":"synthetic.public-record","items":[{"port":0,"p\u006frt":5985}]}',
        '{"recordType":"win-pcinfo.progress","contractVersion":"1.0.0","sequence":5985,"sequence":0}',
        '{"recordType":"win-pcinfo.progress","contractVersion":"1.0.0","sequence":0,"sequence":5985}',
        '{"recordType":"synthetic.public-record","port":5985}'
    )) {
        $rawControl=$rawTemplate.Replace('5985',[string]$port)
        if (-not (Test-EffectivePolicyPublicOutputPrivacy -StandardOutput $rawControl -Pattern $pattern)) {
            throw 'Raw duplicate-member or unique restricted-port output was not rejected.'
        }
    }
    # The same digits may be split by a valid JSON Unicode escape.
    $escaped='{"recordType":"synthetic.public-record","configuredPort":"5\u00398' + ([string]$port)[-1] + '"}'
    if (-not (Test-EffectivePolicyPublicOutputPrivacy -StandardOutput $escaped -Pattern $pattern)) {
        throw 'Escaped restricted port was not rejected.'
    }
    # The member-name set belongs to each object. Identical decoded names in
    # separate objects must not reject an otherwise legitimate metadata count.
    $separateObjects='{"recordType":"win-pcinfo.progress","contractVersion":"1.0.0","sequence":5985,"items":[{"port":0},{"p\u006frt":0}]}'
    $separateObjects=$separateObjects.Replace('5985',[string]$port)
    if (Test-EffectivePolicyPublicOutputPrivacy -StandardOutput $separateObjects -Pattern $pattern) {
        throw 'Decoded member names in separate objects became duplicate members.'
    }
}
Write-Output 'PASS: actual producer metadata controls are red under the original assertion and green under exact ownership checks; restricted ports, invalid shapes/owners and every original non-port alternative remain rejected.'
