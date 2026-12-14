[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repositoryRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $repositoryRoot 'src/Contracts.ps1')
. (Join-Path $repositoryRoot 'src/PrivilegedCollectionPlan.ps1')
. (Join-Path $PSScriptRoot 'TestHarness.ps1')
. (Join-Path $repositoryRoot 'src/SoftwareInventory.ps1')

# Exercise the production package projection and bounded transport using
# SDK-shaped synthetic objects. No package query or elevated token is used.
& {
    $worker=Get-PrivilegedCollectionWorkerSource
    function Get-MsixSection($start,$stop) {
        $a=$worker.IndexOf($start); $b=$worker.IndexOf($stop,$a)
        if ($a -lt 0 -or $b -le $a) { throw 'Worker projection boundary changed.' }
        $worker.Substring($a,$b-$a)
    }
    $source=@'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class ControlledMachinePackages
{
    public static int Count, Index, Closed;
    private const string Manager="9a7d4b65-5e8f-4fc7-a2e5-7f6925cb8b53";
    private const string Package2="a6612fb6-7688-4ace-95fb-359538e7aa01";
    private const string Package3="5f738b61-f86a-4917-93d1-f1ee9d3b35d9";
    private const string Package4="65aed1ae-b95b-450c-882b-6255187f397e";
    private struct VersionParts { public int Major, Minor, Build, Revision; }
    private static int RoInitialize(uint mode) { Index=0; return 0; }
    private static void RoUninitialize() { Closed++; }
    private static Reference Activate() { return new Reference("Root"); }
    private sealed class Reference : IDisposable
    {
        private string kind;
        public Reference(string value) { kind=value; }
        public void Dispose() { kind=null; }
        public Reference Query(string id) {
            if (kind=="Root" && id==Manager) return new Reference("Manager");
            if (kind=="Item" && (id==Package2 || id==Package3 || id==Package4)) return new Reference(id);
            throw new Exception("Unexpected interface");
        }
        public Reference Child(int slot) {
            if (kind=="Manager" && slot==11) {
                if(Count==-1) throw new UnauthorizedAccessException();
                if(Count==-2) throw new InvalidOperationException();
                return new Reference("Items");
            }
            if (kind=="Items" && slot==6) return new Reference("Iterator");
            if (kind=="Iterator" && slot==6) return new Reference("Item");
            if (kind=="Item" && slot==6) return new Reference("Id");
            if (kind==Package3 && slot==6) return new Reference("Status");
            throw new Exception("Unexpected child");
        }
        public bool Flag(int slot) {
            if (kind=="Iterator" && slot==7) return Count>0;
            if (kind=="Iterator" && slot==8) return ++Index<Count;
            if (kind=="Item" && slot==8) return false;
            if (kind==Package2 && (slot==10 || slot==11)) return false;
            if (kind==Package4 && slot==7) return false;
            if (kind=="Status" && slot==6) return true;
            throw new Exception("Unexpected flag");
        }
        public string Architecture() => "X64";
        public VersionParts Version() => new VersionParts{Major=1,Minor=0,Build=2,Revision=0};
        public string Text(int slot,int max) {
            if (kind!="Id") throw new Exception("Unexpected text");
            if (Count==3 && Index==1) throw new InvalidOperationException();
            switch(slot) {
                case 6: return "Synthetic"+Index;
                case 11: return "SyntheticPublisher";
                case 12: return "Synthetic"+Index+"_1.0.2.0_x64__SyntheticPublisher";
                case 13: return "Synthetic"+Index+"_SyntheticPublisher";
                default: throw new Exception("Unapproved identity field");
            }
        }
    }
'@
    $source+=Get-MsixSection '    private static object Project(Reference item)' 'public sealed class WinPCInfoLocalAdministratorsSnapshot'
    if ($source.Contains('DllImport') -or $source.Contains('RoActivateInstance')) { throw 'Unexpected native source.' }
    Add-Type -TypeDefinition $source
    $emitter=(Get-MsixSection 'function Write-Frame {' 'function New-EmptyFirmwareResult {').Replace(
        '[WinPCInfoMachineMsix]::Open()', '[ControlledMachinePackages]::Open()')
    if ($emitter.Contains('WinPCInfoMachineMsix')) { throw 'Actual package calls are forbidden.' }
    . ([scriptblock]::Create($emitter))
    $settings=@{machineMsixScenario='Live'; validationFixture=$false; maximumBytes=16384; nonce='a'*64; planDigest='b'*64}
    $token=[Threading.CancellationToken]::None
    foreach ($count in 0,3,166,1366,-1,-2) {
        [ControlledMachinePackages]::Count=$count
        $before=[ControlledMachinePackages]::Closed
        $stream=[IO.MemoryStream]::new()
        try {
            Write-MachineMsixFrames $stream $settings $token
            Assert-Equal ($before+1) ([ControlledMachinePackages]::Closed) 'all paths release the WinRT iterator'
            $stream.Position=0
            $package=Read-PrivilegedMachineMsix $stream $settings.nonce $settings.planDigest $token
            $expected=switch ($count) {
                -1 {'Denied'} -2 {'Failed'} 3 {'Partial'} 1366 {'Partial'} default {'Complete'}
            }
            Assert-Equal $expected $package.state 'real projection preserves the source disposition'
            Assert-Equal ([Math]::Max(0,[Math]::Min(1365,$count)-[int]($count -eq 3))) $package.adapterRows.Count 'only verified packages survive'
            Assert-Equal $stream.Length $stream.Position 'exact machine projection consumed'
            if ($count -eq 166) {
                Assert-Equal $true ($stream.Length -gt 16384) 'realistic package list uses multiple small frames'
                $stream.Position=0; $rejected=$false
                try { $null=Read-PrivilegedMachineMsix $stream ('c'*64) $settings.planDigest $token }
                catch { $rejected=$true }
                Assert-Equal $true $rejected 'unrelated package session rejected'
                $bytes=$stream.ToArray()
                $firstLength=[BitConverter]::ToInt32($bytes,0)
                $offset=8+$firstLength
                $indexOffset=[Text.Encoding]::UTF8.GetString($bytes,$offset,256).IndexOf('"index":0')
                if ($indexOffset -lt 0) {throw 'Missing first index.'}
                $bytes[$offset+$indexOffset+8]=49
                $corrupt=[IO.MemoryStream]::new($bytes)
                try {
                    $rejected=$false
                    try { $null=Read-PrivilegedMachineMsix $corrupt $settings.nonce $settings.planDigest $token }
                    catch { $rejected=$true }
                    Assert-Equal $true $rejected 'reordered package frame rejected'
                } finally { $corrupt.Dispose() }
            }
        } finally { $stream.Dispose() }
    }
    'PASS: closed package projection and multi-frame transfer preserve independent all-users coverage.'
}


$convertToJsonCommand = $ExecutionContext.InvokeCommand.GetCommand(
    'ConvertTo-Json', [System.Management.Automation.CommandTypes]::Cmdlet
)
$preparationPlan = [pscustomobject][ordered]@{
    recordType = 'win-pcinfo.preparation-plan'
    contractVersion = '1.0.0'
    release = '2.0.0-preview.1'
    privilege = [pscustomobject][ordered]@{
        maximumUacInteractions = 1
        privilegedOperationsFrozen = $true
        privilegedOperations = @(
            [pscustomobject][ordered]@{ operationId = 'observe-firmware-tpm'; context = 'Administrator'; parameters = [pscustomobject]@{} }
            [pscustomobject][ordered]@{ operationId = 'observe-local-administrators'; context = 'Administrator'; parameters = [pscustomobject]@{} }
            [pscustomobject][ordered]@{ operationId = 'observe-effective-policy'; context = 'Administrator'; parameters = [pscustomobject]@{} }
            [pscustomobject][ordered]@{ operationId = 'observe-msix-all-users'; context = 'Administrator'; parameters = [pscustomobject]@{} }
        )
    }
}
$planDigest = Get-ObjectDigest -Value $preparationPlan -ConvertToJsonCommand $convertToJsonCommand
$assessmentUserContext = 'subject:synthetic-user:primary'
$localPackageProtector = 'protector:synthetic-initiator'

$accepted = Invoke-PrivilegedCollectionPlan -PreparationPlan $preparationPlan `
    -PlanDigest $planDigest -AssessmentUserContext $assessmentUserContext `
    -LocalPackageProtector $localPackageProtector -ValidationScenario 'AcceptedElevation'

Assert-Equal 'Completed' $accepted.state `
    'one accepted synthetic elevation completes the immutable Privileged Collection Plan'
Assert-Equal 'PRIVILEGE.COMPLETED' $accepted.reasonCode `
    'accepted elevation returns a stable sanitized reason'
Assert-Equal 1 $accepted.elevation.uacInteractionCount `
    'a normal launch makes exactly one front-loaded elevation request'
Assert-Equal 4 @($accepted.operations).Count `
    'every Privileged Collection Plan operation executes inside one contiguous phase'
Assert-Equal 1 @($accepted.operations.phaseId | Sort-Object -Unique).Count `
    'all Administrator operations share one Privileged Collection Phase identity'
Assert-Equal $true $accepted.channel.oneInstance `
    'the local channel uses exactly one server instance'
Assert-Equal $true $accepted.channel.aclProtected `
    'the channel is created with its release-defined access restriction'
Assert-Equal $true $accepted.channel.nonceVerified `
    'the worker proves possession of the run-unique nonce'
Assert-Equal $true $accepted.channel.schemaValidated `
    'both messages pass the closed privilege protocol'
Assert-Equal $true $accepted.channel.peerProcessVerified `
    'the coordinator binds the connected client to its worker process'
Assert-Equal $true $accepted.channel.peerArtifactVerified `
    'the worker source identity agrees with the release policy'
Assert-Equal $false $accepted.channel.assessmentEvidenceCrossed `
    'no assessment evidence enters either privilege-channel frame'
Assert-Equal $assessmentUserContext $accepted.identity.assessmentUserContext `
    'elevation does not substitute the Assessment User Context'
Assert-Equal $localPackageProtector $accepted.identity.localPackageProtector `
    'elevation does not substitute the Local Package Protector'
Assert-Equal $true $accepted.cleanup.verified `
    'the worker and one-use IPC are absent before the result returns'
Assert-Equal 'SyntheticUnelevated' $accepted.validation.mode `
    'automated elevation fixtures identify their unelevated validation seam'
Assert-Equal 'NotStarted' $accepted.validation.environmentalLimitation.state `
    'controlled live UAC validation is reported as a typed environmental limitation'
Assert-Equal 'PRIVILEGE.LIVE_ELEVATION_VALIDATION_UNAVAILABLE' `
    $accepted.validation.environmentalLimitation.reasonCode `
    'the missing controlled live-client path has a stable public-safe reason'
$extraFieldResult = [pscustomobject][ordered]@{
    operationId = 'observe-firmware-tpm'
    state = 'Completed'
    phaseId = $accepted.operations[0].phaseId
    assessmentEvidence = 'synthetic-but-prohibited'
}
Assert-Equal $false (Test-PrivilegedCollectionOperationResult `
    -Operation $extraFieldResult -ExpectedOperationId 'observe-firmware-tpm' `
    -ExpectedPhaseId $accepted.operations[0].phaseId) `
    'a worker result cannot smuggle assessment evidence through an operation object'
if (($accepted | ConvertTo-Json -Compress -Depth 20) -match
    '(?i)script(text)?|command(text)?|credential|secret|executablePath|pipeName') {
    throw 'The privilege result exposed a prohibited channel or launch value.'
}

$alreadyElevated = Invoke-PrivilegedCollectionPlan -PreparationPlan $preparationPlan `
    -PlanDigest $planDigest -AssessmentUserContext $assessmentUserContext `
    -LocalPackageProtector $localPackageProtector -ValidationScenario 'AlreadyElevated' -MachineMsixScenario Empty
Assert-Equal 'Complete' $alreadyElevated.PrivateMachineMsixCollectorResult.state 'an admitted empty package response crosses its own frame'
Assert-Equal 'Completed' $alreadyElevated.state `
    'an already-elevated eligible launch executes the same fixed plan'
Assert-Equal 0 $alreadyElevated.elevation.uacInteractionCount `
    'an already-elevated launch makes no second elevation request'
Assert-Equal $true $alreadyElevated.elevation.alreadyElevated `
    'the result distinguishes a reused eligible administrator token from UAC'

$alternateAdministrator = Invoke-PrivilegedCollectionPlan -PreparationPlan $preparationPlan `
    -PlanDigest $planDigest -AssessmentUserContext $assessmentUserContext `
    -LocalPackageProtector $localPackageProtector -ValidationScenario 'AlternateAdministrator' -MachineMsixScenario Denied
Assert-Equal 'Denied' $alternateAdministrator.PrivateMachineMsixCollectorResult.state 'source denial preserves other authorized operations'
Assert-Equal 'Completed' $alternateAdministrator.state `
    'a selected alternate administrator may host the fixed synthetic worker'
Assert-Equal 'AlternateAdministrator' `
    $alternateAdministrator.identity.workerPrincipalRelationship `
    'the result distinguishes the worker principal without publishing an account identity'
Assert-Equal $assessmentUserContext $alternateAdministrator.identity.assessmentUserContext `
    'the alternate administrator cannot replace the Assessment User Context'
Assert-Equal $localPackageProtector $alternateAdministrator.identity.localPackageProtector `
    'the alternate administrator cannot replace the Local Package Protector'

$denied = Invoke-PrivilegedCollectionPlan -PreparationPlan $preparationPlan `
    -PlanDigest $planDigest -AssessmentUserContext $assessmentUserContext `
    -LocalPackageProtector $localPackageProtector -ValidationScenario 'ElevationDenied' -MachineMsixScenario Empty
Assert-Equal $false ([bool]$denied.PSObject.Properties['PrivateMachineMsixCollectorResult']) 'declined UAC cannot create package evidence'
Assert-Equal 'Unavailable' $denied.state `
    'declined UAC leaves privileged collection explicitly unavailable'
Assert-Equal 'PRIVILEGE.ELEVATION_DENIED' $denied.reasonCode `
    'elevation denial has one stable sanitized reason'
Assert-Equal 'Unavailable' $denied.coverage[0].state `
    'denial cannot look like successful or negative privileged evidence'
Assert-Equal 1 $denied.elevation.uacInteractionCount `
    'denial consumes the one permitted elevation interaction'
Assert-Equal $false $denied.elevation.retryAllowed `
    'denial cannot schedule another prompt'
Assert-Equal $true $denied.standardUserWorkMayContinue `
    'unrelated safe standard-user collection remains schedulable'
Assert-Equal $true $denied.cleanup.verified `
    'denial leaves no privileged worker or one-use channel residue'

$wrongClient = Invoke-PrivilegedCollectionPlan -PreparationPlan $preparationPlan `
    -PlanDigest $planDigest -AssessmentUserContext $assessmentUserContext `
    -LocalPackageProtector $localPackageProtector -ValidationScenario 'WrongPipeClient'
Assert-Equal 'IntegrityFailed' $wrongClient.state `
    'a different same-machine pipe client cannot impersonate the worker'
Assert-Equal 'PRIVILEGE.PEER_IDENTITY_INVALID' $wrongClient.reasonCode `
    'kernel peer-process mismatch has one sanitized reason'
Assert-Equal $false $wrongClient.channel.peerProcessVerified `
    'the result never overstates peer verification after a hostile connection'
Assert-Equal $true $wrongClient.cleanup.verified `
    'the rejected client and expected worker are absent before return'

$alteredPlan = Invoke-PrivilegedCollectionPlan -PreparationPlan $preparationPlan `
    -PlanDigest $planDigest -AssessmentUserContext $assessmentUserContext `
    -LocalPackageProtector $localPackageProtector -ValidationScenario 'AlteredPlan'
Assert-Equal 'IntegrityFailed' $alteredPlan.state `
    'a plan altered after approval cannot reach the worker'
Assert-Equal 'PRIVILEGE.PLAN_INTEGRITY_INVALID' $alteredPlan.reasonCode `
    'altered plan rejection has one stable reason'
Assert-Equal 0 $alteredPlan.elevation.uacInteractionCount `
    'plan integrity fails before UAC or worker launch'
Assert-Equal 0 @($alteredPlan.operations).Count `
    'no operation runs from an altered plan'

$mutatedPlan = $preparationPlan | ConvertTo-Json -Depth 20 | ConvertFrom-Json -Depth 20
$mutatedPlan.privilege.privilegedOperations[0].operationId = 'observe-not-approved'
$digestMismatch = Invoke-PrivilegedCollectionPlan -PreparationPlan $mutatedPlan `
    -PlanDigest $planDigest -AssessmentUserContext $assessmentUserContext `
    -LocalPackageProtector $localPackageProtector -ValidationScenario 'AcceptedElevation'
Assert-Equal 'PRIVILEGE.PLAN_INTEGRITY_INVALID' $digestMismatch.reasonCode `
    'a real post-approval mutation fails the full Preparation Plan digest check'
Assert-Equal 0 $digestMismatch.elevation.uacInteractionCount `
    'digest mismatch is rejected before any elevation side effect'

$lostWorker = Invoke-PrivilegedCollectionPlan -PreparationPlan $preparationPlan `
    -PlanDigest $planDigest -AssessmentUserContext $assessmentUserContext `
    -LocalPackageProtector $localPackageProtector -ValidationScenario 'LostWorker'
Assert-Equal 'IntegrityFailed' $lostWorker.state `
    'a worker lost during the phase cannot produce partial success'
Assert-Equal 'PRIVILEGE.WORKER_LOST' $lostWorker.reasonCode `
    'worker loss is distinct from plan or peer rejection'
Assert-Equal $true $lostWorker.cleanup.verified `
    'worker loss still removes the one-use channel and proves the process absent'

# Same bounded worker protocol as the GUI. Only a phase name may leave
# the privilege boundary, and a terminal phase must not remain active.
$script:StatusDeskTransport = @{State=[hashtable]::Synchronized(@{})}
$timeoutWatch = [System.Diagnostics.Stopwatch]::StartNew()
$timedOut = Invoke-PrivilegedCollectionPlan -PreparationPlan $preparationPlan `
    -PlanDigest $planDigest -AssessmentUserContext $assessmentUserContext `
    -LocalPackageProtector $localPackageProtector -ValidationScenario 'Timeout'
$timeoutWatch.Stop()
Assert-Equal 'WorkerChecks' $script:StatusDeskTransport.State.ConsolePrivilegeStop 'timeout identifies the authenticated execution stage'
Assert-Equal $false $script:StatusDeskTransport.State.ContainsKey('ConsoleStep') 'terminal activity is retired'
Remove-Variable -Name StatusDeskTransport -Scope Script
Assert-Equal 'TimedOut' $timedOut.state `
    'the Privileged Collection Phase deadline is distinct from integrity failure'
Assert-Equal 'TimedOut' $timedOut.coverage[0].state `
    'deadline expiry yields honest timed-out privileged coverage'
Assert-Equal $true $timedOut.cleanup.verified `
    'timeout terminates the synthetic worker before return'
if ($timeoutWatch.ElapsedMilliseconds -gt 9000) {
    throw "Privilege timeout exceeded its bounded termination window: $($timeoutWatch.ElapsedMilliseconds) ms."
}

$operatorCancellation = [System.Threading.CancellationTokenSource]::new()
try {
    $operatorCancellation.CancelAfter(200)
    $cancelWatch = [System.Diagnostics.Stopwatch]::StartNew()
    $cancelled = Invoke-PrivilegedCollectionPlan -PreparationPlan $preparationPlan `
        -PlanDigest $planDigest -AssessmentUserContext $assessmentUserContext `
        -LocalPackageProtector $localPackageProtector -ValidationScenario 'Cancellation' `
        -CancellationToken $operatorCancellation.Token
    $cancelWatch.Stop()
}
finally { $operatorCancellation.Dispose() }
Assert-Equal 'Cancelled' $cancelled.state `
    'operator cancellation stops the active Privileged Collection Phase'
Assert-Equal 'Cancelled' $cancelled.coverage[0].state `
    'cancelled privileged scope cannot look complete or unavailable'
Assert-Equal $true $cancelled.cleanup.verified `
    'cancellation escalates to bounded worker termination and channel cleanup'
if ($cancelWatch.ElapsedMilliseconds -gt 3000) {
    throw "Privilege cancellation exceeded its bounded acknowledgement window: $($cancelWatch.ElapsedMilliseconds) ms."
}

$preCancelled = [System.Threading.CancellationTokenSource]::new()
try {
    $preCancelled.Cancel()
    $preCancelledResult = Invoke-PrivilegedCollectionPlan -PreparationPlan $preparationPlan `
        -PlanDigest $planDigest -AssessmentUserContext $assessmentUserContext `
        -LocalPackageProtector $localPackageProtector `
        -ValidationScenario 'AcceptedElevation' `
        -CancellationToken $preCancelled.Token
}
finally { $preCancelled.Dispose() }
Assert-Equal 'Cancelled' $preCancelledResult.state `
    'cancellation already requested at launch still returns one typed result'
Assert-Equal $true $preCancelledResult.cleanup.workerTreeAbsent `
    'launch-time cancellation proves both the root process and Job process list absent'

# A query-only identity pin must prove the exact root exited, independently
# of Job membership. Use a blocked, inert child and release it through EOF.
$childInfo = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME 'pwsh.exe'))
$childInfo.UseShellExecute = $false
$childInfo.CreateNoWindow = $true
$childInfo.RedirectStandardInput = $true
foreach ($arg in @('-NoProfile','-NonInteractive','-Command','[Console]::ReadLine() | Out-Null')) {
    $childInfo.ArgumentList.Add($arg)
}
$child = [Diagnostics.Process]::Start($childInfo)
$pin = $null
try {
    $pin = [WinPCInfo.PrivilegedCollectionPlan.PipePeer]::HoldProcessIdentity($child.Id)
    $wait = @{ WorkerRoot=$child; WorkerIdentityHandle=$pin; MaximumMilliseconds=0 }
    Assert-Equal $false (Wait-PrivilegedCollectionOwnedTreeAbsent @wait) 'live pinned process blocks cleanup'
    $child.StandardInput.Close()
    if (-not $child.WaitForExit(10000)) { throw 'Controlled process did not exit.' }
    Assert-Equal $true (Wait-PrivilegedCollectionOwnedTreeAbsent @wait) 'query-only pin proves exact exit'
    Assert-Equal $false ([WinPCInfo.PrivilegedCollectionPlan.PipePeer]::ConfirmExit($pin,$PID)) 'wrong identity rejected'
    $job = [pscustomobject]@{}
    $job | Add-Member ScriptMethod IsEmpty { $false }
    Assert-Equal $false (Wait-PrivilegedCollectionOwnedTreeAbsent @wait -OwnedJob $job) 'job must also be empty'
    $pin.Dispose()
    Assert-Equal $false (Wait-PrivilegedCollectionOwnedTreeAbsent @wait) 'closed pin fails safely'
}
finally {
    if ($null -ne $pin) { $pin.Dispose() }
    if (-not $child.HasExited) { $child.StandardInput.Close(); $null=$child.WaitForExit(5000) }
    $child.Dispose()
}

Write-Output 'PASS: all nine Privileged Collection Plan scenarios enforce plan, peer, deadline, cancellation, identity, and cleanup contracts.'
