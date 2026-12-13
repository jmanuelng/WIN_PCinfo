[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-SupervisorEqual {
    param(
        [Parameter(Mandatory)] $Expected,
        [Parameter(Mandatory)] $Actual,
        [Parameter(Mandatory)] [string] $Because
    )

    if ($Expected -ne $Actual) {
        throw "Expected '$Expected' but received '$Actual': $Because"
    }
}

$repositoryRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $repositoryRoot 'build/TextCanonicalization.ps1')
. (Join-Path $repositoryRoot 'src/RuntimeCompatibility.ps1')
. (Join-Path $repositoryRoot 'src/ProcessSupervisor.ps1')

$supervisorSource = Get-Content -LiteralPath (
    Join-Path $repositoryRoot 'src/ProcessSupervisor.ps1'
) -Raw
if ($supervisorSource -match 'GetAwaiter\(\)\.GetResult\(\)|System\.Threading\.Tasks') {
    throw 'Process supervision must not depend on an unbounded asynchronous pipe-drain task.'
}

$catalogBytes = Get-Utf8LfBytes -LiteralPath (
    Join-Path $repositoryRoot 'docs/spec/releases/2.0.0-preview.1-approved-collectors.json'
)
$expectedCatalogDigest = Get-Sha256ForSupervisorBytes -Bytes $catalogBytes
$catalog = [System.Text.UTF8Encoding]::new($false, $true).GetString($catalogBytes) |
    ConvertFrom-Json -Depth 20

$result = Invoke-ApprovedCollectorProcess -OperationId 'op:synthetic.windows.os.success'

Assert-SupervisorEqual 'collector:synthetic.windows.os' $result.Envelope.collectorId `
    'the release-owned collector identity is returned in its Collector Result Envelope'
Assert-SupervisorEqual 'op:synthetic.windows.os.success' $result.Envelope.operationId `
    'the envelope binds the predefined operation rather than caller-supplied command text'
Assert-SupervisorEqual 'Complete' $result.Coverage[0].state `
    'a successful synthetic observation closes its release-defined Evidence Scope'
Assert-SupervisorEqual 'WIN-PCInfo synthétique 日本語 العربية' $result.Observations[0].value `
    'strict UTF-8 output is normalized into the synthetic observation without locale loss'
Assert-SupervisorEqual 'Completed' $result.Supervision.outcome `
    'the process result reports a completed collector attempt'
Assert-SupervisorEqual 'WindowsJobObject' $result.Supervision.treeControlMode `
    'compatible execution starts suspended and enters the run-owned Job Object before running'
Assert-SupervisorEqual 'ActivePowerShellHome' $result.Supervision.workingBoundaryKind `
    'the collector uses the validated release-defined non-writing working boundary'
Assert-SupervisorEqual $expectedCatalogDigest $result.Supervision.policyDigest `
    'the result binds the exact canonical release collector catalog'
Assert-SupervisorEqual ([string]$catalog.collectors[0].payload.sha256) `
    $result.Supervision.payloadDigest `
    'the encoded collector source matches the release-owned payload identity'
Assert-SupervisorEqual $false $result.Supervision.standardOutput.exceeded `
    'standard output stays within its independent byte bound'
Assert-SupervisorEqual $false $result.Supervision.standardError.exceeded `
    'standard error stays within its independent byte bound'
Assert-SupervisorEqual $true $result.Supervision.completeOwnedTreeAbsent `
    'the complete owned process tree is absent before the result is returned'
Assert-SupervisorEqual $true $result.Supervision.temporaryArtifactsAbsent `
    'the run-owned cancellation event is absent and the collector created no file artifact'

$terminationIncompleteWithOverflow = [pscustomobject]@{
    StandardOutputExceeded = $true
    StandardErrorExceeded = $false
    FailureStage = [WinPCInfo.ProcessSupervisor.NativeFailureStage]::TerminationIncomplete
}
Assert-SupervisorEqual 'PROCESS.TERMINATION_INCOMPLETE' (
    Get-NativeSupervisorReasonCode -NativeResult $terminationIncompleteWithOverflow
) 'unproved tree cleanup takes precedence over the triggering output failure'

$wrongExecutable = Invoke-ApprovedCollectorProcess `
    -OperationId 'fixture:synthetic.wrong-executable'
Assert-SupervisorEqual 'NotStarted' $wrongExecutable.Supervision.outcome `
    'an executable outside the release identity never starts'
Assert-SupervisorEqual 'PROCESS.EXECUTABLE_IDENTITY_INVALID' $wrongExecutable.Supervision.reasonCode `
    'executable substitution has a stable sanitized reason'
Assert-SupervisorEqual $false $wrongExecutable.Supervision.processStarted `
    'wrong-executable validation fails before CreateProcess'
Assert-SupervisorEqual $true $wrongExecutable.Supervision.completeOwnedTreeAbsent `
    'a rejected executable leaves no owned process tree'
Assert-SupervisorEqual $true $wrongExecutable.Supervision.temporaryArtifactsAbsent `
    'wrong-executable rejection releases the run-owned cancellation event'

$invalidArgument = Invoke-ApprovedCollectorProcess `
    -OperationId 'fixture:synthetic.invalid-argument'
Assert-SupervisorEqual 'NotStarted' $invalidArgument.Supervision.outcome `
    'an invalid release fixture cannot begin collection'
Assert-SupervisorEqual 'PROCESS.ARGUMENT_INVALID' $invalidArgument.Supervision.reasonCode `
    'secret-shaped or otherwise unapproved arguments have one stable rejection reason'
Assert-SupervisorEqual $false $invalidArgument.Supervision.processStarted `
    'argument validation finishes before CreateProcess'
Assert-SupervisorEqual $true $invalidArgument.Supervision.completeOwnedTreeAbsent `
    'invalid arguments leave no owned process tree'

$excessOutput = Invoke-ApprovedCollectorProcess `
    -OperationId 'fixture:synthetic.excess-output'
Assert-SupervisorEqual 'Failed' $excessOutput.Supervision.outcome `
    'output overflow is a failed collector attempt rather than NotStarted'
Assert-SupervisorEqual 'PROCESS.OUTPUT_LIMIT_EXCEEDED' $excessOutput.Supervision.reasonCode `
    'output overflow has a stable sanitized reason'
Assert-SupervisorEqual $true $excessOutput.Supervision.standardOutput.exceeded `
    'standard output enforces its own release bound'
Assert-SupervisorEqual $true $excessOutput.Supervision.standardError.exceeded `
    'standard error enforces its own release bound'
Assert-SupervisorEqual $true $excessOutput.Supervision.completeOwnedTreeAbsent `
    'overflow cannot leave the collector tree running'
Assert-SupervisorEqual $true $excessOutput.Supervision.temporaryArtifactsAbsent `
    'overflow cleanup removes ticket-owned process artifacts'
$excessPublicJson = $excessOutput | ConvertTo-Json -Compress -Depth 20
if ($excessPublicJson -match 'OOOOOOOO|EEEEEEEE') {
    throw 'Raw untrusted standard output or error entered the returned process diagnostic.'
}

$timeoutWatch = [System.Diagnostics.Stopwatch]::StartNew()
$timedOut = Invoke-ApprovedCollectorProcess `
    -OperationId 'fixture:synthetic.timeout'
$timeoutWatch.Stop()
Assert-SupervisorEqual 'TimedOut' $timedOut.Supervision.outcome `
    'a deadline is distinct from a generic collector failure'
Assert-SupervisorEqual 'PROCESS.DEADLINE_EXCEEDED' $timedOut.Supervision.reasonCode `
    'deadline expiry has a stable sanitized reason'
Assert-SupervisorEqual 'TimedOut' $timedOut.Coverage[0].state `
    'deadline expiry produces honest Evidence Coverage State'
Assert-SupervisorEqual $true $timedOut.Supervision.completeOwnedTreeAbsent `
    'deadline escalation terminates the complete Job Object tree'
Assert-SupervisorEqual $true $timedOut.Supervision.temporaryArtifactsAbsent `
    'deadline cleanup removes ticket-owned process artifacts'
if ($timeoutWatch.ElapsedMilliseconds -gt 5000) {
    throw "The 200 ms synthetic deadline returned after $($timeoutWatch.ElapsedMilliseconds) ms."
}

$cooperativeCancellation = [System.Threading.CancellationTokenSource]::new()
try {
    $cooperativeCancellation.CancelAfter(200)
    $cooperativeWatch = [System.Diagnostics.Stopwatch]::StartNew()
    $cooperativelyCancelled = Invoke-ApprovedCollectorProcess `
        -OperationId 'fixture:synthetic.cooperative-cancel' `
        -CancellationToken $cooperativeCancellation.Token
    $cooperativeWatch.Stop()
}
finally {
    $cooperativeCancellation.Dispose()
}
Assert-SupervisorEqual 'Cancelled' $cooperativelyCancelled.Supervision.outcome `
    'cooperative cancellation is distinct from timeout or failure'
Assert-SupervisorEqual 'PROCESS.CANCELLED_COOPERATIVELY' $cooperativelyCancelled.Supervision.reasonCode `
    'the fixed named-event protocol reports a stable cooperative reason'
Assert-SupervisorEqual 'Cooperative' $cooperativelyCancelled.Supervision.terminationMode `
    'the result does not claim hard termination when the collector cooperated'
Assert-SupervisorEqual 'Cancelled' $cooperativelyCancelled.Coverage[0].state `
    'cooperative cancellation produces honest Evidence Coverage State'
Assert-SupervisorEqual $true $cooperativelyCancelled.Supervision.completeOwnedTreeAbsent `
    'cooperative cancellation still proves the complete Job Object tree absent'
Assert-SupervisorEqual $true $cooperativelyCancelled.Supervision.temporaryArtifactsAbsent `
    'the cooperative cancellation event is removed'
if ($cooperativeWatch.ElapsedMilliseconds -gt 2000) {
    throw "Cooperative cancellation acknowledgement took $($cooperativeWatch.ElapsedMilliseconds) ms."
}

$hardCancellation = [System.Threading.CancellationTokenSource]::new()
try {
    $hardCancellation.CancelAfter(200)
    $hardWatch = [System.Diagnostics.Stopwatch]::StartNew()
    $hardCancelled = Invoke-ApprovedCollectorProcess `
        -OperationId 'fixture:synthetic.hard-cancel' `
        -CancellationToken $hardCancellation.Token
    $hardWatch.Stop()
}
finally {
    $hardCancellation.Dispose()
}
Assert-SupervisorEqual 'Cancelled' $hardCancelled.Supervision.outcome `
    'hard cancellation remains a cancelled collector attempt'
Assert-SupervisorEqual 'PROCESS.CANCELLED_HARD' $hardCancelled.Supervision.reasonCode `
    'grace expiry has a distinct stable reason'
Assert-SupervisorEqual 'Hard' $hardCancelled.Supervision.terminationMode `
    'the result states that cooperative shutdown did not succeed'
Assert-SupervisorEqual $true $hardCancelled.Supervision.completeOwnedTreeAbsent `
    'hard termination proves the complete Job Object tree absent'
Assert-SupervisorEqual $true $hardCancelled.Supervision.temporaryArtifactsAbsent `
    'the hard-cancel event is removed'
if ($hardWatch.ElapsedMilliseconds -gt 2000) {
    throw "Hard cancellation acknowledgement took $($hardWatch.ElapsedMilliseconds) ms."
}

$childProcess = Invoke-ApprovedCollectorProcess `
    -OperationId 'fixture:synthetic.child-process'
Assert-SupervisorEqual 'Completed' $childProcess.Supervision.outcome `
    'an approved child process does not turn valid evidence into a failure'
if ($childProcess.Supervision.peakActiveProcesses -lt 2) {
    throw 'The child-process fixture was not accounted as a two-process owned Job Object tree.'
}
Assert-SupervisorEqual $true $childProcess.Supervision.completeOwnedTreeAbsent `
    'the supervisor removes a descendant that outlives the collector root'
Assert-SupervisorEqual $true $childProcess.Supervision.temporaryArtifactsAbsent `
    'child-process cleanup releases the run-owned cancellation event'

$incompatibleChild = Invoke-ApprovedCollectorProcess `
    -OperationId 'fixture:synthetic.incompatible-child'
Assert-SupervisorEqual 'NotStarted' $incompatibleChild.Supervision.outcome `
    'Job-incompatible execution fails closed instead of claiming root-only control'
Assert-SupervisorEqual 'PROCESS.JOB_INCOMPATIBLE' $incompatibleChild.Supervision.reasonCode `
    'Job assignment incompatibility has a stable sanitized reason'
Assert-SupervisorEqual $false $incompatibleChild.Supervision.processStarted `
    'the suspended candidate never executes collector code'
Assert-SupervisorEqual 'IncompatibleNoLaunch' $incompatibleChild.Supervision.treeControlMode `
    'the fallback states its lack of tree control without overstating guarantees'
Assert-SupervisorEqual $true $incompatibleChild.Supervision.completeOwnedTreeAbsent `
    'the incompatible suspended process is absent before return'
Assert-SupervisorEqual $true $incompatibleChild.Supervision.temporaryArtifactsAbsent `
    'incompatibility cleanup releases the run-owned cancellation event'

$legacyTemporaryRoot = [System.IO.Path]::Combine(
    [System.IO.Path]::GetTempPath(), 'WIN-PCInfo', 'ProcessSupervisor'
)
if ([System.IO.Directory]::Exists($legacyTemporaryRoot)) {
    throw 'The Process Supervisor left a temporary product root after its fixture matrix.'
}

# These two native-only fixtures compress the idle window without adding
# a test override to the exported launch contract or shipping collector.
function Invoke-IdleFixture {
    param([string] $Body, [hashtable] $State)

    $childEnvironment = [Collections.Generic.Dictionary[string,string]]::new()
    $childEnvironment['SystemRoot'] = $env:SystemRoot
    $source = (Get-CollectorCheckpointSource) + [Environment]::NewLine + $Body
    $argument = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($source))
    $cancel = [Threading.EventWaitHandle]::new($false, [Threading.EventResetMode]::ManualReset)
    try {
        $native = [WinPCInfo.ProcessSupervisor.NativeRunner]::Run(
            [Environment]::ProcessPath, @('-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',$argument),
            $PSHOME, $childEnvironment, 2500, 4096, 4096, [Threading.CancellationToken]::None,
            $cancel, 1, 2000, $false, 2, $State
        )
        Assert-SupervisorEqual $false $childEnvironment.ContainsKey('WINPCINFO_PROGRESS_PIPE') `
            'the private pipe handle stays in the launch copy of the environment'
        Assert-SupervisorEqual $true $native.CompleteOwnedTreeAbsent `
            'progress supervision leaves no owned worker or descendant running'
        $native
    }
    finally { $cancel.Dispose() }
}

$state = [hashtable]::Synchronized(@{ ConsoleMilestone = 10L })
$advancing = Invoke-IdleFixture -State $state -Body @'
Start-Sleep -Milliseconds 400
Send-CollectorCheckpoint 1
Start-Sleep -Milliseconds 1300
Send-CollectorCheckpoint 2
Start-Sleep -Milliseconds 1300
[Console]::Write('done')
'@
Assert-SupervisorEqual 'None' ([string] $advancing.FailureStage) `
    'distinct completed steps renew the idle window beyond its original expiry'
Assert-SupervisorEqual 'done' ([Text.Encoding]::UTF8.GetString($advancing.StandardOutput)) `
    'checkpoint traffic never enters the evidence stream'
Assert-SupervisorEqual 12 $state.ConsoleMilestone 'only forward activity reaches the outer watchdog'

$stalled = Invoke-IdleFixture -State $state -Body @'
Send-CollectorCheckpoint 1
foreach ($index in 1..12) {
    Start-Sleep -Milliseconds 350
    [Console]::Write('x')
    [Console]::Error.Write('y')
    Send-CollectorCheckpoint 0
    Send-CollectorCheckpoint 1
    Send-CollectorCheckpoint 3
}
'@
Assert-SupervisorEqual 'Deadline' ([string] $stalled.FailureStage) `
    'ordinary output, error traffic, duplicate, stale and invalid steps cannot keep a stalled child alive'
Assert-SupervisorEqual $true ($stalled.StandardOutputBytes -gt 0 -and $stalled.StandardErrorBytes -gt 0) `
    'the stalled child emitted output on both standard streams before it timed out'
Assert-SupervisorEqual 13 $state.ConsoleMilestone 'only the first valid step reached the outer watchdog'

Write-Output 'PASS: nine process-contract fixtures and advancing and stalled collector checks.'
