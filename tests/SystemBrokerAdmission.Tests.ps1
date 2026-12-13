[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$repositoryRoot=Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'TestHarness.ps1')
. (Join-Path $repositoryRoot 'src/PrivilegedCollectionPlan.ps1')
. (Join-Path $repositoryRoot 'src/SystemCollectionPlan.ps1')
# Exercise the exported activation worker with its actual framed transport.
# Invalid input must return refusal as its first frame, before activation-ready
# or registration. Every case is explicitly synthetic and starts no OS source.
$tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseInput((Get-PrivilegedCollectionWorkerSource),[ref]$tokens,[ref]$errors)
foreach ($name in @('Read-ExactBytes','Read-Frame','Write-Frame')) {
    $function=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name}.GetNewClosure(),$false)
    . ([scriptblock]::Create($function.Extent.Text))
}
foreach ($json in @(
    '{"kind":"SystemPeerVerified","workerProcessId":42,"nonce":"other","planDigest":"plan"}',
    '{"kind":"SystemPeerVerified","workerProcessId":42,"nonce":"run","planDigest":"other"}',
    '{"kind":"SystemPeerVerified","workerProcessId":"42","nonce":"run","planDigest":"plan"}',
    '{"kind":"SystemPeerVerified","workerProcessId":42,"nonce":"run","planDigest":"plan","extra":true}',
    '{"kind":"SystemPeerRejected","step":"PeerOpen","code":5}'
)) {
    $rejected=$false
    try { Assert-SystemPeerProof -Json $json -Nonce 'run' -PlanDigest 'plan' -ClientId 42 }
    catch {
        $rejected=$true
        if ($json.Contains('PeerOpen')) {
            Assert-Equal 'PeerOpen' $_.Exception.Data['SystemPeerStep'] 'preserve the bounded rejection stage'
            Assert-Equal 5 $_.Exception.NativeErrorCode 'preserve the numeric Windows error'
        }
    }
    Assert-Equal $true $rejected 'a stale, refused or malformed proof fails closed'
}
$nonce='a'*64
$settings=[ordered]@{
    nonce=$nonce;pipe=('WINPCInfo-SystemCollection-v1-'+$nonce.Substring(0,32))
    jobName=('Global\WINPCInfo-SystemCollection-v1-'+$nonce.Substring(0,32));maximumBytes=8192
    deadlineMilliseconds=5000;coordinatorProcessId=$PID;brokerProcessId=$PID;executableSha256=('b'*64)
    workerPayloadSha256=(Get-SystemCollectionSha256 -Bytes ([Text.Encoding]::UTF8.GetBytes((Get-SystemCollectionWorkerSource))))
    planDigest=('c'*64);validationFixture=$true;workerFault=''
}
$configuration=[pscustomobject]@{coordinatorProcessId=$PID;executableSha256=('b'*64);systemPlanDigest=('c'*64);validationFixture=$true}
foreach ($case in @('UnknownOperation','OwnershipTransfer','UntypedDeadline','WrongPlan','WrongBroker','Expired')) {
    $request=[ordered]@{kind='ActivateSystemPlan';configuration=($settings|ConvertTo-Json|ConvertFrom-Json)}
    switch ($case) {
        UnknownOperation { $request.kind='ExecuteCommand' }
        OwnershipTransfer { $request.configuration|Add-Member -NotePropertyName localPackageProtector -NotePropertyValue 'protector:alternate' }
        UntypedDeadline { $request.configuration.deadlineMilliseconds='5000' }
        WrongBroker { $request.configuration.brokerProcessId++ }
        WrongPlan { $request.configuration.planDigest='d'*64 }
    }
    $stream=[IO.MemoryStream]::new(); $deadline=[Threading.CancellationTokenSource]::new(2000)
    try {
        Write-BoundedCollectionChannelFrame -Stream $stream -Json ($request|ConvertTo-Json -Compress -Depth 5) -MaximumBytes 16384 -CancellationToken $deadline.Token
        $inputLength=$stream.Length; $stream.Position=0
        if ($case -eq 'Expired') { $deadline.Cancel() }
        Invoke-SystemActivationWorker -Stream $stream -Configuration $configuration -InitiatingSid 'S-1-5-21-100-200-300-1001' -Token $deadline.Token
        $stream.Position=if($case -eq 'Expired'){0}else{$inputLength}
        $reply=(Read-BoundedCollectionChannelFrame -Stream $stream -MaximumBytes 16384 -CancellationToken ([Threading.CancellationToken]::None))|ConvertFrom-Json
        Assert-Equal 'SystemReleased' $reply.kind "$case is refused before activation-ready"
        Assert-Equal 'ProtocolRejected' $reply.reason "$case is an explicit protocol rejection"
        Assert-Equal $true $reply.absent "$case leaves no SYSTEM activation resource"
    } finally { $deadline.Dispose(); $stream.Dispose() }
}
# Exercise the broker helpers as they are composed into the administrator worker.
# Simulate Task Scheduler only. The inert engine exits on EOF from Stop().
$brokerAst=[Management.Automation.Language.Parser]::ParseInput((Get-PrivilegedCollectionWorkerSource),[ref]$null,[ref]$null)
foreach ($helper in 'Test-SystemTaskNotFound','Get-SystemCollectionOwnedTaskInstances','Test-SystemCollectionProcessIdsAbsent','Remove-SystemCollectionTransientTask') {
    $node=$brokerAst.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $helper},$false)
    . ([scriptblock]::Create($node.Extent.Text))
}
$start=[Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME 'pwsh.exe'))
$start.UseShellExecute=$false
$start.CreateNoWindow=$true
$start.RedirectStandardInput=$true
foreach ($arg in '-NoProfile','-NonInteractive','-Command','[Console]::ReadLine() | Out-Null') { $start.ArgumentList.Add($arg) }
$script:engine=[Diagnostics.Process]::Start($start)
try {
    $script:registered=$true
    $script:running=$true
    $script:includedHidden=$false
    $script:wrongStop=$false
    $script:task=[pscustomobject]@{ InstanceGuid=[guid]::NewGuid().ToString('B'); EnginePID=$script:engine.Id }
    $script:task | Add-Member ScriptMethod Stop {
        if ($args.Count) { $script:wrongStop=$true; throw 'RunningTask.Stop takes no arguments.' }
        if ($script:running) { $script:engine.StandardInput.Close(); $script:running=$false }
    }
    $service=[pscustomobject]@{}
    $service | Add-Member ScriptMethod GetRunningTasks {
        param($Flags)
        $script:includedHidden=$Flags -eq 1
        $list=[pscustomobject]@{ Count=[int]($script:includedHidden -and $script:running) }
        $list | Add-Member ScriptMethod Item { param($Index); $script:task }
        $list
    }
    $folder=[pscustomobject]@{}
    $folder | Add-Member ScriptMethod DeleteTask { param($Name,$Flags); $script:registered=$false }
    $folder | Add-Member ScriptMethod GetTask {
        param($Name)
        if (-not $script:registered) { throw [Runtime.InteropServices.COMException]::new('Task not found.',-2147024894) }
        [pscustomobject]@{}
    }
    $activation=[pscustomobject]@{Service=$service;Folder=$folder;InstanceGuid=$script:task.InstanceGuid;RunningTask=$script:task}
    $outcome=Remove-SystemCollectionTransientTask -Activation $activation -TaskName ('WINPCInfo-SystemCollection-v1-'+[guid]::NewGuid().ToString('N')) -MaximumMilliseconds 3000
    "Broker absence=$($outcome.Absent) hidden=$script:includedHidden invalidStop=$script:wrongStop engineGone=$($outcome.EngineProcessAbsent)"
    Assert-Equal $true $outcome.Absent 'hidden task exit is confirmed before release'
    Assert-Equal $true $script:includedHidden 'scheduler query must include the hidden instance'
    Assert-Equal $false $script:wrongStop 'IRunningTask.Stop has no flags'
}
finally {
    if (-not $script:engine.HasExited) { $script:engine.StandardInput.Close(); $null=$script:engine.WaitForExit(5000) }
    $script:engine.Dispose()
}

Write-Output 'PASS: SYSTEM broker refuses arbitrary operations, ownership transfer, untyped parameters, changed plans and expired input.'
