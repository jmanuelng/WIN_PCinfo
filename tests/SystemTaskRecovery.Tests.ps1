[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'TestHarness.ps1')
$repositoryRoot = Split-Path -Parent $PSScriptRoot
$candidate = Join-Path $repositoryRoot 'artifacts/WIN-PCInfo.ps1'
& (Join-Path $repositoryRoot 'build/Build.ps1') -OutputPath $candidate | Out-Null
$regions = [regex]::Matches([IO.File]::ReadAllText($candidate), '(?ms)^#region Generated from src/(?!ApplicationHeader|ApplicationMain)([^\r\n]+)\r?\n(.*?)^#endregion Generated from src/\1')
foreach ($region in $regions) { . ([scriptblock]::Create($region.Groups[2].Value)) }
Assert-Equal $true (Test-SystemTaskNotFound ([IO.FileNotFoundException]::new('Task absent'))) `
    'Task Scheduler can project HRESULT 0x80070002 through .NET'
Assert-Equal $false (Test-SystemTaskNotFound ([IO.FileNotFoundException]::new('Missing file','provider.dll'))) `
    'a missing dependency is not an absent registration'
Assert-Equal $false (Test-SystemTaskNotFound ([UnauthorizedAccessException]::new())) `
    'denied access cannot establish absence'
Assert-Equal $false (Test-SystemTaskNotFound ([Runtime.InteropServices.COMException]::new('Unknown error',-2147024891))) `
    'other COM errors remain failures'
$testRoot = [IO.Path]::GetFullPath((Join-Path $repositoryRoot ('.test-output/task-recovery-' + [guid]::NewGuid().ToString('N'))))
$allowedRoot = [IO.Path]::GetFullPath((Join-Path $repositoryRoot '.test-output')) + [IO.Path]::DirectorySeparatorChar
if (-not $testRoot.StartsWith($allowedRoot, [StringComparison]::OrdinalIgnoreCase)) { throw 'Invalid synthetic recovery root.' }
$null = [IO.Directory]::CreateDirectory($testRoot)
# Load only the recovery helpers, never the bridge entry point.
$bridgePath = Join-Path $repositoryRoot 'src/ConsoleEngine/Bridge.ps1'
$ast = [Management.Automation.Language.Parser]::ParseFile($bridgePath,[ref]$null,[ref]$null)
foreach ($function in $ast.FindAll({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -in @('Assert-LocalItem','Get-ConsoleRecoveryStatus','Get-ConsoleCleanupReference',
            'Invoke-ConsoleRecovery','Get-ConsoleRestartState','Save-ConsoleRestartRecord',
            'Get-RecoveryUptime','Test-RecoveryAdministrator')
},$false)) { . ([scriptblock]::Create($function.Extent.Text)) }
$terminal = [pscustomobject]@{ reasonCode='RUN.CLEANUP_INCOMPLETE' }
Assert-Equal 'SYSTEM.WORKER_UNVERIFIED' (Get-ConsoleCleanupReference $terminal @{
    ConsoleCleanupReason='SYSTEM.WORKER_UNVERIFIED'
}) 'specific worker reason survives terminal aggregation'
Assert-Equal 'RUN.CLEANUP_INCOMPLETE' (Get-ConsoleCleanupReference $terminal @{
    ConsoleCleanupReason='RUN.PRIVATE_DATA'
}) 'unrecognized codes cannot disclose private data'
$script:taskDefinition = [pscustomobject]@{
    RegistrationInfo=[pscustomobject]@{ Description='Synthetic owned SYSTEM task' }
    Principal=[pscustomobject]@{ UserId='SYSTEM'; LogonType=5; RunLevel=1 }
    Settings=[pscustomobject]@{ ExecutionTimeLimit='PT10S'; MultipleInstances=2 }
    Triggers=[pscustomobject]@{ Count=0 }
    Actions=[pscustomobject]@{ Count=1 }
}
$script:taskDefinition.Actions | Add-Member ScriptMethod Item { param($Index); [pscustomobject]@{ Path='C:\Synthetic\pwsh.exe'; Arguments='synthetic-fixed-command'; WorkingDirectory='C:\Synthetic' } }
$legacy = Get-SystemCollectionTaskOwnershipDigest $script:taskDefinition
$script:taskDefinition.Settings.ExecutionTimeLimit='PT1H'
$current = Get-SystemCollectionTaskOwnershipDigest $script:taskDefinition
Assert-Equal $false ($legacy -ceq $current) 'a changed task ceiling cannot match a historical journal'
$script:taskDefinition.Settings.ExecutionTimeLimit='PT10S'
Assert-Equal $legacy (Get-SystemCollectionTaskOwnershipDigest $script:taskDefinition) 'the previous task proof is stable'
$script:taskPresent=$true
$script:taskDeleted=$false
$script:recoveryTask=[pscustomobject]@{ Definition=$script:taskDefinition }
$script:recoveryTask | Add-Member ScriptMethod GetSecurityDescriptor { param($Flags); $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value; "D:P(A;;GA;;;SY)(A;;GA;;;$sid)" }
$script:recoveryTask | Add-Member ScriptMethod GetInstances { param($Flags); [pscustomobject]@{ Count=0 } }
$script:recoveryTask | Add-Member ScriptMethod Stop { param($Flags) }
$script:recoveryFolder=[pscustomobject]@{}
$script:recoveryFolder | Add-Member ScriptMethod GetTask { param($Name); if (-not $script:taskPresent) { throw [Runtime.InteropServices.COMException]::new('Synthetic task absent.',-2147024894) }; $script:recoveryTask }
$script:recoveryFolder | Add-Member ScriptMethod DeleteTask { param($Name,$Flags); $script:taskPresent=$false; $script:taskDeleted=$true }
# Task Scheduler COM is the sole substituted boundary. Journal, ownership,
# stale-owner admission and cleanup all use the actual generated implementation.
function Get-SystemTaskRecoveryFolder { $script:recoveryFolder }
function Get-SystemTaskRecoveryInstances { param($TaskName); @() }
try {
    $observationRoot = Join-Path $testRoot 'recovery-base'
    Assert-Equal 'NO_FOLDER' (Get-ConsoleRecoveryStatus $observationRoot) 'missing folder is never created'
    Assert-Equal $false (Test-Path -LiteralPath $observationRoot) 'inspection is read-only'
    Assert-Equal 'NO_JOURNAL' (Get-ConsoleRecoveryStatus $testRoot) 'no journal is not proof of cleanup'
    $context=New-EvidenceWorkspaceFixtureContext -Boundary ([pscustomobject]@{CaseRoot=$testRoot})
    Assert-Equal 'OWNER_ACTIVE' (Get-ConsoleRecoveryStatus $observationRoot) 'live owner is not stale'
    Register-SystemCollectionTaskOwnership -JournalPath $context.Journal.journalPath `
        -TaskName ('WINPCInfo-SystemCollection-v1-' + [guid]::NewGuid().ToString('N')) -Definition $script:taskDefinition
    Set-EvidenceWorkspaceFixtureOwnerStale -JournalPath $context.Journal.journalPath
    $before = (Get-FileHash -LiteralPath $context.Journal.journalPath).Hash
    Assert-Equal 'TASK_PRESENT' (Get-ConsoleRecoveryStatus $observationRoot) 'one exact task observed without removal'
    Assert-Equal $false $script:taskDeleted 'observation never deletes a task'
    function Get-SystemTaskRecoveryFolder { throw [UnauthorizedAccessException]::new() }
    Assert-Equal 'TASK_QUERY_UNVERIFIED' (Get-ConsoleRecoveryStatus $observationRoot) 'denied query does not imply absence'
    function Get-SystemTaskRecoveryFolder { $script:recoveryFolder }
    $script:taskPresent=$false
    Assert-Equal 'TASK_PROOF_MISSING' (Get-ConsoleRecoveryStatus $observationRoot) 'missing registration cannot confirm worker exit'
    Assert-Equal $before (Get-FileHash -LiteralPath $context.Journal.journalPath).Hash 'observation never updates journal'
    $script:taskPresent=$true
    $engineStart=[Diagnostics.ProcessStartInfo]::new()
    $engineStart.FileName=Join-Path $PSHOME 'pwsh.exe'; $engineStart.UseShellExecute=$false; $engineStart.CreateNoWindow=$true
    foreach($argument in @('-NoLogo','-NoProfile','-Command','[Threading.Thread]::Sleep(30000)')) { $engineStart.ArgumentList.Add($argument) }
    $engine=[Diagnostics.Process]::Start($engineStart)
    try {
        $script:taskPresent=$false
        $missing=Invoke-StaleRunRecovery -JournalPath $context.Journal.journalPath
        Assert-Equal 'CleanupIncomplete' $missing.outcome 'interrupted deletion without a durable engine-absence witness retains uncertainty'
        Assert-Equal $true ([IO.File]::Exists($context.Journal.journalPath)) 'registration absence alone cannot retire the journal while a controlled engine survives'
        Assert-Equal $false $engine.HasExited 'recovery never guesses which unregistered engine to kill'
    }
    finally { if(-not $engine.HasExited){$engine.Kill();$null=$engine.WaitForExit(5000)}; $engine.Dispose(); $script:taskPresent=$true }
    $script:taskDefinition.RegistrationInfo.Description='Foreign replacement'
    $foreign=Invoke-StaleRunRecovery -JournalPath $context.Journal.journalPath
    Assert-Equal 'CleanupIncomplete' $foreign.outcome 'a replaced SYSTEM task is never guessed as owned'
    Assert-Equal $false $script:taskDeleted 'foreign task refusal issues no deletion'
    Assert-Equal $true ([IO.File]::Exists($context.Journal.journalPath)) 'unverified task state retains its journal'
    $script:taskDefinition.RegistrationInfo.Description='Synthetic owned SYSTEM task'
    $recovered=Invoke-StaleRunRecovery -JournalPath $context.Journal.journalPath
    Assert-Equal $true $recovered.cleanup.verified 'registered exact task absence precedes removal of the journal'
    Assert-Equal $true $script:taskDeleted 'deliberate recovery removes the conclusively owned task'
    Assert-Equal $false ([IO.File]::Exists($context.Journal.journalPath)) 'journal retirement follows task and workspace absence'
    # A durable absence witness is necessary but cannot waive a new independent
    # running-instance observation when the registration itself is missing.
    $script:taskPresent=$true
    $secondRoot=Join-Path $testRoot 'witness-check'
    $null=[IO.Directory]::CreateDirectory($secondRoot)
    $second=New-EvidenceWorkspaceFixtureContext -Boundary ([pscustomobject]@{CaseRoot=$secondRoot})
    $taskName='WINPCInfo-SystemCollection-v1-' + [guid]::NewGuid().ToString('N')
    Register-SystemCollectionTaskOwnership -JournalPath $second.Journal.journalPath -TaskName $taskName -Definition $script:taskDefinition
    $journal=Read-RunRecoveryJournal -LiteralPath $second.Journal.journalPath
    Set-SystemCollectionTaskAbsenceVerified -Journal $journal -JournalPath $second.Journal.journalPath -TaskName $taskName
    Set-EvidenceWorkspaceFixtureOwnerStale -JournalPath $second.Journal.journalPath
    $script:taskPresent=$false
    function Get-SystemTaskRecoveryInstances { param($TaskName); [pscustomobject]@{Path=('\'+$TaskName)} }
    Assert-Equal 'COLLECTION_AFTER_TASK' (Get-ConsoleRecoveryStatus (Join-Path $secondRoot 'recovery-base')) 'phase is observation only'
    $survivingInstance=Invoke-StaleRunRecovery -JournalPath $second.Journal.journalPath
    Assert-Equal 'CleanupIncomplete' $survivingInstance.outcome 'a currently observed instance overrides an older absence witness'
    function Get-SystemTaskRecoveryInstances { param($TaskName); @() }
    Assert-Equal $true (Invoke-StaleRunRecovery -JournalPath $second.Journal.journalPath).cleanup.verified 'durable process proof plus independent current task/instance absence permits retirement'
    $alternateRoot=Join-Path $testRoot 'alternate-administrator'
    $null=[IO.Directory]::CreateDirectory($alternateRoot)
    $alternate=New-EvidenceWorkspaceFixtureContext -Boundary ([pscustomobject]@{CaseRoot=$alternateRoot})
    $activationSid='S-1-5-21-100-200-300-1002'
    Register-SystemCollectionTaskOwnership -JournalPath $alternate.Journal.journalPath `
        -TaskName ('WINPCInfo-SystemCollection-v1-'+[guid]::NewGuid().ToString('N')) `
        -Definition $script:taskDefinition -ActivationSid $activationSid
    Set-EvidenceWorkspaceFixtureOwnerStale -JournalPath $alternate.Journal.journalPath
    $script:taskPresent=$true; $script:taskDeleted=$false
    $script:recoveryTask | Add-Member -Force ScriptMethod GetSecurityDescriptor {
        param($Flags); $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        "D:P(A;;GA;;;SY)(A;;GA;;;$sid)(A;;GA;;;S-1-5-21-100-200-300-9999)"
    }
    Assert-Equal 'CleanupIncomplete' (Invoke-StaleRunRecovery -JournalPath $alternate.Journal.journalPath).outcome 'an unrecorded administrator cannot acquire recovery ownership'
    Assert-Equal $false $script:taskDeleted 'unexpected task authority prevents deletion'
    $script:recoveryTask | Add-Member -Force ScriptMethod GetSecurityDescriptor {
        param($Flags); $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        "D:P(A;;GA;;;SY)(A;;GA;;;$sid)(A;;GA;;;S-1-5-21-100-200-300-1002)"
    }
    Assert-Equal $true (Invoke-StaleRunRecovery -JournalPath $alternate.Journal.journalPath).cleanup.verified 'the durably authenticated alternate administrator task remains recoverable by the initiator'
    Assert-Equal $true $script:taskDeleted 'exact alternate-administrator ownership permits cleanup'

    # A prior registration can disappear without recording process exit. Only
    # the scheduler, privilege check and boot counter are simulated below.
    $root = [IO.Directory]::CreateDirectory((Join-Path $testRoot 'restart')).FullName
    $space = New-EvidenceWorkspace -RequestedBasePath $root -RunId ([guid]::NewGuid())
    $record = New-RunRecoveryJournal -Workspace $space -RecoveryBasePath $root -PlanDigest ('c'*64) -Phase Collection
    $name = 'WINPCInfo-SystemCollection-v1-' + [guid]::NewGuid().ToString('N')
    Register-SystemCollectionTaskOwnership -JournalPath $record.journalPath -TaskName $name -Definition $script:taskDefinition
    Set-EvidenceWorkspaceFixtureOwnerStale -JournalPath $record.journalPath
    $original = (Get-FileHash $record.journalPath).Hash
    $script:taskPresent=$false
    $script:taskDeleted=$false
    Assert-Equal $true ((Get-RecoveryUptime) -gt 0) 'native 64-bit kernel uptime is available'
    Assert-Equal $true ((Test-RecoveryAdministrator) -is [bool]) 'current token returns a typed administrator fact'
    $script:counter=7200000L
    $script:administrator=$false
    function Get-RecoveryUptime { $script:counter }
    function Test-RecoveryAdministrator { $script:administrator }
    $first = Invoke-ConsoleRecovery $root Inspect
    Assert-Equal 'TASK_PROOF_MISSING' $first.Code 'exact Windows 11 stop is reproducible'
    Assert-Equal 64 $first.Binding.Length 'reviewed run is bound'
    Assert-Equal 'REVIEW_CHANGED' (Invoke-ConsoleRecovery $root PrepareRestart ('0'*64)).Code 'reject another run'
    Assert-Equal 'RESTART_REQUIRED' (Invoke-ConsoleRecovery $root PrepareRestart $first.Binding).Code 'explicit checkpoint only'
    $script:counter+=5000
    $sameBoot=Invoke-ConsoleRecovery $root Inspect
    Assert-Equal 'RESTART_REQUIRED' $sameBoot.Code 'increasing uptime cannot authorize retirement'
    Assert-Equal 'REVIEW_CHANGED' (Invoke-ConsoleRecovery $root FinishRecovery $sameBoot.Binding).Code 'no same-boot cleanup'
    Assert-Equal 'RESTART_REQUIRED' (Invoke-ConsoleRecovery $root PrepareRestart $sameBoot.Binding).Code 'explicit refresh supported'
    $checkpoint = Join-Path $root ('WINPCInfo-Restart-v1-' + $space.runId + '/restart.bin')
    $goodBytes = [IO.File]::ReadAllBytes($checkpoint)
    [IO.File]::WriteAllBytes($checkpoint,[byte[]]@(0,1,2,3))
    Assert-Equal 'CHECKPOINT_INVALID' (Invoke-ConsoleRecovery $root Inspect).Code 'altered record blocks recovery'
    [IO.File]::WriteAllBytes($checkpoint,$goodBytes)
    $script:counter=90000L
    Assert-Equal 'ADMIN_REQUIRED' (Invoke-ConsoleRecovery $root Inspect).Code 'scheduler scope must include SYSTEM'
    $script:administrator=$true
    function Get-SystemTaskRecoveryInstances { param($TaskName); [pscustomobject]@{Path=('\'+$TaskName)} }
    Assert-Equal 'TASK_INSTANCE_PRESENT' (Invoke-ConsoleRecovery $root Inspect).Code 'running instance blocks recovery'
    function Get-SystemTaskRecoveryInstances { param($TaskName); throw [UnauthorizedAccessException]::new() }
    Assert-Equal 'TASK_QUERY_UNVERIFIED' (Invoke-ConsoleRecovery $root Inspect).Code 'failed instance query never grants cleanup'
    function Get-SystemTaskRecoveryInstances { param($TaskName); @() }
    $ready=Invoke-ConsoleRecovery $root Inspect
    Assert-Equal 'READY_TO_FINISH' $ready.Code 'simulated reboot plus verified absence offers a separate choice'
    $script:taskPresent=$true
    $changed = Read-RunRecoveryJournal $record.journalPath
    $changed.systemTasks[0].absenceVerified=$true
    Assert-Equal $false (Remove-RecoverySystemCollectionTasks $changed $record.journalPath -RequireAbsent) 'final recheck cannot delete a reappearing task'
    Assert-Equal 'REVIEW_CHANGED' (Invoke-ConsoleRecovery $root FinishRecovery $ready.Binding).Code 'reappearing task is untouched'
    $script:taskPresent=$false
    $item=Join-Path $space.workspacePath 'foreign.txt'
    [IO.File]::WriteAllText($item,'fixture')
    Assert-Equal 'REVIEW_CHANGED' (Invoke-ConsoleRecovery $root FinishRecovery $ready.Binding).Code 'unexpected file blocks retirement'
    Assert-Equal $true ([IO.File]::Exists($item)) 'foreign object retained'
    [IO.File]::Delete($item)
    Assert-Equal $original (Get-FileHash $record.journalPath).Hash 'no mutation before deliberate finish'
    Assert-Equal 'RECOVERED' (Invoke-ConsoleRecovery $root FinishRecovery $ready.Binding).Code 'exact empty workspace retired'
    Assert-Equal $false $script:taskDeleted 'restart recovery never removes a task'
    Assert-Equal $true ([IO.File]::Exists($checkpoint)) 'encrypted local checkpoint retains original recovery history'
    Assert-Equal $false ([IO.Directory]::Exists($space.workspacePath)) 'empty registered workspace gone'
    Assert-Equal $false ([IO.File]::Exists($record.journalPath)) 'journal retired last'
    Assert-Equal 'NO_JOURNAL' (Invoke-ConsoleRecovery $root Inspect).Code 'no implicit collection or second recovery'
}
finally { if ([IO.Directory]::Exists($testRoot)) { Remove-Item -LiteralPath $testRoot -Recurse -Force } }
Write-Output 'PASS: generated stale recovery preserves foreign SYSTEM tasks and verifies exact owned task absence before retiring its journal.'
