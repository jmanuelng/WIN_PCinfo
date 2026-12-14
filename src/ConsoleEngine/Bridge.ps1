# WIN-PCInfo Console's private, one-run child process. The host holds verified
# engine files open and sends consent only for the options it displayed.
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidateSet('Run','Open','Inspect','PrepareRestart','FinishRecovery')] [string] $Action,
    [Parameter(Mandatory)] [string] $Application,
    [Parameter(Mandatory)] [ValidatePattern('^[0-9a-fA-F]{64}$')] [string] $ApplicationSha256,
    [string] $Folder,
    [string] $Package,
    [ValidateSet('LocalOnly','MicrosoftConnectivityEnabled')] [string] $Network = 'LocalOnly',
    [ValidateSet('en','es')] [string] $Language = 'en',
    [switch] $Demo,
    [switch] $WindowsDiscovery,
    [switch] $DemoDenied
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$encoding = [Text.UTF8Encoding]::new($false, $true)
[Console]::InputEncoding = $encoding
[Console]::OutputEncoding = $encoding
$control = [IO.StreamReader]::new([Console]::OpenStandardInput(), $encoding, $false, 256)
$failure = 'Integrity'

function Write-ConsoleEvent {
    param([string] $Kind, [string] $Message = '', [int] $Percent = -1,
          [string] $File = '', [bool] $Gaps = $false, [string] $Binding = '', [long] $Milestone = 0)
    $eventData = [ordered]@{
        kind=$Kind; message=$Message; percent=$Percent; package=$File; gaps=$Gaps
    }
    if ($Binding) { $eventData.binding = $Binding }
    if ($Milestone -gt 0) { $eventData.milestone = $Milestone }
    [Console]::Out.WriteLine((Microsoft.PowerShell.Utility\ConvertTo-Json -InputObject $eventData -Compress))
    [Console]::Out.Flush()
}

function Assert-LocalItem([string] $Path, [switch] $Directory) {
    # Reject UNC/device syntax, alternate streams, mapped drives and
    # reparse points before touching anything below the corresponding path.
    if ($Path -notmatch '^[A-Za-z]:[\\/][^:]*$') { throw 'Local file required.' }
    $full = [IO.Path]::GetFullPath($Path)
    $part = [IO.Path]::GetPathRoot($full)
    if ([IO.DriveInfo]::new($part).DriveType -ne [IO.DriveType]::Fixed) { throw 'Fixed drive required.' }
    foreach ($name in $full.Substring($part.Length).Split('\', [StringSplitOptions]::RemoveEmptyEntries)) {
        $part = [IO.Path]::Combine($part, $name)
        if ([IO.File]::GetAttributes($part) -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point.' }
    }
    if ($Directory) {
        if (-not [IO.Directory]::Exists($full)) { throw 'Missing folder.' }
        return [IO.Path]::TrimEndingDirectorySeparator($full)
    }
    if (-not [IO.File]::Exists($full)) { throw 'Missing file.' }
    $full
}

function Get-ConsoleRecoveryStatus([string] $Destination, [ref] $Candidate) {
    # Observation only. Never follow workspace or package paths from a journal,
    # call recovery, enumerate unrelated tasks, or return user-controlled text.
    try {
        try { $root = Assert-LocalItem $Destination -Directory }
        catch [IO.DirectoryNotFoundException], [IO.FileNotFoundException] { return 'NO_FOLDER' }
        $matchesFound = @([IO.Directory]::EnumerateFileSystemEntries($root, 'WINPCInfo-Recovery-v1-*') |
            Select-Object -First 2)
        if ($matchesFound.Count -eq 0) { return 'NO_JOURNAL' }
        if ($matchesFound.Count -gt 1) { return 'MULTIPLE_JOURNALS' }

        $directory = Assert-LocalItem $matchesFound[0] -Directory
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try { $sid = $identity.User.Value } finally { $identity.Dispose() }
        if (-not (Test-EvidenceAccessBoundary -LiteralPath $directory -ExpectedOwnerSid $sid)) {
            return 'ACCESS_UNVERIFIED'
        }
        $policy = (Get-EvidenceWorkspacePolicy).journal
        $entries = @([IO.Directory]::EnumerateFileSystemEntries($directory) | Select-Object -First 2)
        if ($entries.Count -ne 1 -or [IO.Path]::GetFileName($entries[0]) -cne $policy.fileName) {
            return 'JOURNAL_INCOMPLETE'
        }
        $path = Assert-LocalItem $entries[0]
        $pin = [IO.File]::Open($path, 'Open', 'Read', 'Read')
        try {
            if ($pin.Length -gt $policy.maximumUtf8Bytes) { return 'JOURNAL_INVALID' }
            try { $journal = Read-RunRecoveryJournal -LiteralPath $path }
            catch { return 'JOURNAL_INVALID' }
            if ($null -ne $Candidate) {
                $bytes = [IO.File]::ReadAllBytes($path)
                $digest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))
                $id = Get-EvidenceWorkspaceFileSystemIdentity $path
                $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData(
                    [Text.Encoding]::UTF8.GetBytes("Restart-v1|$root|$id|$digest")))
            }
        } finally { $pin.Dispose() }
        if ($journal.owner.initiatingUserSid -cne $sid -or
            [IO.Path]::GetFileName($directory) -cne ('WINPCInfo-Recovery-v1-' + $journal.runId)) {
            return 'OWNER_UNVERIFIED'
        }
        switch (Get-RunRecoveryOwnerState -Owner $journal.owner) {
            'Live' { return 'OWNER_ACTIVE' }
            'Stale' { break }
            default { return 'OWNER_UNVERIFIED' }
        }
        if ($journal.PSObject.Properties['systemTasks'] -and @($journal.systemTasks).Count -gt 0) {
            $task = $journal.systemTasks[0]
            if (@($journal.systemTasks).Count -ne 1 -or
                $task.taskName -cnotmatch '\AWINPCInfo-SystemCollection-v1-[0-9a-f]{32}\z') {
                return 'JOURNAL_INVALID'
            }
            try { $scheduler = Get-SystemTaskRecoveryFolder }
            catch { return 'TASK_QUERY_UNVERIFIED' }
            try {
                $registered = $scheduler.GetTask($task.taskName)
                if ($null -eq $registered) { return 'TASK_QUERY_UNVERIFIED' }
                return 'TASK_PRESENT'
            }
            catch {
                if (-not (Test-SystemTaskNotFound -Exception $_.Exception)) { return 'TASK_QUERY_UNVERIFIED' }
            }
            if (-not $task.absenceVerified) {
                if ($null -ne $Candidate) {
                    $Candidate.Value = @{Root=$root; Path=$path; Sid=$sid; Record=$journal
                        Bytes=$bytes; Digest=$digest; Hash=$hash; Binding=$hash}
                }
                return 'TASK_PROOF_MISSING'
            }
        }
        switch -CaseSensitive ($journal.cleanup.lastReasonCode) {
            'RECOVERY.OWNERSHIP_UNVERIFIED' { return 'OWNERSHIP_UNVERIFIED' }
            'RECOVERY.SYSTEM_TASK_UNVERIFIED' { return 'TASK_RECOVERY_UNVERIFIED' }
            'RECOVERY.CLEANUP_FAILED' { return 'CLEANUP_FAILED' }
        }
        if ($journal.phase -cin @('Preparation','Collection','Packaging','Viewing','Cleanup','Terminal')) {
            $code = $journal.phase.ToUpperInvariant()
            if ($journal.PSObject.Properties['systemTasks'] -and @($journal.systemTasks).Count) {
                return $code + '_AFTER_TASK'
            }
            return $code
        }
        return 'PHASE_UNKNOWN'
    }
    catch { return 'CHECK_UNAVAILABLE' }
}

function Get-RecoveryUptime {
    Initialize-EvidenceWorkspaceNative
    [long][WinPCInfo.EvidenceWorkspaceNative]::GetTickCount64()
}

function Test-RecoveryAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        [Security.Principal.WindowsPrincipal]::new($identity).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)
    } finally { $identity.Dispose() }
}

function Get-ConsoleRestartState($Candidate) {
    # Only the specific pre-packaging stop with one empty workspace qualifies.
    # Derive every path from the fixed root and validated run ID.
    $record = $Candidate.Record
    if ($record.phase -cne 'Collection' -or @($record.artifacts).Count -ne 1 -or
        $record.artifacts[0].kind -cne 'Workspace' -or $record.artifacts[0].cleanupAction -cne 'RemoveWhenEmpty' -or
        $record.artifacts[0].finalized) { return 'WORKSPACE_UNVERIFIED' }
    $workspace = [IO.Path]::Combine($Candidate.Root, (Get-EvidenceWorkspacePolicy).workspace.directoryNamePrefix + $record.runId)
    if ($workspace -ine $record.artifacts[0].path -or
        (Assert-LocalItem $workspace -Directory) -ine $workspace -or
        (Get-EvidenceWorkspaceFileSystemIdentity $workspace) -cne $record.artifacts[0].fileSystemIdentity -or
        -not (Test-EvidenceAccessBoundary $workspace $Candidate.Sid) -or
        [IO.Directory]::EnumerateFileSystemEntries($workspace).GetEnumerator().MoveNext()) {
        return 'WORKSPACE_UNVERIFIED'
    }
    $archive = [IO.Path]::Combine($Candidate.Root, 'WINPCInfo-Restart-v1-' + $record.runId)
    $Candidate.Archive = $archive
    $Candidate.File = [IO.Path]::Combine($archive, 'restart.bin')
    try { $null = Assert-LocalItem $archive -Directory }
    catch [IO.DirectoryNotFoundException], [IO.FileNotFoundException] { return 'TASK_PROOF_MISSING' }
    if (-not (Test-EvidenceAccessBoundary $archive $Candidate.Sid) -or
        @([IO.Directory]::EnumerateFileSystemEntries($archive) | Select-Object -First 2).Count -ne 1) {
        return 'CHECKPOINT_INVALID'
    }
    try {
        $path = Assert-LocalItem $Candidate.File
        $pin = [IO.File]::Open($path,'Open','Read','Read')
        try {
            if ($pin.Length -gt 8192 + (Get-EvidenceWorkspacePolicy).journal.maximumUtf8Bytes) { return 'CHECKPOINT_INVALID' }
            $data = [IO.File]::ReadAllBytes($path)
        } finally { $pin.Dispose() }
        $entropy = [Convert]::FromHexString($Candidate.Hash)
        $inner = [Security.Cryptography.ProtectedData]::Unprotect($data,$entropy,'LocalMachine')
        $saved = [Security.Cryptography.ProtectedData]::Unprotect($inner,$entropy,'CurrentUser')
        if ($saved.Length -ne $Candidate.Bytes.Length + 8 -or
            [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([byte[]]$saved[8..($saved.Length-1)])) -cne $Candidate.Digest) {
            return 'CHECKPOINT_INVALID'
        }
        $before = [BitConverter]::ToInt64($saved,0)
        if ($before -le 0) { return 'CHECKPOINT_INVALID' }
        $Candidate.Binding = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($data))
    } catch { return 'CHECKPOINT_INVALID' }

    # A lower 64-bit kernel uptime proves a new boot since the protected
    # observation. Elapsed wall time, logout or missing registration cannot.
    $now = Get-RecoveryUptime
    if ($now -le 0 -or $now -ge $before) { return 'RESTART_REQUIRED' }
    if (-not (Test-RecoveryAdministrator)) { return 'ADMIN_REQUIRED' }
    try {
        if (@(Get-SystemTaskRecoveryInstances -TaskName $record.systemTasks[0].taskName).Count) {
            return 'TASK_INSTANCE_PRESENT'
        }
    } catch { return 'TASK_QUERY_UNVERIFIED' }
    'READY_TO_FINISH'
}

function Save-ConsoleRestartRecord($Candidate) {
    $counter = Get-RecoveryUptime
    if ($counter -le 0) { throw 'Kernel uptime unavailable.' }
    $entropy = [Convert]::FromHexString($Candidate.Hash)
    # Keep the exact original recovery record private after retirement.
    $payload = [byte[]]([BitConverter]::GetBytes([long]$counter) + $Candidate.Bytes)
    $inner = [Security.Cryptography.ProtectedData]::Protect($payload,$entropy,'CurrentUser')
    $data = [Security.Cryptography.ProtectedData]::Protect($inner,$entropy,'LocalMachine')
    if (-not [IO.Directory]::Exists($Candidate.Archive)) {
        [WinPCInfo.EvidenceWorkspaceNative]::CreateRestrictedDirectory($Candidate.Archive,$Candidate.Sid)
    }
    $null = Assert-LocalItem $Candidate.Archive -Directory
    if (-not (Test-EvidenceAccessBoundary $Candidate.Archive $Candidate.Sid)) { throw 'Checkpoint ownership changed.' }
    $temp = $Candidate.File + '.new'
    $stream = [IO.File]::Open($temp,'CreateNew','Write','None')
    try { $stream.Write($data,0,$data.Length); $stream.Flush($true) } finally { $stream.Dispose() }
    [IO.File]::Move($temp,$Candidate.File,($Candidate.Binding -cne $Candidate.Hash))
}

function Invoke-ConsoleRecovery([string]$Destination,
    [ValidateSet('Inspect','PrepareRestart','FinishRecovery')] [string]$Operation, [string]$Binding = '') {
    $reply = @{Code='CHECK_UNAVAILABLE'; Binding=''}
    $mutex = $null
    $owned = $false
    try {
        if ($Operation -ne 'Inspect') {
            $mutex = [Threading.Mutex]::new($false,[string](Get-AssessmentRunLifecyclePolicy).activeRunLock.name)
            try { $owned = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $owned=$true }
            if (-not $owned) { $reply.Code='OWNER_ACTIVE'; return $reply }
        }
        $candidate = $null
        $state = Get-ConsoleRecoveryStatus $Destination ([ref]$candidate)
        if ($null -ne $candidate) { $state = Get-ConsoleRestartState $candidate }
        if ($Operation -eq 'Inspect') {
            $reply.Code = $state
            if ($state -in @('TASK_PROOF_MISSING','RESTART_REQUIRED','READY_TO_FINISH') -and $null -ne $candidate) {
                $reply.Binding = $candidate.Binding
            }
            return $reply
        }
        if ($null -eq $candidate -or $Binding -cne $candidate.Binding -or
            ($Operation -eq 'PrepareRestart' -and $state -notin @('TASK_PROOF_MISSING','RESTART_REQUIRED')) -or
            ($Operation -eq 'FinishRecovery' -and $state -ne 'READY_TO_FINISH')) {
            $reply.Code='REVIEW_CHANGED'
            return $reply
        }
        if ($Operation -eq 'PrepareRestart') {
            Save-ConsoleRestartRecord $candidate
            $reply.Code = Get-ConsoleRestartState $candidate
            return $reply
        }
        # The second read above rechecked the exact reviewed record, stale
        # owner, reboot, elevated scheduler scope and empty workspace under
        # the engine lock. Never stop or unregister a reappearing task.
        if ((Get-FileHash -LiteralPath $candidate.Path -Algorithm SHA256).Hash -cne $candidate.Digest) {
            $reply.Code='REVIEW_CHANGED'
            return $reply
        }
        Set-SystemCollectionTaskAbsenceVerified -Journal $candidate.Record -JournalPath $candidate.Path `
            -TaskName $candidate.Record.systemTasks[0].taskName
        $outcome = Invoke-StaleRunRecovery -JournalPath $candidate.Path -ExpectedWorkspaceBase $candidate.Root -RequireEmptyRestartWorkspace
        $reply.Code = 'RECOVERY_UNVERIFIED'
        if ($outcome.cleanup.verified -and $outcome.reasonCode -ceq 'RECOVERY.STALE_RESIDUE_REMOVED' -and
            (Get-ConsoleRecoveryStatus $Destination) -ceq 'NO_JOURNAL') { $reply.Code='RECOVERED' }
    }
    catch { $reply.Code='CHECK_UNAVAILABLE' }
    finally {
        if ($owned) { $mutex.ReleaseMutex() }
        if ($null -ne $mutex) { $mutex.Dispose() }
    }
    $reply
}

function Get-ConsoleSystemIntegrityReference($State) {
    $stage = $State['ConsoleSystemStop']
    if ($stage -isnot [string] -or $stage -cnotin @(
        'Plan','Operation','Parameters','Payload','Executable','Setup','Broker','TaskIntent','TaskStart',
        'PeerPipe','PeerPid','PeerOpen','PeerProcess','PeerJob','PeerIdentify','PeerToken','PeerSid','PeerImage','PeerPath','PeerDigest',
        'Connection','Hello','Peer','Request','Read','Checkpoint','Envelope','Catalog','Field','Provider','AppLocker'
    )) { return 'Unclassified' }
    $errorNumber = $State['ConsoleSystemError']
    if ($stage.StartsWith('Peer',[StringComparison]::Ordinal) -and $errorNumber -is [int] -and
        $errorNumber -gt 0 -and $errorNumber -le 65535) { $stage += " W$errorNumber" }
    $line = $State['ConsoleSystemLine']
    if ($line -is [int] -and $line -gt 0 -and $line -lt 1000000) { return "$stage L$line" }
    $stage
}

function Get-ConsoleCleanupReference($Terminal, $State) {
    $code = [string]$Terminal.reasonCode
    if ($State.ContainsKey('ConsoleCleanupReason')) { $code = [string]$State['ConsoleCleanupReason'] }
    if ($code -cin @(
        'RECOVERY.DELIBERATE_ACTION_REQUIRED','RECOVERY.JOURNAL_LIMIT','RECOVERY.LIVE_OWNER',
        'RECOVERY.OWNER_UNVERIFIED','RECOVERY.OWNERSHIP_UNVERIFIED','RECOVERY.SYSTEM_TASK_UNVERIFIED',
        'RECOVERY.JOURNAL_INVALID','RECOVERY.JOURNAL_WRITE_INTERRUPTED','RECOVERY.JOURNAL_OWNERSHIP_UNVERIFIED',
        'RECOVERY.JOURNAL_REMOVAL_UNVERIFIED','RECOVERY.CLEANUP_FAILED','RECOVERY.FINALIZED_PACKAGE_PRESERVED',
        'SYSTEM.ACTIVATION_CLEANUP','SYSTEM.RELEASE_SEND','SYSTEM.RELEASE_READ','SYSTEM.RELEASE_INVALID',
        'SYSTEM.ENGINE_UNVERIFIED','SYSTEM.INSTANCE_UNVERIFIED','SYSTEM.REGISTRATION_UNVERIFIED',
        'SYSTEM.BROKER_CLEANUP','SYSTEM.RELEASE_TIMEOUT','SYSTEM.RELEASE_EOF',
        'SYSTEM.BROKER_RELEASE','SYSTEM.INSTANCE_QUERY','SYSTEM.INSTANCE_PRESENT','SYSTEM.JOURNAL_OWNER','SYSTEM.JOURNAL_WRITE',
        'SYSTEM.WORKER_UNVERIFIED','SYSTEM.TASK_UNVERIFIED','SYSTEM.CHANNEL_UNVERIFIED','SYSTEM.CLEANUP_INCOMPLETE',
        'RUN.RECOVERY_CHECK','RUN.RETAIN_RESULT','RUN.JOURNAL_CREATION','GUI.WORKER_FAILED',
        'FIRMWARE.PRIVILEGE_CLEANUP_INCOMPLETE','IDENTITY.SYSTEM_CLEANUP_INCOMPLETE','IDENTITY.RULE_CLEANUP_INCOMPLETE',
        'IDENTITY.COLLECTOR_CLEANUP_INCOMPLETE','RESOURCE.COLLECTOR_CLEANUP_INCOMPLETE','NETWORK.COLLECTOR_CLEANUP_INCOMPLETE',
        'SOFTWARE.COLLECTOR_CLEANUP_INCOMPLETE','CERTIFICATE.COLLECTOR_CLEANUP_INCOMPLETE','CONNECTIVITY.COLLECTOR_CLEANUP_INCOMPLETE',
        'DEVICE_READINESS.COLLECTOR_CLEANUP_INCOMPLETE','DEVICE_READINESS.CLEANUP_INCOMPLETE','DEVICE_READINESS.PACKAGE_CLEANUP_INCOMPLETE'
    )) { return $code }
    'RUN.CLEANUP_INCOMPLETE'
}

function Open-ConsoleResult {
    $script:failure = 'Open'
    $path = Assert-LocalItem $Package
    if ([IO.Path]::GetExtension($path) -ine '.winpcinfo') { throw 'Invalid package name.' }
    # Keep the same ciphertext across admission, viewing and close.
    $hold = [IO.File]::Open($path, 'Open', 'Read', 'Read')
    try {
        $opened = Read-ProtectedEvidencePackage -LiteralPath $path
        if (-not $opened.verified) { throw 'Protected package unavailable.' }
        try {
            $recordBytes = $opened.artifacts['assessment-record.json']
            $htmlBytes = $opened.artifacts['assessment-report.html']
            $record = & $modules.convertFromJsonCommand -InputObject $encoding.GetString($recordBytes) -Depth 100 -DateKind String
            if ($record.run.validationFixture -isnot [bool] -or $record.run.validationFixture -ne [bool]$Demo) {
                throw 'Wrong viewing mode.'
            }
            $valid = Test-AssessmentContract -Utf8Bytes $recordBytes -ConvertFromJsonCommand $modules.convertFromJsonCommand `
                -TestJsonCommand $modules.testJsonCommand
            if (-not $valid.accepted -or -not (Test-ConsoleReportBinding -Record $record -ReportBytes $htmlBytes)) {
                throw 'Report does not match the assessment record.'
            }
            $inventoryStatus = Get-ConsoleInventoryStatus $record
            $digest = Get-ProtectedPackageSha256 $htmlBytes
        }
        finally {
            foreach ($value in $opened.artifacts.Values) { [Security.Cryptography.CryptographicOperations]::ZeroMemory($value) }
        }
        $view = Open-EvidenceViewingSession -PackagePath $path -RequestedArtifact assessment-report.html `
            -ViewingBasePath ([IO.Path]::GetDirectoryName($path))
        if ($view.state -eq 'CleanupIncomplete') { $script:failure='Cleanup VIEW.CLEANUP_INCOMPLETE' }
        if ($view.state -cne 'Opened' -or -not $view.verified) { throw 'Viewing failed.' }
        try {
            if ((Get-FileHash -LiteralPath $view.artifactPath).Hash -ine $digest) { throw 'Viewing bytes changed.' }
            Write-ConsoleEvent Opened $digest -File $view.artifactPath
            $signal = $control.ReadLine()
            if ($null -ne $signal -and $signal -cne 'Close') { throw 'Invalid close request.' }
        }
        finally {
            $closed = Close-EvidenceViewingSession $view
            if (-not $closed.verified -or $closed.state -cne 'Closed' -or [IO.File]::Exists($view.artifactPath) -or
                [IO.File]::Exists($view.journalPath) -or [IO.Directory]::Exists($view.workspacePath)) {
                $script:failure='Cleanup VIEW.CLEANUP_INCOMPLETE'
                throw 'Viewing cleanup incomplete.'
            }
        }
    }
    finally { $hold.Dispose() }
    Write-ConsoleEvent Closed $inventoryStatus
}

function Confirm-ConsolePlan($Summary, [string]$Destination) {
    $plan = $Summary.plan
    if (-not $Summary.readyForApproval -or $plan.network.behavior -cne $Network -or
        $plan.output.destination -cne $Destination -or $plan.output.protection.mode -cne 'LocalPackageProtector' -or
        $plan.output.recipientProfile.mode -cne 'None' -or $plan.cleanup.staleRunRecovery.requested -or
        $plan.network.authenticatedCloudCollection -or $plan.network.automaticTelemetry) { return $false }
    if ($Network -ceq 'LocalOnly') {
        if ($WindowsDiscovery) { return $false }
        return (@($plan.network.plannedRequests).Count -eq 0 -and $null -eq $plan.network.context)
    }
    $mode=if($WindowsDiscovery){'FrozenCurrentUserWithWindowsDiscovery'}else{'FrozenCurrentUserStaticProxyOrDirect'}
    $protocols=if($WindowsDiscovery){'DNS|TCP-TLS-HTTP|Windows-WPAD'}else{'DNS|TCP-TLS-HTTP'}
    if ($plan.network.context.proxy -cne $mode) { return $false }
    # Re-read the independent, digest-checked definition shown by Console B.
    # An altered service, route, method, bound or version requires a new plan.
    $catalog = Get-MicrosoftConnectivityPolicy -ConvertFromJsonCommand (Get-Command ConvertFrom-Json -CommandType Cmdlet)
    ($plan.microsoftConnectivity | ConvertTo-Json -Compress -Depth 30) -ceq
        ($catalog | ConvertTo-Json -Compress -Depth 30) -and
        (@($plan.network.plannedRequests.protocol) -join '|') -ceq $protocols
}

function Invoke-ConsoleRun {
    $script:failure='Folder'
    $destination = Assert-LocalItem $Folder -Directory
    $script:failure='Engine'
    if ($control.ReadLine() -cne 'Approve') { Write-ConsoleEvent Cancelled; return }
    $stop = $control.ReadLineAsync()
    $request = Get-GuidedRequest
    $request.outputDestination = $destination
    $request.networkBehavior = $Network
    $request.automationChoices.allowAssessmentNetwork = $Network -ceq 'MicrosoftConnectivityEnabled'
    $launch = @{ Request=$request }
    if ($Demo) {
        $launch.DemoRoot = $PSScriptRoot
        $launch.DemoDenied = [bool] $DemoDenied
        $launch.ConsoleReportLanguage = $Language
    }
    else {
        $context = @{ IsFixture=$false; ConsoleReportLanguage=$Language; ConsoleProxyDiscovery=[bool]$WindowsDiscovery }
        foreach ($name in @('Preparation','Contract','Run','PrivilegedCollection','SystemCollection',
            'EvidenceWorkspace','ProtectedPackage','RecipientSharing','DeviceReadiness','IdentityEnrollment',
            'AdministratorExposure','EffectivePolicy','ResourceDependencies','NetworkTopology',
            'SoftwareInventory','CertificateTrust','MicrosoftConnectivity')) {
            $context[$name + 'FixturePath'] = ''
        }
        $launch.RuntimeFacts = $runtimeFacts
        $launch.ArtifactTrustValid = $trusted
        $launch.ValidationContext = [pscustomobject]$context
    }
    $categories = @{
        'collection.privilege' = 'Privilege'
        'collection.identity' = 'Identity'
        'collection.resource' = 'Resources'
        'collection.network' = 'Topology'
        'collection.software' = 'Software'
        'collection.certificate' = 'Certificates'
        'collection.connectivity' = if ($Network -ceq 'LocalOnly') { 'LocalEvidence' } else { 'Services' }
    }
    $session = Start-StatusDeskSession -ModuleText $definitions -LaunchParameters $launch
    $transport = $session.Transport
    # Worker and bridge share the synchronized state. Never reset progress
    # already published between session startup and the first view refresh.
    [Threading.Monitor]::Enter($transport.State.SyncRoot)
    try {
        if (-not $transport.State.ContainsKey('ConsoleMilestone')) { $transport.State.ConsoleMilestone = 0 }
    } finally { [Threading.Monitor]::Exit($transport.State.SyncRoot) }
    $sentMilestone = 0L
    $last = 'Preparing'
    $cancel = $false
    $invalid = $false
    try {
        do {
            if ($stop.IsCompleted -and -not $cancel) {
                # Cancel, malformed control and parent exit all stop new work.
                $cancel = $true
                Request-StatusDeskCancellation $session
                Set-StatusDeskDecision $session $false 'cancel'
                Write-ConsoleEvent Progress Cancelling
            }
            if (-not $transport.DecisionReady.IsSet -and $transport.State.Preparation) {
                $summary = & $modules.convertFromJsonCommand -InputObject $transport.State.Preparation -Depth 40
                $accepted = Confirm-ConsolePlan $summary $destination
                $invalid = -not $accepted
                Set-StatusDeskDecision $session $accepted $summary.planDigest
            }
            if (-not $cancel) {
                if ($last -ceq 'Preparing' -and $transport.State.CollectionStarted) {
                    Write-ConsoleEvent Progress Collecting
                    $last = 'Collecting'
                }
                # The assessment engine owns timing and stage order. Forward
                # only its known category IDs, never raw activity or plan JSON.
                [string] $line = ''
                while ($transport.Events.TryTake([ref]$line)) {
                    if (-not $line.StartsWith('{"recordType":"win-pcinfo.progress",', [StringComparison]::Ordinal)) { continue }
                    $item = & $modules.convertFromJsonCommand -InputObject $line
                    if ($item.phase -cne 'Collection' -or $item.state -cne 'Started') { continue }
                    $stage = $categories[$item.messageId]
                    if ($stage -and $last -cne $stage) {
                        Write-ConsoleEvent Progress $stage
                        $last = $stage
                    }
                }
                if ($transport.State.ContainsKey('ConsoleStep')) {
                    $stage = [string]$transport.State['ConsoleStep']
                    if ($stage -cin @('WorkerLaunch','WorkerConnect','WorkerHandshake','WorkerChecks','WorkerSystem','Protecting','Verifying') -and $stage -cne $last) {
                        Write-ConsoleEvent Progress $stage
                        $last = $stage
                    }
                }
                # Relay one high-water mark per poll, without sending source
                # values or treating repeated status messages as useful work.
                $milestone = $transport.State.ConsoleMilestone
                if (($milestone -is [int] -or $milestone -is [long]) -and $milestone -gt $sentMilestone) {
                    Write-ConsoleEvent Progress $last -Milestone $milestone
                    $sentMilestone = $milestone
                }
            }
            $finished = Complete-StatusDeskSession $session
            if (-not $finished) { Start-Sleep -Milliseconds 70 }
        } until ($finished)
    }
    finally {
        if (-not $session.Completed) {
            Request-StatusDeskCancellation $session
            Set-StatusDeskDecision $session $false 'abort'
            $deadline = [Diagnostics.Stopwatch]::StartNew()
            while (-not (Complete-StatusDeskSession $session)) {
                if ($deadline.Elapsed.TotalSeconds -gt 90) { $script:failure='Cleanup HOST.WORKER_STOP'; throw 'Worker unverified.' }
                Start-Sleep -Milliseconds 100
            }
        }
        $transport.Events.Dispose()
        $transport.DecisionReady.Dispose()
        $transport.Cancellation.Dispose()
    }
    $terminal = & $modules.convertFromJsonCommand -InputObject $transport.State.Terminal
    if ($terminal.outcome -eq 'CleanupIncomplete' -or $terminal.reasonCode -eq 'RECOVERY.DELIBERATE_ACTION_REQUIRED' -or
        ($terminal.PSObject.Properties['cleanup'] -and $terminal.cleanup.required -and -not $terminal.cleanup.verified)) {
        $script:failure = 'Cleanup ' + (Get-ConsoleCleanupReference $terminal $transport.State)
        throw 'Assessment cleanup incomplete.'
    }
    if ($invalid) { $script:failure='Folder'; throw 'Unapproved preparation.' }
    if ($terminal.outcome -eq 'Cancelled' -or ($cancel -and $terminal.outcome -eq 'NotStarted')) {
        Write-ConsoleEvent Cancelled -File $transport.State.PackagePath
        return
    }
    if ($session.ExitCode -notin @(0,10) -or $terminal.outcome -notin @('Completed','CompletedWithGaps') -or
        $terminal.validationFixture -ne [bool]$Demo -or -not $terminal.cleanup.verified) {
        # Only controlled engine codes and numeric locations belong in the UI.
        $code = [string]$terminal.reasonCode
        if ($code -cmatch '^(DEVICE_READINESS|IDENTITY|FIRMWARE|ADMINISTRATOR_EXPOSURE|EFFECTIVE_POLICY|RESOURCE|NETWORK|SOFTWARE|CERTIFICATE|CONNECTIVITY|PACKAGE|RUN|GUI|PREPARATION)\.[A-Z_]{2,64}$') {
            $script:failure = 'Assessment ' + $code
            if ($code -cin @('FIRMWARE.PRIVILEGE_TIMED_OUT','FIRMWARE.PRIVILEGE_INTEGRITY_FAILED') -and
                $transport.State.ContainsKey('ConsolePrivilegeStop')) {
                $stopStage = [string]$transport.State.ConsolePrivilegeStop
                if ($stopStage -cin @('WorkerLaunch','WorkerConnect','WorkerHandshake','WorkerChecks','WorkerSystem','WorkerExit','WorkerInterrupted')) {
                    $script:failure += ' ' + $stopStage
                }
            }
            if ($code -ceq 'IDENTITY.SYSTEM_INTEGRITY_FAILED') {
                $script:failure += ' ' + (Get-ConsoleSystemIntegrityReference $transport.State)
            }
            elseif ($transport.State.ContainsKey('ConsoleFailureLine')) {
                $script:failure += ' L' + [int]$transport.State.ConsoleFailureLine
            }
        }
        throw 'Assessment did not complete.'
    }
    $path = Assert-LocalItem $transport.State.PackagePath
    if ([IO.Path]::GetDirectoryName($path) -cne $destination) { throw 'Unexpected result folder.' }
    $inventoryStatus = if ($transport.State.ContainsKey('ConsoleInventory')) { $transport.State.ConsoleInventory } else { '' }
    Write-ConsoleEvent Completed $inventoryStatus -File $path -Percent 100 -Gaps ($terminal.outcome -eq 'CompletedWithGaps')
}

try {
    # __PRIVATE_CONSOLE_GUARD__
    if ($DemoDenied -and (-not $Demo -or $Action -ne 'Run')) { throw 'Denial is a synthetic run option only.' }
    if (-not [Console]::IsInputRedirected -or -not [Console]::IsOutputRedirected) { throw 'IPC is required.' }
    $principal = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        if ($principal.User.Value -cne $env:WINPCINFO_PARENT_SID) { throw 'Unexpected initiating identity.' }
    }
    finally { $principal.Dispose() }
    $applicationPath = Assert-LocalItem $Application
    if ([IO.Path]::GetFileName($applicationPath) -cne 'WIN-PCInfo.ps1') { throw 'Unexpected application.' }
    $lock = [IO.File]::Open($applicationPath, 'Open', 'Read', 'Read')
    if (-not $Demo) {
        # Check both signatures before evaluating any generated definitions.
        $scriptSignature = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $PSCommandPath
        $engineSignature = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $applicationPath
        if ($scriptSignature.Status -ne 'Valid' -or $engineSignature.Status -ne 'Valid' -or
            $engineSignature.SignerCertificate.Thumbprint -ne $scriptSignature.SignerCertificate.Thumbprint) {
            throw 'Invalid publisher.'
        }
    }
    $source = [IO.File]::ReadAllBytes($applicationPath)
    if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($source)) -ine $ApplicationSha256) {
        throw 'Invalid application hash.'
    }
    if ($Action -eq 'Run') { Write-ConsoleEvent Progress Preparing }
    # Reuse the generated application's reviewed regions. Exclude the
    # maintainer workflows, entry points and CLI dispatch. In the evaluation
    # runspace a dedicated synthetic dispatcher replaces the live launch engine.
    $regions = [regex]::Matches($encoding.GetString($source),
        '(?ms)^#region Generated from src/([^\r\n]+)\r?\n(.*?)^#endregion Generated from src/\1')
    $definitions = ($regions | ForEach-Object {
        $name = $_.Groups[1].Value
        if ($name -notmatch '^(ApplicationHeader|ApplicationMain|ProductHelp|AttestedPreview|Azure|ReleaseGates|SigningBoundary|Preview)' -and
            -not ($Demo -and $name -eq 'LaunchEngine.ps1')) { $_.Groups[2].Value }
    }) -join [Environment]::NewLine
    $regions = $source = $null
    . ([scriptblock]::Create($definitions))
    $failure = 'Runtime'
    $modules = Get-BuiltInModuleCompatibilityFacts
    if (-not $modules.contractCommandProvenance) { throw 'Untrusted runtime modules.' }
    $runtimeFacts = Get-ActiveRuntimeFacts -ModuleFacts $modules
    if (-not (Test-RuntimeCompatibility -Facts $runtimeFacts).Eligible) { throw 'Ineligible runtime.' }
    $failure = 'Integrity'
    $trusted = Test-ApplicationArtifactTrust -LiteralPath $applicationPath -AuthenticodeCommand $modules.authenticodeCommand
    if (-not $Demo -and -not $trusted) { throw 'Untrusted package.' }
    $inventory = Test-PortableDistributionIntegrity -PackageRoot ([IO.Path]::GetDirectoryName($applicationPath)) `
        -ManifestPresence Required -ConvertFromJsonCommand $modules.convertFromJsonCommand
    if (-not $inventory.Valid) { throw 'Invalid package.' }
    if ($Action -eq 'Run') {
        if ($Demo) {
            $definitions += [Environment]::NewLine + [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'DemoWorker.ps1'), $encoding)
        }
        Invoke-ConsoleRun
    }
    elseif ($Action -in @('Inspect','PrepareRestart','FinishRecovery')) {
        if ($Demo -or $Folder -or $Package) { throw 'Only the private default folder is supported.' }
        $default = [IO.Path]::Combine([Environment]::GetFolderPath('LocalApplicationData'), 'WIN-PCInfo', 'Evaluations')
        $binding = ''
        if ($Action -ne 'Inspect') {
            $binding = $control.ReadLine()
            if ($binding -cnotmatch '\A[A-F0-9]{64}\z') { throw 'Review required.' }
        }
        $reply = Invoke-ConsoleRecovery $default $Action $binding
        Write-ConsoleEvent Inspected $reply.Code -Binding $reply.Binding
    }
    else { Open-ConsoleResult }
    exit 0
}
catch {
    if ($_.Exception.Data['OwnedCleanupUnverified']) { $failure='Cleanup HOST.OWNED_CLEANUP' }
    if ($failure -eq 'Engine' -and $null -ne $_.InvocationInfo) {
        $failure = 'Assessment BRIDGE L' + [int]$_.InvocationInfo.ScriptLineNumber
    }
    Write-ConsoleEvent Failed $failure
    exit 1
}
finally {
    if (Get-Variable -Name lock -Scope Script -ErrorAction SilentlyContinue) { $lock.Dispose() }
    $control.Dispose()
}
