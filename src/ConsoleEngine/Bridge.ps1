# WIN-PCInfo Console's private, one-run child process. The host holds verified
# engine files open and sends consent only for the options it displayed.
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidateSet('Run','Open','Inspect')] [string] $Action,
    [Parameter(Mandatory)] [string] $Application,
    [Parameter(Mandatory)] [ValidatePattern('^[0-9a-fA-F]{64}$')] [string] $ApplicationSha256,
    [string] $Folder,
    [string] $Package,
    [ValidateSet('LocalOnly','MicrosoftConnectivityEnabled')] [string] $Network = 'LocalOnly',
    [ValidateSet('en','es')] [string] $Language = 'en',
    [switch] $Demo,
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
          [string] $File = '', [bool] $Gaps = $false)
    $eventData = [ordered]@{
        kind=$Kind; message=$Message; percent=$Percent; package=$File; gaps=$Gaps
    }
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

function Get-ConsoleRecoveryStatus([string] $Destination) {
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
            if (-not $task.absenceVerified) { return 'TASK_PROOF_MISSING' }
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

function Get-ConsoleCleanupReference($Terminal, $State) {
    $code = [string]$Terminal.reasonCode
    if ($State.ContainsKey('ConsoleCleanupReason')) { $code = [string]$State['ConsoleCleanupReason'] }
    if ($code -cin @(
        'RECOVERY.DELIBERATE_ACTION_REQUIRED','RECOVERY.JOURNAL_LIMIT','RECOVERY.LIVE_OWNER',
        'RECOVERY.OWNER_UNVERIFIED','RECOVERY.OWNERSHIP_UNVERIFIED','RECOVERY.SYSTEM_TASK_UNVERIFIED',
        'RECOVERY.JOURNAL_INVALID','RECOVERY.JOURNAL_WRITE_INTERRUPTED','RECOVERY.JOURNAL_OWNERSHIP_UNVERIFIED',
        'RECOVERY.JOURNAL_REMOVAL_UNVERIFIED','RECOVERY.CLEANUP_FAILED','RECOVERY.FINALIZED_PACKAGE_PRESERVED',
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
    Write-ConsoleEvent Closed
}

function Confirm-ConsolePlan($Summary, [string]$Destination) {
    $plan = $Summary.plan
    if (-not $Summary.readyForApproval -or $plan.network.behavior -cne $Network -or
        $plan.output.destination -cne $Destination -or $plan.output.protection.mode -cne 'LocalPackageProtector' -or
        $plan.output.recipientProfile.mode -cne 'None' -or $plan.cleanup.staleRunRecovery.requested -or
        $plan.network.authenticatedCloudCollection -or $plan.network.automaticTelemetry) { return $false }
    if ($Network -ceq 'LocalOnly') {
        return (@($plan.network.plannedRequests).Count -eq 0 -and $null -eq $plan.network.context)
    }
    $targets = @($plan.microsoftConnectivity.endpoints | ForEach-Object { $_.uri })
    ($targets -join '|') -ceq ('https://enterpriseenrollment-s.manage.microsoft.com/EnrollmentServer/Discovery.svc|' +
        'https://enterpriseregistration.windows.net/|https://login.microsoftonline.com/') -and
        (@($plan.network.plannedRequests.protocol) -join '|') -ceq 'DNS|TCP-TLS-HTTP'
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
        $context = @{ IsFixture=$false; ConsoleReportLanguage=$Language }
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
                if ($stopStage -cin @('WorkerLaunch','WorkerConnect','WorkerHandshake','WorkerChecks','WorkerSystem','WorkerExit')) {
                    $script:failure += ' ' + $stopStage
                }
            }
            if ($transport.State.ContainsKey('ConsoleFailureLine')) {
                $script:failure += ' L' + [int]$transport.State.ConsoleFailureLine
            }
        }
        throw 'Assessment did not complete.'
    }
    $path = Assert-LocalItem $transport.State.PackagePath
    if ([IO.Path]::GetDirectoryName($path) -cne $destination) { throw 'Unexpected result folder.' }
    Write-ConsoleEvent Completed -File $path -Percent 100 -Gaps ($terminal.outcome -eq 'CompletedWithGaps')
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
    elseif ($Action -eq 'Inspect') {
        if ($Demo -or $Folder -or $Package) { throw 'Only the private default folder is supported.' }
        $default = [IO.Path]::Combine([Environment]::GetFolderPath('LocalApplicationData'), 'WIN-PCInfo', 'Evaluations')
        Write-ConsoleEvent Inspected (Get-ConsoleRecoveryStatus $default)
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
