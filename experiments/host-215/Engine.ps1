[CmdletBinding()]
param([switch] $Child)

Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if ($env:PROBE_RUNTIME -ine (Join-Path $PSHOME 'pwsh.exe') -or
    $env:PROBE_RUNTIME -ine [Environment]::ProcessPath) { throw 'Unexpected engine or child host' }
$fixture=Join-Path $PSScriptRoot 'contract-positive.json'
if ($Child) {
    if ($env:PROBE_PARENT_USER -cne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) { exit 2 }
    [Console]::WriteLine((Get-FileHash -LiteralPath $fixture).Hash)
    exit 0
}
if ($env:PROBE_PARENT_USER -cne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) { throw 'Changed user' }

$candidate=Join-Path $PSScriptRoot 'WIN-PCInfo-2.0.0-preview.1/WIN-PCInfo.ps1'
if ((Get-FileHash -LiteralPath $candidate).Hash -ne '249255a7508071f46affa96813227662b9d4670bddbb037f970bad194b162e74') {
    throw 'Rebuild the #213 baseline'
}
if ($env:PROBE_CASE -ceq 'Unsigned') {
    # Exercise ordinary admission in the extracted application. Never send approval.
    $runtime=Join-Path $PSHOME 'pwsh.exe'
    $check=& $runtime -NoLogo -NoProfile -NonInteractive -File $candidate -Workflow Verify | ConvertFrom-Json
    if ($LASTEXITCODE -or $check[-1].reasonCode -cne 'PACKAGE.VERIFIED') { throw 'Package verification failed' }
    $ordinary=& $runtime -NoLogo -NoProfile -NonInteractive -File $candidate -Mode Guided | ConvertFrom-Json
    if ($LASTEXITCODE -ne 20 -or $ordinary[-1].reasonCode -cne 'PREPARATION.INTEGRITY_FAILED' -or
        $ordinary[-1].collectionStarted -ne $false -or $ordinary[-1].validationFixture) { throw 'Expected unsigned refusal' }
    Show-ProbeStage 'Untrusted' 'Stop'
    return
}
$parts=[regex]::Matches([IO.File]::ReadAllText($candidate),
    '(?ms)^#region Generated from src/((?:Contracts|StatusDesk|ContractValidator|EvidenceWorkspace|ProtectedPackage|RuntimeCompatibility)\.ps1)\r?\n(.*?)^#endregion Generated from src/\1')
if ($parts.Count -ne 6) { throw 'Baseline regions changed' }
$definitions=($parts | ForEach-Object { $_.Groups[2].Value }) -join [Environment]::NewLine
. ([scriptblock]::Create($definitions))
$definitions += [Environment]::NewLine+[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Worker.ps1'))
$destination=Join-Path $PSScriptRoot ('run-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($destination)
$session=Start-StatusDeskSession -ModuleText $definitions -LaunchParameters @{
    Fixture=$fixture; Destination=$destination; Probe=$PSCommandPath
}
$transport=$session.Transport
$clock=[Diagnostics.Stopwatch]::StartNew()
$events=[Collections.Generic.List[string]]::new()
function Read-ProbeEvents {
    [string]$next=''
    while ($transport.Events.TryTake([ref]$next)) {
        $record=ConvertFrom-Json $next
        if ($record.recordType -ceq 'win-pcinfo.progress') { $events.Add($record.messageId) }
    }
    if ($clock.Elapsed.TotalSeconds -gt 45) { throw 'Engine timeout' }
    Start-Sleep -Milliseconds 20
}
try {
    while (-not $transport.State.Preparation) {
        if (Complete-StatusDeskSession $session) { throw 'Missing preparation' }
        Read-ProbeEvents
    }
    $approve=(Show-ProbeStage 'Plan' 'Approve,Decline') -ceq 'Approve'
    $digest=($transport.State.Preparation | ConvertFrom-Json).planDigest
    if ($digest -cne (Get-FileHash $fixture).Hash) { throw 'Unexpected plan' }
    Set-StatusDeskDecision $session $approve $digest
    if ($approve) {
        while (-not $events.Contains('synthetic.started')) {
            Read-ProbeEvents
            if ($transport.State.Terminal) { throw 'Missing progress' }
        }
        if ((Show-ProbeStage 'Progress' 'Continue,Cancel') -ceq 'Cancel') {
            Request-StatusDeskCancellation $session
        } else { $transport.State.Proceed=$true }
    }
    while (-not (Complete-StatusDeskSession $session)) { Read-ProbeEvents }
    Read-ProbeEvents
    $terminal=$transport.State.Terminal | ConvertFrom-Json
    if ($session.ExitCode -ne 0 -or $terminal.collectionStarted -ne $approve) { throw 'Unexpected engine terminal' }
    if ($terminal.outcome -in @('Declined','Cancelled')) {
        if ($terminal.outcome -eq 'Cancelled' -and -not $events.Contains('cancellation.acknowledged')) {
            throw 'Cancellation was not acknowledged'
        }
        if ($transport.State.PackagePath) { throw 'Unexpected report' }
        Show-ProbeStage $terminal.outcome 'Stop'
    }
    elseif ($terminal.outcome -ceq 'Saved' -and $events.Contains('synthetic.saved')) {
        $path=$transport.State.PackagePath
        if ([IO.Path]::GetDirectoryName($path) -cne $destination) { throw 'Unexpected package path' }
        $before=(Get-FileHash $path).Hash
        $expected=(Get-Content $fixture -Raw | ConvertFrom-Json).observations[0].value
        foreach ($action in @('Open','Reopen')) {
            Show-ProbeStage $action 'View'
            $view=Open-EvidenceViewingSession -PackagePath $path -RequestedArtifact 'assessment-report.html' -ViewingBasePath $destination
            if ($view.state -cne 'Opened') { throw 'Protected open failed' }
            try {
                $html=[IO.File]::ReadAllText($view.artifactPath)
                if ($html -cne ('<html><body>Fixture: '+[Net.WebUtility]::HtmlEncode($expected)+'</body></html>')) {
                    throw 'Report content mismatch'
                }
                $visible=[Net.WebUtility]::HtmlDecode($html.Replace('<html><body>Fixture: ','').Replace('</body></html>',''))
                Show-ProbeStage 'Report' 'Close' $visible
            }
            finally {
                $closed=Close-EvidenceViewingSession $view
                if (-not $closed.verified -or $closed.state -cne 'Closed' -or [IO.File]::Exists($view.artifactPath) -or
                    [IO.File]::Exists($view.journalPath)) { throw 'Viewing cleanup unverified' }
            }
        }
        if ((Get-FileHash $path).Hash -cne $before) { throw 'Ciphertext changed' }
        [IO.File]::Delete($path)
        Show-ProbeStage 'Done' 'Stop'
    } else { throw 'Unexpected outcome' }
}
finally {
    if (-not $session.Completed) {
        Request-StatusDeskCancellation $session
        Set-StatusDeskDecision $session $false 'abort'
        $deadline=[Diagnostics.Stopwatch]::StartNew()
        while (-not (Complete-StatusDeskSession $session)) {
            if ($deadline.Elapsed.TotalSeconds -gt 25) { throw 'Session cleanup unverified' }
            Start-Sleep -Milliseconds 25
        }
    }
    $transport.Events.Dispose()
    $transport.DecisionReady.Dispose()
    $transport.Cancellation.Dispose()
    # Nonrecursive deletion fails on any unexpected residue.
    [IO.Directory]::Delete($destination)
}
