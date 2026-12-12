# Only these fixture definitions enter the Status Desk runspace. There is
# no production dispatcher, live source adapter or elevated code path here.
function Invoke-WinPCInfoLaunch {
    param($Mode,$AcceptPreparation,$ConvertFromJsonCommand,$ConvertToJsonCommand,$TestJsonCommand,
        $Fixture,$Destination,$Probe)
    $transport=$script:StatusDeskTransport
    if ($Mode -cne 'Gui' -or $AcceptPreparation) { throw 'Unexpected entry' }
    $digest=(Get-FileHash -LiteralPath $Fixture).Hash
    Send-StatusDeskRecord $transport ([pscustomobject]@{
        recordType='win-pcinfo.preparation-summary'; planDigest=$digest
    })
    if (-not $transport.DecisionReady.Wait(15000)) { throw 'No decision' }
    $result='Declined'
    if ($transport.State.Decision -ceq 'Accepted') {
        if ($digest -cne $transport.State.ApprovedDigest) { throw 'Different fixture' }
        $transport.State.CollectionStarted=$true
        Send-StatusDeskRecord $transport (New-ProgressRecord -Sequence 0 -Phase Collection -State Started -MessageId synthetic.started -CompletedUnits 0 -TotalUnits 1)
        # Hold a deterministic cancellable boundary before the child operation.
        $clock=[Diagnostics.Stopwatch]::StartNew()
        while (-not $transport.State.ContainsKey('Proceed') -and -not $transport.Cancellation.IsCancellationRequested) {
            if ($clock.Elapsed.TotalSeconds -gt 15) { throw 'No progress decision' }
            Start-Sleep -Milliseconds 20
        }
        $result='Cancelled'
        if (-not $transport.Cancellation.IsCancellationRequested) {
            $child=[Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME 'pwsh.exe'))
            $child.UseShellExecute=$false
            $child.CreateNoWindow=$true
            $child.RedirectStandardOutput=$true
            foreach ($arg in @('-NoLogo','-NoProfile','-NonInteractive','-File',$Probe,'-Child')) {
                $child.ArgumentList.Add($arg)
            }
            $child.Environment['PROBE_PARENT_USER']=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            $process=[Diagnostics.Process]::Start($child)
            try {
                if (-not $process.WaitForExit(15000)) {
                    $process.Kill()
                    if (-not $process.WaitForExit(5000)) { throw 'Child cleanup unverified' }
                    throw 'Child timeout'
                }
                if ($process.ExitCode -ne 0 -or $process.StandardOutput.ReadToEnd().Trim() -cne $digest) {
                    throw 'Child context or fixture mismatch'
                }
            }
            finally { $process.Dispose() }
            $record=[IO.File]::ReadAllBytes($Fixture)
            if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($record)) -cne $digest) { throw 'Changed input' }
            $value=([Text.Encoding]::UTF8.GetString($record) | ConvertFrom-Json -Depth 40).observations[0].value
            $html='<html><body>Fixture: '+[Net.WebUtility]::HtmlEncode($value)+'</body></html>'
            $package=New-ProtectedEvidencePackage -DestinationDirectory $Destination -Artifacts ([ordered]@{
                'assessment-record.json'=$record
                'assessment-report.html'=[Text.Encoding]::UTF8.GetBytes($html)
            }) -AssessmentContractSetVersion 1.0.0 -Completeness Complete
            if (-not $package.verified) { throw 'Protected package validation failed' }
            $transport.State.PackagePath=$package.packagePath
            Send-StatusDeskRecord $transport (New-ProgressRecord -Sequence 0 -Phase Collection -State Completed -MessageId synthetic.saved -CompletedUnits 1 -TotalUnits 1)
            $result='Saved'
        }
    }
    Send-StatusDeskRecord $transport ([pscustomobject]@{
        recordType='win-pcinfo.terminal'; outcome=$result; collectionStarted=$transport.State.CollectionStarted
    })
    0
}
