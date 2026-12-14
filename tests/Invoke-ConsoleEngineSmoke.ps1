# Focused private-app comparison against an extracted generated application.
# Never requests a live assessment. All checks require -Demo except the
# unsigned refusal control, which never supplies an approval token.
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Application,
    [switch] $IncludeSyntheticConnectivity,
    [string] $Bridge = (Join-Path (Split-Path -Parent $PSScriptRoot) 'src/ConsoleEngine/Bridge.ps1')
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$Application = (Resolve-Path -LiteralPath $Application).Path
$Bridge = (Resolve-Path -LiteralPath $Bridge).Path
if ((Get-AuthenticodeSignature -LiteralPath $Application).Status -ne 'NotSigned') {
    throw 'Use only the unsigned evaluation build.'
}
$sha = (Get-FileHash -LiteralPath $Application).Hash
$folder = Join-Path (Split-Path -Parent $PSScriptRoot) ('.test-output/console-' + [guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($folder)

function Invoke-ConsoleCheck {
    param([string] $Case, [string] $ProtectedPath = '')
    $start = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME 'pwsh.exe'))
    $start.UseShellExecute=$false
    $start.CreateNoWindow=$true
    $start.RedirectStandardInput=$true
    $start.RedirectStandardOutput=$true
    $start.StandardOutputEncoding=[Text.UTF8Encoding]::new($false,$true)
    $start.Environment['WINPCINFO_PARENT_SID']=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $hash = if ($Case -eq 'Drift') { '0' * 64 } else { $sha }
    $arguments = @('-NoProfile','-NonInteractive','-File',$Bridge,'-Application',$Application,'-ApplicationSha256',$hash)
    if ($Case -ne 'Unsigned') { $arguments += '-Demo' }
    if ($Case -eq 'Denied') { $arguments += '-DemoDenied' }
    if ($ProtectedPath) { $arguments += @('-Action','Open','-Package',$ProtectedPath) }
    else {
        $arguments += @('-Action','Run','-Folder',$folder)
        $arguments += if ($Case -eq 'Connectivity') {
            @('-Language','es','-Network','MicrosoftConnectivityEnabled')
        } else { @('-Language','en','-Network','LocalOnly') }
    }
    foreach ($arg in $arguments) { $start.ArgumentList.Add($arg) }
    $child = [Diagnostics.Process]::Start($start)
    $events=[Collections.Generic.List[object]]::new()
    $html=''
    $view=''
    try {
        if (-not $ProtectedPath) {
            if ($Case -in @('Unsigned','Decline','Drift')) { $child.StandardInput.WriteLine('Cancel') }
            else { $child.StandardInput.WriteLine('Approve') }
        }
        while ($true) {
            $read = $child.StandardOutput.ReadLineAsync()
            if (-not $read.Wait(180000)) { throw 'No timely engine response.' }
            if ($null -eq $read.Result) { break }
            $item = ConvertFrom-Json -InputObject $read.Result
            $events.Add($item)
            if ($item.kind -ceq 'Progress' -and $item.message -ceq 'Collecting' -and $Case -ceq 'Cancel') {
                $child.StandardInput.WriteLine('Cancel')
            }
            if ($item.kind -ceq 'Opened') {
                $view = $item.package
                if ((Get-FileHash -LiteralPath $view).Hash -ine $item.message) { throw 'Incorrect viewing bytes.' }
                $html = [IO.File]::ReadAllText($view)
                if ($Case -ceq 'Reopen') { $child.StandardInput.Close() }
                else { $child.StandardInput.WriteLine('Close') }
            }
        }
        if (-not $child.WaitForExit(15000) -or -not $events.Count) { throw 'Missing process result.' }
        if ($view -and [IO.File]::Exists($view)) { throw 'Viewing plaintext left behind.' }
        $terminal=$events[-1]
        if (($terminal.kind -eq 'Failed') -ne ($child.ExitCode -ne 0)) { throw 'Incorrect process result.' }
        $sequence = @($events | ForEach-Object { if ($_.kind -ceq 'Progress') { $_.message } else { $_.kind } })
        switch ($Case) {
            { $_ -in @('Unsigned','Drift') } {
                if ($terminal.kind -cne 'Failed' -or $terminal.message -cne 'Integrity') { throw 'Expected refusal.' }
            }
            { $_ -in @('Cancel','Decline') } {
                if ($terminal.kind -cne 'Cancelled' -or $terminal.package) { throw 'Unexpected cancellation outcome.' }
                if (($sequence -contains 'Collecting') -ne ($Case -eq 'Cancel')) { throw 'Consent boundary mismatch.' }
            }
            { $_ -in @('Open','Reopen','Spanish','OpenDenied') } {
                if (($sequence -join ',') -cne 'Opened,Closed') { throw 'Unexpected open outcome.' }
                if ($Case -eq 'OpenDenied' -and $html -notmatch 'Denied [1-9][0-9]*') {
                    throw 'Missing access limits in report.'
                }
                if ($Case -eq 'Spanish') {
                    if (-not $html.Contains('lang="es"')) { throw 'Wrong report language.' }
                    foreach ($hostName in 'enterpriseenrollment-s.manage.microsoft.com','enterpriseregistration.windows.net',
                        'login.microsoftonline.com','outlook.office.com','officecdn.microsoft.com','security.microsoft.com') {
                        if (-not $html.Contains($hostName)) { throw "Missing reviewed connectivity target $hostName." }
                    }
                }
                elseif (-not $html.Contains('Local Only · 0 network checks') -or
                    $html -match 'login\.microsoftonline\.com|enterpriseregistration\.windows\.net|enterpriseenrollment-s\.manage\.microsoft\.com|outlook\.office\.com|officecdn\.microsoft\.com|security\.microsoft\.com') {
                    throw 'Local Only target claim in protected report.'
                }
            }
            'Tamper' {
                if ($terminal.kind -cne 'Failed' -or $terminal.message -cne 'Open' -or $view) { throw 'Unverified viewing.' }
            }
            default {
                $scope = if ($Case -ceq 'Connectivity') { 'Services' } else { 'LocalEvidence' }
                foreach ($step in @('Privilege','Identity','Resources','Topology','Software','Certificates',$scope)) {
                    if ($sequence -cnotcontains $step) { throw "Missing collection stage $step." }
                }
                if ($terminal.kind -cne 'Completed' -or $sequence -notcontains 'Collecting' -or
                    [IO.Path]::GetDirectoryName($terminal.package) -ine $folder -or
                    -not [IO.File]::Exists($terminal.package)) { throw 'Missing protected result.' }
            }
        }
        Write-Host ('PASS {0} [{1}]' -f $Case, ($sequence -join ','))
        $terminal.package
    }
    finally {
        $child.StandardInput.Close()
        if (-not $child.WaitForExit(30000)) {
            $child.Kill()
            throw 'QUALIFICATION.OWNED_CLEANUP_UNVERIFIED: Console child interrupted.'
        }
        $child.Dispose()
    }
}

foreach ($case in @('Unsigned','Drift','Decline','Cancel')) {
    $null = Invoke-ConsoleCheck $case
    if (@([IO.Directory]::EnumerateFileSystemEntries($folder)).Count) { throw 'Unexpected run residue.' }
}
$path = Invoke-ConsoleCheck LocalOnly
$before = (Get-FileHash -LiteralPath $path).Hash
$null = Invoke-ConsoleCheck Open $path
$null = Invoke-ConsoleCheck Reopen $path
if ((Get-FileHash -LiteralPath $path).Hash -cne $before) { throw 'Ciphertext changed.' }
$altered = Join-Path $folder 'changed.winpcinfo'
$buffer = [IO.File]::ReadAllBytes($path)
$buffer[-1] = $buffer[-1] -bxor 1
[IO.File]::WriteAllBytes($altered,$buffer)
$null = Invoke-ConsoleCheck Tamper $altered
$outputs = @($path,$altered)
if ($IncludeSyntheticConnectivity) {
    $other = Invoke-ConsoleCheck Connectivity
    $null = Invoke-ConsoleCheck Spanish $other
    $outputs += $other
}
$denied = Invoke-ConsoleCheck Denied
$null = Invoke-ConsoleCheck OpenDenied $denied
foreach ($file in ($outputs + $denied)) { [IO.File]::Delete($file) }
# Never remove unidentified residue.
[IO.Directory]::Delete($folder, $false)
