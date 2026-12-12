[CmdletBinding()]
param([switch] $Replay, [switch] $LocalRuntime)

Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$repo=Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$work=Join-Path $repo ('.test-output/host-215-'+[guid]::NewGuid().ToString('N'))
$app=Join-Path $work 'comparison'
$wpf=Join-Path $app 'wpf'
$runtime=Join-Path $PSHOME 'pwsh.exe'
$archive=Join-Path $repo 'artifacts/WIN-PCInfo-2.0.0-preview.1-portable.zip'
if ((Get-FileHash $archive).Hash -ne '57823d2f35ca028996bda23f3133b17ee041f2b95a437c1b3b74296e523073d0') {
    throw 'Build the #213 artifact first'
}
[IO.Compression.ZipFile]::ExtractToDirectory($archive,$app)
$recovered=Join-Path $app 'WIN-PCInfo-2.0.0-preview.1/WIN-PCInfo.ps1'
$header=Get-Content $recovered -First 80
foreach ($workflow in @('RunValidationRound','SignAndVerifyCandidate','PublishPreviewRelease')) {
    if (-not ($header -match $workflow)) { throw 'Revisit recovered artifact boundary' }
}
Copy-Item -LiteralPath (Join-Path $repo 'tests/fixtures/contract-positive.json') -Destination $app
foreach ($name in @('Host.ps1','Worker.ps1','Engine.ps1')) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $app
}
$env:DOTNET_CLI_TELEMETRY_OPTOUT='1'
$env:DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE='1'
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE='false'
$project=Join-Path $PSScriptRoot 'Probe.csproj'
$build=Join-Path $work 'build'
& dotnet restore $project --artifacts-path $build --configfile (Join-Path $PSScriptRoot 'NuGet.Config')
if ($LASTEXITCODE) { throw 'Offline .NET 10 Windows Desktop win-x64 runtime packs required' }
& dotnet publish $project --artifacts-path $build --no-restore -c Release -o $wpf
if ($LASTEXITCODE) { throw 'Publish failed' }
foreach ($name in @('Probe.exe','PresentationFramework.dll','coreclr.dll','hostfxr.dll')) {
    if (-not [IO.File]::Exists((Join-Path $wpf $name))) { throw 'Incomplete self-contained publish' }
}
$zip=Join-Path $work 'wpf.zip'
[IO.Compression.ZipFile]::CreateFromDirectory($wpf,$zip,[IO.Compression.CompressionLevel]::Fastest,$false)
[pscustomobject]@{
    baselineZipBytes=(Get-Item $archive).Length
    powershellSurfaceBytes=(Get-Item (Join-Path $app 'Host.ps1')).Length
    selfContainedZipBytes=(Get-Item $zip).Length
    selfContainedBytes=(Get-ChildItem $wpf -File -Recurse | Measure-Object Length -Sum).Sum
} | ConvertTo-Json -Compress

# One private no-install experiment. Never copy user modules, profiles,
# machine configuration or whole installation directories. Only runtime
# DLLs named by the installed dependency manifest and explicit stock inputs.
if ($LocalRuntime) {
    $local=Join-Path $app 'runtime'
    $manifest=Get-Content (Join-Path $PSHOME 'pwsh.deps.json') -Raw | ConvertFrom-Json -AsHashtable
    $libraries=$manifest.targets[$manifest.runtimeTarget.name]
    $files=@(
        'pwsh.exe','pwsh.deps.json','pwsh.runtimeconfig.json','LICENSE.txt','ThirdPartyNotices.txt',
        'Modules/CimCmdlets/CimCmdlets.psd1',
        'Modules/Microsoft.PowerShell.Security/Microsoft.PowerShell.Security.psd1',
        'Modules/Microsoft.PowerShell.Security/Security.types.ps1xml',
        'Modules/Microsoft.PowerShell.Utility/Microsoft.PowerShell.Utility.psd1',
        'Modules/Microsoft.PowerShell.Management/Microsoft.PowerShell.Management.psd1'
        foreach ($library in $libraries.Values) {
            foreach ($group in @('native','runtime')) {
                if (-not $library.Contains($group)) { continue }
                foreach ($path in $library[$group].Keys) {
                    $dll=[IO.Path]::GetFileName($path)
                    if ($dll -notmatch '^[a-z0-9._-]+\.dll$') { continue }
                    $dll
                    if ([IO.File]::Exists((Join-Path $PSHOME "ref/$dll"))) { "ref/$dll" }
                }
            }
        }
    ) | Sort-Object -Unique
    foreach ($relative in $files) {
        $source=Join-Path $PSHOME $relative
        $target=Join-Path $local $relative
        $null=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target))
        [IO.File]::Copy($source,$target,$false)
        if ((Get-FileHash $source).Hash -cne (Get-FileHash $target).Hash) { throw 'Runtime copy mismatch' }
    }
    $stagedRuntime=Join-Path $local 'pwsh.exe'
    if ((Get-AuthenticodeSignature -LiteralPath $stagedRuntime).Status -ne 'Valid') { throw 'Invalid staged executable signature' }
    $runtimeZip=Join-Path $work 'runtime.zip'
    [IO.Compression.ZipFile]::CreateFromDirectory($local,$runtimeZip,[IO.Compression.CompressionLevel]::Fastest,$false)
    [pscustomobject]@{
        runtimeFiles=$files.Count
        runtimeBytes=(Get-ChildItem $local -Recurse -File | Measure-Object Length -Sum).Sum
        runtimeZipBytes=(Get-Item $runtimeZip).Length
    } | ConvertTo-Json -Compress
}

function Invoke-ProbeCase([string]$Kind,[string]$Case,[string]$Expected) {
    $selected=if ($Case -eq 'Missing') { Join-Path $work 'absent/pwsh.exe' } elseif ($Case -eq 'Staged') { $stagedRuntime } else { $runtime }
    $start=[Diagnostics.ProcessStartInfo]::new()
    $start.UseShellExecute=$false
    $start.CreateNoWindow=$true
    $start.WorkingDirectory=$app
    $start.RedirectStandardOutput=$true
    $start.RedirectStandardError=$true
    $start.Environment['PROBE_CASE']=$Case
    $start.Environment['PROBE_REPLAY']=if ($Replay -and $Case -eq 'Complete') { '1' } else { '0' }
    $start.Environment['PROBE_RUNTIME']=$selected
    $start.Environment['PSModulePath']=Join-Path (Split-Path -Parent $selected) 'Modules'
    $start.Environment['PROBE_PARENT_USER']=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $start.Environment['PATH']=Join-Path $env:WINDIR 'System32'
    $start.Environment['DOTNET_ROOT']=Join-Path $work 'absent'
    if ($Kind -eq 'PowerShell') {
        $start.FileName=$selected
        foreach ($arg in @('-NoLogo','-NoProfile','-NonInteractive','-STA','-File',(Join-Path $app 'Host.ps1'))) {
            $start.ArgumentList.Add($arg)
        }
    } else { $start.FileName=Join-Path $wpf 'Probe.exe' }
    $clock=[Diagnostics.Stopwatch]::StartNew()
    try { $proc=[Diagnostics.Process]::Start($start) }
    catch [ComponentModel.Win32Exception] {
        if ($Kind -ne 'PowerShell' -or $Case -ne 'Missing' -or $_.Exception.NativeErrorCode -notin @(2,3)) { throw }
        return 'PowerShell Missing: no process (path unavailable)'
    }
    $stages=[Collections.Generic.List[string]]::new()
    $render=$plan=$null
    try {
        $errors=$proc.StandardError.ReadToEndAsync()
        while ($true) {
            $read=$proc.StandardOutput.ReadLineAsync()
            if (-not $read.Wait(90000)) { throw 'Timed out waiting for stage' }
            $step=$read.Result
            if ($null -eq $step) { break }
            if ($step -ceq 'Rendered') { $render=$clock.ElapsedMilliseconds }
            if ($step -ceq 'Plan') { $plan=$clock.ElapsedMilliseconds }
            $stages.Add($step)
        }
        if (-not $proc.WaitForExit(10000) -or -not $errors.Wait(5000)) { throw "$Kind $Case did not close" }
        if ($Case -eq 'Staged') {
            if ($Kind -eq 'PowerShell' -and $proc.ExitCode -ne 0 -and $stages.Count -eq 0 -and
                $errors.Result -match '(?s)SecurityError:.*Host\.ps1.*running scripts is disabled') {
                return 'PowerShell Staged: execution policy refused Host.ps1 before render. No bridge or collector ran.'
            }
            if ($Kind -eq 'DotNet' -and $proc.ExitCode -eq 0 -and ($stages -join ',') -ceq 'Rendered,ScriptRefused') {
                return 'DotNet Staged: rendered, then execution policy refused Host.ps1. No collector ran.'
            }
        }
        if ($proc.ExitCode -ne 0 -or $errors.Result) { throw "$Kind $Case failed" }
        if (($stages -join ',') -cne $Expected) { throw "$Kind $Case unexpected stages" }
        if ([IO.Directory]::GetDirectories($app,'run-*').Count) { throw 'Owned scratch retained' }
        [pscustomobject]@{
            hostKind=$Kind; scenario=$Case; renderedMs=$render; planMs=$plan
            totalMs=$clock.ElapsedMilliseconds; observed=$stages.ToArray()
        } | ConvertTo-Json -Compress
    }
    finally {
        try {
            if (-not $proc.HasExited) {
                $proc.Kill()
                if (-not $proc.WaitForExit(5000)) { throw 'Host cleanup unverified' }
            }
        }
        finally { $proc.Dispose() }
    }
}
$cases=[ordered]@{
    Complete='Rendered,Plan,Progress,Open,Report,Reopen,Report,Done'
    Decline='Rendered,Plan,Declined'
    Cancel='Rendered,Plan,Progress,Cancelled'
    Missing='Rendered,MissingRuntime'
    Unsigned='Rendered,Untrusted'
}
foreach ($case in $cases.Keys) {
    foreach ($kind in @('PowerShell','DotNet')) { Invoke-ProbeCase $kind $case $cases[$case] }
}
if ($LocalRuntime) {
    foreach ($kind in @('PowerShell','DotNet')) { Invoke-ProbeCase $kind 'Staged' $cases.Complete }
}
