[CmdletBinding()]
param(
    [ValidateSet('Evaluation', 'Unsigned', 'Private')] [string] $Mode = 'Evaluation',
    [string] $SigningThumbprint,
    [switch] $Offline,
    [switch] $LocalOnlyPilot
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'PrivateConsole.ps1')
if ($Mode -eq 'Private') {
    $signer = Get-PrivateConsoleSigner -Thumbprint $SigningThumbprint
    $Offline = $true
} elseif ($SigningThumbprint) {
    throw 'Only Private mode accepts a signing identity.'
}
$repo = Split-Path -Parent $PSScriptRoot
$id = [guid]::NewGuid().ToString('N')
$work = Join-Path $repo ('.test-output/console-' + $id)
$output = Join-Path $repo ('artifacts/console-' + $id)
$publish = Join-Path $output 'WIN-PCInfo'
$engine = Join-Path $publish 'engine'
$project = Join-Path $repo 'src/ConsoleApp/ConsoleApp.csproj'
$null = [IO.Directory]::CreateDirectory($work)

# Keep the private Console floor independent of the workstation's patch level.
# Never distribute the local installation or resolve an executable via PATH.
$minimumRuntime = [version]'7.6.7'
$pwsh = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'PowerShell/7/pwsh.exe'
if ($PSVersionTable.PSVersion -lt $minimumRuntime -or $PSVersionTable.PSVersion.Major -ne 7 -or
    $PSVersionTable.PSVersion.PreReleaseLabel -or [Environment]::ProcessPath -ine $pwsh) {
    throw "Use installed stable x64 PowerShell $minimumRuntime or later 7.x from Program Files."
}
$signature = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $pwsh
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '^CN=Microsoft Corporation,') {
    throw 'PowerShell publisher verification failed.'
}

# Build the generated helper first. Its final bytes are part of the
# application governing resource digest, even for the private Console host.
$buildScript = Join-Path $PSScriptRoot 'Build.ps1'
$buildArgs = @{ OutputPath = (Join-Path $work 'WIN-PCInfo.ps1') }
if ($Mode -eq 'Private') {
    $seed = & $buildScript -OutputPath (Join-Path $work 'seed/WIN-PCInfo.ps1')
    $seedRoot = Join-Path (Split-Path -Parent $seed.outputPath) $seed.portablePackage.unpackedRootName
    $helper = Join-Path $seedRoot 'Start-WIN-PCInfo.ps1'
    Set-PrivateConsoleSignature $helper $signer
    $buildArgs.SignedHelperPath = $helper
}
$build = & $buildScript @buildArgs
$archive = Join-Path $work $build.portablePackage.archiveFileName
if ((Get-FileHash $archive).Hash -ne $build.portablePackageIdentity.sha256) { throw 'Archive digest mismatch.' }
[IO.Compression.ZipFile]::ExtractToDirectory($archive,$engine)
$application = Join-Path $build.portablePackage.unpackedRootName 'WIN-PCInfo.ps1'
$candidate = Join-Path $engine $application
if ((Get-FileHash $candidate).Hash -ne $build.sha256) { throw 'Application digest mismatch.' }
if ($Mode -eq 'Private') {
    Set-PrivateConsoleSignature $candidate $signer
    Update-PrivateEngineManifest (Split-Path -Parent $candidate) $build.outputPath $build.sha256
}
$verify = @(& $pwsh -NoLogo -NoProfile -NonInteractive -File $candidate -Workflow Verify | ConvertFrom-Json)
if ($LASTEXITCODE -ne 0 -or $verify[-1].reasonCode -cne 'PACKAGE.VERIFIED') { throw 'Extracted engine verification failed.' }

# Bind the review screen to the same frozen bytes the engine verifies.
$catalog = Join-Path $work 'Microsoft.services.json'
$payload = [regex]::Matches([IO.File]::ReadAllText($candidate), "(?m)^\`$script:MicrosoftConnectivityPolicyBase64 = '([A-Za-z0-9+/=]+)'")
if ($payload.Count -ne 1) { throw 'Missing or ambiguous engine service catalog.' }
[IO.File]::WriteAllBytes($catalog,[Convert]::FromBase64String($payload[0].Groups[1].Value))
$bridgeFiles = @('Bridge.ps1')
if ($Mode -eq 'Evaluation') {
    $bridgeFiles += @('DemoWorker.ps1','LocalOnly.json','PartiallyReachable.json')
}
foreach ($file in $bridgeFiles) {
    Copy-Item -LiteralPath (Join-Path $repo "src/ConsoleEngine/$file") -Destination $engine
}
if ($Mode -eq 'Private' -or $LocalOnlyPilot) {
    $bridge = Join-Path $engine 'Bridge.ps1'
    $source = [IO.File]::ReadAllText($bridge)
    $marker = '# __PRIVATE_CONSOLE_GUARD__'
    if (!$source.Contains($marker)) { throw 'Missing private bridge guard.' }
    $guards = @(
        if ($Mode -eq 'Private') { 'if ($Demo -or $DemoDenied) { throw ''Synthetic mode is unavailable.'' }' }
        if ($LocalOnlyPilot) { 'if ($Network -cne ''LocalOnly'' -or $WindowsDiscovery) { $failure = ''LocalOnlyPilot''; throw ''Local Only required.'' }' }
    )
    $source = $source.Replace($marker, ($guards -join "`n    "))
    [IO.File]::WriteAllText($bridge,$source,[Text.UTF8Encoding]::new($true))
    if ($Mode -eq 'Private') { Set-PrivateConsoleSignature $bridge $signer }
}
$entries = @(Get-ChildItem -LiteralPath $engine -File -Recurse | Sort-Object FullName | ForEach-Object {
    [ordered]@{Path=[IO.Path]::GetRelativePath($engine,$_.FullName); Hash=(Get-FileHash -LiteralPath $_.FullName).Hash}
})
$inventory = Join-Path $work 'Engine.inventory'
$publisherHash = if ($Mode -eq 'Private') { $signer.GetCertHashString('SHA256') } else { '' }
[ordered]@{
    MinimumRuntimeVersion=$minimumRuntime.ToString()
    PublisherHash=$publisherHash
    Application=$application
    Entries=$entries
} |
    ConvertTo-Json -Depth 5 -Compress | Set-Content -LiteralPath $inventory -Encoding utf8NoBOM

$env:DOTNET_CLI_TELEMETRY_OPTOUT='1'
$env:DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE='1'
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE='false'
$buildArgs = @('--artifacts-path',(Join-Path $work 'obj'),('-p:Evaluation=' + ($Mode -eq 'Evaluation')),
    ('-p:LocalOnlyPilot=' + $LocalOnlyPilot.IsPresent))
$restoreArgs = if ($Offline) {
    $source = [IO.Directory]::CreateDirectory((Join-Path $work 'empty-feed'))
    @('--source',$source.FullName)
} else { @('--source','https://api.nuget.org/v3/index.json') }
& dotnet restore $project --locked-mode @buildArgs @restoreArgs | Out-Host
if ($LASTEXITCODE -ne 0) { throw 'Console restore failed.' }
& dotnet publish $project -c Release --no-restore @buildArgs "-p:EngineInventory=$inventory" "-p:ServiceCatalog=$catalog" -o $publish | Out-Host
if ($LASTEXITCODE -ne 0) { throw 'Console publish failed.' }
$name = if ($Mode -eq 'Evaluation') { 'WIN-PCInfo-Evaluation' } else { 'WIN-PCInfo' }
$exe = Join-Path $publish ($name+'.exe')
foreach ($file in @(($name+'.exe'),'coreclr.dll','Microsoft.Web.WebView2.Wpf.dll','WebView2Loader.dll')) {
    if (-not [IO.File]::Exists((Join-Path $publish $file))) { throw "Missing self-contained component $file." }
}
if ($Mode -eq 'Private') {
    Set-PrivateConsoleSignature (Join-Path $publish 'WIN-PCInfo.dll') $signer
    Set-PrivateConsoleSignature $exe $signer
}
$zip = Join-Path $output ($name+'.zip')
[IO.Compression.ZipFile]::CreateFromDirectory($publish,$zip,[IO.Compression.CompressionLevel]::Fastest,$true)
if ($Mode -eq 'Private') {
    $check = Join-Path $work 'extracted'
    [IO.Compression.ZipFile]::ExtractToDirectory($zip,$check)
    $extracted = Join-Path $check 'WIN-PCInfo'
    $extractedEngine = Join-Path $extracted 'engine'
    $extractedApplication = Join-Path $extractedEngine $application
    foreach ($file in $entries) {
        $path = Join-Path $extractedEngine $file.Path
        if ((Get-FileHash -LiteralPath $path).Hash -cne $file.Hash) { throw 'Extracted engine inventory mismatch.' }
    }
    foreach ($path in @(
        (Join-Path $extracted 'WIN-PCInfo.exe')
        (Join-Path $extracted 'WIN-PCInfo.dll')
        (Join-Path $extractedEngine 'Bridge.ps1')
        (Join-Path (Split-Path -Parent $extractedApplication) 'Start-WIN-PCInfo.ps1')
        $extractedApplication
    )) {
        Assert-PrivateConsoleSignature $path $signer.Thumbprint
    }
    $verify = @(& $pwsh -NoLogo -NoProfile -NonInteractive -File $extractedApplication -Workflow Verify | ConvertFrom-Json)
    if ($LASTEXITCODE -ne 0 -or $verify[-1].reasonCode -cne 'PACKAGE.VERIFIED') { throw 'Signed archive verification failed.' }
}
[pscustomobject][ordered]@{
    Mode=$Mode; LocalOnlyPilot=$LocalOnlyPilot.IsPresent; Executable=$exe; Archive=$zip; ArchiveSha256=(Get-FileHash $zip).Hash
    UnsignedApplicationSha256=$build.sha256
    ApplicationSha256=(Get-FileHash -LiteralPath $candidate).Hash.ToLowerInvariant(); InventorySha256=(Get-FileHash $inventory).Hash
}
