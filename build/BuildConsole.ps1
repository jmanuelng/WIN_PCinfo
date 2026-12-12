[CmdletBinding()]
param(
    [ValidateSet('Evaluation', 'Unsigned')] [string] $Mode = 'Evaluation',
    [switch] $Offline
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$id = [guid]::NewGuid().ToString('N')
$work = Join-Path $repo ('.test-output/console-' + $id)
$output = Join-Path $repo ('artifacts/console-' + $id)
$publish = Join-Path $output 'WIN-PCInfo'
$engine = Join-Path $publish 'engine'
$project = Join-Path $repo 'src/ConsoleApp/ConsoleApp.csproj'
$null = [IO.Directory]::CreateDirectory($work)

# This private checkpoint deliberately pins one installed runtime. Do not
# distribute the local PowerShell installation or resolve an executable via PATH.
$pwsh = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'PowerShell/7/pwsh.exe'
if ($PSVersionTable.PSVersion -lt [version]'7.6' -or $PSVersionTable.PSVersion.Major -ne 7 -or
    $PSVersionTable.PSVersion.PreReleaseLabel -or [Environment]::ProcessPath -ine $pwsh) {
    throw 'Use installed stable x64 PowerShell 7.6 or later 7.x from Program Files.'
}
$signature = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $pwsh
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '^CN=Microsoft Corporation,') {
    throw 'PowerShell publisher verification failed.'
}

$build = & (Join-Path $PSScriptRoot 'Build.ps1') -OutputPath (Join-Path $work 'WIN-PCInfo.ps1')
$archive = Join-Path $work $build.portablePackage.archiveFileName
if ((Get-FileHash $archive).Hash -ne $build.portablePackageIdentity.sha256) { throw 'Archive digest mismatch.' }
[IO.Compression.ZipFile]::ExtractToDirectory($archive,$engine)
$application = Join-Path $build.portablePackage.unpackedRootName 'WIN-PCInfo.ps1'
$candidate = Join-Path $engine $application
if ((Get-FileHash $candidate).Hash -ne $build.sha256) { throw 'Application digest mismatch.' }
$verify = @(& $pwsh -NoLogo -NoProfile -NonInteractive -File $candidate -Workflow Verify | ConvertFrom-Json)
if ($LASTEXITCODE -ne 0 -or $verify[-1].reasonCode -cne 'PACKAGE.VERIFIED') { throw 'Extracted engine verification failed.' }

foreach ($file in @('Bridge.ps1','DemoWorker.ps1','LocalOnly.json','PartiallyReachable.json')) {
    Copy-Item -LiteralPath (Join-Path $repo "src/ConsoleEngine/$file") -Destination $engine
}
$entries = @(Get-ChildItem -LiteralPath $engine -File -Recurse | Sort-Object FullName | ForEach-Object {
    [ordered]@{Path=[IO.Path]::GetRelativePath($engine,$_.FullName); Hash=(Get-FileHash -LiteralPath $_.FullName).Hash}
})
$inventory = Join-Path $work 'Engine.inventory'
[ordered]@{RuntimeHash=(Get-FileHash $pwsh).Hash; Application=$application; Entries=$entries} |
    ConvertTo-Json -Depth 5 -Compress | Set-Content -LiteralPath $inventory -Encoding utf8NoBOM

$env:DOTNET_CLI_TELEMETRY_OPTOUT='1'
$env:DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE='1'
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE='false'
$buildArgs = @('--artifacts-path',(Join-Path $work 'obj'),('-p:Evaluation=' + ($Mode -eq 'Evaluation')))
$restoreArgs = if ($Offline) {
    $source = [IO.Directory]::CreateDirectory((Join-Path $work 'empty-feed'))
    @('--source',$source.FullName)
} else { @('--source','https://api.nuget.org/v3/index.json') }
& dotnet restore $project --locked-mode @buildArgs @restoreArgs | Out-Host
if ($LASTEXITCODE -ne 0) { throw 'Console restore failed.' }
& dotnet publish $project -c Release --no-restore @buildArgs "-p:EngineInventory=$inventory" -o $publish | Out-Host
if ($LASTEXITCODE -ne 0) { throw 'Console publish failed.' }
$name = if ($Mode -eq 'Evaluation') { 'WIN-PCInfo-Evaluation' } else { 'WIN-PCInfo' }
$exe = Join-Path $publish ($name+'.exe')
foreach ($file in @(($name+'.exe'),'coreclr.dll','Microsoft.Web.WebView2.Wpf.dll','WebView2Loader.dll')) {
    if (-not [IO.File]::Exists((Join-Path $publish $file))) { throw "Missing self-contained component $file." }
}
$zip = Join-Path $output ($name+'.zip')
[IO.Compression.ZipFile]::CreateFromDirectory($publish,$zip,[IO.Compression.CompressionLevel]::Fastest,$true)
[pscustomobject][ordered]@{
    Mode=$Mode; Executable=$exe; Archive=$zip; ArchiveSha256=(Get-FileHash $zip).Hash
    ApplicationSha256=$build.sha256; InventorySha256=(Get-FileHash $inventory).Hash
}
