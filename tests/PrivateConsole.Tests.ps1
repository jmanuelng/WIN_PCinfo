[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'TestHarness.ps1')
. (Join-Path $repo 'build/PrivateConsole.ps1')

# Exercise policy and package bookkeeping only. Do not use a certificate or
# invoke the signing operation in a test.
foreach ($inputValue in @('', '*', 'bad-path')) {
    $refused = $false
    try { $null = Get-PrivateConsoleSigner $inputValue }
    catch { $refused = $_.Exception.Message -like 'Specify the approved*' }
    Assert-Equal $true $refused 'private signing requires one explicit identity'
}
$workspace = Join-Path $repo ('.test-output/private-package-' + [guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($workspace)
$original = Join-Path $workspace 'original.txt'
$application = Join-Path $workspace 'WIN-PCInfo.ps1'
$manifestPath = Join-Path $workspace 'package-manifest.json'
$checksums = Join-Path $workspace 'checksums.sha256'
try {
    $utf8 = [Text.UTF8Encoding]::new($true)
    $payload = "# Inert bookkeeping test`r`n"
    [IO.File]::WriteAllText($original,$payload,$utf8)
    $hash = (Get-FileHash $original).Hash.ToLowerInvariant()
    $manifest = @{
        unsignedGeneratedContentIdentity = @{ sha256 = $hash }
        resources = @(@{ path='WIN-PCInfo.ps1'; sha256=$hash; byteLength=[IO.FileInfo]::new($original).Length })
    }
    [IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json -Depth 8))
    # An inert comment models only the trailer shape. It must never pass the
    # actual Windows signature check or be executed.
    $suffix = "`r`n# SIG # Begin signature block`r`n# AA==`r`n# SIG # End signature block`r`n"
    foreach ($content in @($payload, ('# Drift' + $payload + $suffix), ($payload + $suffix + '# Extra'))) {
        [IO.File]::WriteAllText($application,$content,$utf8)
        $refused = $false
        try { Update-PrivateEngineManifest $workspace $original $hash }
        catch { $refused = $_.Exception.Message -like 'The signed application differs*' }
        Assert-Equal $true $refused 'missing trailer or altered payload rejected'
        Assert-Equal $false ([IO.File]::Exists($checksums)) 'failure never emits updated checksums'
    }
    [IO.File]::WriteAllText($application,($payload + $suffix),$utf8)
    $refused = $false
    try { Assert-PrivateConsoleSignature $application ('0' * 40) }
    catch { $refused = $true }
    Assert-Equal $true $refused 'text shape alone never establishes publisher trust'
    Update-PrivateEngineManifest $workspace $original $hash
    $metadata = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json -Depth 8
    Assert-Equal $hash $metadata.unsignedGeneratedContentIdentity.sha256 'precursor identity retained'
    Assert-Equal (Get-FileHash $application).Hash.ToLowerInvariant() $metadata.resources[0].sha256 'final resource hash bound'
    Assert-Equal ([IO.FileInfo]::new($application).Length) $metadata.resources[0].byteLength 'final byte count bound'
    foreach ($line in [IO.File]::ReadAllLines($checksums)) {
        $digest,$name = $line -split '  ',2
        Assert-Equal (Get-FileHash (Join-Path $workspace $name)).Hash.ToLowerInvariant() $digest 'checksums match final staged bytes'
    }
} finally {
    foreach ($file in $original,$application,$manifestPath,$checksums) { [IO.File]::Delete($file) }
    [IO.Directory]::Delete($workspace)
}
Write-Output 'PASS: private identity refusal and payload bookkeeping without signing.'
