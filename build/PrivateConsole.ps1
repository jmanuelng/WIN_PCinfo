# Build-only functions for a private, local Console B run. No certificate
# creation, timestamp service, publication or trust-store writes.
function Get-PrivateConsoleSigner {
    param([string]$Thumbprint)
    if ($Thumbprint -notmatch '\A[0-9A-Fa-f]{40}\z') {
        throw 'Specify the approved current-user code-signing certificate thumbprint.'
    }
    $candidates = @(Get-ChildItem -LiteralPath Cert:\CurrentUser\My -CodeSigningCert |
        Where-Object Thumbprint -EQ $Thumbprint)
    if ($candidates.Count -ne 1 -or !$candidates[0].HasPrivateKey) {
        throw 'The selected code-signing certificate or its key is unavailable.'
    }
    $certificate = $candidates[0]
    $now = [DateTime]::Now
    if ($certificate.NotBefore -gt $now -or $certificate.NotAfter -le $now) {
        throw 'The selected code-signing certificate is outside its validity period.'
    }
    $certificate
}

function Assert-PrivateConsoleSignature {
    param([string]$Path, [string]$Thumbprint)
    $result = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
    if ($result.Status -ne 'Valid' -or !$result.SignerCertificate -or
        $result.SignerCertificate.Thumbprint -ine $Thumbprint) {
        throw "Private publisher verification failed for $([IO.Path]::GetFileName($Path))."
    }
}

function Set-PrivateConsoleSignature {
    param([string]$Path, [Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)
    if (([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint) -or
        (Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $Path).Status -ne 'NotSigned') {
        throw 'Expected an unsigned regular build output.'
    }
    $signed = Microsoft.PowerShell.Security\Set-AuthenticodeSignature -LiteralPath $Path -Certificate $Certificate -HashAlgorithm SHA256 -ErrorAction Stop
    if ($signed.Status -ne 'Valid') { throw "Private signing failed with status $($signed.Status)." }
    Assert-PrivateConsoleSignature -Path $Path -Thumbprint $Certificate.Thumbprint
}

function Update-PrivateEngineManifest {
    # The original unsigned identity and its provenance remain distinct.
    # Bind only an Authenticode trailer added to that exact application.
    param([string]$Root, [string]$UnsignedPath, [string]$UnsignedHash)
    $application = Join-Path $Root 'WIN-PCInfo.ps1'
    $manifestPath = Join-Path $Root 'package-manifest.json'
    $manifest = [IO.File]::ReadAllText($manifestPath) | ConvertFrom-Json -Depth 32 -DateKind String
    $entry = @($manifest.resources | Where-Object path -CEQ 'WIN-PCInfo.ps1')
    if ($entry.Count -ne 1 -or $entry[0].sha256 -ine $UnsignedHash -or
        $manifest.unsignedGeneratedContentIdentity.sha256 -ine $UnsignedHash -or
        (Get-FileHash -LiteralPath $UnsignedPath).Hash -ine $UnsignedHash) {
        throw 'The generated application identity changed.'
    }
    $utf8 = [Text.UTF8Encoding]::new($false,$true)
    $original = $utf8.GetString([IO.File]::ReadAllBytes($UnsignedPath))
    $signed = $utf8.GetString([IO.File]::ReadAllBytes($application))
    $suffix = '(?s)\A(?:\r\n)?# SIG # Begin signature block\r\n(?:# [A-Za-z0-9+/=]+\r\n)+# SIG # End signature block(?:\r\n)?\z'
    if (!$signed.StartsWith($original,[StringComparison]::Ordinal) -or
        $signed.Substring($original.Length) -cnotmatch $suffix) {
        throw 'The signed application differs from its original payload.'
    }
    $entry[0].sha256 = (Get-FileHash -LiteralPath $application).Hash.ToLowerInvariant()
    $entry[0].byteLength = [IO.FileInfo]::new($application).Length
    [IO.File]::WriteAllText($manifestPath,($manifest | ConvertTo-Json -Depth 32 -Compress),$utf8)
    $files = @($manifest.resources) + @([pscustomobject]@{
        path = 'package-manifest.json'
        sha256 = (Get-FileHash -LiteralPath $manifestPath).Hash.ToLowerInvariant()
    })
    $lines = foreach ($item in ($files | Sort-Object path)) {
        $item.sha256 + '  ' + $item.path
    }
    [IO.File]::WriteAllLines((Join-Path $Root 'checksums.sha256'), [string[]]$lines, $utf8)
}
