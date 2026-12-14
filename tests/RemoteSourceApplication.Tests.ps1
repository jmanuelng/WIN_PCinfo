[CmdletBinding()]
param([string[]]$Scenario=@('Configured','Absent','Denied','RegistryDenied','Unsupported','Malformed','Partial','Unavailable','UnknownContext','Windows10','Stopped','tr-TR',
    'CertificateFalse','CertificateAbsent','CertificateDenied','CertificateKind','ListenerHttps','ListenerDisabled','ListenerMultiple','ListenerMissing',
    'ListenerPortMissing','ListenerEnabledMissing','ListenerMixedMissing','ListenerReadFailure','ListenerUnknown','ListenerBadPort','ListenerBound','ListenerGrowth','ListenerLimit','ListenerEnumDenied','ListenerEnumAbsent','ListenerNameOversize','ListenerNameBadLength','ListenerEmpty','BooleanRange','DwordBound','DwordOversize'))
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'TestHarness.ps1')
$hostPath=Resolve-WinPCInfoRuntime -ApplicationPath (Join-Path (Split-Path $PSScriptRoot) 'artifacts/WIN-PCInfo.ps1')
foreach($case in $Scenario){
    $watch=[Diagnostics.Stopwatch]::StartNew()
    Invoke-QualificationTestProcess -HostPath $hostPath -Arguments @('-NoLogo','-NoProfile','-File',(Join-Path $PSScriptRoot 'StatusDeskEngine.Tests.ps1'),'-RemoteSourceScenario',$case)
    if($LASTEXITCODE -ne 0){throw "Generated remote source scenario $case failed."}
    Write-Output ('PASS: update/remote/auth source {0}; elapsed seconds {1:N1}.' -f $case,$watch.Elapsed.TotalSeconds)
}
