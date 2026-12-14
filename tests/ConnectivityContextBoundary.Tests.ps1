[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$repositoryRoot=Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'TestHarness.ps1')
. (Join-Path $repositoryRoot 'src/MicrosoftConnectivity.ps1')
$policy=Get-MicrosoftConnectivityPolicy -ConvertFromJsonCommand (Get-Command ConvertFrom-Json)
# Only local OS context APIs are substituted; no real registry/interface is read.
$proxySource=${function:Get-MicrosoftConnectivityProxySelection}.ToString().Replace("`r`n","`n")
$proxySource=$proxySource.Replace("[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey(`n            'Software\Microsoft\Windows\CurrentVersion\Internet Settings', `$false`n        )",'(New-ControlledInternetSettings)')
$proxySource=$proxySource.Replace("[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey(`n            'Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections', `$false`n        )",'(New-ControlledInternetSettings -Connections)')
$proxySource=$proxySource.Replace('catch {','catch { $script:contextFailure=$_.Exception.Message;')
if($proxySource.Contains('[Microsoft.Win32.Registry]')){throw 'The approved context source boundary changed.'}
. ([scriptblock]::Create('function Get-MicrosoftConnectivityProxySelection {'+$proxySource+'}'))
function New-ControlledInternetSettings {
    param([switch]$Connections)
    $key=[pscustomobject]@{Connections=[bool]$Connections}
    $key|Add-Member ScriptMethod GetValue {
        param($name,$default,$options)
        switch($name){
            ProxyEnable {if($script:contextCase -eq 'InvalidFlag'){2}elseif($script:contextCase -eq 'InvalidType'){'1'}elseif($script:contextCase -in 'Static','BadStatic','Variable'){1}else{0}}
            ProxyServer {
                if($script:contextCase -eq 'Static'){'192.0.2.80:8080'}
                if($script:contextCase -eq 'BadStatic'){'https='}
                if($script:contextCase -eq 'Variable'){if($options -eq 'DoNotExpandEnvironmentNames'){'%SYNTHETIC%:80'}else{'192.0.2.80:80'}}
            }
            ProxyOverride {$null}
            AutoConfigURL {if($script:contextCase -eq 'Automatic'){'https://example.invalid/proxy.pac'}else{$null}}
            DefaultConnectionSettings {
                if($script:contextCase -eq 'Missing'){return $null}
                if($script:contextCase -eq 'Unreadable'){throw 'Private test failure'}
                if($script:contextCase -eq 'MalformedBlob'){return ,([byte[]]::new(9))}
                $bytes=[byte[]]::new(80)
                $bytes[8]=switch($script:contextCase){
                    Wpad {9} ScriptFlag {5} Both {13} Unknown {17} Zero {0}
                    Static {3} BadStatic {3} Conflict {3} Variable {3} default {1}
                }
                if($script:contextCase -eq 'HighBits'){$bytes[9]=1}
                ,$bytes
            }
            default {$default}
        }
    }
    $key|Add-Member ScriptMethod Dispose {$script:disposed++}
    $key
}
foreach($case in @('InvalidFlag','InvalidType','MalformedBlob','Automatic','Wpad','Static')){
    $script:contextCase=$case;$script:disposed=0;$script:contextFailure=''
    $result=Get-MicrosoftConnectivityProxySelection -EndpointUri ([Uri]$policy.endpoints[0].uri)
    Assert-Equal ($case -eq 'Static') $result.supported "malformed and automatic Windows proxy settings cannot authorize direct or proxy traffic: $case $script:contextFailure"
    Assert-Equal 2 $script:disposed 'both registry snapshots dispose on every context outcome'
}
$contextSource=${function:Get-MicrosoftConnectivityExecutionContext}.ToString()
if(-not $contextSource.Contains('[Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()')){throw 'The resolver context boundary changed.'}
$contextSource=$contextSource.Replace('[Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()','(Get-ControlledResolverInterfaces)')
. ([scriptblock]::Create('function Get-ControlledExecutionContext {'+$contextSource+'}'))
function Get-ControlledResolverInterfaces {
    $interface=[pscustomobject]@{Id='synthetic-interface';OperationalStatus=[Net.NetworkInformation.OperationalStatus]::Up}
    $interface|Add-Member ScriptMethod GetIPProperties {
        [pscustomobject]@{DnsAddresses=$(if($script:reverseResolvers){@([Net.IPAddress]::Parse('192.0.2.54'),[Net.IPAddress]::Parse('192.0.2.53'))}else{@([Net.IPAddress]::Parse('192.0.2.53'),[Net.IPAddress]::Parse('192.0.2.54'))})}
    }
    ,@($interface)
}
$script:reverseResolvers=$false
$initial=Get-ControlledExecutionContext -Policy $policy
$script:reverseResolvers=$true
$changed=Get-ControlledExecutionContext -Policy $policy
Assert-Equal 'Available' $initial.resolverState 'actual local context reducer retains controlled resolver configuration'
Assert-Equal $false ((Get-MicrosoftConnectivityContextDigest $initial) -ceq (Get-MicrosoftConnectivityContextDigest $changed)) 'a changed resolver priority changes the frozen context identity'
Write-Output 'PASS: actual Windows proxy context parsing fails closed for malformed flags, types, connection blobs and automatic discovery.'

# Drive the actual context parser, approval recheck and phase dispatcher.
# Both local settings and all four outbound transports are synthetic here.
& {
    function Get-MicrosoftConnectivityExecutionContext {
        param($Policy)
        Get-ControlledExecutionContext -Policy $Policy
    }
    function Invoke-MicrosoftConnectivityDnsPhase { [pscustomobject]@{state='Succeeded';count=1} }
    function Invoke-MicrosoftConnectivityTcpPhase { [pscustomobject]@{state='Succeeded'} }
    function Invoke-MicrosoftConnectivityTlsPhase {
        [pscustomobject]@{state='Succeeded';chainState='Trusted';chainElementCount=2;leafSha256=('a'*64)
            chainStatusCodes='NoError';protocol='Tls13';cipher='TLS_AES_256_GCM_SHA384'}
    }
    function Invoke-MicrosoftConnectivityHttpPhase {
        param($ProxySelection)
        $sent.Add($ProxySelection.transportMode)
        [pscustomobject]@{state='Succeeded';statusCode=204;redirectState='NotObserved';headerCount=1;leafSha256=('a'*64)}
    }
    $reasons=@{
        Automatic='SCRIPT'; Wpad='AUTODETECT'; Both='SCRIPT_AND_AUTODETECT'; ScriptFlag='SCRIPT'
        Missing='SETTINGS_UNREADABLE'; Unreadable='SETTINGS_UNREADABLE'; MalformedBlob='SETTINGS_MALFORMED'
        Unknown='SETTINGS_MALFORMED'; HighBits='SETTINGS_MALFORMED'; Zero='SETTINGS_MALFORMED'
        Conflict='SETTINGS_CONFLICT'; BadStatic='STATIC_UNSUPPORTED'; Variable='SETTINGS_MALFORMED'
    }
    foreach($case in @('Static','Direct')+@($reasons.Keys)){
        $script:contextCase=$case
        $sent=[Collections.Generic.List[string]]::new()
        $snapshot=Get-ControlledExecutionContext -Policy $policy
        $digest=Get-MicrosoftConnectivityContextDigest -Context $snapshot
        $run=Invoke-MicrosoftConnectivityCollection -Policy $policy -Live -NetworkBehavior MicrosoftConnectivityEnabled `
            -ConnectivityContext $snapshot -ContextDigest $digest
        $count=$policy.endpoints.Count
        $results=@($run.payload.endpointResults)
        Assert-Equal $count @($results|Where-Object tlsState -eq 'Succeeded').Count "$case preserves TLS evidence"
        if($case -eq 'Static'){
            Assert-Equal $count @($sent|Where-Object {$_ -eq 'WindowsProxy'}).Count 'valid proxy is used for each endpoint'
        }elseif($case -eq 'Direct'){
            Assert-Equal $count @($sent|Where-Object {$_ -eq 'Direct'}).Count 'confirmed direct routes send normally'
        }else{
            Assert-Equal 0 $sent.Count "$case prevents every HTTP request"
            $reason=($run.payload.scopeStates|Where-Object scopeId -eq 'scope:connectivity.proxy').reasonCode
            Assert-Equal ('CONNECTIVITY.PROXY_'+$reasons[$case]) $reason "$case records only a closed reason"
            if($case -eq 'Wpad'){
                $script:contextCase='ScriptFlag'
                Assert-Equal $false (Test-MicrosoftConnectivityApprovedContext $policy $snapshot $digest) 'automatic setting changes invalidate approval'
            }
            Assert-Equal $count @($results|Where-Object proxyState -eq 'Unavailable').Count "$case leaves proxy unresolved"
            Assert-Equal $count @($results|Where-Object httpState -eq 'NotAttempted').Count "$case skips HTTP without recording a failed send"
        }
    }
}
'PASS: confirmed TLS evidence survives a skipped HTTP phase with no fallback send.'

$endpoint=[uri]$policy.endpoints[0].uri
foreach($value in 'https=', 'http=192.0.2.80:80;https=', 'https=192.0.2.80:80;HTTPS=192.0.2.81:80',
    'unknown=192.0.2.80:80', 'http=192.0.2.80:80 https=192.0.2.81:80', 'http://example.invalid:80/?url=1',
    'http=192.0.2.80:99999', 'http=192.0.2.80:80;socks=192.0.2.81:8080', '192.0.2.80:80;192.0.2.81:80'){
    foreach($override in '', '*'){
        $route=Resolve-MicrosoftConnectivityProxySelection -EndpointUri $endpoint -ProxyEnabled $true `
            -ProxyServer $value -ProxyOverride $override -AutomaticConfigurationPresent $false
        Assert-Equal $false $route.supported 'ambiguous settings cannot authorize a route even with a matching exception'
        Assert-Equal 'Indeterminate' $route.transportMode 'ambiguous settings cannot silently select direct transport'
    }
}
foreach($value in '192.0.2.80:8080; ', 'http=192.0.2.81:8080; https=192.0.2.80:8080; '){
    $route=Resolve-MicrosoftConnectivityProxySelection -EndpointUri $endpoint -ProxyEnabled $true `
        -ProxyServer $value -ProxyOverride '<local>' -AutomaticConfigurationPresent $false
    Assert-Equal 'WindowsProxy' $route.transportMode 'a trailing separator does not erase a unique static route'
    Assert-Equal 'http://192.0.2.80:8080/' $route.proxy.Address.AbsoluteUri 'only the selected proxy reaches the snapshot'
}
'PASS: static entries are checked before bypass selection and duplicate or malformed routes stay unresolved.'
