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
    # No network: substitute only the native Windows resolution call. The consent,
    # frozen registry snapshot, route validation and all phase gates remain real.
    $failures=@('WPAD_NOT_FOUND','SCRIPT_DOWNLOAD_FAILED','SCRIPT_INVALID','SERVICE_ERROR','AUTH_FAILED',
        'SETUP_FAILED','REQUEST_FAILED','CALLBACK_FAILED','RESULT_FAILED','NO_ROUTE')
    function Invoke-WindowsProxyDiscovery {
        param($EndpointUri,$DeadlineMilliseconds,$CancellationToken)
        $script:lookups++
        if($EndpointUri.AbsoluteUri -cnotin $policy.endpoints.uri -or $DeadlineMilliseconds -le 0){throw 'Unexpected target'}
        if($script:resolution -cin $failures){return $script:resolution}
        switch($script:resolution){
            'Direct' {return 'DIRECT'}
            'Proxy' {return 'http://192.0.2.80:8080/'}
            'Drift' {$script:contextCase='Direct';return 'DIRECT'}
            'Timeout' {return 'TIMEOUT'}
            'Error' {throw 'Controlled provider failure'}
            'Credentials' {return 'http://secret@example.invalid:81/'}
            'Multiple' {return 'http://192.0.2.80:80;DIRECT'}
            'Invalid' {return 'http=example.invalid'}
            default {return 'FAILED'}
        }
    }
    foreach($kind in $failures + @('Direct','Proxy','Timeout','Error','Credentials','Multiple','Invalid','Drift','Disabled','ScriptOnly')){
        $script:lookups=0;$script:resolution=$kind
        $script:contextCase=if($kind -eq 'ScriptOnly'){'ScriptFlag'}else{'Wpad'}
        $sent=[Collections.Generic.List[string]]::new()
        $snapshot=Get-ControlledExecutionContext -Policy $policy
        if($kind -ne 'Disabled'){$snapshot|Add-Member NoteProperty windowsDiscovery $true}
        $digest=Get-MicrosoftConnectivityContextDigest $snapshot
        Assert-Equal 0 $script:lookups 'preparation never resolves a proxy'
        $run=Invoke-MicrosoftConnectivityCollection -Policy $policy -Live -NetworkBehavior MicrosoftConnectivityEnabled `
            -ConnectivityContext $snapshot -ContextDigest $digest
        $expected=if($kind -in 'Disabled','ScriptOnly'){0}elseif($kind -eq 'Drift'){1}else{$count}
        Assert-Equal $expected $script:lookups "approved discovery only, once per endpoint: $kind"
        if($kind -in 'Direct','Proxy'){
            $mode=if($kind -eq 'Proxy'){'WindowsProxy'}else{'Direct'}
            Assert-Equal $count @($sent|Where-Object {$_ -ceq $mode}).Count "only the approved route is used: $kind"
        }else{
            Assert-Equal 0 $sent.Count "no fallback on $kind"
            if($kind -notin 'Disabled','ScriptOnly','Drift'){
                $reason=($run.payload.scopeStates|Where-Object scopeId -eq 'scope:connectivity.proxy').reasonCode
                $expected=if($kind -cin $failures){$kind}elseif($kind -eq 'Timeout'){'DISCOVERY_TIMEOUT'}elseif($kind -eq 'Error'){'DISCOVERY_FAILED'}else{'ROUTE_UNSUPPORTED'}
                Assert-Equal "CONNECTIVITY.PROXY_$expected" $reason "closed outcome for $kind"
            }
        }
        Assert-Equal $false (($run.payload|ConvertTo-Json -Depth 8) -match '192\.0\.2\.80|example\.invalid|secret|provider failure') 'private routing details absent'
    }
    $script:lookups=0
    $local=Invoke-MicrosoftConnectivityCollection -Policy $policy -Live -NetworkBehavior LocalOnly -ConnectivityContext $snapshot -ContextDigest $digest
    Assert-Equal 0 $script:lookups 'Local Only suppresses discovery even when handed an enabled snapshot'
    Assert-Equal 0 $local.payload.outboundRequestCount 'Local Only sends nothing'
    'PASS: opted-in Windows discovery, direct/proxy routes, failures, drift, disabled and Local Only.'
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

# Use actual WinHTTP session, status callback registration and resolver lifetime.
# Never submit a URL. Override the request and result calls with a controlled
# native-style completion to test the marshalled structure and handle cleanup.
& {
    $source=${function:Initialize-WindowsProxyDiscovery}.ToString()
    $start=$source.IndexOf('using System;')
    $stop=$source.IndexOf("'@",$start)
    if($start -lt 0 -or $stop -le $start){throw 'WinHTTP source changed'}
    $source=$source.Substring($start,$stop-$start).Replace('WinPCInfoWindowsProxy','ControlledWindowsProxy')
    $start=$source.LastIndexOf('[DefaultDllImportSearchPaths',$source.IndexOf('static extern uint WinHttpGetProxyForUrlEx'))
    $stop=$source.LastIndexOf('[DefaultDllImportSearchPaths',$source.IndexOf('static extern bool WinHttpCloseHandle'))
    if($start -lt 0 -or $stop -le $start){throw 'Expected WinHTTP boundaries'}
    $source=$source.Replace('var session = WinHttpOpen','var session = Mode==10 ? IntPtr.Zero : WinHttpOpen')
    $mock=@'
    public static int Mode;
    public static int Freed;
    static uint WinHttpGetProxyForUrlEx(IntPtr resolver,string url,ref Options options,IntPtr context) {
        if (resolver==IntPtr.Zero || options.Flags!=1 || options.Detect!=3 || options.ConfigUrl!=IntPtr.Zero ||
            options.AutoLogon!=0 || url!="https://example.invalid/") throw new Exception("Unexpected discovery contract");
        if(Mode==5) return 87;
        if(Mode==11) return 12180;
        if(Mode==12) { Notify(resolver,context,Complete,IntPtr.Zero,0); return Pending; }
        if(Mode>=8) {
            var data=Marshal.AllocHGlobal(IntPtr.Size*2);
            try {
                Marshal.WriteIntPtr(data,new IntPtr(Mode==9 ? 1 : 6));
                Marshal.WriteInt32(data,IntPtr.Size,Mode<=9 ? 12180 : Mode);
                Notify(resolver,context,RequestError,data,Mode==8 ? 1u : (uint)IntPtr.Size*2);
            } finally { Marshal.FreeHGlobal(data); }
            return Pending;
        }
        if(Mode!=2) Notify(resolver,context,Mode==3 ? RequestError : Complete,IntPtr.Zero,0);
        return Pending;
    }
    static uint WinHttpGetProxyResult(IntPtr resolver,out Result result) {
        if(Mode==12) { result=default; return 12002; }
        if(Mode==6 || Mode==7) { result=default; return Mode==6 ? 87u : 0u; }
        var entry = new Entry {IsProxy=Mode==0 ? 0 : 1, Scheme=Mode==4 ? 99 : 1, Port=8080, Host=Marshal.StringToHGlobalUni("192.0.2.80")};
        result=new Result { Count=1, Entries=Marshal.AllocHGlobal(Marshal.SizeOf<Entry>()) };
        Marshal.StructureToPtr(entry,result.Entries,false);
        return 0;
    }
    static void WinHttpFreeProxyResult(ref Result result) {
        if(result.Entries==IntPtr.Zero) { Freed++; return; }
        Marshal.FreeHGlobal(Marshal.PtrToStructure<Entry>(result.Entries).Host);
        Marshal.FreeHGlobal(result.Entries); Freed++;
    }
'@
    $source=$source.Substring(0,$start)+$mock+"`n"+$source.Substring($stop)
    if($source.Contains('extern uint WinHttpGetProxyForUrlEx')){throw 'Cannot run live discovery.'}
    Add-Type -TypeDefinition $source
    $expected=@{
        0='DIRECT';1='http://192.0.2.80:8080/';2='TIMEOUT';3='CALLBACK_FAILED';4='UNSUPPORTED'
        5='REQUEST_FAILED';6='RESULT_FAILED';7='NO_ROUTE';8='CALLBACK_FAILED';9='CALLBACK_FAILED'
        10='SETUP_FAILED';11='WPAD_NOT_FOUND';12='TIMEOUT'
        12180='WPAD_NOT_FOUND';12167='SCRIPT_DOWNLOAD_FAILED';12166='SCRIPT_INVALID'
        12178='SERVICE_ERROR';12015='AUTH_FAILED';12002='TIMEOUT';12999='CALLBACK_FAILED'
    }
    foreach($index in $expected.Keys){
        [ControlledWindowsProxy]::Mode=$index
        $actual=[ControlledWindowsProxy]::Resolve('https://example.invalid/',100,[Threading.CancellationToken]::None)
        Assert-Equal $expected[$index] $actual "Windows resolver lifetime with controlled mode $index"
    }
    Assert-Equal 4 ([ControlledWindowsProxy]::Freed) 'every completed result freed'
    Assert-Equal 'FAILED' ([ControlledWindowsProxy]::Resolve('https://example.invalid/',100,[Threading.CancellationToken]::new($true))) 'cancelled before setup'
    'PASS: Windows session, callback registration, controlled result handling and cancellation.'
}
