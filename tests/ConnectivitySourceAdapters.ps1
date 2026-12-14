Set-StrictMode -Version Latest

function Add-ControlledConnectivitySources {
    param([string]$ModuleText,[string]$Scenario)
    $ModuleText=$ModuleText.Replace('$failureReasonCode = if', '$script:StatusDeskTransport.State.ConnectivityFailure=$_.Exception.Message + $_.ScriptStackTrace; $failureReasonCode = if')
    $ModuleText=$ModuleText.Replace("if (`$NetworkBehavior -ne 'LocalOnly') { throw 'Unexpected assessment network authority.' }",'')
    $ModuleText=$ModuleText.Replace('Invoke-ControlledMicrosoftConnectivityCollection -Policy $Policy -ValidationScenario LocalOnly -NetworkBehavior LocalOnly',
        'Invoke-ControlledMicrosoftConnectivityCollection -Policy $Policy -Live -NetworkBehavior $NetworkBehavior -ConnectivityContext $ConnectivityContext -ContextDigest $ContextDigest')
    $ModuleText=$ModuleText.Replace('param($Policy, [switch]$Live, $NetworkBehavior, $AssessmentUserSid)',
        'param($Policy, [switch]$Live, $NetworkBehavior, $AssessmentUserSid, $ConnectivityContext, $ContextDigest)')
    foreach($name in @('Get-MicrosoftConnectivityExecutionContext','Invoke-MicrosoftConnectivityDnsPhase','Invoke-MicrosoftConnectivityTcpPhase','Invoke-MicrosoftConnectivityTlsPhase','Invoke-MicrosoftConnectivityHttpPhase')) {
        $ModuleText=$ModuleText.Replace("function $name {","function Unused-$name {")
    }
    if($Scenario -in 'WindowsDiscovery','WindowsDiscoveryFailed'){
        # Fixture supplies the explicit operator choice. No Windows resolver
        # runs even if one of the ordinary phase adapters is changed.
        $ModuleText=$ModuleText.Replace('$connectivityContext=if($Request.networkBehavior',
            '$ValidationContext|Add-Member NoteProperty ConsoleProxyDiscovery $true -Force; $connectivityContext=if($Request.networkBehavior')
        $ModuleText=$ModuleText.Replace('function Invoke-WindowsProxyDiscovery {','function Unused-Invoke-WindowsProxyDiscovery {')
    }
    $ModuleText += @'

$script:ConnectivityCase='__CASE__'
function Invoke-WindowsProxyDiscovery {
    param($EndpointUri,$DeadlineMilliseconds,$CancellationToken)
    $state=$script:StatusDeskTransport.State
    if(!$state.ContainsKey('WindowsLookups')){$state.WindowsLookups=0}
    $state.WindowsLookups++
    if($script:ConnectivityCase -eq 'WindowsDiscoveryFailed'){return 'WPAD_NOT_FOUND'}
    'http://192.0.2.80:8080/'
}
function Get-MicrosoftConnectivityExecutionContext {
    param($Policy,[switch]$Synthetic)
    $automatic=$script:ConnectivityCase -in 'AutomaticProxy','WindowsDiscovery','WindowsDiscoveryFailed'
    $proxy=$script:ConnectivityCase -in @('WindowsProxy','ProxyBlocked','ProxyOnly','ProxyInvalidChain','ProxyTlsFailure','Suspected')
    $address=if($script:ConnectivityCase -eq 'ContextChanged' -and $script:StatusDeskTransport.State.ContainsKey('ConnectivityRequests')){'192.0.2.54'}else{'192.0.2.53'}
    [pscustomobject]@{ resolverState='Available'; resolvers=@($address); routes=@($Policy.endpoints | ForEach-Object {
        [pscustomobject]@{endpointId=$_.endpointId;supported=(!$automatic);transportMode=$(if($proxy){'WindowsProxy'}elseif($automatic){'Indeterminate'}else{'Direct'});proxyState=$(if($proxy){'Used'}elseif($automatic){'Unavailable'}else{'Bypassed'});proxyReason=$(if($automatic){'CONNECTIVITY.PROXY_AUTODETECT'}else{''});proxyUri=$(if($proxy){'http://192.0.2.80:8080/'}else{$null})}
    }) }
}
function Register-ControlledConnectivityRequest {
    param([string]$Phase)
    if (-not $script:StatusDeskTransport.State.ContainsKey('ConnectivityRequests')) { $script:StatusDeskTransport.State.ConnectivityRequests=0 }
    $script:StatusDeskTransport.State.ConnectivityRequests++
}
function Invoke-MicrosoftConnectivityDnsPhase {
    param($DnsName,$DeadlineMilliseconds,$MaximumAddresses)
    Register-ControlledConnectivityRequest DNS
    if($script:ConnectivityCase -in @('DnsFailure','Timeout')){
        [pscustomobject]@{state=$(if($script:ConnectivityCase -eq 'Timeout'){'TimedOut'}else{'Failed'});count=0}
    }else{[pscustomobject]@{state='Succeeded';count=1}}
}
function Invoke-MicrosoftConnectivityTcpPhase {
    param($DnsName,$Port,$DeadlineMilliseconds)
    Register-ControlledConnectivityRequest TCP
    [pscustomobject]@{state=$(if($script:ConnectivityCase -in @('Blocked','ProxyOnly','ProxyInvalidChain','ProxyTlsFailure') -or ($script:ConnectivityCase -eq 'Partial' -and $DnsName -eq 'enterpriseregistration.windows.net')){'Blocked'}else{'Succeeded'})}
}
function Invoke-MicrosoftConnectivityTlsPhase {
    param($Endpoint,$DeadlineMilliseconds,$Policy)
    Register-ControlledConnectivityRequest TLS
    if($script:ConnectivityCase -eq 'InvalidChain'){
        [pscustomobject]@{state='Failed';chainState='Invalid';chainElementCount=3;chainStatusCodes='UntrustedRoot';leafSha256=('a'*64);protocol=$null;cipher=$null}
    }else{[pscustomobject]@{state='Succeeded';chainState='Trusted';chainElementCount=3;chainStatusCodes='NoError';leafSha256=('a'*64);protocol='Tls13';cipher='TLS_AES_256_GCM_SHA384'}}
}
function Invoke-MicrosoftConnectivityHttpPhase {
    param($Endpoint,$DeadlineMilliseconds,$Policy,$ProxySelection)
    Register-ControlledConnectivityRequest HTTP
    if($script:ConnectivityCase -in @('ProxyInvalidChain','ProxyTlsFailure')){
        return New-MicrosoftConnectivityHttpFailureResult -Exception ([Security.Authentication.AuthenticationException]::new('Synthetic proxy TLS rejection')) -TransportMode $ProxySelection.transportMode -ProxyState $ProxySelection.proxyState -ChainState $(if($script:ConnectivityCase -eq 'ProxyInvalidChain'){'Invalid'}else{'Unavailable'})
    }
    [pscustomobject]@{state=$(if($script:ConnectivityCase -eq 'Redirect'){'RedirectRejected'}elseif($script:ConnectivityCase -eq 'ProxyBlocked'){'Blocked'}else{'Succeeded'});statusCode=$(if($script:ConnectivityCase -eq 'Redirect'){302}elseif($script:ConnectivityCase -eq 'ProxyBlocked'){407}else{204});redirectState=$(if($script:ConnectivityCase -eq 'Redirect'){'Rejected'}else{'NotObserved'});headerCount=3;transportMode=$ProxySelection.transportMode;proxyState=$ProxySelection.proxyState;leafSha256=$(if($script:ConnectivityCase -eq 'Suspected'){'b'*64}else{'a'*64})}
}
'@.Replace('__CASE__',$Scenario)
    $ModuleText
}

function Assert-ConnectivitySourceReport {
    param($Record,[string]$Html,[string]$Scenario,$State)
    $expected=switch($Scenario){
        Direct {@(24,6,'NotObservedWithinCompletedTests')}
        WindowsProxy {@(24,6,'NotObservedWithinCompletedTests')}
        ProxyOnly {@(18,6,'Indeterminate')}
        ProxyInvalidChain {@(18,0,'Indeterminate')}
        ProxyTlsFailure {@(18,0,'Indeterminate')}
        Suspected {@(24,6,'Suspected')}
        Blocked {@(12,0,'Indeterminate')}
        Partial {@(22,5,'Indeterminate')}
        DnsFailure {@(6,0,'Indeterminate')}
        Timeout {@(6,0,'Indeterminate')}
        InvalidChain {@(18,0,'Indeterminate')}
        Redirect {@(24,0,'Indeterminate')}
        ProxyBlocked {@(24,0,'Indeterminate')}
        AutomaticProxy {@(18,0,'Indeterminate')}
        WindowsDiscoveryFailed {@(18,0,'Indeterminate')}
        WindowsDiscovery {@(24,6,'NotObservedWithinCompletedTests')}
        ContextChanged {@(1,0,'Indeterminate')}
        LocalOnly {@(0,0,'Indeterminate')}
        default {throw 'Undeclared controlled case.'}
    }
    $items=@($Record.observations | Where-Object fieldId -eq 'field:connectivity.http.state')
    Assert-Equal $(if($Scenario -eq 'LocalOnly'){0}else{6}) $items.Count 'actual protocol reducer reaches the closed endpoint record'
    $requests=if($State.ContainsKey('ConnectivityRequests')){$State.ConnectivityRequests}else{0}
    Assert-Equal $expected[0] $requests 'instrumented adapters account for the bounded protocol work'
    Assert-Equal $expected[1] @($items | Where-Object value -eq 'Succeeded').Count 'endpoint failures preserve truthful related observations'
    # This harness produces the technical report first. Exercise the exact
    # Console B projection too, using only the verified synthetic record.
    $catalog=Get-MicrosoftConnectivityPolicy (Get-Command ConvertFrom-Json)
    $console=New-ConsoleReportHtml -Record $Record -TechnicalHtml $Html -Language en -ServicePolicy $catalog
    Assert-Equal ($Scenario -eq 'LocalOnly') $Html.Contains('Local Only has no approved service target') 'certificate-store coverage must agree with the recorded network mode'
    if ($Scenario -eq 'LocalOnly') {
        Assert-Equal $false $console.Contains('id="services"') 'Local Only has no approved target list'
        foreach ($target in $catalog.endpoints) {
            Assert-Equal $false $console.Contains($target.dnsName) 'no target name leaks into Local Only'
        }
    } else {
        Assert-Equal $true $Html.Contains('Service TLS chains are reported separately') 'technical evidence separates endpoint chains from local certificate stores'
        Assert-Equal $true $console.Contains('See Connectivity for the direct TLS chain') 'the certificate panel points to endpoint evidence'
        Assert-Equal $false $console.Contains('Automatic discovery and proxy scripts are not run.') 'automatic routing is not presumed absent'
        $table=[regex]::Match($console,'(?s)<table id="services">.*?</table>').Value
        Assert-Equal 6 ([regex]::Matches($table,'<th scope="row">')).Count 'one row per observed destination'
        foreach ($target in $catalog.endpoints) {
            Assert-Equal $true $table.Contains(('<strong>'+$target.serviceGroup+'</strong><br>'+$target.purpose+'<br><small>'+$target.dnsName+'</small>')) 'service and exact endpoint are grouped'
        }
    }
    if($Scenario -eq 'WindowsDiscovery'){
        Assert-Equal 6 $State.WindowsLookups 'one opt-in resolution per target'
        Assert-Equal 6 @($Record.observations | Where-Object { $_.fieldId -eq 'field:connectivity.proxy.state' -and $_.value -eq 'Used' }).Count 'all routes use the resolved proxy'
        Assert-Equal $false $console.Contains('192.0.2.80:8080') 'Windows route remains private'
    }
    if($Scenario -eq 'WindowsDiscoveryFailed'){
        Assert-Equal 6 $State.WindowsLookups 'resolve only the six approved destinations'
        Assert-Equal $true $console.Contains('CONNECTIVITY.PROXY_WPAD_NOT_FOUND') 'preserve the discovery reason'
        Assert-Equal $true $console.Contains('Windows could not discover') 'explain the route gap'
        Assert-Equal $true $console.Contains('No HTTP request was sent. Confirm with the network team') 'WPAD advice stays beside the matrix'
        Assert-Equal $true $console.Contains('HTTP was skipped because Windows could not discover a proxy configuration URL') 'missing route is not a failed HTTP response'
        Assert-Equal 6 @($items|Where-Object value -eq 'NotAttempted').Count 'no direct HTTP fallback'
    }
    if($Scenario -eq 'AutomaticProxy'){
        Assert-Equal $true $console.Contains('Automatic proxy discovery is enabled') 'explain why automatic routing could not be evaluated'
        Assert-Equal $true $console.Contains('CONNECTIVITY.PROXY_AUTODETECT') 'preserve the approved scope reason'
        $spanish=New-ConsoleReportHtml -Record $Record -TechnicalHtml $Html -Language es -ServicePolicy $catalog
        Assert-Equal $true ([Net.WebUtility]::HtmlDecode($spanish)).Contains('La detección automática del proxy está activada') 'Spanish routing explanation'
        Assert-Equal $true $console.Contains('HTTP not attempted. 6 skipped.') 'skipped requests have no failure denominator'
        Assert-Equal $true $console.Contains('Windows proxy route could not be confirmed') 'proxy gap explained'
        Assert-Equal 6 ([regex]::Matches($table,'HTTP · Not attempted')).Count 'all six HTTP cells show skipped'
        Assert-Equal 6 @($items|Where-Object value -eq 'NotAttempted').Count 'an unavailable proxy prevents HTTP attempts'
        Assert-Equal 6 @($Record.observations|Where-Object { $_.fieldId -eq 'field:connectivity.proxy.state' -and $_.value -eq 'Unavailable' }).Count 'proxy selection is unavailable for all six services'
        Assert-Equal 6 @($Record.observations|Where-Object { $_.fieldId -eq 'field:connectivity.tls.state' -and $_.value -eq 'Succeeded' }).Count 'direct TLS results stay independent'
        Assert-Equal $false ($console -match 'HTTP 0/[1-6] succeeded') 'skipped HTTP must never be summarized as failed requests'
    }
    if($Scenario -in @('ProxyInvalidChain','ProxyTlsFailure')){
        $expectedFailure=if($Scenario -eq 'ProxyInvalidChain'){'CertificateChainInvalid'}else{'TlsAuthenticationFailed'}
        Assert-Equal 6 @($items|Where-Object value -eq $expectedFailure).Count 'selected proxy HTTP path retains its specific TLS failure'
        Assert-Equal 6 @($Record.observations|Where-Object { $_.fieldId -eq 'field:connectivity.tls.state' -and $_.value -eq 'NotAttempted' }).Count 'proxy evidence cannot overwrite the unattempted direct TLS path'
        Assert-Equal $true $Html.Contains($expectedFailure) 'reopened HTML explains the path-specific failure'
    }
    $inspection=@($Record.observations|Where-Object fieldId -eq 'field:connectivity.tls-inspection.outcome'|ForEach-Object value)
    $aggregate=if('Suspected' -in $inspection){'Suspected'}elseif('Indeterminate' -in $inspection -or $inspection.Count -eq 0){'Indeterminate'}else{'NotObservedWithinCompletedTests'}
    Assert-Equal $expected[2] $aggregate 'actual reducer preserves conservative inspection conclusions'
    Assert-Equal 8 @($Record.coverage|Where-Object scopeId -like 'scope:connectivity.*').Count 'eight protocol scopes remain individually traceable'
    Assert-Equal $true (@($Record.coverage|Where-Object { $_.scopeId -notlike 'scope:connectivity.*' -and $_.state -eq 'Complete' }).Count -gt 0) 'unrelated local evidence survives connectivity gaps'
    Assert-Equal $true $Html.Contains('Microsoft service connectivity') 'reopened report contains connectivity interpretation'
}
