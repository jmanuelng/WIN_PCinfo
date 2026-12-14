[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repositoryRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'TestHarness.ps1')
. (Join-Path $repositoryRoot 'src/MicrosoftConnectivity.ps1')

$policy = Get-MicrosoftConnectivityPolicy -ConvertFromJsonCommand (
    Get-Command ConvertFrom-Json -CommandType Cmdlet
)

Assert-Equal 'win-pcinfo.microsoft-connectivity-policy' $policy.kind `
    'the release freezes one Microsoft Connectivity policy'
Assert-Equal '2026-12-13' $policy.catalogVersion `
    'the active endpoint catalog has the reviewed version'
$approved = @(
    @('intune-enrollment','MicrosoftIntuneEnrollment','https://enterpriseenrollment-s.manage.microsoft.com/EnrollmentServer/Discovery.svc'),
    @('entra-device-registration','MicrosoftEntraDeviceRegistration','https://enterpriseregistration.windows.net/'),
    @('identity-security-common','MicrosoftIdentityAndDefenderSecurityManagement','https://login.microsoftonline.com/'),
    @('m365-exchange','Microsoft365ExchangeOnline','https://outlook.office.com/'),
    @('m365-apps-cdn','Microsoft365AppsDelivery','https://officecdn.microsoft.com/'),
    @('defender-portal','MicrosoftDefenderPortal','https://security.microsoft.com/')
)
Assert-Equal $approved.Count @($policy.endpoints).Count 'exact reviewed target count'
for ($index = 0; $index -lt $approved.Count; $index++) {
    $suffix, $service, $uri = $approved[$index]
    $target = $policy.endpoints[$index]
    Assert-Equal $true ($target.endpointId -ceq "endpoint:microsoft.$suffix") 'reviewed endpoint identity and order'
    Assert-Equal $true ($target.service -ceq $service) "$suffix service ownership"
    Assert-Equal $true ($target.uri -ceq $uri) "$suffix exact destination, path and scheme"
    Assert-Equal $true ($target.dnsName -ceq ([uri]$uri).Host) "$suffix DNS matches approved URI"
}
Assert-Equal 8 @($policy.scopes).Count `
    'DNS, TCP, TLS, chain, negotiation, proxy, HTTP, and enrollment DNS remain separate scopes'
Assert-Equal 14 @($policy.validationScenarios).Count `
    'the frozen scenarios cover every issue-defined safety seam'

foreach ($endpoint in @($policy.endpoints)) {
    if ([string]$endpoint.dnsName -match '[*{}]' -or
        [string]$endpoint.uri -match '[*{}]') {
        throw 'Endpoint definitions must be exact and cannot contain wildcards or placeholders.'
    }
    Assert-Equal 443 $endpoint.port "$($endpoint.endpointId) uses the approved TLS port"
    Assert-Equal 'HEAD' $endpoint.http.method "$($endpoint.endpointId) uses a metadata-only method"
    Assert-Equal 0 $endpoint.http.maximumResponseBodyBytes `
        "$($endpoint.endpointId) cannot retain a response body"
    Assert-Equal 0 $endpoint.http.maximumRedirects `
        "$($endpoint.endpointId) cannot follow an undeclared redirect"
}

foreach ($operation in @($policy.collector) + @($policy.operations) + @($policy.rules)) {
    Assert-Equal $false $operation.mayPrompt 'operations cannot prompt'
    Assert-Equal $false $operation.mayInstall 'operations cannot install'
    Assert-Equal $false $operation.mayDownload 'operations cannot download'
    Assert-Equal $false $operation.maySelfElevate 'operations cannot self-elevate'
    Assert-Equal $false $operation.writesAllowed 'operations cannot change network or security state'
    Assert-Equal 1 $operation.maximumAttempts 'operations have one bounded attempt'
    if ([int]$operation.deadlineMilliseconds -le 0) {
        throw 'Every operation needs a finite deadline.'
    }
    foreach($property in @('operationId','sourceId','executionContext','privilege',
        'networkBehavior','executable','dependency','cleanup')){
        if([string]::IsNullOrWhiteSpace([string]$operation.$property)){
            throw "Every operation must freeze $property before approval."
        }
    }
}
foreach($probe in @($policy.collector)+@($policy.operations)){
    $limit = if ($probe.operationId -eq 'op:microsoft-connectivity.enrollment-dns.resolve') { 2 } else { $approved.Count }
    Assert-Equal $limit $probe.maximumEndpoints "$($probe.operationId) reviewed endpoint bound"
    if([int]$probe.maximumResultUtf8Bytes -lt 1){
        throw 'Every collector or probe must freeze output and evidence bounds.'
    }
}
$proxyOperation = @($policy.operations | Where-Object operationId -eq `
    'op:microsoft-connectivity.proxy.observe')[0]
Assert-Equal 2048 $proxyOperation.maximumProxyServerUtf8Bytes `
    'static proxy input has a frozen UTF-8 bound'
Assert-Equal 4096 $proxyOperation.maximumProxyOverrideUtf8Bytes `
    'proxy bypass input has a frozen UTF-8 bound'
Assert-Equal 32 $proxyOperation.maximumProxyOverrideEntries `
    'proxy bypass evaluation has a frozen entry bound'
Assert-Equal $true $proxyOperation.cleanup.Contains('fail closed for PAC or WPAD') `
    'automatic proxy discovery cannot widen the endpoint catalog'

Write-Output 'PASS: the Microsoft Connectivity policy freezes exact endpoints, operations, bounds, and prohibitions.'

# Run the actual bridge admission function without launching the app.
& {
    $tokens=$null; $errors=$null
    $tree=[Management.Automation.Language.Parser]::ParseFile(
        (Join-Path $repositoryRoot 'src/ConsoleEngine/Bridge.ps1'), [ref]$tokens, [ref]$errors)
    $gate=$tree.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and
        $n.Name -ceq 'Confirm-ConsolePlan'},$false)
    if ($errors.Count -or !$gate) { throw 'Missing console consent gate.' }
    . ([scriptblock]::Create($gate.Extent.Text))
    $Network='MicrosoftConnectivityEnabled'
    $WindowsDiscovery=$false
    $plan=[pscustomobject]@{
        network=@{behavior=$Network;authenticatedCloudCollection=$false;automaticTelemetry=$false
            context=@{proxy='FrozenCurrentUserStaticProxyOrDirect'}
            plannedRequests=@([pscustomobject]@{protocol='DNS'},[pscustomobject]@{protocol='TCP-TLS-HTTP'})}
        output=@{destination='synthetic';protection=@{mode='LocalPackageProtector'};recipientProfile=@{mode='None'}}
        cleanup=@{staleRunRecovery=@{requested=$false}}
        microsoftConnectivity=$policy
    }
    $summary=@{readyForApproval=$true;plan=$plan}
    Assert-Equal $true (Confirm-ConsolePlan $summary synthetic) 'exact release catalog is shown and admitted'
    $WindowsDiscovery=$true
    Assert-Equal $false (Confirm-ConsolePlan $summary synthetic) 'discovery requires matching plan'
    $plan.network.context.proxy='FrozenCurrentUserWithWindowsDiscovery'
    Assert-Equal $false (Confirm-ConsolePlan $summary synthetic) 'discovery is disclosed as a network operation'
    $plan.network.plannedRequests+=@([pscustomobject]@{protocol='Windows-WPAD'})
    Assert-Equal $true (Confirm-ConsolePlan $summary synthetic) 'independent Windows discovery approval'
    $WindowsDiscovery=$false
    Assert-Equal $false (Confirm-ConsolePlan $summary synthetic) 'cannot silently add discovery'
    $plan.network.context.proxy='FrozenCurrentUserStaticProxyOrDirect'
    $plan.network.plannedRequests=$plan.network.plannedRequests[0..1]
    foreach ($change in 'version','url','owner','method','extra','omitted') {
        $copy=Get-MicrosoftConnectivityPolicy (Get-Command ConvertFrom-Json)
        switch ($change) {
            version { $copy.catalogVersion='2026-08-14' }
            url { $copy.endpoints[5].uri='https://example.invalid/' }
            owner { $copy.endpoints[5].serviceGroup='Intune' }
            method { $copy.endpoints[1].http.method='GET' }
            extra { $copy.endpoints+=@($copy.endpoints[2]) }
            omitted { $copy.endpoints=$copy.endpoints[0..4] }
        }
        $plan.microsoftConnectivity=$copy
        Assert-Equal $false (Confirm-ConsolePlan $summary synthetic) "changed $change requires new review"
    }
    'PASS: a changed catalog cannot reuse console approval.'
}
