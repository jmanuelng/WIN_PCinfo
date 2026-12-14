[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'TestHarness.ps1')
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'src/NetworkTopology.ps1')

# Exercise the actual worker reducer without executing child admission, native
# adapter enumeration, network operations, or the other local sources.
$source=Get-NetworkTopologyLiveSource
$helpers=$source.IndexOf('function New-Scope(')
$admission=$source.IndexOf('$identity=[Security.Principal.WindowsIdentity]')
$begin=$source.IndexOf('$scopeIds=@(')
$end=$source.IndexOf('if ($env:WINPCINFO_PROGRESS_PIPE) { Send-CollectorCheckpoint 1 }')
if ($helpers -lt 0 -or $admission -le $helpers -or $begin -le $admission -or $end -le $begin) {
    throw 'The interface reducer boundaries changed.'
}
$reducer=$source.Substring($helpers,$admission-$helpers)+$source.Substring($begin,$end-$begin)
$provider='[Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()'
if (-not $reducer.Contains($provider)) { throw 'The interface source changed.' }
$reducer=[scriptblock]::Create($reducer.Replace($provider,'(Get-SyntheticInterfaces)'))

function Get-SyntheticInterfaces {
    $properties=[pscustomobject]@{
        UnicastAddresses=@(
            [pscustomobject]@{Address=[Net.IPAddress]::Parse('192.0.2.10');PrefixLength=24}
            [pscustomobject]@{Address=[Net.IPAddress]::Parse('fe80::1%23');PrefixLength=64}
        )
        GatewayAddresses=@([pscustomobject]@{Address=[Net.IPAddress]::Parse('192.0.2.1')})
        DnsAddresses=@(1..6 | ForEach-Object { [Net.IPAddress]::Parse("192.0.2.$_") })
    }
    $properties | Add-Member ScriptMethod GetIPv4Properties { [pscustomobject]@{Index=12} }
    $properties | Add-Member ScriptMethod GetIPv6Properties { [pscustomobject]@{Index=23} }
    $nic=[pscustomobject]@{
        Id='synthetic'; Name='Virtual Ethernet'; Description='Synthetic adapter'; Speed=10000000000L
        NetworkInterfaceType=[Net.NetworkInformation.NetworkInterfaceType]::Ethernet
        OperationalStatus=[Net.NetworkInformation.OperationalStatus]::Up
        Properties=$properties
    }
    $nic | Add-Member ScriptMethod GetIPProperties { $this.Properties }
    switch ($case) {
        Adapter { $nic.Speed='invalid' }
        Address { $properties.UnicastAddresses=@([pscustomobject]@{Address=$null;PrefixLength=0})+$properties.UnicastAddresses }
        Resolver { $properties.DnsAddresses=@($null)+$properties.DnsAddresses }
        IPv6Only {
            $properties | Add-Member -Force ScriptMethod GetIPv4Properties { throw 'IPv4 unsupported' }
            $properties.UnicastAddresses=@($properties.UnicastAddresses[1])
            $properties.GatewayAddresses=@()
            $properties.DnsAddresses=@([Net.IPAddress]::Parse('2001:db8::53'))
        }
        MixedResolvers {
            $properties.DnsAddresses=@([Net.IPAddress]::Parse('192.0.2.1'),[Net.IPAddress]::Parse('2001:db8::53'),[Net.IPAddress]::Parse('192.0.2.2'))
        }
        { $_ -eq 'NoIndex' -or $_ -like 'Peer*' } {
            $properties | Add-Member -Force ScriptMethod GetIPv4Properties { throw 'No index' }
            $properties | Add-Member -Force ScriptMethod GetIPv6Properties { throw 'No index' }
            if ($case -in 'PeerEmpty','PeerDns','PeerNull') {
                $properties.UnicastAddresses=@()
                $properties.GatewayAddresses=@()
            }
            if ($case -in 'PeerEmpty','PeerIp') { $properties.DnsAddresses=@() }
            if ($case -eq 'PeerNull') { $properties.DnsAddresses=$null }
            if ($case -eq 'PeerBadType') {
                $properties | Add-Member -Force ScriptMethod GetIPv4Properties { [pscustomobject]@{Index='12'} }
                $properties | Add-Member -Force ScriptMethod GetIPv6Properties { [pscustomobject]@{Index=$false} }
            }
            if ($case -eq 'PeerUnreadable') { $nic | Add-Member -Force ScriptMethod GetIPProperties { throw 'No data' } }
        }
        MissingIPv6 { $properties | Add-Member -Force ScriptMethod GetIPv6Properties { throw 'No index' } }
    }
    $nic
    # A second, healthy interface must remain intact and must never lend its index.
    if ($case -like 'Peer*') { & { $case='Healthy'; Get-SyntheticInterfaces } }
}

foreach ($case in 'Adapter','Address','Resolver','Healthy','IPv6Only','MixedResolvers','NoIndex',
        'PeerEmpty','PeerDns','PeerIp','PeerNull','PeerBadType','PeerUnreadable','MissingIPv6') {
    $maximum=32
    . $reducer
    $states=@(foreach ($suffix in 'adapters','ip-configuration','resolvers') {
        ($scopes | Where-Object scopeId -eq "scope:network.$suffix").state
    })
    $expected=switch ($case) {
        Adapter { 'Partial,Complete,Complete' }
        Address { 'Complete,Partial,Complete' }
        Resolver { 'Complete,Complete,Partial' }
        NoIndex { 'Partial,Partial,Partial' }
        PeerEmpty { 'Partial,Complete,Complete' }
        PeerDns { 'Partial,Complete,Partial' }
        PeerIp { 'Partial,Partial,Complete' }
        PeerNull { 'Partial,Complete,Partial' }
        PeerBadType { 'Partial,Partial,Partial' }
        PeerUnreadable { 'Partial,Partial,Partial' }
        MissingIPv6 { 'Complete,Partial,Complete' }
        default { 'Complete,Complete,Complete' }
    }
    Assert-Equal $expected ($states -join ',') "only the affected evidence is incomplete for $case"
    if ($case -eq 'NoIndex' -or ($case -like 'Peer*' -and $case -ne 'PeerUnreadable')) {
        Assert-Equal 'Virtual Ethernet' $adapters[0].name 'retain valid adapter metadata even when neither index is available'
        Assert-Equal 'Up' $adapters[0].status 'retain independently observed status'
        Assert-Equal $true ($null -eq $adapters[0].interfaceIndex) 'do not substitute zero or borrow a peer index'
    }
    if ($case -eq 'NoIndex') {
        Assert-Equal 1 $adapters.Count 'retain the only adapter'
        Assert-Equal 0 ($ips.Count+$resolvers.Count) 'never invent an interface index'
        continue
    }
    if ($case -like 'Peer*') {
        $expectedAdapters=if ($case -eq 'PeerUnreadable') { 1 } else { 2 }
        Assert-Equal $expectedAdapters $adapters.Count 'retain readable peer adapters independently'
        Assert-Equal 12 $adapters[-1].interfaceIndex 'healthy peer keeps its own index'
        Assert-Equal 2 $ips.Count 'only IP addresses with a known index survive'
        Assert-Equal 2 $resolvers.Count 'only resolvers with a known index survive'
        $reason=if($case -eq 'PeerUnreadable'){'NETWORK.ADAPTER_SOURCE_FAILED'}else{'NETWORK.ADAPTER_INDEX_UNAVAILABLE'}
        Assert-Equal $reason $scopes[0].reasonCode 'distinguish unreadable properties from missing indices'
        if ($case -eq 'PeerNull') { Assert-Equal 'NETWORK.RESOLVER_SOURCE_FAILED' $scopes[4].reasonCode 'null cannot mean empty' }
    }
    if ($case -eq 'MissingIPv6') {
        Assert-Equal 1 $ips.Count 'never borrow an IPv4 index for IPv6'
        Assert-Equal 12 $ips[0].interfaceIndex 'retain the IPv4 address'
        Assert-Equal 'NETWORK.IP_CONFIGURATION_INDEX_UNAVAILABLE' $scopes[2].reasonCode 'a missing family index is not a malformed address'
        continue
    }
    if ($case -ne 'Adapter' -and $case -notlike 'Peer*') {
        Assert-Equal 10000000000L $adapters[0].linkSpeed '64-bit link speeds remain intact'
        Assert-Equal $true (Test-NetworkTopologyItem adapters $adapters[0]) 'adapter row satisfies admission'
    }
    if ($case -eq 'IPv6Only') {
        Assert-Equal 23 $adapters[0].interfaceIndex 'an IPv6-only interface keeps its native index'
        Assert-Equal 23 $ips[0].interfaceIndex 'its unicast row uses the available index'
        Assert-Equal 23 $resolvers[0].interfaceIndex 'its resolvers use their family index'
        continue
    }
    if ($case -eq 'MixedResolvers') {
        Assert-Equal '12,23,12' ($resolvers.interfaceIndex -join ',') 'alternating families keep their native interface identities'
        Assert-Equal '192.0.2.1,2001:db8::53,192.0.2.2' (($resolvers | ForEach-Object addresses) -join ',') 'preserve resolver priority across families'
        continue
    }
    Assert-Equal '12,23' ($ips.interfaceIndex -join ',') 'retain each address with the corresponding family index'
    Assert-Equal 'fe80::1%23' $ips[1].address 'keep the IPv6 zone'
    Assert-Equal 2 $resolvers.Count 'long resolver lists span admitted rows'
    Assert-Equal '192.0.2.1,192.0.2.2,192.0.2.3,192.0.2.4,192.0.2.5,192.0.2.6' (($resolvers | ForEach-Object addresses) -join ',') 'preserve resolver order'
    foreach ($item in $ips) { Assert-Equal $true (Test-NetworkTopologyItem ipConfigurations $item) 'IP row satisfies admission' }
    foreach ($item in $resolvers) { Assert-Equal $true (Test-NetworkTopologyItem resolvers $item) 'resolver row satisfies admission' }
}
# Exercise the worker wire boundary and the coordinator's independent admission.
$case='PeerEmpty'
. $reducer
$policy=Get-NetworkTopologyPolicy -ConvertFromJsonCommand (Get-Command ConvertFrom-Json -CommandType Cmdlet)
$payload=New-NetworkTopologySyntheticPayload -Scenario Empty -Policy $policy
$payload.adapters=$adapters.ToArray()
$payload.scopeStates[0]=$scopes[0]
$bytes=[Text.Encoding]::UTF8.GetBytes(($payload | ConvertTo-Json -Depth 10 -Compress))
$payload=ConvertFrom-NetworkTopologyTransport $bytes $policy
Assert-Equal $true (Test-NetworkTopologyCollectorPayload $payload $policy) 'partial adapter evidence is admissible'
$copy=Copy-NetworkTopologyCollectorPayload $payload $policy
Assert-Equal 2 $copy.adapters.Count 'retained descriptors survive the wire boundary'
Assert-Equal $true ($null -eq $copy.adapters[0].interfaceIndex) 'null stays null across normalization'
Assert-Equal 12 $copy.adapters[1].interfaceIndex 'known index remains typed'
$payload.scopeStates[0]=New-NetworkTopologyScopeState 'scope:network.adapters'
Assert-Equal $false (Test-NetworkTopologyCollectorPayload $payload $policy) 'unindexed adapters cannot claim complete coverage'
$copy=Copy-NetworkTopologyCollectorPayload $payload $policy
Assert-Equal 'Partial' $copy.scopeStates[0].state 'downgrade inconsistent coverage'
Assert-Equal 1 $copy.adapters.Count 'reject the inconsistent row while retaining the indexed peer'
$payload.scopeStates[0]=$scopes[0]
foreach ($badIndex in -1,'12',$false,2147483648L) {
    $payload.adapters[0].interfaceIndex=$badIndex
    Assert-Equal $false (Test-NetworkTopologyCollectorPayload $payload $policy) 'partial evidence still rejects invalid indices'
}
'PASS: synthetic Windows interfaces keep independent coverage, valid peers, unknown indices and ordered DNS rows.'
