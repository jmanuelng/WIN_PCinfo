[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$repositoryRoot=Split-Path -Parent $PSScriptRoot
. (Join-Path $repositoryRoot 'src/Contracts.ps1')
. (Join-Path $repositoryRoot 'src/ProcessSupervisor.ps1')
. (Join-Path $repositoryRoot 'src/FirmwareReadiness.ps1')
. (Join-Path $repositoryRoot 'src/AdministratorExposure.ps1')
. (Join-Path $repositoryRoot 'src/EffectivePolicy.ps1')
. (Join-Path $repositoryRoot 'src/PrivilegedCollectionPlan.ps1')
. (Join-Path $PSScriptRoot 'TestHarness.ps1')

$convertToJsonCommand=Get-Command ConvertTo-Json -CommandType Cmdlet
$policy=Get-EffectivePolicyPolicy -ConvertFromJsonCommand (Get-Command ConvertFrom-Json -CommandType Cmdlet)
$plan=[pscustomobject][ordered]@{
    recordType='win-pcinfo.preparation-plan';contractVersion='1.0.0';release='2.0.0-preview.1'
    privilege=[pscustomobject][ordered]@{
        maximumUacInteractions=1;privilegedOperationsFrozen=$true
        privilegedOperations=@(
            [pscustomobject][ordered]@{operationId='observe-firmware-tpm';context='Administrator';parameters=[pscustomobject]@{}},
            [pscustomobject][ordered]@{operationId='observe-local-administrators';context='Administrator';parameters=[pscustomobject]@{}},
            [pscustomobject][ordered]@{operationId='observe-effective-policy';context='Administrator';parameters=[pscustomobject]@{}}
            [pscustomobject][ordered]@{operationId='observe-msix-all-users';context='Administrator';parameters=[pscustomobject]@{}}
        )
    }
}
$digest=Get-ObjectDigest -Value $plan -ConvertToJsonCommand $convertToJsonCommand
$workerSource=(Get-PrivilegedCollectionWorkerSource).Replace("`r`n","`n").Replace("`r","`n")
$reordered=New-EffectivePolicySyntheticPayload -Policy $policy -Scenario Workgroup
[array]::Reverse($reordered.scopeStates)
Assert-Equal $true (Test-EffectivePolicyCollectorPayload -Payload $reordered -Policy $policy) 'scope identity is independent of native source order'
$canonical=Copy-EffectivePolicyCollectorPayload -Payload $reordered -Policy $policy
Assert-Equal 'scope:policy.applied.user.identity' $canonical.scopeStates[0].scopeId 'copying restores the declared catalog order'
$reordered.scopeStates[0]=$reordered.scopeStates[1]
Assert-Equal $false (Test-EffectivePolicyCollectorPayload -Payload $reordered -Policy $policy) 'a duplicate scope cannot replace a missing scope'
foreach($case in @('MissingSmb','QualityBound','LmBound')){
    $candidate=New-EffectivePolicySyntheticPayload -Policy $policy -Scenario Workgroup
    switch($case){
        MissingSmb {$candidate.smbState.clientRequireSigning=$null}
        QualityBound {$candidate.windowsUpdateSignals[1].value=31}
        LmBound {$candidate.legacyAuthenticationSignals[0].value=6}
    }
    Assert-Equal $false (Test-EffectivePolicyCollectorPayload -Payload $candidate -Policy $policy) "typed remote/update/auth admission refuses $case"
}
$collectorScopes=@(Get-EffectivePolicyCollectorScopes -Policy $policy)
Assert-Equal $collectorScopes.Count (@($policy.scopes|Where-Object { [string]$_.scopeId -notlike 'scope:policy.mdm.*' }).Count) `
    'the privileged worker scope catalog carries every non-MDM Effective Policy scope'
foreach($propertyName in @(
    'windowsUpdateSignals','legacyAuthenticationSignals','rdpState','winrmState',
    'smbState','bitLockerSystemVolume','bitLockerProtectors','deviceGuard',
    'wdacPolicies','appLockerGpCollections','appLockerCspCollections'
)){
    if(-not $workerSource.Contains($propertyName)){
        throw "The privileged worker base payload is missing: $propertyName"
    }
}
foreach($scopeId in @(
    'scope:policy.windows-update.defer-feature-updates',
    'scope:policy.windows-update.defer-quality-updates',
    'scope:policy.windows-update.disable-dual-scan',
    'scope:policy.legacy-auth.lm-compatibility-level',
    'scope:policy.legacy-auth.ntlm-minimum-session-security',
    'scope:policy.rdp.connections','scope:policy.rdp.service',
    'scope:policy.rdp.authentication','scope:policy.rdp.listener',
    'scope:policy.winrm.service','scope:policy.winrm.configuration',
    'scope:policy.winrm.authentication','scope:policy.winrm.listener',
    'scope:policy.smb.client','scope:policy.smb.server',
    'scope:policy.smb.smb1-feature'
)){
    if(-not (@($collectorScopes.scopeId) -contains $scopeId)){
        throw "The privileged worker dropped a release-owned scope: $scopeId"
    }
}
foreach($fragment in @(
    'RSOP_GPO','RSOP_GPLink','RSOP_PolicySetting','NetUserModalsGet(',
    'AuditQuerySystemPolicy(','LsaEnumerateAccountsWithUserRight(',
    'OpenSubKey(',"'root/RSOP/Computer'",'assessmentUserSid',
    'RSOP_RegistryPolicySetting','POLICY.RSOP_EXTENSION_UNSUPPORTED',
    'POLICY.RSOP_LINK_AMBIGUOUS','POLICY.RSOP_EVIDENCE_BOUND_EXCEEDED','Count -gt 8',
    'Test-PrivilegedCollectionSid $root.GetProperty(''assessmentUserSid'').GetString()',
    'WscGetSecurityProviderHealth(','ReadSecurityProviderHealth([uint32]$providerDefinition.providerValue)',
    '[DllImport("Wscapi.dll")]','ReadSecurityProducts([uint32]$providerDefinition.providerValue)',
    '17072F7B-9ABE-4A74-A261-1EB76B55107A','722A338C-6E8E-4E72-AC27-1417FB0C81C2',
    '8C38232E-3A45-4A27-92B0-1A16A975F669','Marshal.ReleaseComObject(product)','Marshal.ReleaseComObject(list)',
    'Get-MpComputerStatus','Get-MpPreference',
    'Get-SecurityCommand Get-NetFirewallProfile','-PolicyStore ActiveStore',
    'AttackSurfaceReductionRules_Ids','AttackSurfaceReductionRules_Actions',
    'EnableNetworkProtection','IsTamperProtected',
    'MDM_Policy_Result01_Update02','DeferFeatureUpdatesPeriodInDays',
    'DeferQualityUpdatesPeriodInDays','DisableDualScan',
    'SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate','NtlmMinClientSec',
    'NtlmMinServerSec','fDenyTSConnections','fEnableWinStation',
    'Win32_TSGeneralSetting','AllowBasic',
    'POLICY.WINRM_LOCAL_LISTENER_CONFIG_ONLY','Get-SmbClientConfiguration',
    'Get-SmbServerConfiguration','Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol',
    'Convert-EffectivePolicyRdpSecurityLayer',
    'Convert-EffectivePolicyRdpMinEncryptionLevel',
    'Convert-EffectivePolicyOptionalFeatureState',
    'AllowUnencryptedTraffic'
)){
    if(-not $workerSource.Contains($fragment)){throw "The live structured policy collector is missing: $fragment"}
}
if($workerSource.Contains("namespace='root/RSOP/User'")){
    throw 'The elevated worker must not query an unbound generic user RSoP namespace.'
}
if($workerSource.Contains('Get-EffectivePolicyWsmanNodeValues') -or $workerSource -match '(?i)Get-ChildItem\s+-Path\s+[''"]WSMan:|Get-WSManInstance|New-Object\s+-ComObject\s+[''"]WSMan'){
    throw 'Local Only cannot admit WSMan requests, including requests to localhost.'
}
if($workerSource.Contains("'linkOrder'")){
    throw 'The worker must not read undeclared RSoP properties.'
}
foreach($fragment in @("GetProperty('assessmentUserSid')",'root/RSOP/User/','$assessmentUserSid')){
    if(-not $workerSource.Contains($fragment)){
        throw "The live user RSoP source is not bound through the protected request: $fragment"
    }
}
$coordinatorSource=Get-Content -LiteralPath (Join-Path $repositoryRoot 'src/PrivilegedCollectionPlan.ps1') -Raw
if($coordinatorSource -notmatch 'assessmentUserSid\s*=\s*\$AssessmentUserSid' -or
    $coordinatorSource -match 'assessmentUserSid\s*=\s*\$initiatingSid'){
    throw 'The protected request must use the verified Assessment User SID, not coordinator process identity.'
}
if($workerSource -match '(?i)gpresult|secedit|(?:^|[^A-Za-z])LGPO(?:\.exe)?(?:$|[^A-Za-z])|Get-GPO|auditpol(?:\.exe)?\s|net\.exe|PsExec'){
    throw 'The privileged policy source must not install tools or parse localized command output.'
}

# Exercise the reviewed LSA reader with a managed stand-in for the four
# read/release calls. No policy handle or device data enters this fixture.
& {
    function Slice-Worker([string]$From,[string]$Until) {
        $start=$workerSource.IndexOf($From)
        $end=$workerSource.IndexOf($Until,$start)
        if($start -lt 0 -or $end -le $start){throw 'LSA fixture boundary changed.'}
        $workerSource.Substring($start,$end-$start)
    }
    $types=Slice-Worker 'public sealed class WinPCInfoUserRightSnapshot' '    private const uint WSC_SECURITY_PROVIDER_FIREWALL'
    $layout='    [StructLayout(LayoutKind.Sequential)]'+(Slice-Worker '    private struct LSA_OBJECT_ATTRIBUTES' '    [DllImport("Netapi32.dll"')
    $reader=Slice-Worker '    public static WinPCInfoUserRightSnapshot ReadUserRight(' '    // Windows SDK iwscapi.h.'
    $source=@'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
'@
    $source+="`n"+$types.Replace('WinPCInfoEffectivePolicyNativeSource','ControlledRights')+$layout+$reader+@'
    public static int Count, Closed, Freed;
    public static bool Denied;
    static int LsaOpenPolicy(IntPtr target, ref LSA_OBJECT_ATTRIBUTES a, uint access, out IntPtr policy) {
        policy=IntPtr.Zero;
        if (target!=IntPtr.Zero || access!=0x801 || Denied) return 5;
        policy=new IntPtr(1);
        return 0;
    }
    static void ThrowStatus(int code,string name){ if(code!=0) throw new Win32Exception(code); }
    static void LsaClose(IntPtr policy){ Closed++; }
    static void LsaFreeMemory(IntPtr data){ Marshal.FreeHGlobal(data); Freed++; }
    static int LsaEnumerateAccountsWithUserRight(IntPtr policy, ref LSA_UNICODE_STRING right, out IntPtr buffer, out uint count) {
        count=(uint)Count;
        buffer=IntPtr.Zero;
        if(Count==0) return STATUS_NO_MORE_ENTRIES;
        buffer=Marshal.AllocHGlobal((IntPtr.Size+32)*Count);
        for(int i=0;i<Count;i++){
            var sid=new SecurityIdentifier("S-1-5-"+(20+i));
            var bytes=new byte[sid.BinaryLength];
            sid.GetBinaryForm(bytes,0);
            var ptr=IntPtr.Add(buffer,IntPtr.Size*Count+32*i);
            Marshal.Copy(bytes,0,ptr,bytes.Length);
            Marshal.WriteIntPtr(buffer,IntPtr.Size*i,ptr);
        }
        return 0;
    }
}
'@
    if($source.Contains('DllImport')){throw 'Uncontrolled LSA call.'}
    Add-Type -TypeDefinition $source
    foreach($count in 0,8,9){
        [ControlledRights]::Count=$count
        $snapshot=[ControlledRights]::ReadUserRight('right:service-logon',8)
        Assert-Equal ([Math]::Min(8,$count)) $snapshot.DirectSids.Length 'bounded direct assignments'
        Assert-Equal ($count -gt 8) $snapshot.BoundExceeded 'distinguish the exact cap from overflow'
    }
    Assert-Equal 3 ([ControlledRights]::Closed) 'close each opened handle'
    Assert-Equal 2 ([ControlledRights]::Freed) 'release both allocated lists'
    $stateSource=Slice-Worker 'function Get-WorkerAccessState {' 'function Get-LiveFirmwareResult {'
    . ([scriptblock]::Create($stateSource))
    $block=Slice-Worker '    $rightGap=$false' '    $optionDefinitions=@('
    $block=$block.Replace('[WinPCInfoEffectivePolicyNativeSource]::ReadUserRight','[ControlledRights]::ReadUserRight')
    if($block.Contains('WinPCInfoEffectivePolicyNativeSource')){throw 'Unexpected native source.'}
    . ([scriptblock]::Create((Slice-Worker 'function Set-EffectivePolicyScopeState {' 'function New-SyntheticEffectivePolicyResult {')))
    foreach($denied in $false,$true){
        [ControlledRights]::Denied=$denied
        $result=New-EffectivePolicySyntheticPayload -Policy $policy -Scenario Workgroup
        . ([scriptblock]::Create($block))
        $expected=if($denied){'POLICY.USER_RIGHTS_DENIED'}else{'POLICY.USER_RIGHTS_EVIDENCE_BOUND_EXCEEDED'}
        Assert-Equal $expected $result.scopeStates[11].reasonCode 'real denial and bounded output have distinct reasons'
    }
    'PASS: controlled LSA access mask, native count, direct SID limit, denial and cleanup.'
}

# Run the production WSC reduction with a managed SDK-shaped source. The fake
# replaces only COM activation/release. No Windows provider is queried.
& {
    $start=$workerSource.IndexOf('    [ComImport, Guid("17072F7B-9ABE-4A74-A261-1EB76B55107A")]')
    $end=$workerSource.IndexOf('    public static string ReadSecurityProviderHealth(')
    if ($start -lt 0 -or $end -le $start) { throw 'WSC source boundary changed.' }
    $body=$workerSource.Substring($start,$end-$start).Replace('new WSCProductList()','new TestList()').Replace('Marshal.ReleaseComObject(','Release(')
    if ($body.Contains('new WSCProductList') -or $body.Contains('Activator.') -or $body.Contains('DllImport')) {
        throw 'Refuse an uncontrolled WSC source.'
    }
    $source=@'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class ControlledWsc
{
    private const uint WSC_SECURITY_PROVIDER_FIREWALL=1, WSC_SECURITY_PROVIDER_ANTIVIRUS=4;
    public static int Released;
    private static void Release(object item) { Released++; }
    private class TestList : IWSCProductList, IWscProduct
    {
        uint category;
        uint index;
        public void Initialize(uint provider) { category = provider; }
        public int get_Count() { return category == 4 ? 4 : 1; }
        public IWscProduct get_Item(uint i) {
            if (i == 2) throw new COMException();
            index=i;
            return this;
        }
        public string get_ProductName() {
            return index == 1 ? new string('界', 100) : "Example " + index;
        }
    }
'@
    Add-Type -TypeDefinition ($source + "`n" + $body + '}')
    $antivirus=[ControlledWsc]::ReadSecurityProducts(4)
    Assert-Equal $true $antivirus.Incomplete 'an overlong UTF-8 name and unreadable item reduce coverage'
    Assert-Equal 'Example 0|Example 3' ($antivirus.Names -join '|') 'preserve valid names on both sides of failures'
    Assert-Equal 4 ([ControlledWsc]::Released) 'release three returned products and the antivirus list'
    $firewall=[ControlledWsc]::ReadSecurityProducts(1)
    Assert-Equal $false $firewall.Incomplete 'firewall evidence remains independent'
    Assert-Equal 6 ([ControlledWsc]::Released) 'release the firewall product and list'
}

# Run the worker's own WDAC reducer and frame writer against controlled CiTool
# JSON. Reserve the actual firmware, administrator and protocol bytes first.
& {
    $ast=[Management.Automation.Language.Parser]::ParseInput($workerSource,[ref]$null,[ref]$null)
    foreach($name in 'Get-EffectivePolicyScopeIds','Complete-EffectivePolicyLayerStates','Set-EffectivePolicyScopeState',
        'New-SyntheticFirmwareResult','New-SyntheticAdministratorResult','Limit-WdacResultFrame','Write-Frame','Get-PlatformFailureState'){
        $fn=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name}.GetNewClosure(),$false)
        . ([scriptblock]::Create($fn.Extent.Text))
    }
    $from=$workerSource.IndexOf('    try {'+"`n"+'        if([Environment]::OSVersion.Version.Build -lt 22621)')
    if ($from -lt 0) { throw 'The WDAC reducer start changed.' }
    $to=$workerSource.IndexOf('    $groups=$result.policySettings',$from)
    $reducer=[scriptblock]::Create($workerSource.Substring($from,$to-$from).Replace('[Environment]::OSVersion.Version.Build','26100'))
    $from=$workerSource.IndexOf('    $resultBody = [ordered]@{')
    $to=$workerSource.IndexOf('    if ($configuration.systemEnabled)',$from)
    $emit=[scriptblock]::Create($workerSource.Substring($from,$to-$from))
    $maximumBytes=(Get-PrivilegedCollectionPlanPolicy).channel.maximumMessageUtf8Bytes
    $configuration=@{nonce='a'*64;planDigest='b'*64;firmwareScenario='Supported';administratorScenario='LocalPrincipal';effectivePolicyScenario='Live';machineMsixScenario='None'}
    $phaseId='phase:privileged:primary'; $assessmentUserSid='synthetic'
    $tokenSource=@{Token=[Threading.CancellationToken]::None}
    function Read-CiToolJson {
        if($case -eq 'Malformed'){return '{"Policies":[{"IsEnforced":"enabled"}]}'}
        $n=if($case -eq 'Nine'){9}else{1000}
        '{"Policies":[' + ((@('{"IsEnforced":true,"IsSystemPolicy":false,"IsSignedPolicy":true}')*$n) -join ',') + ']}'
    }
    function Get-LiveEffectivePolicyResult {
        $result=New-EffectivePolicySyntheticPayload -Policy $policy -Scenario Workgroup | ConvertTo-Json -Depth 12 | ConvertFrom-Json -AsHashtable
        $result.scopeStates=@(foreach($id in Get-EffectivePolicyScopeIds){$result.scopeStates|Where-Object scopeId -eq $id})
        . $reducer
        Complete-EffectivePolicyLayerStates $result
    }
    foreach($case in 'Nine','Large','Malformed'){
        $pipe=[IO.MemoryStream]::new()
        try {
            . $emit
            $reader=[IO.BinaryReader]::new($pipe)
            $pipe.Position=0
            foreach($step in 1..3){
                $size=$reader.ReadInt32()
                Assert-Equal $true ($size -le $maximumBytes) 'every actual worker frame stays within the release limit'
                $frame=[Text.Encoding]::UTF8.GetString($reader.ReadBytes($size)) | ConvertFrom-Json -Depth 12
            }
            Assert-Equal 'Complete' $frame.firmwareTpm.firmwareState 'firmware survives a full inventory'
            Assert-Equal 2 $frame.administratorExposure.directMembers.Count 'administrator rows survive a full inventory'
            $payload=$frame.effectivePolicy
            Assert-Equal $true (Test-EffectivePolicyCollectorPayload -Payload $payload -Policy $policy) 'policy admission matches frame sizing'
            $scope=$payload.scopeStates[44]
            switch($case){
                Nine {
                    Assert-Equal 9 $payload.wdacPolicies.Count 'all nine policies survive'
                    Assert-Equal 'POLICY.WDAC_DEPLOYMENT_CHANNEL_UNKNOWN' $scope.reasonCode 'a full result does not prove the deployment channel'
                }
                Large {
                    Assert-Equal $true ($payload.wdacPolicies.Count -gt 9) 'the full byte budget is available to the inventory'
                    Assert-Equal 'POLICY.WDAC_FRAME_LIMIT_CHANNEL_UNKNOWN' $scope.reasonCode 'an incomplete result discloses the frame limit'
                    $resultBody.effectivePolicy.wdacPolicies=@()
                    $available=[Text.Encoding]::UTF8.GetByteCount(($resultBody|ConvertTo-Json -Depth 5 -Compress))+1
                    $resultBody.effectivePolicy.wdacPolicies=$payload.wdacPolicies
                    $small=Limit-WdacResultFrame -Body $resultBody -MaximumBytes $available | ConvertFrom-Json -Depth 12
                    Assert-Equal 'Constrained' $small.effectivePolicy.scopeStates[44].state 'no remaining row space cannot imply zero policies'
                    Assert-Equal 0 $small.effectivePolicy.wdacPolicies.Count 'never send a partial row'
                    $payload.wdacPolicies+=@($payload.wdacPolicies[0])
                    Assert-Equal $true ([Text.Encoding]::UTF8.GetByteCount(($frame|ConvertTo-Json -Depth 5 -Compress)) -gt $maximumBytes) 'one more policy would exceed the complete frame'
                }
                Malformed {Assert-Equal 'Malformed' $scope.state 'invalid CiTool data cannot imply absence'}
            }
        } finally {$pipe.Dispose()}
    }
}

foreach($scenario in @($policy.validationScenarios|Where-Object {$_ -ne 'DeniedSystem'})){
    $result=Invoke-PrivilegedCollectionPlan -PreparationPlan $plan -PlanDigest $digest `
        -AssessmentUserContext 'subject:assessment-user:primary' `
        -LocalPackageProtector 'protector:initiating-windows-user' `
        -ValidationScenario $(if($scenario -eq 'DeniedAdministrator'){'ElevationDenied'}else{'AcceptedElevation'}) `
        -EffectivePolicyScenario $scenario
    if($scenario -eq 'DeniedAdministrator'){
        Assert-Equal 'Unavailable' $result.state 'elevation denial stops before the policy worker'
        continue
    }
    Assert-Equal 'Completed' $result.state "$scenario returns from one bounded privileged phase"
    Assert-Equal $true $result.cleanup.verified "$scenario proves the complete worker tree absent"
    if(-not $result.PSObject.Properties['PrivateEffectivePolicyCollectorResult']){
        throw "$scenario did not return its private Effective Policy collector result."
    }
    Assert-Equal $true (Test-EffectivePolicyCollectorPayload `
        -Payload $result.PrivateEffectivePolicyCollectorResult.payload -Policy $policy) `
        "$scenario crosses only the closed three-layer payload"
}

$invalidLocalSamString=New-EffectivePolicySyntheticPayload -Policy $policy -Scenario Workgroup
$invalidLocalSamString.localSam.minimumPasswordLength='password=ForbiddenSecret123!'
Assert-Equal $false (Test-EffectivePolicyCollectorPayload -Payload $invalidLocalSamString -Policy $policy) `
    'a secret-like string cannot cross an integer local-SAM field'

$invalidLocalSamObject=New-EffectivePolicySyntheticPayload -Policy $policy -Scenario Workgroup
$invalidLocalSamObject.localSam.lockoutThreshold=[pscustomobject]@{token='ForbiddenSecret123!'}
Assert-Equal $false (Test-EffectivePolicyCollectorPayload -Payload $invalidLocalSamObject -Policy $policy) `
    'an object cannot cross an integer local-SAM field'

$invalidIntegerOption=New-EffectivePolicySyntheticPayload -Policy $policy -Scenario Workgroup
$invalidIntegerOption.securityOptions[0].value='token=ForbiddenSecret123!'
Assert-Equal $false (Test-EffectivePolicyCollectorPayload -Payload $invalidIntegerOption -Policy $policy) `
    'a secret-like string cannot cross an Integer security-option catalog entry'

$invalidBooleanOption=New-EffectivePolicySyntheticPayload -Policy $policy -Scenario Workgroup
$invalidBooleanOption.securityOptions[1].value=[pscustomobject]@{credential='ForbiddenSecret123!'}
Assert-Equal $false (Test-EffectivePolicyCollectorPayload -Payload $invalidBooleanOption -Policy $policy) `
    'an object cannot cross a Boolean security-option catalog entry'
if(-not $workerSource.Contains('function Convert-EffectivePolicyRegistryBooleanValue') -or
    -not $workerSource.Contains('function Convert-EffectivePolicyRegistryUnsignedIntegerValue')){
    throw 'The reviewed worker must carry explicit configured-signal normalization helpers.'
}
if($workerSource.Contains('[bool]([int]$value)') -or $workerSource.Contains('[bool]([int]$rawValue)')){
    throw 'The reviewed worker must not coerce registry integers into Boolean configured signals implicitly.'
}

$absentOptions=New-EffectivePolicySyntheticPayload -Policy $policy -Scenario Workgroup
$absentOptions.securityOptions[0].value=$null
$absentOptions.securityOptions[1].value=$null
Assert-Equal $true (Test-EffectivePolicyCollectorPayload -Payload $absentOptions -Policy $policy) `
    'missing Integer and Boolean registry values remain valid observed-absence inputs'
$copiedAbsentOptions=Copy-EffectivePolicyCollectorPayload -Payload $absentOptions -Policy $policy
if($null -ne $copiedAbsentOptions.securityOptions[0].value -or
    $null -ne $copiedAbsentOptions.securityOptions[1].value){
    throw 'The closed copy must preserve absent Integer and Boolean registry values as null.'
}

$invalidLocaleObject=New-EffectivePolicySyntheticPayload -Policy $policy -Scenario Workgroup
$invalidLocaleObject.sourceLocale=[pscustomobject]@{name='en-US'}
Assert-Equal $false (Test-EffectivePolicyCollectorPayload -Payload $invalidLocaleObject -Policy $policy) `
    'an object cannot cross the canonical locale field'
$invalidLocaleOversize=New-EffectivePolicySyntheticPayload -Policy $policy -Scenario Workgroup
$invalidLocaleOversize.sourceLocale=('a' * 1000)
Assert-Equal $false (Test-EffectivePolicyCollectorPayload -Payload $invalidLocaleOversize -Policy $policy) `
    'an oversized string cannot cross the canonical locale field'
$invalidLinkType=New-EffectivePolicySyntheticPayload -Policy $policy -Scenario Workgroup
$invalidLinkType.appliedPolicies[0].linkId=42
Assert-Equal $false (Test-EffectivePolicyCollectorPayload -Payload $invalidLinkType -Policy $policy) `
    'an integer cannot cross the string link identity field'
foreach($badOrder in @($true,'1')){
    $invalidOrder=New-EffectivePolicySyntheticPayload -Policy $policy -Scenario Workgroup
    $invalidOrder.appliedPolicies[0].appliedOrder=$badOrder
    Assert-Equal $false (Test-EffectivePolicyCollectorPayload -Payload $invalidOrder -Policy $policy) `
        'only an exact integral primitive can cross applied order'
}
foreach($badPrecedence in @($true,'1')){
    $invalidPrecedence=New-EffectivePolicySyntheticPayload -Policy $policy -Scenario Workgroup
    $invalidPrecedence.policySettings[0].precedence=$badPrecedence
    Assert-Equal $false (Test-EffectivePolicyCollectorPayload -Payload $invalidPrecedence -Policy $policy) `
        'only an exact integral primitive can cross setting precedence'
}
foreach($badSid in @(
    ('S-1-5-' + ('1-' * 150) + '1'),
    'S-1-281474976710656-1',
    'S-1-5-4294967296'
)){
    $invalidRightSid=New-EffectivePolicySyntheticPayload -Policy $policy -Scenario Workgroup
    $invalidRightSid.userRights[0].directSids=@($badSid)
    Assert-Equal $false (Test-EffectivePolicyCollectorPayload -Payload $invalidRightSid -Policy $policy) `
        'oversized or out-of-range SID components cannot cross a user-right assignment'
    Assert-Equal $false (Test-PrivilegedCollectionSid $badSid) `
        'oversized or out-of-range Assessment User SIDs cannot enter the protected request'
    $requestRejected=$false
    try{
        Invoke-PrivilegedCollectionPlan -PreparationPlan $plan -PlanDigest $digest `
            -AssessmentUserContext 'subject:assessment-user:primary' -AssessmentUserSid $badSid `
            -LocalPackageProtector 'protector:initiating-windows-user' `
            -ValidationScenario AcceptedElevation -EffectivePolicyScenario Workgroup | Out-Null
    }catch{$requestRejected=$true}
    Assert-Equal $true $requestRejected `
        'the coordinator rejects an invalid Assessment User SID before starting elevation'
}

$legacy=Invoke-PrivilegedCollectionPlan -PreparationPlan $plan -PlanDigest $digest `
    -AssessmentUserContext 'subject:assessment-user:primary' `
    -LocalPackageProtector 'protector:initiating-windows-user' `
    -ValidationScenario AcceptedElevation
if($legacy.PSObject.Properties['PrivateEffectivePolicyCollectorResult']){
    throw 'An unrequested policy payload crossed the legacy privilege seam.'
}

Write-Output 'PASS: the privileged worker admits only the closed read-only Effective Policy projection.'
