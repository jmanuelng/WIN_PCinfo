[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$repositoryRoot=Split-Path -Parent $PSScriptRoot
. (Join-Path $repositoryRoot 'src/PrivilegedCollectionPlan.ps1')
. (Join-Path $repositoryRoot 'src/SystemCollectionPlan.ps1')
. (Join-Path $PSScriptRoot 'TestHarness.ps1')

$source=Get-PolicyUserContextSource
if($source -match 'NetGetJoinInformation|NetGetAadJoinInformation|NTAccount|LookupAccountName'){
    throw 'Policy session verification cannot include directory-capable identity or join sources.'
}
. ([scriptblock]::Create($source))
Initialize-IdentityEnrollmentNativeSource

& {
. (Join-Path $repositoryRoot 'src/IdentityEnrollment.ps1')
# The standard collector may query its own logon. A different session
# returns access denied. No Windows accounts or device sources are queried.
$nativeText = ${function:Initialize-IdentityEnrollmentNativeSource}.ToString()
$begin = $nativeText.IndexOf('using System;')
$cs = $nativeText.Substring($begin,$nativeText.LastIndexOf("'@")-$begin).Replace('namespace WinPCInfo.IdentityEnrollment','namespace WinPCInfo.TestSession')
$from = $cs.IndexOf('        [DllImport("netapi32.dll"')
$to = $cs.IndexOf('        private static string QuerySessionString')
if ($from -lt 0 -or $to -lt $from) { throw 'Native test boundaries changed.' }
$fixture = @'
        public static int Active = 1, ForeignReads = 0;
        public static bool DenyOwn, OtherUser, OtherSession, OtherSid;
        private static int NetGetJoinInformation(string s,out IntPtr p,out int j) {p=IntPtr.Zero;j=2;return 0;}
        private static int NetApiBufferFree(IntPtr p) {throw new Exception();}
        private static int NetGetAadJoinInformation(string t,out IntPtr p) {p=IntPtr.Zero;return 1;}
        private static void NetFreeAadJoinInformation(IntPtr p) {throw new Exception();}
        private static bool WTSEnumerateSessions(IntPtr s,int r,int v,out IntPtr p,out int n) {
            n=Active;
            int size=Marshal.SizeOf<WTS_SESSION_INFO>();
            p=Marshal.AllocHGlobal(size*n);
            for(int i=0;i<n;i++) Marshal.StructureToPtr(new WTS_SESSION_INFO{SessionID=2+i,State=0},p+i*size,false);
            return true;
        }
        private static bool WTSQuerySessionInformation(IntPtr s,int id,int c,out IntPtr p,out int n) {
            p=Marshal.StringToHGlobalUni(c==5?"Operator":"Test"); n=0; return true;
        }
        private static void WTSFreeMemory(IntPtr p) {Marshal.FreeHGlobal(p);}
        private static uint LsaEnumerateLogonSessions(out ulong count,out IntPtr list) {
            count=2;list=Marshal.AllocHGlobal(16);
            Marshal.WriteInt64(list,0,99L);Marshal.WriteInt64(list,8,42L);return 0;
        }
        private static uint LsaNtStatusToWinError(uint status) {return 5;}
        private static uint LsaGetLogonSessionData(ref LUID id,out IntPtr data) {
            data=IntPtr.Zero;
            if(id.LowPart!=42) {ForeignReads++;return 5;}
            if(DenyOwn)return 5;
            var sid=new SecurityIdentifier(OtherSid?"S-1-5-21-100-200-300-1002":"S-1-5-21-100-200-300-1001");
            byte[] bytes=new byte[sid.BinaryLength];sid.GetBinaryForm(bytes,0);
            int size=Marshal.SizeOf<SECURITY_LOGON_SESSION_DATA>();
            data=Marshal.AllocHGlobal(size+128);
            var item=new SECURITY_LOGON_SESSION_DATA{Size=(uint)size,LogonId=id,Session=OtherSession?3u:2u,Sid=data+size,LogonType=2};
            Marshal.Copy(bytes,0,item.Sid,bytes.Length);
            item.UserName=PutString(data+size+64,OtherUser?"Other":"Operator");
            item.LogonDomain=PutString(data+size+96,"Test");
            Marshal.StructureToPtr(item,data,false);return 0;
        }
        private static LSA_UNICODE_STRING PutString(IntPtr buffer,string value) {
            var bytes=System.Text.Encoding.Unicode.GetBytes(value);
            Marshal.Copy(bytes,0,buffer,bytes.Length);
            return new LSA_UNICODE_STRING{Length=(ushort)bytes.Length,Buffer=buffer};
        }
        private static uint LsaFreeReturnBuffer(IntPtr p){Marshal.FreeHGlobal(p);return 0;}
        private static bool TryGetCallerLogon(out LUID id,out string sid,out int session,out int error) {
            id=new LUID{LowPart=42};sid="S-1-5-21-100-200-300-1001";session=2;error=0;return true;
        }
'@
Add-Type -TypeDefinition ($cs.Remove($from,$to-$from).Insert($from,$fixture))
$type=[WinPCInfo.TestSession.NativeSources]
foreach ($mode in 'RegistrationUser','WorkSchool') {
    $verified=$type::Read($mode)
    "Controlled $mode verified=$($verified.UserContextAvailable) error=$($verified.UserError) unrelatedReads=$($type::ForeignReads)"
    Assert-Equal $true $verified.UserContextAvailable 'own verified interactive logon remains available'
    Assert-Equal 0 $type::ForeignReads 'unrelated logons are never queried for a standard-user check'
    foreach ($fault in 'DenyOwn','OtherUser','OtherSession','OtherSid') {
        $type::$fault=$true
        Assert-Equal $false ($type::Read($mode)).UserContextAvailable "reject $fault"
        $type::$fault=$false
    }
    $type::Active=2
    Assert-Equal $false ($type::Read($mode)).UserContextAvailable 'multiple active sessions stay ambiguous'
    $type::Active=1
}
Assert-Equal $false ($type::Read('UserContext')).UserContextAvailable 'an administrator cannot stand in for another active user'
}

# Check the exact nested payload after the same source minimization performed
# at launch. No worker is launched and no Windows data source is invoked.
$worker=Get-PrivilegedCollectionWorkerSource
$minimized=@($worker -split "\r?\n" | Where-Object {
    $_ -notmatch '^\s*(?:#|//)' -and -not [string]::IsNullOrWhiteSpace($_)
} | ForEach-Object {$_.Trim()}) -join "`n"
$tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseInput($minimized,[ref]$tokens,[ref]$errors)
Assert-Equal 0 $errors.Count 'the source with nested SYSTEM and policy verification parses after launch minimization'
$node=$ast.Find({param($item) $item -is [Management.Automation.Language.FunctionDefinitionAst] -and $item.Name -eq 'Get-SystemCollectionWorkerSource'},$false)
$nested=& ([scriptblock]::Create($node.Extent.Text + "`nGet-SystemCollectionWorkerSource"))
Assert-Equal (Get-SystemCollectionWorkerSource) $nested 'launch composition preserves the exact reviewed SYSTEM worker source'
Assert-Equal $true ((ConvertTo-PrivilegedCollectionInlineCommand -Source $worker).Length -le 32500) 'the unchanged Windows launch bound admits the composed worker template'
$maximumLength=0
$policy=Get-PrivilegedCollectionPlanPolicy
$systemPolicy=Get-SystemCollectionPlanPolicy
$maximumDeadline=2 * [int]$policy.deadlines.connectMaximumMilliseconds +
    4 * [int]$policy.deadlines.operationMaximumMilliseconds +
    [int]$systemPolicy.deadlines.phaseMaximumMilliseconds +
    [int]$systemPolicy.deadlines.cleanupMaximumMilliseconds +
    [int]$systemPolicy.deadlines.cancellationGraceMilliseconds +
    [int]$systemPolicy.deadlines.terminationVerificationMilliseconds +
    [int]$policy.deadlines.terminationVerificationMilliseconds
foreach($sample in 1..8){
    # All source substitutions are coordinator-owned. Exercise the frozen full
    # phase deadline, widest positive process ID, longest admitted scenarios,
    # and independent full digests.
    $hex=@(1..5|ForEach-Object {[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLowerInvariant()})
    $configuration=[ordered]@{
        pipe=$policy.channel.pipeNamePrefix+$hex[0].Substring(0,32);nonce=$hex[0]
        maximumBytes=[int]$policy.channel.maximumMessageUtf8Bytes
        deadlineMilliseconds=$maximumDeadline;coordinatorProcessId=2147483647
        executableSha256=$hex[1];workerPayloadSha256=$hex[2];planDigest=$hex[3]
        workerFault='HangAfterPlan';firmwareScenario='CollectorFailure'
        administratorScenario='AlternateAdministrator';effectivePolicyScenario='RemoteManagementCombinations';machineMsixScenario='Denied'
        jobName=$policy.channel.jobNamePrefix+$hex[0].Substring(0,32)
        systemEnabled=$true;systemPlanDigest=$hex[4];validationFixture=$true
    }
    $configured=$worker.Replace('__PRIVILEGED_WORKER_CONFIGURATION__',($configuration|ConvertTo-Json -Compress).Replace("'","''"))
    $length=(ConvertTo-PrivilegedCollectionInlineCommand -Source $configured).Length
    $maximumLength=[Math]::Max($maximumLength,$length)
    Assert-Equal $true ($length -le 32500) 'fully configured high-entropy launch retains the fixed Windows guard'
}
Write-Output "PASS: configured launch bound samples; maximum command characters $maximumLength of 32500."
Write-Output 'PASS: local context native compilation, parser and exact nested SYSTEM source preservation; no live source calls.'
