$script:SystemCollectionPlanPolicyBase64 = '__SYSTEM_COLLECTION_PLAN_POLICY_BASE64__'
$script:SystemCollectionPlanPolicyDigest = '__SYSTEM_COLLECTION_PLAN_POLICY_SHA256__'

function Get-SystemCollectionSha256 {
    param([Parameter(Mandatory)] [byte[]] $Bytes)

    [System.Convert]::ToHexString(
        [System.Security.Cryptography.SHA256]::HashData($Bytes)
    ).ToLowerInvariant()
}

function Get-SystemCollectionPlanPolicy {
    $convertFromJsonCommand = $ExecutionContext.InvokeCommand.GetCommand(
        'ConvertFrom-Json', [System.Management.Automation.CommandTypes]::Cmdlet
    )
    if ($null -eq $convertFromJsonCommand -or
        $convertFromJsonCommand.ModuleName -ne 'Microsoft.PowerShell.Utility') {
        throw 'The SYSTEM policy JSON command does not have built-in provenance.'
    }

    if ($script:SystemCollectionPlanPolicyBase64 -eq ('__SYSTEM_COLLECTION_PLAN_' + 'POLICY_BASE64__')) {
        $repositoryRoot = Split-Path -Parent $PSScriptRoot
        $path = Join-Path $repositoryRoot 'docs/spec/releases/2.0.0-preview.1-system-collection-plan.json'
        $text = [System.IO.File]::ReadAllText(
            $path, [System.Text.UTF8Encoding]::new($false, $true)
        ).Replace("`r`n", "`n").Replace("`r", "`n")
        $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($text)
        $expectedDigest = Get-SystemCollectionSha256 -Bytes $bytes
    }
    else {
        $bytes = [System.Convert]::FromBase64String($script:SystemCollectionPlanPolicyBase64)
        $expectedDigest = $script:SystemCollectionPlanPolicyDigest
    }
    if ((Get-SystemCollectionSha256 -Bytes $bytes) -ne $expectedDigest) {
        throw 'The embedded SYSTEM policy failed integrity validation.'
    }
    & $convertFromJsonCommand -InputObject (
        [System.Text.UTF8Encoding]::new($false, $true).GetString($bytes)
    ) -Depth 30 -ErrorAction Stop
}

function Get-SystemCollectionValidationScenario {
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Name)

    # A fixture name controls several cooperating seams: whether Task
    # Scheduler is used, how long the coordinator waits, what the worker does,
    # and whether cleanup injects its one allowed retry. Keeping that behavior
    # in one tuple prevents a future test case from meaning different things to
    # the coordinator and worker. The empty name is the live controlled-client
    # path; it is data here too, rather than a special string scattered through
    # the security-sensitive control flow.
    $defaults = [ordered]@{
        isFixture = $true
        activationFailure = $false
        activationDenied = $false
        operationDeadlineMilliseconds = $null
        workerDeadlineMilliseconds = $null
        workerFault = ''
        workerLossExpected = $false
        injectCleanupFailure = $false
        planMutation = 'None'
        cancellationDelayMilliseconds = $null
    }
    $scenarios = @{
        '' = @{ isFixture = $false }
        SyntheticSuccess = @{}
        UnknownOperation = @{ planMutation = 'UnknownOperation' }
        InvalidParameters = @{ planMutation = 'InvalidParameters' }
        ActivationFailure = @{ activationFailure = $true }
        WorkerLost = @{ workerFault = 'Lost'; workerLossExpected = $true }
        Cancellation = @{ workerFault = 'Wait'; cancellationDelayMilliseconds = 200 }
        Timeout = @{
            operationDeadlineMilliseconds = 200
            workerDeadlineMilliseconds = 30000
            workerFault = 'Wait'
        }
        Denied = @{ activationDenied = $true }
        AbnormalCleanup = @{ injectCleanupFailure = $true }
        MalformedPolicyResultArray = @{ workerFault = 'DuplicatePolicyFields' }
        UnknownPolicyResultCatalog = @{ workerFault = 'UnknownPolicyCatalog' }
        AmbiguousPolicyResultInstances = @{ workerFault = 'AmbiguousPolicyInstances' }
        MalformedPolicyResultValue = @{ workerFault = 'MalformedPolicyValue' }
        UnsupportedFutureBuild = @{ workerFault = 'UnsupportedFutureBuild' }
        ProviderQueryFailure = @{ workerFault = 'ProviderQueryFailure' }
        ProviderObservedAbsent = @{ workerFault = 'ProviderObservedAbsent' }
        EmptyPolicyResultInstances = @{ workerFault = 'EmptyPolicyInstances' }
        PolicyResultQueryFailure = @{ workerFault = 'PolicyQueryFailure' }
        PolicyResultClassUnsupported = @{ workerFault = 'PolicyClassUnsupported' }
        ContradictoryPolicyResult = @{ workerFault = 'ContradictoryPolicyResult' }
    }
    if (-not $scenarios.ContainsKey($Name)) {
        throw 'The SYSTEM collection validation scenario is not release-defined.'
    }
    $scenario = [ordered]@{ name = $Name }
    foreach ($property in $defaults.Keys) {
        $scenario[$property] = if ($scenarios[$Name].ContainsKey($property)) {
            $scenarios[$Name][$property]
        }
        else { $defaults[$property] }
    }
    [pscustomobject] $scenario
}

function Get-SystemCollectionWorkerSource {
    # This worker is release source, not a caller script. The only substituted
    # value is a coordinator-created, closed protocol configuration containing
    # random object names, digests, process identity, timing, and a synthetic
    # fault selector. It contains no Assessment User Context, package authority,
    # credential, evidence value, executable path, operation ID, or parameter.
    $source = @'
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$configurationJson = [System.Text.UTF8Encoding]::new($false, $true).GetString(
    [System.Convert]::FromBase64String('__SYSTEM_WORKER_CONFIGURATION__')
)
$configuration = $configurationJson | ConvertFrom-Json -Depth 10

Add-Type -TypeDefinition @"
using System;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
namespace WinPCInfo.SystemCollectionWorker
{
    public static class KernelTrust
    {
        private const uint JOB_OBJECT_ASSIGN_PROCESS = 0x0001;
        private const uint JOB_OBJECT_QUERY = 0x0004;
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenJobObject(uint access, bool inherit, string name);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
        [DllImport("kernel32.dll")] private static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint processId);

        public static void JoinOwnedJob(string name)
        {
            IntPtr job = OpenJobObject(JOB_OBJECT_ASSIGN_PROCESS | JOB_OBJECT_QUERY, false, name);
            if (job == IntPtr.Zero) throw new InvalidOperationException("Owned job unavailable.");
            try
            {
                if (!AssignProcessToJobObject(job, GetCurrentProcess()))
                    throw new InvalidOperationException("Worker tree ownership failed.");
            }
            finally { CloseHandle(job); }
        }

        public static int GetServerProcessId(PipeStream pipe)
        {
            uint processId;
            if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out processId))
                throw new InvalidOperationException("Coordinator identity unavailable.");
            return checked((int)processId);
        }
    }
}
"@

function Read-ExactSystemBytes {
    param($Stream, [int] $Count, [System.Threading.CancellationToken] $Token)
    $bytes = [byte[]]::new($Count)
    $offset = 0
    while ($offset -lt $Count) {
        $read = $Stream.ReadAsync(
            $bytes, $offset, $Count - $offset, $Token
        ).GetAwaiter().GetResult()
        if ($read -eq 0) { throw 'The SYSTEM channel closed early.' }
        $offset += $read
    }
    $bytes
}

function Read-SystemFrame {
    param($Stream, [int] $MaximumBytes, [System.Threading.CancellationToken] $Token)
    $lengthBytes = Read-ExactSystemBytes -Stream $Stream -Count 4 -Token $Token
    $length = [System.BitConverter]::ToInt32($lengthBytes, 0)
    if ($length -le 0 -or $length -gt $MaximumBytes) { throw 'Invalid SYSTEM frame length.' }
    [System.Text.UTF8Encoding]::new($false, $true).GetString(
        (Read-ExactSystemBytes -Stream $Stream -Count $length -Token $Token)
    )
}

function Write-SystemFrame {
    param($Stream, [string] $Json, [int] $MaximumBytes, [System.Threading.CancellationToken] $Token)
    $payload = [System.Text.UTF8Encoding]::new($false).GetBytes($Json)
    if ($payload.Length -le 0 -or $payload.Length -gt $MaximumBytes) { throw 'Invalid SYSTEM frame payload.' }
    $length = [System.BitConverter]::GetBytes([int] $payload.Length)
    $null = $Stream.WriteAsync($length, 0, 4, $Token).GetAwaiter().GetResult()
    $null = $Stream.WriteAsync($payload, 0, $payload.Length, $Token).GetAwaiter().GetResult()
    $null = $Stream.FlushAsync($Token).GetAwaiter().GetResult()
}

$deadline = [System.Threading.CancellationTokenSource]::new([int] $configuration.deadlineMilliseconds)
$pipe = $null
$proof = $null
try {
    # The Job handle is created by the administrator coordinator before any
    # activation. The fixed worker joins it before connecting or receiving the
    # plan. Failure means no source access: unowned SYSTEM execution is never an
    # accepted fallback, and kill-on-close covers every descendant thereafter.
    [WinPCInfo.SystemCollectionWorker.KernelTrust]::JoinOwnedJob([string] $configuration.jobName)
    $pipe = [System.IO.Pipes.NamedPipeClientStream]::new(
        '.', [string] $configuration.pipe,
        [System.IO.Pipes.PipeDirection]::InOut,
        [System.IO.Pipes.PipeOptions]::Asynchronous,
        [System.Security.Principal.TokenImpersonationLevel]::Identification
    )
    $pipe.ConnectAsync($deadline.Token).GetAwaiter().GetResult()
    $serverProcessId = [WinPCInfo.SystemCollectionWorker.KernelTrust]::GetServerProcessId($pipe)
    if ($serverProcessId -ne [int] $configuration.coordinatorProcessId) {
        throw 'The SYSTEM coordinator process does not match the frozen launch.'
    }
    $serverImage = [System.Diagnostics.Process]::GetProcessById($serverProcessId).MainModule.FileName
    $serverDigest = [System.Convert]::ToHexString(
        [System.Security.Cryptography.SHA256]::HashData([System.IO.File]::ReadAllBytes($serverImage))
    ).ToLowerInvariant()
    if ($serverDigest -ne [string] $configuration.executableSha256) {
        throw 'The SYSTEM coordinator executable identity changed.'
    }

    $workerSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $isLocalSystem = $workerSid -eq 'S-1-5-18'
    if (-not [bool] $configuration.validationFixture -and -not $isLocalSystem) {
        throw 'The device-level source requires LocalSystem.'
    }
    $workerImage = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    $workerImageDigest = [System.Convert]::ToHexString(
        [System.Security.Cryptography.SHA256]::HashData([System.IO.File]::ReadAllBytes($workerImage))
    ).ToLowerInvariant()
    $hello = [pscustomobject][ordered]@{
        kind = 'SystemWorkerHello'
        contractVersion = '1.0.0'
        nonce = [string] $configuration.nonce
        workerProcessId = $PID
        coordinatorProcessId = $serverProcessId
        workerPayloadSha256 = [string] $configuration.workerPayloadSha256
        executableSha256 = $workerImageDigest
        executionContext = if ($isLocalSystem) { 'LocalSystem' } else { 'Synthetic' }
        localSystemSidVerified = $isLocalSystem
        treeControl = 'CoordinatorOwnedJobObject'
    }
    # Send the run binding before the hello. Only the authenticated activation
    # broker can receive this identification-only connection. No plan crosses it.
    if ($configuration.PSObject.Properties['brokerProcessId'] -and $configuration.brokerProcessId -gt 0) {
        $proof=[IO.Pipes.NamedPipeClientStream]::new('.',($configuration.pipe+'-proof'),
            [IO.Pipes.PipeDirection]::Out,[IO.Pipes.PipeOptions]::Asynchronous,
            [Security.Principal.TokenImpersonationLevel]::Identification)
        $null=$proof.ConnectAsync($deadline.Token).GetAwaiter().GetResult()
        if ([WinPCInfo.SystemCollectionWorker.KernelTrust]::GetServerProcessId($proof) -ne $configuration.brokerProcessId) {
            throw 'Unexpected worker verification server.'
        }
        Write-SystemFrame -Stream $proof -Json $configuration.nonce -MaximumBytes 128 -Token $deadline.Token
    }
    Write-SystemFrame -Stream $pipe -Json ($hello | ConvertTo-Json -Compress -Depth 5) `
        -MaximumBytes ([int] $configuration.maximumBytes) -Token $deadline.Token

    $requestJson = Read-SystemFrame -Stream $pipe -MaximumBytes ([int] $configuration.maximumBytes) `
        -Token $deadline.Token
    $documentOptions = [System.Text.Json.JsonDocumentOptions]::new()
    $documentOptions.MaxDepth = 8
    $document = [System.Text.Json.JsonDocument]::Parse($requestJson, $documentOptions)
    try {
        $root = $document.RootElement
        $names = @($root.EnumerateObject() | ForEach-Object Name)
        if ($root.ValueKind -ne [System.Text.Json.JsonValueKind]::Object -or
            $names.Count -ne 6 -or @($names | Sort-Object -Unique).Count -ne 6 -or
            $root.GetProperty('kind').GetString() -ne 'ExecuteSystemPlan' -or
            $root.GetProperty('contractVersion').GetString() -ne '1.0.0' -or
            $root.GetProperty('nonce').GetString() -ne [string] $configuration.nonce -or
            $root.GetProperty('planDigest').GetString() -ne [string] $configuration.planDigest -or
            $root.GetProperty('operations').GetArrayLength() -ne 1) {
            throw 'The SYSTEM request failed its closed protocol.'
        }
        $phaseId = $root.GetProperty('phaseId').GetString()
        $operation = $root.GetProperty('operations')[0]
        $operationNames = @($operation.EnumerateObject() | ForEach-Object Name)
        $parameters = $operation.GetProperty('parameters')
        $parameterNames = @($parameters.EnumerateObject() | ForEach-Object Name)
        if ($operationNames.Count -ne 2 -or @($operationNames | Sort-Object -Unique).Count -ne 2 -or
            $operation.GetProperty('operationId').GetString() -ne 'op:windows.mdm-bridge.device-manageability' -or
            $parameters.ValueKind -ne [System.Text.Json.JsonValueKind]::Object -or
            $parameterNames.Count -ne 1 -or @($parameterNames | Sort-Object -Unique).Count -ne 1 -or
            $parameters.GetProperty('queryKind').GetString() -ne 'PolicyCspResultCatalogV1') {
            throw 'The SYSTEM operation or parameters are not release-defined.'
        }
    }
    finally { $document.Dispose() }

    if ([string] $configuration.workerFault -eq 'Lost') { exit 73 }
    if ([string] $configuration.workerFault -eq 'Wait') {
        [System.Threading.Thread]::Sleep(30000)
        exit 0
    }

    # Only the worker on the authenticated pipe reports completed source
    # attempts. Even a denied read advances the fixed plan once. No poll,
    # intermediate row or elapsed-time heartbeat is ever sent.
    $progress = @{completed=0}
    function Complete-SystemSource {
        $progress.completed++
        $frame = [ordered]@{kind='SystemProgress';nonce=$configuration.nonce;planDigest=$configuration.planDigest;completed=$progress.completed}
        Write-SystemFrame $pipe ($frame | ConvertTo-Json -Compress) 256 ([Threading.CancellationToken]::None)
    }

    function New-PolicyFieldResult {
        param(
            [string] $FieldId,
            [string] $ScopeId,
            [string] $State,
            [string] $ReasonCode,
            [string] $ValueState,
            $Value
        )
        [pscustomobject][ordered]@{
            fieldId = $FieldId
            scopeId = $ScopeId
            state = $State
            reasonCode = $ReasonCode
            valueState = $ValueState
            value = $Value
        }
    }

    function Get-PolicyQueryFailureClassification {
        param([Exception] $Exception)
        if ($Exception -is [UnauthorizedAccessException] -or
            ($Exception.HResult -band 0xffff) -eq 5 -or
            ($Exception -is [Microsoft.Management.Infrastructure.CimException] -and
                $Exception.NativeErrorCode -eq [Microsoft.Management.Infrastructure.NativeErrorCode]::AccessDenied)) {
            return @{ State = 'Denied'; ReasonCode = 'POLICY.MDM_RESULT_QUERY_DENIED' }
        }
        if ($Exception -is [Microsoft.Management.Infrastructure.CimException] -and
            $Exception.NativeErrorCode -in @(
                [Microsoft.Management.Infrastructure.NativeErrorCode]::InvalidNamespace,
                [Microsoft.Management.Infrastructure.NativeErrorCode]::InvalidClass,
                [Microsoft.Management.Infrastructure.NativeErrorCode]::NotSupported
            )) {
            return @{ State = 'Unsupported'; ReasonCode = 'POLICY.MDM_RESULT_CLASS_UNSUPPORTED' }
        }
        @{ State = 'Unavailable'; ReasonCode = 'POLICY.MDM_RESULT_QUERY_UNAVAILABLE' }
    }

    function Read-MdmPolicyCatalog {
        param($ProviderAvailable, [string] $ProviderState)

        function New-PolicyCatalogGap {
            param([string] $CatalogId, [string] $State, [string] $ReasonCode)
            [pscustomobject][ordered]@{
                catalogId = $CatalogId
                fields = @(
                    (New-PolicyFieldResult 'field:policy.mdm.control-policy-conflict.mdm-wins-over-gp' 'scope:policy.mdm.control-policy-conflict' $State $ReasonCode 'ObservedAbsent' $null),
                    (New-PolicyFieldResult 'field:policy.mdm.security-option.machine-inactivity-limit-seconds' 'scope:policy.mdm.security-option.machine-inactivity-limit' $State $ReasonCode 'ObservedAbsent' $null),
                    (New-PolicyFieldResult 'field:policy.mdm.security-option.disable-cad' 'scope:policy.mdm.security-option.disable-cad' $State $ReasonCode 'ObservedAbsent' $null),
                    (New-PolicyFieldResult 'field:policy.mdm.security-option.lm-compatibility-level' 'scope:policy.mdm.security-option.lm-compatibility-level' $State $ReasonCode 'ObservedAbsent' $null),
                    (New-PolicyFieldResult 'field:policy.mdm.update.defer-feature-updates-days' 'scope:policy.mdm.update.defer-feature-updates' $State $ReasonCode 'ObservedAbsent' $null),
                    (New-PolicyFieldResult 'field:policy.mdm.update.defer-quality-updates-days' 'scope:policy.mdm.update.defer-quality-updates' $State $ReasonCode 'ObservedAbsent' $null),
                    (New-PolicyFieldResult 'field:policy.mdm.update.disable-dual-scan' 'scope:policy.mdm.update.disable-dual-scan' $State $ReasonCode 'ObservedAbsent' $null)
                )
            }
        }

        function Test-WorkerIntegralValue {
            param($Value, [decimal] $Minimum, [decimal] $Maximum)
            if ($null -eq $Value -or $Value -is [bool] -or $Value.GetType() -notin @(
                    [byte], [sbyte], [int16], [uint16], [int32], [uint32], [int64], [uint64]
                )) { return $false }
            $number = [decimal] $Value
            $number -ge $Minimum -and $number -le $Maximum
        }

        if ($ProviderState -ne 'Complete') {
            if ($ProviderState -eq 'Denied') {
                return New-PolicyCatalogGap '' 'Denied' 'POLICY.MDM_PROVIDER_QUERY_DENIED'
            }
            return New-PolicyCatalogGap '' 'Unavailable' 'POLICY.MDM_PROVIDER_QUERY_UNAVAILABLE'
        }
        if (-not [bool]$ProviderAvailable) {
            return New-PolicyCatalogGap '' 'Unsupported' 'POLICY.MDM_PROVIDER_UNAVAILABLE'
        }

        $buildValue = if ([bool] $configuration.validationFixture) {
            if ([string] $configuration.workerFault -eq 'UnsupportedFutureBuild') { '100000' }
            else { '19045' }
        }
        else {
            $buildKey = $null
            try {
                $buildKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
                    'SOFTWARE\Microsoft\Windows NT\CurrentVersion', $false
                )
                if ($null -eq $buildKey) { $null } else { $buildKey.GetValue('CurrentBuildNumber') }
            }
            catch { $null }
            finally { if ($null -ne $buildKey) { $buildKey.Dispose() } }
        }
        Complete-SystemSource
        $parsedBuildNumber = 0
        if ($buildValue -isnot [string] -or -not [int]::TryParse($buildValue, [ref]$parsedBuildNumber)) {
            return New-PolicyCatalogGap '' 'Unsupported' 'POLICY.MDM_BUILD_UNSUPPORTED'
        }
        $buildNumber = $parsedBuildNumber
        # A future build is not assumed compatible. Each release catalog owns
        # both ends of its build interval so an OS update cannot silently widen
        # this privileged collection surface.
        $catalogId = if ($buildNumber -ge 22000 -and $buildNumber -le 99999) {
            'catalog:policy-csp-result.windows11/1.0.0'
        }
        elseif ($buildNumber -ge 17134 -and $buildNumber -le 21999) {
            'catalog:policy-csp-result.windows10/1.0.0'
        }
        else { '' }
        if ([string]::IsNullOrEmpty($catalogId)) {
            return New-PolicyCatalogGap '' 'Unsupported' 'POLICY.MDM_BUILD_UNSUPPORTED'
        }

        $controlFailureState = ''
        $controlFailureReason = ''
        $securityFailureState = ''
        $securityFailureReason = ''
        $updateFailureState = ''
        $updateFailureReason = ''
        if ([bool] $configuration.validationFixture) {
            $controlItem = [pscustomobject]@{
                InstanceID='ControlPolicyConflict';ParentID='./Vendor/MSFT/Policy/Result';MDMWinsOverGP=0
            }
            $securityItem = [pscustomobject]@{
                InstanceID='LocalPoliciesSecurityOptions';ParentID='./Vendor/MSFT/Policy/Result'
                InteractiveLogon_MachineInactivityLimit=900
                Interactivelogon_DoNotRequireCTRLALTDEL=0
                NetworkSecurity_LANManagerAuthenticationLevel=5
            }
            $updateItem = [pscustomobject]@{
                InstanceID='Update';ParentID='./Vendor/MSFT/Policy/Result'
                DeferFeatureUpdatesPeriodInDays=14
                DeferQualityUpdatesPeriodInDays=3
                DisableDualScan=0
            }
            $control = @($controlItem)
            $security = @($securityItem)
            $update = @($updateItem)
            if ([string] $configuration.workerFault -eq 'AmbiguousPolicyInstances') {
                $control = @($controlItem, $controlItem)
                $security = @($securityItem, $securityItem)
                $update = @($updateItem, $updateItem)
            }
            elseif ([string] $configuration.workerFault -eq 'MalformedPolicyValue') {
                $controlItem.MDMWinsOverGP = 2
                $securityItem.Interactivelogon_DoNotRequireCTRLALTDEL = 2
                $securityItem.InteractiveLogon_MachineInactivityLimit = [uint64]::MaxValue
                $securityItem.NetworkSecurity_LANManagerAuthenticationLevel = -1
                $updateItem.DeferFeatureUpdatesPeriodInDays = [uint64]::MaxValue
                $updateItem.DeferQualityUpdatesPeriodInDays = -1
                $updateItem.DisableDualScan = 2
            }
            elseif ([string] $configuration.workerFault -eq 'EmptyPolicyInstances') {
                $control = @()
                $security = @()
                $update = @()
            }
            elseif ([string] $configuration.workerFault -eq 'PolicyQueryFailure') {
                $control = @(); $security = @(); $update = @()
                $controlFailureState = 'Unavailable'; $securityFailureState = 'Unavailable'; $updateFailureState = 'Unavailable'
                $controlFailureReason = 'POLICY.MDM_RESULT_QUERY_UNAVAILABLE'
                $securityFailureReason = 'POLICY.MDM_RESULT_QUERY_UNAVAILABLE'
                $updateFailureReason = 'POLICY.MDM_RESULT_QUERY_UNAVAILABLE'
            }
            elseif ([string] $configuration.workerFault -eq 'PolicyClassUnsupported') {
                $control = @(); $security = @(); $update = @()
                $controlFailureState = 'Unsupported'; $securityFailureState = 'Unsupported'; $updateFailureState = 'Unsupported'
                $controlFailureReason = 'POLICY.MDM_RESULT_CLASS_UNSUPPORTED'
                $securityFailureReason = 'POLICY.MDM_RESULT_CLASS_UNSUPPORTED'
                $updateFailureReason = 'POLICY.MDM_RESULT_CLASS_UNSUPPORTED'
            }
        }
        else {
            # InstanceID and ParentID are WMI key properties. Supplying both
            # fixed keys keeps this read on the two documented Policy/Result
            # device nodes instead of turning a class read into a node dump.
            try {
                $control = @(Get-CimInstance -Namespace 'Root\cimv2\mdm\dmmap' `
                    -ClassName 'MDM_Policy_Result01_ControlPolicyConflict02' `
                    -Filter "ParentID='./Vendor/MSFT/Policy/Result' AND InstanceID='ControlPolicyConflict'" `
                    -Property @('InstanceID','ParentID','MDMWinsOverGP') -ErrorAction Stop)
            }
            catch {
                $failure = Get-PolicyQueryFailureClassification -Exception $_.Exception
                $control=@();$controlFailureState=$failure.State;$controlFailureReason=$failure.ReasonCode
            }
            Complete-SystemSource
            try {
                $security = @(Get-CimInstance -Namespace 'Root\cimv2\mdm\dmmap' `
                    -ClassName 'MDM_Policy_Result01_LocalPoliciesSecurityOptions02' `
                    -Filter "ParentID='./Vendor/MSFT/Policy/Result' AND InstanceID='LocalPoliciesSecurityOptions'" `
                    -Property @(
                        'InstanceID','ParentID','InteractiveLogon_MachineInactivityLimit',
                        'Interactivelogon_DoNotRequireCTRLALTDEL',
                        'NetworkSecurity_LANManagerAuthenticationLevel'
                    ) -ErrorAction Stop)
            }
            catch {
                $failure = Get-PolicyQueryFailureClassification -Exception $_.Exception
                $security=@();$securityFailureState=$failure.State;$securityFailureReason=$failure.ReasonCode
            }
            Complete-SystemSource
            try {
                $update = @(Get-CimInstance -Namespace 'Root\cimv2\mdm\dmmap' `
                    -ClassName 'MDM_Policy_Result01_Update02' `
                    -Filter "ParentID='./Vendor/MSFT/Policy/Result' AND InstanceID='Update'" `
                    -Property @(
                        'InstanceID','ParentID','DeferFeatureUpdatesPeriodInDays',
                        'DeferQualityUpdatesPeriodInDays','DisableDualScan'
                    ) -ErrorAction Stop)
            }
            catch {
                $failure = Get-PolicyQueryFailureClassification -Exception $_.Exception
                $update=@();$updateFailureState=$failure.State;$updateFailureReason=$failure.ReasonCode
            }
            Complete-SystemSource
        }

        $fields = [Collections.Generic.List[object]]::new()
        if ($controlFailureState) {
            $fields.Add((New-PolicyFieldResult 'field:policy.mdm.control-policy-conflict.mdm-wins-over-gp' 'scope:policy.mdm.control-policy-conflict' $controlFailureState $controlFailureReason 'ObservedAbsent' $null))
        }
        elseif ($control.Count -eq 0) {
            $fields.Add((New-PolicyFieldResult 'field:policy.mdm.control-policy-conflict.mdm-wins-over-gp' 'scope:policy.mdm.control-policy-conflict' 'Unavailable' 'POLICY.MDM_RESULT_NODE_UNAVAILABLE' 'ObservedAbsent' $null))
        }
        elseif ($control.Count -gt 1) {
            $fields.Add((New-PolicyFieldResult 'field:policy.mdm.control-policy-conflict.mdm-wins-over-gp' 'scope:policy.mdm.control-policy-conflict' 'Unavailable' 'POLICY.MDM_RESULT_INSTANCE_AMBIGUOUS' 'ObservedAbsent' $null))
        }
        elseif ([string]$control[0].InstanceID -ne 'ControlPolicyConflict' -or
            [string]$control[0].ParentID -ne './Vendor/MSFT/Policy/Result') {
            $fields.Add((New-PolicyFieldResult 'field:policy.mdm.control-policy-conflict.mdm-wins-over-gp' 'scope:policy.mdm.control-policy-conflict' 'Unavailable' 'POLICY.MDM_RESULT_NODE_UNAVAILABLE' 'ObservedAbsent' $null))
        }
        elseif (-not $control[0].PSObject.Properties['MDMWinsOverGP']) {
            $fields.Add((New-PolicyFieldResult 'field:policy.mdm.control-policy-conflict.mdm-wins-over-gp' 'scope:policy.mdm.control-policy-conflict' 'Unavailable' 'POLICY.MDM_RESULT_PROPERTY_UNAVAILABLE' 'ObservedAbsent' $null))
        }
        else {
            $value = $control[0].MDMWinsOverGP
            if ($null -eq $value) {
                $fields.Add((New-PolicyFieldResult 'field:policy.mdm.control-policy-conflict.mdm-wins-over-gp' 'scope:policy.mdm.control-policy-conflict' 'Complete' '' 'ObservedAbsent' $null))
            }
            elseif (-not (Test-WorkerIntegralValue $value 0 1)) {
                $fields.Add((New-PolicyFieldResult 'field:policy.mdm.control-policy-conflict.mdm-wins-over-gp' 'scope:policy.mdm.control-policy-conflict' 'Unavailable' 'POLICY.MDM_RESULT_VALUE_MALFORMED' 'ObservedAbsent' $null))
            }
            else {
                $fields.Add((New-PolicyFieldResult 'field:policy.mdm.control-policy-conflict.mdm-wins-over-gp' 'scope:policy.mdm.control-policy-conflict' 'Complete' '' 'ObservedValue' ([int64]$value -eq 1)))
            }
        }
        foreach ($definition in @(
            @{ fieldId = 'field:policy.mdm.security-option.machine-inactivity-limit-seconds'; scopeId = 'scope:policy.mdm.security-option.machine-inactivity-limit'; propertyName = 'InteractiveLogon_MachineInactivityLimit'; valueType = 'Integer'; minimumValue = 0; maximumValue = 599940 },
            @{ fieldId = 'field:policy.mdm.security-option.disable-cad'; scopeId = 'scope:policy.mdm.security-option.disable-cad'; propertyName = 'Interactivelogon_DoNotRequireCTRLALTDEL'; valueType = 'Boolean'; minimumValue = 0; maximumValue = 1 },
            @{ fieldId = 'field:policy.mdm.security-option.lm-compatibility-level'; scopeId = 'scope:policy.mdm.security-option.lm-compatibility-level'; propertyName = 'NetworkSecurity_LANManagerAuthenticationLevel'; valueType = 'Integer'; minimumValue = 0; maximumValue = 5 }
        )) {
            if ($securityFailureState) {
                $fields.Add((New-PolicyFieldResult $definition.fieldId $definition.scopeId $securityFailureState $securityFailureReason 'ObservedAbsent' $null))
                continue
            }
            if ($security.Count -eq 0) {
                $fields.Add((New-PolicyFieldResult $definition.fieldId $definition.scopeId 'Unavailable' 'POLICY.MDM_RESULT_NODE_UNAVAILABLE' 'ObservedAbsent' $null))
                continue
            }
            if ($security.Count -gt 1) {
                $fields.Add((New-PolicyFieldResult $definition.fieldId $definition.scopeId 'Unavailable' 'POLICY.MDM_RESULT_INSTANCE_AMBIGUOUS' 'ObservedAbsent' $null))
                continue
            }
            $securityItem = $security[0]
            if ([string]$securityItem.InstanceID -ne 'LocalPoliciesSecurityOptions' -or
                [string]$securityItem.ParentID -ne './Vendor/MSFT/Policy/Result') {
                $fields.Add((New-PolicyFieldResult $definition.fieldId $definition.scopeId 'Unavailable' 'POLICY.MDM_RESULT_NODE_UNAVAILABLE' 'ObservedAbsent' $null))
                continue
            }
            if (-not $securityItem.PSObject.Properties[$definition.propertyName]) {
                $fields.Add((New-PolicyFieldResult $definition.fieldId $definition.scopeId 'Unavailable' 'POLICY.MDM_RESULT_PROPERTY_UNAVAILABLE' 'ObservedAbsent' $null))
                continue
            }
            $value = $securityItem.($definition.propertyName)
            if ($null -eq $value) {
                $fields.Add((New-PolicyFieldResult $definition.fieldId $definition.scopeId 'Complete' '' 'ObservedAbsent' $null))
            }
            elseif (-not (Test-WorkerIntegralValue $value $definition.minimumValue $definition.maximumValue)) {
                $fields.Add((New-PolicyFieldResult $definition.fieldId $definition.scopeId 'Unavailable' 'POLICY.MDM_RESULT_VALUE_MALFORMED' 'ObservedAbsent' $null))
            }
            elseif ($definition.valueType -eq 'Boolean') {
                $fields.Add((New-PolicyFieldResult $definition.fieldId $definition.scopeId 'Complete' '' 'ObservedValue' ([int64]$value -eq 1)))
            }
            else {
                $fields.Add((New-PolicyFieldResult $definition.fieldId $definition.scopeId 'Complete' '' 'ObservedValue' ([int]$value)))
            }
        }
        foreach ($definition in @(
            @{ fieldId = 'field:policy.mdm.update.defer-feature-updates-days'; scopeId = 'scope:policy.mdm.update.defer-feature-updates'; propertyName = 'DeferFeatureUpdatesPeriodInDays'; valueType = 'Integer'; minimumValue = 0; maximumValue = 365 },
            @{ fieldId = 'field:policy.mdm.update.defer-quality-updates-days'; scopeId = 'scope:policy.mdm.update.defer-quality-updates'; propertyName = 'DeferQualityUpdatesPeriodInDays'; valueType = 'Integer'; minimumValue = 0; maximumValue = 30 },
            @{ fieldId = 'field:policy.mdm.update.disable-dual-scan'; scopeId = 'scope:policy.mdm.update.disable-dual-scan'; propertyName = 'DisableDualScan'; valueType = 'Boolean'; minimumValue = 0; maximumValue = 1 }
        )) {
            if ($updateFailureState) {
                $fields.Add((New-PolicyFieldResult $definition.fieldId $definition.scopeId $updateFailureState $updateFailureReason 'ObservedAbsent' $null))
                continue
            }
            if ($update.Count -eq 0) {
                $fields.Add((New-PolicyFieldResult $definition.fieldId $definition.scopeId 'Unavailable' 'POLICY.MDM_RESULT_NODE_UNAVAILABLE' 'ObservedAbsent' $null))
                continue
            }
            if ($update.Count -gt 1) {
                $fields.Add((New-PolicyFieldResult $definition.fieldId $definition.scopeId 'Unavailable' 'POLICY.MDM_RESULT_INSTANCE_AMBIGUOUS' 'ObservedAbsent' $null))
                continue
            }
            $updateEntry = $update[0]
            if ([string]$updateEntry.InstanceID -ne 'Update' -or
                [string]$updateEntry.ParentID -ne './Vendor/MSFT/Policy/Result') {
                $fields.Add((New-PolicyFieldResult $definition.fieldId $definition.scopeId 'Unavailable' 'POLICY.MDM_RESULT_NODE_UNAVAILABLE' 'ObservedAbsent' $null))
                continue
            }
            if (-not $updateEntry.PSObject.Properties[$definition.propertyName]) {
                $fields.Add((New-PolicyFieldResult $definition.fieldId $definition.scopeId 'Unavailable' 'POLICY.MDM_RESULT_PROPERTY_UNAVAILABLE' 'ObservedAbsent' $null))
                continue
            }
            $value = $updateEntry.($definition.propertyName)
            if ($null -eq $value) {
                $fields.Add((New-PolicyFieldResult $definition.fieldId $definition.scopeId 'Complete' '' 'ObservedAbsent' $null))
            }
            elseif (-not (Test-WorkerIntegralValue $value $definition.minimumValue $definition.maximumValue)) {
                $fields.Add((New-PolicyFieldResult $definition.fieldId $definition.scopeId 'Unavailable' 'POLICY.MDM_RESULT_VALUE_MALFORMED' 'ObservedAbsent' $null))
            }
            elseif ($definition.valueType -eq 'Boolean') {
                $fields.Add((New-PolicyFieldResult $definition.fieldId $definition.scopeId 'Complete' '' 'ObservedValue' ([int64]$value -eq 1)))
            }
            else {
                $fields.Add((New-PolicyFieldResult $definition.fieldId $definition.scopeId 'Complete' '' 'ObservedValue' ([int]$value)))
            }
        }
        [pscustomobject][ordered]@{
            catalogId = $catalogId
            fields = @($fields)
        }
    }

    $providerState = 'Complete'
    $providerReasonCode = ''
    $providerAvailable = if ([bool] $configuration.validationFixture) {
        if ([string]$configuration.workerFault -eq 'ProviderQueryFailure') {
            $providerState='Unavailable';$providerReasonCode='POLICY.MDM_PROVIDER_QUERY_UNAVAILABLE'
            $null
        }
        elseif ([string]$configuration.workerFault -eq 'ProviderObservedAbsent') { $false }
        else { $true }
    }
    else {
        # Provider discovery is evidence too. A missing class/provider is an
        # Unsupported source, not a worker crash and never proof that policy is
        # unconfigured. The query remains read-only and fixed to one class.
        try {
            @(Get-CimInstance -Namespace 'Root\cimv2\mdm\dmmap' `
                -ClassName 'MDM_DeviceManageability_Provider01_01' -ErrorAction Stop).Count -gt 0
        }
        catch {
            $providerState='Unavailable';$providerReasonCode='POLICY.MDM_PROVIDER_QUERY_UNAVAILABLE'
            if ($_.Exception -is [UnauthorizedAccessException] -or
                ($_.Exception.HResult -band 0xffff) -eq 5 -or
                ($_.Exception -is [Microsoft.Management.Infrastructure.CimException] -and
                    $_.Exception.NativeErrorCode -eq [Microsoft.Management.Infrastructure.NativeErrorCode]::AccessDenied)) {
                $providerState='Denied';$providerReasonCode='POLICY.MDM_PROVIDER_QUERY_DENIED'
            }
            $null
        }
    }
    Complete-SystemSource
    function Read-AppLockerCsp {
        # These five inbox classes are local-system partition metadata. Never
        # query Policy, CodeIntegrity, enterprise data protection, or rule XML.
        if ([bool] $configuration.validationFixture) {
            return @{state='Complete';reasonCode='';collections=@()}
        }
        $collections=[Collections.Generic.List[object]]::new();$states=@()
        foreach($definition in @(
            @('Exe','MDM_AppLocker_ApplicationLaunchRestrictions01_EXE03'),
            @('Dll','MDM_AppLocker_DLL03'),@('Msi','MDM_AppLocker_MSI03'),
            @('Script','MDM_AppLocker_Script03'),@('Appx','MDM_AppLocker_ApplicationLaunchRestrictions01_StoreApps03')
        )){
            try {
                $items=@(Get-CimInstance -Namespace 'Root\cimv2\mdm\dmmap' -ClassName $definition[1] -Property EnforcementMode -ErrorAction Stop)
                if($items.Count -gt 8){$states+='Partial';continue}
                $modes=@(@(foreach($item in $items){
                    $property=$item.PSObject.Properties['EnforcementMode']
                    if($null -eq $property -or $null -eq $property.Value -or $property.Value -ceq ''){throw [IO.EndOfStreamException]::new()}
                    if($property.Value -isnot [string] -or $property.Value -cnotin @('Enabled','AuditOnly','NotConfigured')){throw [IO.InvalidDataException]::new()}
                    $property.Value
                })|Select-Object -Unique)
                if($modes.Count -gt 1){$states+='Partial';continue}
                if($modes.Count){$collections.Add(@{ruleCollection=$definition[0];enforcementMode=$modes[0]})}
                $states+='Complete'
            } catch {
                if($_.Exception -is [IO.InvalidDataException]){$states+='Malformed'}
                elseif($_.Exception -is [IO.EndOfStreamException]){$states+='Unavailable'}
                elseif($_.Exception -is [PlatformNotSupportedException]){$states+='Unsupported'}
                else{$states+=[string](Get-PolicyQueryFailureClassification -Exception $_.Exception).State}
            } finally { Complete-SystemSource }
        }
        $unique=@($states|Select-Object -Unique)
        $state=if($unique.Count -eq 1){$unique[0]}else{'Partial'}
        @{state=$state;reasonCode=if($state -eq 'Complete'){''}else{"POLICY.APPLOCKER_CSP_$($state.ToUpperInvariant())"};collections=@($collections)}
    }
    $appLockerCsp=Read-AppLockerCsp
    $policyResults = Read-MdmPolicyCatalog -ProviderAvailable $providerAvailable `
        -ProviderState $providerState
    if ([string] $configuration.workerFault -eq 'DuplicatePolicyFields') {
        $policyResults.fields = @(
            $policyResults.fields[0], $policyResults.fields[0],
            $policyResults.fields[0], $policyResults.fields[0]
        )
    }
    elseif ([string] $configuration.workerFault -eq 'UnknownPolicyCatalog') {
        $policyResults.catalogId = 'catalog:policy-csp-result.unapproved/1.0.0'
    }
    elseif ([string] $configuration.workerFault -eq 'ContradictoryPolicyResult') {
        # The hostile fixture preserves an otherwise valid catalog while
        # claiming that provider discovery observed absence.
        $providerAvailable = $false
    }
    $result = [pscustomobject][ordered]@{
        kind = 'SystemPlanResult'
        contractVersion = '1.0.0'
        nonce = [string] $configuration.nonce
        planDigest = [string] $configuration.planDigest
        phaseId = $phaseId
        executionContext = if ($isLocalSystem) { 'LocalSystem' } else { 'Synthetic' }
        operations = @([pscustomobject][ordered]@{
            operationId = 'op:windows.mdm-bridge.device-manageability'
            state = 'Completed'
            providerState = $providerState
            providerReasonCode = $providerReasonCode
            providerAvailable = $providerAvailable
            policyCatalogId = [string] $policyResults.catalogId
            fields = @($policyResults.fields)
            appLockerCsp = $appLockerCsp
        })
    }
    Write-SystemFrame -Stream $pipe -Json ($result | ConvertTo-Json -Compress -Depth 7) `
        -MaximumBytes ([int] $configuration.maximumBytes) -Token ([System.Threading.CancellationToken]::None)
}
finally {
    if ($null -ne $proof) { $proof.Dispose() }
    if ($null -ne $pipe) { $pipe.Dispose() }
    $deadline.Dispose()
}
'@
    @($source -split "\r?\n" | Where-Object { $_ -notmatch '^\s*(?:#|//)' -and -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() }) -join "`n"
}

function New-SystemCollectionPlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $PreparationPlan,
        [Parameter(Mandatory)] [string] $PreparationPlanDigest
    )

    $policy = Get-SystemCollectionPlanPolicy
    $convertToJsonCommand = $ExecutionContext.InvokeCommand.GetCommand(
        'ConvertTo-Json', [System.Management.Automation.CommandTypes]::Cmdlet
    )
    if ($null -eq $convertToJsonCommand -or
        (Get-ObjectDigest -Value $PreparationPlan -ConvertToJsonCommand $convertToJsonCommand) -ne
            $PreparationPlanDigest -or
        $PreparationPlan.release -ne $policy.release -or
        $PreparationPlan.privilege.privilegedOperationsFrozen -ne $true) {
        throw 'The approved Preparation Plan is not an eligible SYSTEM plan source.'
    }
    $systemOperations = @($PreparationPlan.privilege.privilegedOperations |
        Where-Object context -eq 'LocalSystem')
    if ($systemOperations.Count -ne 1 -or
        $systemOperations[0].operationId -ne 'observe-mdm-system-context') {
        throw 'The Preparation Plan does not contain the exact release SYSTEM operation.'
    }

    $plan = [pscustomobject][ordered]@{
        recordType = 'win-pcinfo.system-collection-plan'
        contractVersion = '1.0.0'
        release = [string] $policy.release
        policyId = [string] $policy.policyId
        preparationPlanDigest = $PreparationPlanDigest
        phaseId = "system-phase:$([System.Guid]::NewGuid().ToString('N'))"
        operations = @([pscustomobject][ordered]@{
            operationId = [string] $policy.operations[0].operationId
            parameters = [pscustomobject][ordered]@{
                queryKind = [string] $policy.operations[0].parameters.queryKind.const
            }
        })
    }
    [pscustomobject][ordered]@{
        Plan = $plan
        Digest = Get-ObjectDigest -Value $plan -ConvertToJsonCommand $convertToJsonCommand
    }
}

function Get-SystemCollectionPlanValidationReason {
    param([Parameter(Mandatory)] $Plan, [Parameter(Mandatory)] $Policy)

    $names = @($Plan.PSObject.Properties.Name)
    if ($names.Count -ne 7 -or @($names | Sort-Object -Unique).Count -ne 7 -or
        $Plan.recordType -ne 'win-pcinfo.system-collection-plan' -or
        $Plan.contractVersion -ne '1.0.0' -or $Plan.release -ne $Policy.release -or
        $Plan.policyId -ne $Policy.policyId -or
        [string]::IsNullOrWhiteSpace([string] $Plan.preparationPlanDigest) -or
        [string]::IsNullOrWhiteSpace([string] $Plan.phaseId) -or
        @($Plan.operations).Count -ne 1) {
        return 'SYSTEM.PLAN_INTEGRITY_INVALID'
    }
    $operation = $Plan.operations[0]
    $operationNames = @($operation.PSObject.Properties.Name)
    if ($operationNames.Count -ne 2 -or
        @($operationNames | Sort-Object -Unique).Count -ne 2 -or
        $operation.operationId -ne $Policy.operations[0].operationId) {
        return 'SYSTEM.OPERATION_INVALID'
    }
    $parameterNames = @($operation.parameters.PSObject.Properties.Name)
    if ($parameterNames.Count -ne 1 -or $parameterNames[0] -ne 'queryKind' -or
        $operation.parameters.queryKind -ne $Policy.operations[0].parameters.queryKind.const -or
        [System.Text.Encoding]::UTF8.GetByteCount([string] $operation.parameters.queryKind) -gt
            [int] $Policy.operations[0].parameters.queryKind.maximumUtf8Bytes) {
        return 'SYSTEM.PARAMETERS_INVALID'
    }
    ''
}

function Get-SystemPolicyResultFieldDefinitions {
    param([Parameter(Mandatory)] $Policy)

    $definitions = [Collections.Generic.List[object]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($catalog in @($Policy.operations[0].policyResultCatalogs)) {
        foreach ($field in @($catalog.resultFields)) {
            if (-not $seen.Add([string] $field.fieldId)) { continue }
            $definitions.Add([pscustomobject][ordered]@{
                catalogId = [string] $catalog.catalogId
                minimumBuildNumber = [int] $catalog.minimumBuildNumber
                maximumBuildNumber = [int] $catalog.maximumBuildNumber
                fieldId = [string] $field.fieldId
                scopeId = [string] $field.scopeId
                className = [string] $field.className
                parentId = [string] $field.parentId
                instanceId = [string] $field.instanceId
                propertyName = [string] $field.propertyName
                valueType = [string] $field.valueType
                minimumValue = [int] $field.minimumValue
                maximumValue = [int] $field.maximumValue
            })
        }
    }
    @($definitions)
}

function Test-SystemAppLockerCspResult {
    param($Result)
    try {
        if((@($Result.PSObject.Properties.Name|Sort-Object)-join '|') -ne 'collections|reasonCode|state' -or
            $Result.state -cnotin @('Complete','Partial','Unavailable','Unsupported','Denied','Malformed') -or
            $Result.collections -isnot [Array] -or $Result.collections.Count -gt 5 -or
            $Result.reasonCode -cne $(if($Result.state -ceq 'Complete'){''}else{"POLICY.APPLOCKER_CSP_$($Result.state.ToUpperInvariant())"}) -or
            ($Result.state -cnotin @('Complete','Partial') -and $Result.collections.Count)){return $false}
        $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach($item in $Result.collections){
            if((@($item.PSObject.Properties.Name|Sort-Object)-join '|') -ne 'enforcementMode|ruleCollection' -or
                $item.ruleCollection -cnotin @('Exe','Dll','Msi','Script','Appx') -or
                $item.enforcementMode -cnotin @('NotConfigured','Enabled','AuditOnly') -or -not $seen.Add($item.ruleCollection)){return $false}
        }
        $true
    } catch {$false}
}

function New-SystemPrivatePolicyCspResults {
    param(
        [Parameter(Mandatory)] $Policy,
        [Parameter()] [string] $CatalogId = '',
        [Parameter()] [string] $State = 'Unavailable',
        [Parameter()] [string] $ReasonCode = 'SYSTEM.PRIVATE_POLICY_CSP_UNAVAILABLE'
    )

    [pscustomobject][ordered]@{
        catalogId = $CatalogId
        appLockerCsp = [pscustomobject]@{state=$State;reasonCode=$ReasonCode;collections=@()}
        fields = @(Get-SystemPolicyResultFieldDefinitions -Policy $Policy | ForEach-Object {
            [pscustomobject][ordered]@{
                fieldId = [string] $_.fieldId
                scopeId = [string] $_.scopeId
                state = $State
                reasonCode = $ReasonCode
                valueState = 'ObservedAbsent'
                value = $null
            }
        })
    }
}

function Copy-SystemCollectionPublicResult {
    param([Parameter(Mandatory)] $SystemResult)

    $public = $SystemResult | ConvertTo-Json -Depth 30 | ConvertFrom-Json -Depth 30
    if ($public.PSObject.Properties['PrivatePolicyCspResults']) {
        $public.PSObject.Properties.Remove('PrivatePolicyCspResults')
    }
    $public
}

function Test-SystemPolicyIntegralValue {
    param([Parameter()] $Value, [int] $Minimum, [int] $Maximum)

    if ($null -eq $Value -or $Value -is [bool]) { return $false }
    if ($Value.GetType() -notin @(
            [byte], [sbyte], [int16], [uint16], [int32], [uint32], [int64], [uint64]
        )) { return $false }
    $number = [decimal] $Value
    $number -ge $Minimum -and $number -le $Maximum
}

function New-SystemCollectorResult {
    param(
        [Parameter(Mandatory)] $Policy,
        [Parameter(Mandatory)] $Plan,
        [Parameter(Mandatory)] [string] $PlanDigest,
        [Parameter(Mandatory)] [string] $State,
        [Parameter(Mandatory)] [string] $ReasonCode,
        [Parameter(Mandatory)] [string] $CoverageState,
        [Parameter(Mandatory)] [string] $ObservedExecutionContext,
        [Parameter(Mandatory)] [bool] $LocalSystemIdentityVerified,
        [Parameter(Mandatory)] [bool] $CleanupVerified,
        [Parameter(Mandatory)] [bool] $TaskAbsent,
        [Parameter(Mandatory)] [bool] $PipeAbsent,
        [Parameter(Mandatory)] [bool] $WorkerTreeAbsent,
        [Parameter()] [AllowNull()] [Nullable[bool]] $ProviderAvailable,
        [Parameter()] $PrivatePolicyCspResults,
        [Parameter()] [bool] $AssessmentEvidenceCrossed = $false,
        [Parameter()] [int] $CleanupRetries = 0,
        [Parameter()] [bool] $RunIntegrityCompromised = $false,
        [Parameter()] [Nullable[System.DateTimeOffset]] $StartedAt,
        [Parameter()] [Nullable[System.DateTimeOffset]] $CompletedAt,
        [Parameter()] [Nullable[System.DateTimeOffset]] $CollectedAt
    )

    $runId = [System.Guid]::NewGuid().ToString('N')
    $effectiveStartedAt = if ($null -ne $StartedAt) {
        [System.DateTimeOffset] $StartedAt
    }
    else { [System.DateTimeOffset]::UtcNow }
    $effectiveCompletedAt = if ($null -ne $CompletedAt) {
        [System.DateTimeOffset] $CompletedAt
    }
    else { [System.DateTimeOffset]::UtcNow }
    $effectiveCollectedAt = if ($null -ne $CollectedAt) {
        [System.DateTimeOffset] $CollectedAt
    }
    else { $effectiveCompletedAt }
    $operation = $Policy.operations[0]
    $coverageId = "coverage:mdm-system:$runId"
    $observationId = "observation:mdm-provider:$runId"
    $provenanceId = "provenance:mdm-system:$runId"
    $diagnosticId = "diagnostic:system-collection:$runId"
    $hasObservation = $null -ne $ProviderAvailable
    $observationIds = if ($hasObservation) { @($observationId) } else { @() }
    $diagnosticIds = if ($hasObservation) { @() } else { @($diagnosticId) }
    $observations = if ($hasObservation) {
        @([pscustomobject][ordered]@{
            observationId = $observationId
            fieldId = [string] $operation.result.fieldId
            subjectId = [string] $operation.subjectIds[0]
            provenanceId = $provenanceId
            valueState = 'ObservedValue'
            value = [bool] $ProviderAvailable
        })
    }
    else { @() }
    $provenance = if ($hasObservation) {
        @([pscustomobject][ordered]@{
            provenanceId = $provenanceId
            fieldId = [string] $operation.result.fieldId
            subjectId = [string] $operation.subjectIds[0]
            sourceId = [string] $operation.source.sourceId
            collectorId = [string] $operation.collectorId
            collectorVersion = [string] $operation.collectorVersion
            executionContext = $ObservedExecutionContext
            collectedAt = $effectiveCollectedAt.ToString(
                'o', [System.Globalization.CultureInfo]::InvariantCulture
            )
            sourceLocale = 'und'
        })
    }
    else { @() }
    $diagnostics = if ($hasObservation) { @() } else {
        @([pscustomobject][ordered]@{
            diagnosticId = $diagnosticId
            scopeId = [string] $operation.intendedScopeIds[0]
            phase = if ($State -eq 'CleanupIncomplete') { 'Cleanup' } else { 'Collection' }
            reasonCode = $ReasonCode
            operatorMessageId = 'system.collection.unavailable'
        })
    }

    [pscustomobject][ordered]@{
        recordType = 'win-pcinfo.system-collection-phase'
        contractVersion = '1.0.0'
        state = $State
        reasonCode = $ReasonCode
        planDigest = $PlanDigest
        collectorResult = [pscustomobject][ordered]@{
            Envelope = [pscustomobject][ordered]@{
                envelopeId = "envelope:mdm-system:$runId"
                collectorId = [string] $operation.collectorId
                collectorVersion = [string] $operation.collectorVersion
                operationId = [string] $operation.operationId
                intendedScopeIds = @($operation.intendedScopeIds)
                subjectIds = @($operation.subjectIds)
                startedAt = $effectiveStartedAt.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
                completedAt = $effectiveCompletedAt.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
                # No SYSTEM source executed before activation. The envelope
                # records the coordinator's denied attempt; activation keeps
                # its separate NotStarted state and carries no observations.
                executionContext = if ($ObservedExecutionContext -eq 'NotStarted') {
                    if (Test-SystemCollectionAdministrator) { 'Administrator' } else { 'StandardUser' }
                } else { $ObservedExecutionContext }
                attempts = 1
                observationIds = @($observationIds)
                coverageIds = @($coverageId)
                diagnosticIds = @($diagnosticIds)
            }
            Provenance = $provenance
            Observations = $observations
            Coverage = @([pscustomobject][ordered]@{
                coverageId = $coverageId
                scopeId = [string] $operation.intendedScopeIds[0]
                state = $CoverageState
                reasonCode = if ($CoverageState -eq 'Complete') { 'COLLECTION.COMPLETE' } else { $ReasonCode }
                observationIds = @($observationIds)
                diagnosticIds = @($diagnosticIds)
            })
            Diagnostics = $diagnostics
        }
        activation = [pscustomobject][ordered]@{
            requiredExecutionContext = 'LocalSystem'
            observedExecutionContext = $ObservedExecutionContext
            localSystemIdentityVerified = $LocalSystemIdentityVerified
            mechanism = if ($ObservedExecutionContext -eq 'Synthetic') { 'SyntheticDirect' } else { 'TransientTaskSchedulerCom' }
        }
        channel = [pscustomobject][ordered]@{
            oneInstance = $true
            aclProtected = $true
            peerProcessVerified = $AssessmentEvidenceCrossed
            peerArtifactVerified = $AssessmentEvidenceCrossed
            planSchemaValidated = $AssessmentEvidenceCrossed
            assessmentEvidenceCrossed = $AssessmentEvidenceCrossed
        }
        cleanup = [pscustomobject][ordered]@{
            verified = $CleanupVerified
            workerTreeAbsent = $WorkerTreeAbsent
            taskAbsent = $TaskAbsent
            pipeAbsent = $PipeAbsent
            retries = $CleanupRetries
        }
        standardUserWorkMayContinue = -not $RunIntegrityCompromised -and $State -notin @('Cancelled', 'CleanupIncomplete')
        runIntegrityCompromised = $RunIntegrityCompromised
        validation = [pscustomobject][ordered]@{
            mode = if ($ObservedExecutionContext -eq 'Synthetic') { 'SyntheticUnelevated' } else { 'ControlledClient' }
            environmentalLimitation = if ($ObservedExecutionContext -eq 'Synthetic') {
                [pscustomobject][ordered]@{
                    state = 'NotStarted'
                    reasonCode = 'SYSTEM.LIVE_ACTIVATION_VALIDATION_UNAVAILABLE'
                    remediation = 'Run the exact generated candidate on an approved disposable or controlled Windows client and record a sanitized LocalSystem validation result.'
                }
            }
            else { $null }
        }
        PrivatePolicyCspResults = if ($null -ne $PrivatePolicyCspResults) {
            $PrivatePolicyCspResults
        }
        else {
            New-SystemPrivatePolicyCspResults -Policy $Policy -State $CoverageState -ReasonCode $ReasonCode
        }
    }
}

function New-SystemCollectionStoppedResult {
    param(
        [Parameter(Mandatory)] [string] $State,
        [Parameter(Mandatory)] [string] $ReasonCode,
        [Parameter(Mandatory)] [string] $CoverageState,
        [Parameter(Mandatory)] [hashtable] $Context,
        [Parameter()] [bool] $RunIntegrityCompromised = $false
    )

    # Pre-activation failures all share the same important absence proof: no
    # task, worker, pipe, or temporary object was created. Centralizing that
    # tuple makes it difficult for one rejection branch to accidentally claim a
    # different cleanup or execution-context fact.
    $startedAt = if ($Context.ContainsKey('StartedAt')) {
        [System.DateTimeOffset] $Context.StartedAt
    }
    else { [System.DateTimeOffset]::UtcNow }
    New-SystemCollectorResult -Policy $Context.Policy -Plan $Context.Plan `
        -PlanDigest $Context.PlanDigest -State $State -ReasonCode $ReasonCode `
        -CoverageState $CoverageState `
        -ObservedExecutionContext $Context.ObservedExecutionContext `
        -LocalSystemIdentityVerified $false -CleanupVerified $true `
        -TaskAbsent $true -PipeAbsent $true -WorkerTreeAbsent $true `
        -RunIntegrityCompromised $RunIntegrityCompromised -StartedAt $startedAt
}

function Get-SystemAssessmentContractDefinition {
    param(
        [Parameter(Mandatory)] $Policy,
        [Parameter(Mandatory)] $ConvertFromJsonCommand
    )

    $base = (Get-EmbeddedAssessmentContractSet `
        -ConvertFromJsonCommand $ConvertFromJsonCommand).Definition
    $operation = $Policy.operations[0]
    [pscustomobject][ordered]@{
        contractVersion = [string] $base.contractVersion
        schemaDraft = [string] $base.schemaDraft
        requiredFeatures = @($base.requiredFeatures)
        limits = $base.limits
        fieldDefinitions = @([pscustomobject][ordered]@{
            fieldId = [string] $operation.result.fieldId
            source = [pscustomobject][ordered]@{
                sourceId = [string] $operation.source.sourceId
            }
            valueType = [string] $operation.result.valueType
            bounds = [pscustomobject][ordered]@{
                maximumUtf8Bytes = 5 # UTF-8 bytes in "False", the longest Boolean spelling.
                maximumOccurrencesPerSubject = [int] $operation.result.maximumObservations
            }
        })
        scopeDefinitions = @([pscustomobject][ordered]@{
            scopeId = [string] $operation.intendedScopeIds[0]
            profileIds = @('profile:synthetic-contract-tracer')
            fieldIds = @([string] $operation.result.fieldId)
            collectorIds = @([string] $operation.collectorId)
        })
    }
}

function New-SystemAssessmentRecord {
    param([Parameter(Mandatory)] $SystemResult)

    if ($SystemResult.state -ne 'Completed' -or
        @($SystemResult.collectorResult.Observations).Count -ne 1 -or
        @($SystemResult.collectorResult.Provenance).Count -ne 1) {
        throw 'Only a completed SYSTEM collector result can form an Assessment Record.'
    }
    $envelope = $SystemResult.collectorResult.Envelope
    $observation = $SystemResult.collectorResult.Observations[0]
    $provenance = $SystemResult.collectorResult.Provenance[0]
    $coverageSource = $SystemResult.collectorResult.Coverage[0]
    $runId = "run:system:$([System.Guid]::NewGuid().ToString('N'))"
    $coverage = [pscustomobject][ordered]@{
        coverageId = [string] $coverageSource.coverageId
        scopeId = [string] $coverageSource.scopeId
        state = 'Complete'
        observationIds = @($coverageSource.observationIds)
        diagnosticIds = @()
    }
    [pscustomobject][ordered]@{
        recordType = 'win-pcinfo.assessment-record'
        contractVersion = '1.0.0'
        requiredFeatures = @(
            'closed-scope-coverage'
            'evidence-references'
            'prohibited-material-omission'
        )
        run = [pscustomobject][ordered]@{
            runId = $runId
            outcome = 'Completed'
            validationFixture = [string] $envelope.executionContext -eq 'Synthetic'
        }
        subjects = @([pscustomobject][ordered]@{
            subjectId = [string] $envelope.subjectIds[0]
            kind = 'Device'
        })
        provenance = @($provenance)
        observations = @($observation)
        coverage = @($coverage)
        diagnostics = @()
        collectorResults = @($envelope)
        findings = @([pscustomobject][ordered]@{
            findingId = "finding:mdm-provider:$($runId.Substring(11))"
            ruleId = 'rule:mdm-provider-observed/1.0.0'
            targetSubjectId = [string] $observation.subjectId
            outcome = 'Informational'
            evidenceReferences = @([pscustomobject][ordered]@{
                observationId = [string] $observation.observationId
                fieldId = [string] $observation.fieldId
                subjectId = [string] $observation.subjectId
            })
        })
        recommendations = @()
        recommendationRelationships = @()
    }
}

function Get-SystemAssessmentRecordValidationReason {
    param(
        [Parameter(Mandatory)] $Record,
        [Parameter(Mandatory)] $Policy,
        [Parameter(Mandatory)] $ConvertFromJsonCommand,
        [Parameter(Mandatory)] $ConvertToJsonCommand,
        [Parameter(Mandatory)] $TestJsonCommand
    )

    $embedded = Get-EmbeddedAssessmentContractSet `
        -ConvertFromJsonCommand $ConvertFromJsonCommand
    $json = & $ConvertToJsonCommand -InputObject $Record -Compress -Depth 30
    if (-not (& $TestJsonCommand -Json $json `
        -Schema $embedded.AssessmentRecordSchema -ErrorAction SilentlyContinue)) {
        return 'CONTRACT.SCHEMA_INVALID'
    }
    $definition = Get-SystemAssessmentContractDefinition -Policy $Policy `
        -ConvertFromJsonCommand $ConvertFromJsonCommand
    # Evaluate the same wire representation that passed the schema. In-memory
    # DateTime values serialize canonically but a culture-dependent string cast
    # is not that representation; keep JSON timestamp strings intact here too.
    $wireRecord = & $ConvertFromJsonCommand -InputObject $json -Depth 30 -DateKind String
    Get-AssessmentRecordSemanticReason -Record $wireRecord -ContractDefinition $definition
}

function Test-SystemCollectionAdministrator {
    try {
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
        $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch { $false }
}

function Get-SystemCollectionFailureDisposition {
    param(
        [Parameter(Mandatory)] [string] $FailureStage,
        [Parameter(Mandatory)] [System.Exception] $Exception,
        [Parameter()] [bool] $WorkerExited = $false,
        [Parameter()] [bool] $WorkerLossExpected = $false
    )

    if ($FailureStage -eq 'ACTIVATION') {
        $denied = $Exception -is [System.UnauthorizedAccessException] -or
            ($Exception -is [System.Runtime.InteropServices.COMException] -and
                $Exception.HResult -eq -2147024891)
        return [pscustomobject][ordered]@{
            state = 'Unavailable'
            reasonCode = if ($denied) { 'SYSTEM.ACTIVATION_DENIED' } else { 'SYSTEM.ACTIVATION_FAILED' }
            coverageState = if ($denied) { 'Denied' } else { 'Unavailable' }
            runIntegrityCompromised = $false
        }
    }
    if ($FailureStage -eq 'RESULT_READ' -and ($WorkerLossExpected -or $WorkerExited)) {
        return [pscustomobject][ordered]@{
            state = 'Failed'
            reasonCode = 'SYSTEM.WORKER_LOST'
            coverageState = 'Failed'
            runIntegrityCompromised = $false
        }
    }
    # Once a complete frame exists, any JSON or closed-schema rejection means
    # the authenticated endpoint violated the protocol. Before authentication,
    # an unknown client/channel failure is equally unconfined. Both fail the
    # run's integrity instead of being laundered into an ordinary source gap.
    [pscustomobject][ordered]@{
        state = 'IntegrityFailed'
        reasonCode = 'SYSTEM.CHANNEL_INTEGRITY_FAILED'
        coverageState = 'Failed'
        runIntegrityCompromised = $true
    }
}

function Invoke-SystemActivationWorker {
    param($Stream, $Configuration, [string]$InitiatingSid, [Threading.CancellationToken]$Token)
    $proof=$null; $proofPin=$null; $proofWorker=$null
    $activation=$null; $syntheticWorker=$null; $taskName=''; $cleanup=$null
    $cleanupUnverified=$false
    $activationAuthorized=$false; $failureReason='None'
    try {
        $json=Read-Frame -Stream $Stream -MaximumBytes 16384 -Token $Token
        if ($json -ceq '{"kind":"SkipSystemPlan"}') { return }
        $document=[Text.Json.JsonDocument]::Parse($json)
        try {
            $root=$document.RootElement
            $names=@($root.EnumerateObject() | ForEach-Object Name)
            if ($names.Count -ne 2 -or @($names|Sort-Object -Unique).Count -ne 2 -or
                $root.GetProperty('kind').GetString() -cne 'ActivateSystemPlan') { throw 'Invalid SYSTEM activation frame.' }
            $properties=@($root.GetProperty('configuration').EnumerateObject() | ForEach-Object Name)
            if ($properties.Count -ne 12 -or @($properties|Sort-Object -Unique).Count -ne 12) { throw 'Invalid SYSTEM activation parameters.' }
        } finally { $document.Dispose() }
        $request=$json|ConvertFrom-Json -Depth 5
        $settings=$request.configuration
        foreach ($field in @('maximumBytes','deadlineMilliseconds','coordinatorProcessId','brokerProcessId')) {
            if ($settings.$field -isnot [int] -and $settings.$field -isnot [long]) { throw 'SYSTEM activation requires typed integers.' }
        }
        $source=(Get-SystemCollectionWorkerSource).Replace("`r`n","`n").Replace("`r","`n")
        $sourceDigest=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($source))).ToLowerInvariant()
        if ($settings.nonce -isnot [string] -or $settings.nonce -cnotmatch '^[0-9a-f]{64}$' -or
            $settings.pipe -cne ('WINPCInfo-SystemCollection-v1-'+$settings.nonce.Substring(0,32)) -or
            $settings.jobName -cne ('Global\WINPCInfo-SystemCollection-v1-'+$settings.nonce.Substring(0,32)) -or
            $settings.maximumBytes -isnot [long] -and $settings.maximumBytes -isnot [int] -or
            $settings.maximumBytes -ne 8192 -or $settings.deadlineMilliseconds -le 0 -or $settings.deadlineMilliseconds -gt 300000 -or
            $settings.coordinatorProcessId -ne $Configuration.coordinatorProcessId -or $settings.brokerProcessId -ne $PID -or
            $settings.executableSha256 -cne $Configuration.executableSha256 -or
            $settings.workerPayloadSha256 -cne $sourceDigest -or
            $settings.planDigest -cne $Configuration.systemPlanDigest -or
            $settings.validationFixture -isnot [bool] -or $settings.validationFixture -ne $Configuration.validationFixture -or
            $settings.workerFault -notin @('','Lost','Wait','DuplicatePolicyFields','UnknownPolicyCatalog',
                'AmbiguousPolicyInstances','MalformedPolicyValue','UnsupportedFutureBuild','ProviderQueryFailure',
                'ProviderObservedAbsent','EmptyPolicyInstances','PolicyQueryFailure','PolicyClassUnsupported','ContradictoryPolicyResult')) {
            throw 'SYSTEM activation is outside the frozen plan.'
        }
        if (-not $Configuration.validationFixture -and ($settings.workerFault -ne '' -or $settings.deadlineMilliseconds -ne 300000)) { throw 'Synthetic SYSTEM fault in live phase.' }
        $taskName='WINPCInfo-SystemCollection-v1-'+$settings.nonce.Substring(0,32)
        $encoded=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($settings|ConvertTo-Json -Compress -Depth 5)))
        $launchSource=$source.Replace('__SYSTEM_WORKER_CONFIGURATION__',$encoded)
        $encodedWorker=ConvertTo-PrivilegedCollectionEncodedCommand -Source $launchSource
        $executable=Join-Path $PSHOME 'pwsh.exe'
        $activationSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        Initialize-CollectionPeerNativeType
        $security=[IO.Pipes.PipeSecurity]::new()
        $security.SetSecurityDescriptorSddlForm("D:P(A;;GA;;;$activationSid)(A;;GA;;;SY)")
        $proof=[IO.Pipes.NamedPipeServerStreamAcl]::Create(($settings.pipe+'-proof'),[IO.Pipes.PipeDirection]::In,
            1,[IO.Pipes.PipeTransmissionMode]::Byte,[IO.Pipes.PipeOptions]::Asynchronous,256,256,
            $security,[IO.HandleInheritability]::None,[IO.Pipes.PipeAccessRights]0)
        $connection=$proof.WaitForConnectionAsync($Token)
        Write-Frame -Stream $Stream -Json (@{kind='SystemActivationReady';activationSid=$activationSid}|ConvertTo-Json -Compress) -MaximumBytes 16384 -Token $Token
        # The initiating coordinator must durably record intent before a task
        # can be registered. Neither its journal nor package path crosses IPC.
        if ((Read-Frame -Stream $Stream -MaximumBytes 16384 -Token $Token) -cne '{"kind":"SystemActivationAuthorized"}') { throw 'SYSTEM intent was not recorded.' }
        $activationAuthorized=$true
        if ($Configuration.validationFixture) {
            $start=[Diagnostics.ProcessStartInfo]::new($executable)
            $start.UseShellExecute=$false; $start.CreateNoWindow=$true; $start.WorkingDirectory=$PSHOME
            foreach ($arg in @('-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',$encodedWorker)) { $start.ArgumentList.Add($arg) }
            $start.Environment.Clear(); $start.Environment['SystemRoot']=[Environment]::GetFolderPath('Windows')
            $syntheticWorker=[Diagnostics.Process]::Start($start)
            $workerId=$syntheticWorker.Id
        } else {
            $activation=Start-SystemCollectionTransientTask -TaskName $taskName -Executable $executable `
                -EncodedWorker $encodedWorker -WorkingDirectory $PSHOME -InitiatingSid $InitiatingSid
            # EnginePID identifies the scheduler engine, not necessarily its
            # executable action. The coordinator admits the kernel pipe peer
            # using its exact Job, identification SID and approved image.
            $workerId=0
        }
        Write-Frame -Stream $Stream -Json (@{kind='SystemActivated';workerProcessId=$workerId}|ConvertTo-Json -Compress) -MaximumBytes 16384 -Token $Token
        $next=Read-Frame -Stream $Stream -MaximumBytes 16384 -Token $Token
        if ($next -ceq '{"kind":"VerifySystemPeer"}') {
            # Only the kernel supplies a PID. The request accepts no target, path or handle.
            # The worker already flushed this one bounded frame before its main hello.
            $receipt=[Threading.CancellationTokenSource]::CreateLinkedTokenSource($Token)
            try {
                $receipt.CancelAfter(2000)
                $null=$connection.WaitAsync($receipt.Token).GetAwaiter().GetResult()
                if ((Read-Frame -Stream $proof -MaximumBytes 128 -Token $receipt.Token) -cne $settings.nonce) {
                    throw 'Wrong SYSTEM proof.'
                }
                $proofWorker=Get-SystemCollectionPinnedPeer -Server $proof -ExpectedExecutable $executable `
                    -ExpectedDigest $settings.executableSha256 -ExpectedProcessId $workerId `
                    -ExpectedSid $(if ($Configuration.validationFixture) { $activationSid } else { 'S-1-5-18' }) `
                    -IdentityHandle ([ref]$proofPin)
                $reply=@{kind='SystemPeerVerified';workerProcessId=$proofWorker.Id;nonce=$settings.nonce;planDigest=$settings.planDigest}
            }
            catch {
                $errorCode=0
                $native=$_.Exception.GetBaseException()
                if ($native -is [ComponentModel.Win32Exception]) { $errorCode=$native.NativeErrorCode }
                $reply=@{kind='SystemPeerRejected';step=[string]$_.Exception.Data['SystemPeerStep'];code=$errorCode}
            }
            finally { $receipt.Dispose() }
            Write-Frame -Stream $Stream -Json ($reply|ConvertTo-Json -Compress) -MaximumBytes 16384 -Token $Token
            $next=Read-Frame -Stream $Stream -MaximumBytes 16384 -Token $Token
        }
        if ($next -cne '{"kind":"ReleaseSystemPlan"}') { throw 'Invalid SYSTEM release frame.' }
    }
    catch {
        $cleanupUnverified=$_.Exception.Data.Contains('SystemTaskCleanupUnverified')
        $failureReason=if (-not $activationAuthorized) { 'ProtocolRejected' }
            elseif ($_.Exception -is [UnauthorizedAccessException] -or $_.Exception.HResult -eq -2147024891) { 'ActivationDenied' }
            else { 'ActivationFailed' }
    }
    finally {
        if ($null -ne $proof) { $proof.Dispose() }
        if ($null -ne $syntheticWorker) {
            if (-not $syntheticWorker.HasExited) { $syntheticWorker.Kill($true) }
            $absent=$syntheticWorker.WaitForExit(2000); $syntheticWorker.Dispose()
            $cleanup=[pscustomobject]@{Absent=$absent;Retries=0;InstanceAbsent=$absent;EngineProcessAbsent=$absent}
        } elseif ($null -eq $activation) {
            $cleanup=[pscustomobject]@{Absent=$true}
        } else { $cleanup=Remove-SystemCollectionTransientTask -Activation $activation -TaskName $taskName -MaximumMilliseconds 3000 }
        if ($null -ne $proofPin) {
            try {
                if (-not [WinPCInfo.PrivilegedCollectionPlan.PipePeer]::ConfirmExit($proofPin,$proofWorker.Id)) {
                    $cleanupUnverified=$true
                }
            } catch { $cleanupUnverified=$true }
            finally { $proofPin.Dispose(); $proofWorker.Dispose() }
        }
        if (-not $cleanup.Absent -and $failureReason -eq 'None') {
            $failureReason=if (-not $cleanup.EngineProcessAbsent) { 'Engine' }
                elseif (-not $cleanup.InstanceAbsent) { 'Instance' } else { 'Registration' }
        }
        try { Write-Frame -Stream $Stream -Json (@{kind='SystemReleased';absent=([bool]$cleanup.Absent -and -not $cleanupUnverified);reason=$failureReason}|ConvertTo-Json -Compress) -MaximumBytes 16384 -Token ([Threading.CancellationToken]::None) } catch {}
    }
}

function New-SystemCollectionTaskDefinition {
    param($Service, [string]$TaskName, [string]$Executable, [string]$EncodedWorker, [string]$WorkingDirectory)
    $definition = $service.NewTask(0)
    $definition.RegistrationInfo.Description =
        ('WIN-PCInfo run-owned LocalSystem evidence worker; ' + $TaskName)
    $definition.Principal.UserId = 'SYSTEM'
    $definition.Principal.LogonType = 5 # TASK_LOGON_SERVICE_ACCOUNT
    $definition.Principal.RunLevel = 1 # TASK_RUNLEVEL_HIGHEST
    $definition.Settings.Enabled = $true
    $definition.Settings.Hidden = $true
    $definition.Settings.AllowDemandStart = $true
    $definition.Settings.StartWhenAvailable = $false
    $definition.Settings.DisallowStartIfOnBatteries = $false
    $definition.Settings.StopIfGoingOnBatteries = $false
    $definition.Settings.ExecutionTimeLimit = 'PT1H'
    $definition.Settings.MultipleInstances = 2 # TASK_INSTANCES_IGNORE_NEW
    $action = $definition.Actions.Create(0) # TASK_ACTION_EXEC
    $action.Path = $Executable
    $action.Arguments = "-NoLogo -NoProfile -NonInteractive -EncodedCommand $EncodedWorker"
    $action.WorkingDirectory = $WorkingDirectory
    $definition
}

function Start-SystemCollectionTransientTask {
    param(
        [Parameter(Mandatory)] [string] $TaskName,
        [Parameter(Mandatory)] [string] $Executable,
        [Parameter(Mandatory)] [string] $EncodedWorker,
        [Parameter(Mandatory)] [string] $WorkingDirectory,
        [Parameter(Mandatory)] [string] $InitiatingSid
    )

    if ($TaskName -notmatch '^WINPCInfo-SystemCollection-v1-[0-9a-f]{32}$') {
        throw 'The transient SYSTEM task identity is outside the release-owned namespace.'
    }
    # Task Scheduler is used only as the Windows-owned LocalSystem token
    # broker. The task definition is built in memory from fixed release values:
    # one Microsoft-signed pwsh image and one digest-bound EncodedCommand. No
    # caller command, path, identity, password, trigger, or persistence setting
    # enters this definition. TASK_CREATE (not create-or-update) makes a random
    # name collision fail closed instead of replacing an unrelated task.
    $service = New-Object -ComObject 'Schedule.Service'
    $service.Connect()
    $folder = $service.GetFolder('\')
    $definition = New-SystemCollectionTaskDefinition -Service $service -TaskName $TaskName -Executable $Executable -EncodedWorker $EncodedWorker -WorkingDirectory $WorkingDirectory
    $task = $null
    $runningTask = $null
    $workerSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $journalVariable = Get-Variable -Name AssessmentRunJournalPath -Scope Script -ErrorAction SilentlyContinue
    if ($null -ne $journalVariable -and $journalVariable.Value) {
        # Durable intent precedes the persistent Task Scheduler write. A crash
        # between registration and activation therefore remains recoverable.
        Register-SystemCollectionTaskOwnership -JournalPath $journalVariable.Value -TaskName $TaskName -Definition $definition -ActivationSid $workerSid
    }
    try {
        $taskAccess='D:P'+((@('S-1-5-18',$InitiatingSid,$workerSid)|Sort-Object -Unique|ForEach-Object { "(A;;GA;;;$_)" }) -join '')
        $task = $folder.RegisterTaskDefinition(
            $TaskName, $definition, 2, $null, $null, 5,
            $taskAccess
        ) # TASK_CREATE, TASK_LOGON_SERVICE_ACCOUNT
        # Registration crosses into Task Scheduler's persistent store. Read the
        # accepted definition back before starting it and compare every action
        # and principal fact with the frozen values. The protected task DACL
        # excludes other administrator identities. The remaining trust
        # assumption is the already-approved initiating administrator context
        # and Windows Task Scheduler itself; a mismatch is deleted without run.
        $acceptedDefinition = $task.Definition
        $acceptedAction = $acceptedDefinition.Actions.Item(1)
        $expectedArguments = "-NoLogo -NoProfile -NonInteractive -EncodedCommand $EncodedWorker"
        if ($acceptedDefinition.Actions.Count -ne 1 -or
            $acceptedDefinition.Triggers.Count -ne 0 -or
            [string]$acceptedDefinition.Settings.ExecutionTimeLimit -cne 'PT1H' -or
            -not [string]::Equals(
                [System.IO.Path]::GetFullPath([string] $acceptedAction.Path),
                [System.IO.Path]::GetFullPath($Executable),
                [System.StringComparison]::OrdinalIgnoreCase
            ) -or [string] $acceptedAction.Arguments -ne $expectedArguments -or
            -not [string]::Equals(
                [System.IO.Path]::GetFullPath([string] $acceptedAction.WorkingDirectory),
                [System.IO.Path]::GetFullPath($WorkingDirectory),
                [System.StringComparison]::OrdinalIgnoreCase
            ) -or [string] $acceptedDefinition.Principal.UserId -notin @('SYSTEM', 'S-1-5-18') -or
            [int] $acceptedDefinition.Principal.LogonType -ne 5 -or
            [int] $acceptedDefinition.Principal.RunLevel -ne 1) {
            throw 'The accepted SYSTEM task definition does not match the frozen activation.'
        }
        $runningTask = $task.Run($null)
        [pscustomobject][ordered]@{
            Service = $service
            Folder = $folder
            RegisteredTask = $task
            RunningTask = $runningTask
            InstanceGuid = [string] $runningTask.InstanceGuid
        }
    }
    catch {
        # Registration and activation are not atomic. If Windows accepted the
        # task but could not start it, remove that exact random task before the
        # failure crosses the module interface. Failure to prove deletion is
        # raised to the caller, which reports cleanup uncertainty rather than a
        # harmless activation gap.
        if ($null -ne $task) {
            $partialActivation = [pscustomobject][ordered]@{
                Service = $service
                Folder = $folder
                RegisteredTask = $task
                RunningTask = $runningTask
                InstanceGuid = if ($null -ne $runningTask) {
                    [string] $runningTask.InstanceGuid
                }
                else { '' }
            }
            $cleanup = Remove-SystemCollectionTransientTask -Activation $partialActivation `
                -TaskName $TaskName -MaximumMilliseconds 3000
            if (-not $cleanup.Absent) {
                $_.Exception.Data['SystemTaskCleanupUnverified'] = $true
            }
        }
        throw
    }
}

function Get-SystemCollectionOwnedTaskInstances {
    param([Parameter(Mandatory)] $Activation)

    if ([string]::IsNullOrWhiteSpace([string] $Activation.InstanceGuid)) { return @() }
    try {
        # Our task is hidden. Match only its exact running instance.
        $running = $Activation.Service.GetRunningTasks(1)
        @(
            for ($index = 1; $index -le [int] $running.Count; $index++) {
                $candidate = $running.Item($index)
                if ([string] $candidate.InstanceGuid -eq [string] $Activation.InstanceGuid) {
                    $candidate
                }
            }
        )
    }
    catch {
        # Failure to enumerate the scheduler-owned instance is uncertainty, not
        # absence. Return the originally owned instance so cleanup fails closed.
        @($Activation.RunningTask | Where-Object { $null -ne $_ })
    }
}

function Test-SystemCollectionProcessIdsAbsent {
    param([Parameter(Mandatory)] [AllowEmptyCollection()] [System.Collections.Generic.HashSet[int]] $ProcessIds)

    foreach ($processId in $ProcessIds) {
        $process = $null
        try {
            $process = [System.Diagnostics.Process]::GetProcessById($processId)
            if (-not $process.HasExited) { return $false }
        }
        catch [System.ArgumentException] {}
        catch { return $false }
        finally { if ($null -ne $process) { $process.Dispose() } }
    }
    $true
}

function Remove-SystemCollectionTransientTask {
    param(
        [Parameter()] [AllowNull()] $Activation,
        [Parameter(Mandatory)] [string] $TaskName,
        [Parameter(Mandatory)] [int] $MaximumMilliseconds
    )

    if ($null -eq $Activation) {
        return [pscustomobject][ordered]@{
            Absent = $true; Retries = 0; InstanceAbsent = $true; EngineProcessAbsent = $true
        }
    }
    if ($TaskName -notmatch '^WINPCInfo-SystemCollection-v1-[0-9a-f]{32}$') {
        return [pscustomobject][ordered]@{
            Absent = $false; Retries = 0; InstanceAbsent = $false; EngineProcessAbsent = $false
        }
    }
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $retries = 0
    $deleteAttempts = 0
    $ownedProcessIds = [System.Collections.Generic.HashSet[int]]::new()
    while ($watch.ElapsedMilliseconds -lt $MaximumMilliseconds) {
        $instances = @(Get-SystemCollectionOwnedTaskInstances -Activation $Activation)
        foreach ($instance in $instances) {
            try {
                $engineProcessId = [int] $instance.EnginePID
                if ($engineProcessId -gt 0) { $null = $ownedProcessIds.Add($engineProcessId) }
            }
            catch {}
            try { $instance.Stop() } catch {}
        }
        if ($null -ne $Activation.RunningTask) {
            try {
                $engineProcessId = [int] $Activation.RunningTask.EnginePID
                if ($engineProcessId -gt 0) { $null = $ownedProcessIds.Add($engineProcessId) }
            }
            catch {}
            # IRunningTask.Stop() has no flags. IRegisteredTask.Stop(0)
            # is a different interface and does not identify this instance.
            try { $Activation.RunningTask.Stop() } catch {}
        }
        if ($deleteAttempts -lt 2) {
            try { $Activation.Folder.DeleteTask($TaskName, 0) } catch {}
            $deleteAttempts++
            $retries = [Math]::Max(0, $deleteAttempts - 1)
        }
        $registrationAbsent = $false
        try {
            $null = $Activation.Folder.GetTask($TaskName)
        }
        catch { $registrationAbsent = Test-SystemTaskNotFound -Exception $_.Exception }
        $instanceAbsent = @(Get-SystemCollectionOwnedTaskInstances -Activation $Activation).Count -eq 0
        $engineProcessAbsent = Test-SystemCollectionProcessIdsAbsent -ProcessIds $ownedProcessIds
        if ($registrationAbsent -and $instanceAbsent -and $engineProcessAbsent) {
            return [pscustomobject][ordered]@{
                Absent = $true
                Retries = $retries
                InstanceAbsent = $true
                EngineProcessAbsent = $true
            }
        }
        [System.Threading.Thread]::Sleep(25)
    }
    [pscustomobject][ordered]@{
        Absent = $false
        Retries = $retries
        InstanceAbsent = $instanceAbsent
        EngineProcessAbsent = $engineProcessAbsent
    }
}

function Get-SystemCollectionTaskOwnershipDigest {
    param([Parameter(Mandatory)] $Definition)
    if ($Definition.Actions.Count -ne 1 -or $Definition.Triggers.Count -ne 0 -or
        [string]$Definition.Principal.UserId -notin @('SYSTEM','S-1-5-18') -or
        $Definition.Principal.LogonType -ne 5 -or $Definition.Principal.RunLevel -ne 1 -or
        [string]$Definition.Settings.ExecutionTimeLimit -cnotin @('PT1H','PT10S') -or $Definition.Settings.MultipleInstances -ne 2) {
        throw 'The task is outside the fixed SYSTEM worker contract.'
    }
    $action = $Definition.Actions.Item(1)
    $ownership = [ordered]@{
        description = [string]$Definition.RegistrationInfo.Description
        executable = [IO.Path]::GetFullPath([string]$action.Path).ToUpperInvariant()
        arguments = [string]$action.Arguments
        directory = [IO.Path]::GetFullPath([string]$action.WorkingDirectory).ToUpperInvariant()
    }
    # Pre-inactivity journals hashed the fixed ten-second definition without
    # a ceiling field. Preserve their exact digest only for that old shape.
    if ($Definition.Settings.ExecutionTimeLimit -ceq 'PT1H') {
        $ownership.executionTimeLimit = 'PT1H'
    }
    Get-ObjectDigest -Value $ownership -ConvertToJsonCommand (Get-Command ConvertTo-Json -CommandType Cmdlet)
}

function Register-SystemCollectionTaskOwnership {
    param([Parameter(Mandatory)] [string] $JournalPath,
        [Parameter(Mandatory)] [ValidatePattern('^WINPCInfo-SystemCollection-v1-[0-9a-f]{32}$')] [string] $TaskName,
        [Parameter(Mandatory)] $Definition,
        [ValidatePattern('^S-1-[0-9-]+$')] [string] $ActivationSid = '')
    $journal = Read-RunRecoveryJournal -LiteralPath $JournalPath
    if (-not (Test-RunRecoveryJournalCurrentOwner -Journal $journal) -or
        $journal.contractVersion -ne '1.1.0' -or @($journal.systemTasks).Count -ne 0) {
        throw 'SYSTEM task registration requires the current run sole-task journal.'
    }
    $journal.systemTasks = @([pscustomobject]@{
        taskName = $TaskName
        definitionSha256 = Get-SystemCollectionTaskOwnershipDigest -Definition $Definition
        absenceVerified = $false
    })
    # Optional for compatibility with journals written before broker activation.
    # This value comes only from the authenticated administrator readiness frame.
    if ($ActivationSid) { $journal.systemTasks[0] | Add-Member -NotePropertyName activationSid -NotePropertyValue $ActivationSid }
    Write-RunRecoveryJournal -Journal $journal -LiteralPath $JournalPath
}

function Get-SystemTaskRecoveryFolder {
    $service = New-Object -ComObject 'Schedule.Service'
    $service.Connect()
    $service.GetFolder('\')
}

function Get-SystemTaskRecoveryInstances {
    param([Parameter(Mandatory)] [string] $TaskName)
    $service = New-Object -ComObject 'Schedule.Service'
    $service.Connect()
    $instances = $service.GetRunningTasks(1) # Include hidden tasks.
    if ($instances.Count -gt 4096) { throw 'Task observation exceeds its recovery bound.' }
    for ($index=1; $index -le $instances.Count; $index++) {
        $instance = $instances.Item($index)
        $instancePath = [string]$instance.Path
        if ([string]::IsNullOrWhiteSpace($instancePath)) { throw 'Task identity unavailable.' }
        if ([string]::Equals($instancePath, ('\' + $TaskName), [StringComparison]::OrdinalIgnoreCase)) { $instance }
    }
}

function Set-SystemCollectionTaskAbsenceVerified {
    param([Parameter(Mandatory)] $Journal, [Parameter(Mandatory)] [string] $JournalPath,
        [Parameter(Mandatory)] [string] $TaskName)
    $registration = @($Journal.systemTasks | Where-Object taskName -CEQ $TaskName)
    if ($registration.Count -ne 1) { throw 'The task absence proof has no unique owned registration.' }
    $registration[0].absenceVerified = $true
    Write-RunRecoveryJournal -Journal $Journal -LiteralPath $JournalPath
}

function Test-SystemTaskRecoveryAccess {
    param([Parameter(Mandatory)] $Task, [Parameter(Mandatory)] [string] $InitiatingSid,
        [string] $ActivationSid = '')
    $expectedIdentities=@(@($InitiatingSid,'S-1-5-18',$ActivationSid) | Where-Object { $_ } | Sort-Object -Unique)
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new([string]$Task.GetSecurityDescriptor(4))
    if (($descriptor.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -eq 0 -or
        $null -eq $descriptor.DiscretionaryAcl -or $descriptor.DiscretionaryAcl.Count -ne $expectedIdentities.Count) { return $false }
    $identities = @($descriptor.DiscretionaryAcl | ForEach-Object {
        if ($_ -isnot [Security.AccessControl.CommonAce] -or $_.AceQualifier -ne 'AccessAllowed' -or
            $_.AceFlags -ne 'None') { return 'invalid' }
        $_.SecurityIdentifier.Value
    } | Sort-Object -Unique)
    ($identities -join '|') -eq ($expectedIdentities -join '|')
}

function Remove-RecoverySystemCollectionTasks {
    param([Parameter(Mandatory)] $Journal, [Parameter(Mandatory)] [string] $JournalPath,
        [switch] $RequireAbsent)
    $processes = [Collections.Generic.List[Diagnostics.Process]]::new()
    try {
        $folder = Get-SystemTaskRecoveryFolder
        foreach ($registration in $Journal.systemTasks) {
            $task = $null
            try { $task = $folder.GetTask([string]$registration.taskName) }
            catch {
                if (-not (Test-SystemTaskNotFound -Exception $_.Exception)) { return $false }
                # Deleting a registration does not stop its engine. A missing
                # registration with no durable prior tree/instance absence proof
                # is ambiguous, including a crash in the delete/verify window.
                if (-not $registration.absenceVerified -or
                    @(Get-SystemTaskRecoveryInstances -TaskName $registration.taskName).Count -ne 0) { return $false }
                continue
            }
            # Restart recovery observes only. Even a matching registration
            # that reappears after review blocks it without Stop/DeleteTask.
            if ($RequireAbsent) { return $false }
            $activationSid=if ($registration.PSObject.Properties['activationSid']) { [string]$registration.activationSid } else { '' }
            if ((Get-SystemCollectionTaskOwnershipDigest -Definition $task.Definition) -cne $registration.definitionSha256 -or
                -not (Test-SystemTaskRecoveryAccess -Task $task -InitiatingSid $Journal.owner.initiatingUserSid -ActivationSid $activationSid)) { return $false }
            $instances = $task.GetInstances(0)
            $ownedInstances = @(
                for ($index=1; $index -le $instances.Count; $index++) { $instances.Item($index) }
            )
            foreach ($instance in $ownedInstances) {
                if ([int]$instance.EnginePID -gt 0) {
                    try {
                        $process = [Diagnostics.Process]::GetProcessById([int]$instance.EnginePID)
                        $null = $process.Handle
                        $processes.Add($process)
                    }
                    catch [ArgumentException] {} # The exact observed engine already exited.
                }
            }
            $watch = [Diagnostics.Stopwatch]::StartNew()
            $attempts = 0
            $absent = $false
            while ($watch.ElapsedMilliseconds -lt 2000) {
                if ($attempts -lt 2) {
                    $task.Stop(0)
                    try { $folder.DeleteTask([string]$registration.taskName,0) }
                    catch { if (-not (Test-SystemTaskNotFound -Exception $_.Exception)) { return $false } }
                    $attempts++
                }
                $registrationAbsent = $false
                try { $null = $folder.GetTask([string]$registration.taskName) }
                catch { $registrationAbsent = Test-SystemTaskNotFound -Exception $_.Exception }
                $instancesAbsent = $true
                foreach ($instance in $ownedInstances) {
                    try { $instance.Refresh(); if ([int]$instance.State -in @(0,2,4)) { $instancesAbsent=$false } }
                    catch { if (-not (Test-SystemTaskNotFound -Exception $_.Exception)) { $instancesAbsent=$false } }
                }
                if ($registrationAbsent -and $instancesAbsent -and @($processes | Where-Object { -not $_.HasExited }).Count -eq 0) { $absent=$true; break }
                [Threading.Thread]::Sleep(25)
            }
            if (-not $absent) { return $false }
            if (@(Get-SystemTaskRecoveryInstances -TaskName $registration.taskName).Count -ne 0) { return $false }
            Set-SystemCollectionTaskAbsenceVerified -Journal $Journal -JournalPath $JournalPath -TaskName $registration.taskName
        }
        $true
    }
    catch { $false }
    finally { foreach ($process in $processes) { $process.Dispose() } }
}

function Test-SystemTaskNotFound {
    param([Parameter(Mandatory)] [Exception] $Exception)
    $current = $Exception
    while ($null -ne $current) {
        # The Task Scheduler automation boundary may translate 0x80070002
        # into a filename-less FileNotFoundException. Accept only that exact
        # translation. A library/file load failure cannot prove task absence.
        if ($current.HResult -eq -2147024894 -and (
            $current -is [Runtime.InteropServices.COMException] -or
            ($current.GetType() -eq [IO.FileNotFoundException] -and
                [string]::IsNullOrEmpty($current.FileName) -and $null -eq $current.InnerException)
        )) { return $true }
        $current = $current.InnerException
    }
    $false
}

function Invoke-SystemCollectionSyntheticCleanupProbe {
    param(
        [Parameter(Mandatory)] [string] $Name,
        [Parameter(Mandatory)] [int] $MaximumMilliseconds
    )

    # Synthetic validation cannot register a real SYSTEM task. It can still
    # exercise an actual owned Windows artifact and the same bounded retry
    # rule. This named event is an IPC kernel object. The first cleanup attempt
    # deliberately leaves its handle open, proves the object remains, then the
    # sole retry disposes it and proves the exact name can no longer be opened.
    $createdNew = $false
    $ownedEvent = [System.Threading.EventWaitHandle]::new(
        $false, [System.Threading.EventResetMode]::ManualReset, $Name, [ref] $createdNew
    )
    if (-not $createdNew) {
        $ownedEvent.Dispose()
        return [pscustomobject][ordered]@{ Absent = $false; Retries = 0 }
    }
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $retries = 0
    try {
        for ($attempt = 0; $attempt -le 1 -and
            $watch.ElapsedMilliseconds -lt $MaximumMilliseconds; $attempt++) {
            if ($attempt -eq 1) {
                $ownedEvent.Dispose()
                $ownedEvent = $null
            }
            $opened = $null
            $exists = [System.Threading.EventWaitHandle]::TryOpenExisting($Name, [ref] $opened)
            if ($null -ne $opened) { $opened.Dispose() }
            if (-not $exists) {
                return [pscustomobject][ordered]@{ Absent = $true; Retries = $retries }
            }
            if ($attempt -eq 0) {
                $retries++
                [System.Threading.Thread]::Sleep(25)
            }
        }
        [pscustomobject][ordered]@{ Absent = $false; Retries = $retries }
    }
    finally { if ($null -ne $ownedEvent) { $ownedEvent.Dispose() } }
}

function Get-SystemCollectionWorkerPeer {
    param([Parameter(Mandatory)] $Server, [Parameter(Mandatory)] $OwnedJob,
        [Parameter(Mandatory)] [string] $ExpectedExecutable,
        [Parameter(Mandatory)] [string] $ExpectedDigest,
        [Parameter(Mandatory)] [string] $ExpectedSid,
        [Parameter(Mandatory)] [ref] $IdentityHandle,
        [int] $ExpectedProcessId = 0)
    Get-SystemCollectionPinnedPeer @PSBoundParameters
}

# Both paths pin the pipe client through cleanup. In the brokered path the
# coordinator separately checks its own Job against this same pinned PID.
function Get-SystemCollectionPinnedPeer {
    param([Parameter(Mandatory)] $Server, $OwnedJob,
        [Parameter(Mandatory)] [string] $ExpectedExecutable,
        [Parameter(Mandatory)] [string] $ExpectedDigest,
        [Parameter(Mandatory)] [string] $ExpectedSid,
        [Parameter(Mandatory)] [ref] $IdentityHandle,
        [int] $ExpectedProcessId = 0)
    $heldIdentity=$null
    $process=$null
    $step='PeerPipe'
    try {
        $clientId=[WinPCInfo.PrivilegedCollectionPlan.PipePeer]::GetClientProcessId($Server)
        $step='PeerPid'
        if ($ExpectedProcessId -gt 0 -and $clientId -ne $ExpectedProcessId) {
            throw 'The SYSTEM pipe peer is not the expected worker.'
        }
        $step='PeerOpen'
        $heldIdentity=[WinPCInfo.PrivilegedCollectionPlan.PipePeer]::HoldProcessIdentity($clientId)
        $step='PeerProcess'
        $process=[Diagnostics.Process]::GetProcessById($clientId)
        $step='PeerJob'
        if ($null -ne $OwnedJob -and -not $OwnedJob.ContainsProcess($clientId)) { throw 'The SYSTEM pipe peer is outside the owned worker Job.' }
        $step='PeerToken'
        $sid=[WinPCInfo.PrivilegedCollectionPlan.PipePeer]::GetIdentificationSid($Server)
        $step='PeerSid'
        if ($sid -cne $ExpectedSid) { throw 'The SYSTEM pipe token does not match the required authority.' }
        $step='PeerImage'
        $image=[WinPCInfo.PrivilegedCollectionPlan.PipePeer]::GetHeldProcessImage($heldIdentity,$clientId)
        $step='PeerPath'
        if (-not [IO.Path]::GetFullPath($image).Equals([IO.Path]::GetFullPath($ExpectedExecutable),[StringComparison]::OrdinalIgnoreCase)) {
            throw 'The SYSTEM worker image path is not admitted.'
        }
        $step='PeerDigest'
        if ((Get-SystemCollectionSha256 -Bytes ([IO.File]::ReadAllBytes($image))) -cne $ExpectedDigest) {
            throw 'The SYSTEM worker image digest is not admitted.'
        }
        $IdentityHandle.Value=$heldIdentity; $heldIdentity=$null
        $result=$process; $process=$null; $result
    }
    catch {
        # Method invocation failures can otherwise point only at the outer caller.
        if ($step -ceq 'PeerToken' -and $_.Exception.GetBaseException().Data['SystemPeerStep'] -ceq 'PeerIdentify') {
            $step='PeerIdentify'
        }
        $_.Exception.Data['SystemPeerStep']=$step
        if ($null -ne $_.InvocationInfo) { $_.Exception.Data['SystemPeerLine']=[int]$_.InvocationInfo.ScriptLineNumber }
        throw
    }
    finally {
        if ($null -ne $process) { $process.Dispose() }
        if ($null -ne $heldIdentity) { $heldIdentity.Dispose() }
    }
}

function Assert-SystemPeerProof {
    param([string]$Json, [string]$Nonce, [string]$PlanDigest, [int]$ClientId)
    $document=[Text.Json.JsonDocument]::Parse($Json)
    try {
        $root=$document.RootElement
        $kind=$root.GetProperty('kind').GetString()
        if ($kind -ceq 'SystemPeerRejected') {
            $step=$root.GetProperty('step').GetString()
            $errorCode=$root.GetProperty('code').GetInt32()
            $failure=[ComponentModel.Win32Exception]::new($errorCode,'SYSTEM verification rejected.')
            if ($step -cin @('PeerPipe','PeerPid','PeerOpen','PeerProcess','PeerToken','PeerIdentify','PeerSid','PeerImage','PeerPath','PeerDigest')) {
                $failure.Data['SystemPeerStep']=$step
            }
            throw $failure
        }
        if ($kind -cne 'SystemPeerVerified' -or @($root.EnumerateObject()).Count -ne 4 -or
            $root.GetProperty('nonce').GetString() -cne $Nonce -or
            $root.GetProperty('planDigest').GetString() -cne $PlanDigest -or
            $ClientId -le 0 -or $root.GetProperty('workerProcessId').GetInt32() -ne $ClientId) {
            throw 'SYSTEM verification does not match the run and worker.'
        }
    }
    finally { $document.Dispose() }
}

function Invoke-SystemCollectionPlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Plan,
        [Parameter(Mandatory)] [string] $PlanDigest,
        [Parameter()] $PrivilegeChannel,
        [Parameter()] [ValidateSet(
            '', 'SyntheticSuccess', 'UnknownOperation', 'InvalidParameters',
            'ActivationFailure', 'WorkerLost', 'Cancellation', 'Timeout',
            'Denied', 'AbnormalCleanup', 'MalformedPolicyResultArray',
            'UnknownPolicyResultCatalog', 'AmbiguousPolicyResultInstances', 'MalformedPolicyResultValue',
            'UnsupportedFutureBuild', 'ProviderQueryFailure', 'ProviderObservedAbsent',
            'EmptyPolicyResultInstances', 'PolicyResultQueryFailure', 'PolicyResultClassUnsupported',
            'ContradictoryPolicyResult'
        )] [string] $ValidationScenario = '',
        [Parameter()] [System.Threading.CancellationToken] $CancellationToken =
            [System.Threading.CancellationToken]::None
    )

    $attemptStartedAt = [System.DateTimeOffset]::UtcNow
    $policy = Get-SystemCollectionPlanPolicy
    $scenario = Get-SystemCollectionValidationScenario -Name $ValidationScenario
    $resultContext = @{
        Policy = $policy
        Plan = $Plan
        PlanDigest = $PlanDigest
        StartedAt = $attemptStartedAt
        ObservedExecutionContext = if ($scenario.isFixture) { 'Synthetic' } else { 'NotStarted' }
    }
    $convertToJsonCommand = $ExecutionContext.InvokeCommand.GetCommand(
        'ConvertTo-Json', [System.Management.Automation.CommandTypes]::Cmdlet
    )
    if ($null -eq $convertToJsonCommand -or
        (Get-ObjectDigest -Value $Plan -ConvertToJsonCommand $convertToJsonCommand) -ne $PlanDigest) {
        return New-SystemCollectionStoppedResult -State 'IntegrityFailed' `
            -ReasonCode 'SYSTEM.PLAN_INTEGRITY_INVALID' -CoverageState 'NotAttempted' `
            -Context $resultContext -RunIntegrityCompromised $true
    }
    $validationReason = Get-SystemCollectionPlanValidationReason -Plan $Plan -Policy $policy
    if ($validationReason) {
        return New-SystemCollectionStoppedResult -State 'IntegrityFailed' `
            -ReasonCode $validationReason -CoverageState 'NotAttempted' `
            -Context $resultContext -RunIntegrityCompromised $true
    }

    $validationFixture = [bool] $scenario.isFixture
    if ($scenario.activationFailure) {
        return New-SystemCollectionStoppedResult -State 'Unavailable' `
            -ReasonCode 'SYSTEM.ACTIVATION_FAILED' -CoverageState 'Unavailable' `
            -Context $resultContext
    }
    if ($scenario.activationDenied) {
        return New-SystemCollectionStoppedResult -State 'Unavailable' `
            -ReasonCode 'SYSTEM.ACTIVATION_DENIED' -CoverageState 'Denied' `
            -Context $resultContext
    }
    if (-not $validationFixture -and $null -eq $PrivilegeChannel -and -not (Test-SystemCollectionAdministrator)) {
        return New-SystemCollectionStoppedResult -State 'Unavailable' `
            -ReasonCode 'SYSTEM.ACTIVATION_DENIED' -CoverageState 'Denied' `
            -Context $resultContext
    }

    Initialize-PrivilegedCollectionPlanNativeType
    $workerSource = (Get-SystemCollectionWorkerSource).Replace("`r`n", "`n").Replace("`r", "`n")
    $workerDigest = Get-SystemCollectionSha256 -Bytes (
        [System.Text.UTF8Encoding]::new($false).GetBytes($workerSource)
    )
    if ($workerDigest -ne [string] $policy.activation.payloadSha256) {
        return New-SystemCollectionStoppedResult -State 'IntegrityFailed' `
            -ReasonCode 'SYSTEM.WORKER_INTEGRITY_INVALID' -CoverageState 'NotAttempted' `
            -Context $resultContext -RunIntegrityCompromised $true
    }

    $approvedExecutable = [System.IO.Path]::GetFullPath(
        [System.IO.Path]::Combine($PSHOME, [string] $policy.activation.executableFileName)
    )
    $activeExecutable = [System.IO.Path]::GetFullPath(
        [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    )
    if (-not $approvedExecutable.Equals($activeExecutable, [System.StringComparison]::OrdinalIgnoreCase)) {
        return New-SystemCollectionStoppedResult -State 'IntegrityFailed' `
            -ReasonCode 'SYSTEM.EXECUTABLE_IDENTITY_INVALID' -CoverageState 'NotAttempted' `
            -Context $resultContext -RunIntegrityCompromised $true
    }
    $authenticodeCommand = $ExecutionContext.InvokeCommand.GetCommand(
        'Get-AuthenticodeSignature', [System.Management.Automation.CommandTypes]::Cmdlet
    )
    $signature = & $authenticodeCommand -LiteralPath $approvedExecutable -ErrorAction Stop
    if ([string] $signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate -or
        $signature.SignerCertificate.GetNameInfo(
            [System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false
        ) -ne [string] $policy.activation.signerCommonName) {
        return New-SystemCollectionStoppedResult -State 'IntegrityFailed' `
            -ReasonCode 'SYSTEM.EXECUTABLE_IDENTITY_INVALID' -CoverageState 'NotAttempted' `
            -Context $resultContext -RunIntegrityCompromised $true
    }

    $executableDigest = Get-SystemCollectionSha256 -Bytes ([System.IO.File]::ReadAllBytes($approvedExecutable))
    $nonceBytes = [byte[]]::new([int] $policy.channel.nonceBytes)
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($nonceBytes)
    $nonce = [System.Convert]::ToHexString($nonceBytes).ToLowerInvariant()
    $pipeName = "$($policy.channel.pipeNamePrefix)$($nonce.Substring(0, 32))"
    $jobName = "$($policy.channel.jobNamePrefix)$($nonce.Substring(0, 32))"
    $taskName = "$($policy.activation.taskNamePrefix)$($nonce.Substring(0, 32))"
    $initiatingSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $pipeSecurity = [System.IO.Pipes.PipeSecurity]::new()
    $pipeSecurity.SetSecurityDescriptorSddlForm("D:P(A;;GA;;;$initiatingSid)(A;;GA;;;SY)")

    $ownedJob = $null
    $server = $null
    $worker = $null
    $taskActivation = $null
    $ceiling = [Threading.CancellationTokenSource]::new([int]$policy.deadlines.phaseMaximumMilliseconds)
    $deadline = [Threading.CancellationTokenSource]::CreateLinkedTokenSource($CancellationToken,$ceiling.Token)
    $desk = Get-Variable -Name StatusDeskTransport -Scope Script -ErrorAction SilentlyContinue
    # The linked deadline can renew only for authenticated milestones.
    # Neither a cancelled request nor the independent ceiling can restart.
    $deadline.CancelAfter([int] $policy.deadlines.activationMaximumMilliseconds)
    $cleanupVerified = $false
    $pipeAbsent = $false
    $workerTreeAbsent = $false
    $taskAbsent = $validationFixture
    $cleanupRetries = 0
    $syntheticCleanupAbsent = $true
    $providerAvailable = $null
    $privatePolicyCspResults = New-SystemPrivatePolicyCspResults `
        -Policy $policy -State 'Unavailable' -ReasonCode 'SYSTEM.PRIVATE_POLICY_CSP_UNAVAILABLE'
    $attemptCompletedAt = $null
    $observationCollectedAt = $null
    $state = 'IntegrityFailed'
    $reasonCode = 'SYSTEM.CHANNEL_FAILED'
    $coverageState = 'Failed'
    $runIntegrityCompromised = $false
    $activationCleanupUnverified = $false
    $brokerActivationStarted = $false
    $brokerIntentRecorded = $false
    $brokerAlreadyReleased = $false
    $brokerReleaseVerified = $false
    $expectedWorkerId = 0
    $workerIdentityHandle = $null
    $verificationStep = 'Setup'
    $failureStage = 'SETUP'
    $peerVerified = $false
    $assessmentEvidenceCrossed = $false
    try {
        $ownedJob = [WinPCInfo.PrivilegedCollectionPlan.OwnedJob]::Create(
            $jobName, "D:P(A;;GA;;;$initiatingSid)(A;;GA;;;SY)"
        )
        $server = [System.IO.Pipes.NamedPipeServerStreamAcl]::Create(
            $pipeName, [System.IO.Pipes.PipeDirection]::InOut,
            [int] $policy.channel.maximumServerInstances,
            [System.IO.Pipes.PipeTransmissionMode]::Byte,
            [System.IO.Pipes.PipeOptions]::Asynchronous,
            [int] $policy.channel.maximumMessageUtf8Bytes,
            [int] $policy.channel.maximumMessageUtf8Bytes,
            $pipeSecurity, [System.IO.HandleInheritability]::None,
            [System.IO.Pipes.PipeAccessRights] 0
        )
        $configuration = [pscustomobject][ordered]@{
            pipe = $pipeName
            nonce = $nonce
            jobName = $jobName
            maximumBytes = [int] $policy.channel.maximumMessageUtf8Bytes
            deadlineMilliseconds = $(if ($null -ne $scenario.workerDeadlineMilliseconds) {
                [int] $scenario.workerDeadlineMilliseconds
            }
            else { [int] $policy.deadlines.operationMaximumMilliseconds })
            coordinatorProcessId = $PID
            brokerProcessId = $(if ($PrivilegeChannel -is [Collections.IDictionary] -and $PrivilegeChannel.Contains('BrokerId')) {
                [int]$PrivilegeChannel.BrokerId
            } else { 0 })
            executableSha256 = $executableDigest
            workerPayloadSha256 = $workerDigest
            planDigest = $PlanDigest
            validationFixture = $validationFixture
            workerFault = [string] $scenario.workerFault
        }
        $configurationBase64 = [System.Convert]::ToBase64String(
            [System.Text.UTF8Encoding]::new($false).GetBytes(
                ($configuration | ConvertTo-Json -Compress -Depth 5)
            )
        )
        $launchSource = $workerSource.Replace('__SYSTEM_WORKER_CONFIGURATION__', $configurationBase64)
        $startInfo = [System.Diagnostics.ProcessStartInfo]::new()
        $startInfo.FileName = $approvedExecutable
        $startInfo.UseShellExecute = $false
        $startInfo.CreateNoWindow = $true
        $startInfo.RedirectStandardError = $true
        $startInfo.WorkingDirectory = $PSHOME
        foreach ($argument in @(
            '-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand',
            (ConvertTo-PrivilegedCollectionEncodedCommand -Source $launchSource)
        )) { $null = $startInfo.ArgumentList.Add($argument) }
        $startInfo.Environment.Clear()
        $startInfo.Environment['SystemRoot'] = [System.Environment]::GetFolderPath('Windows')
        $failureStage = 'ACTIVATION'
        if ($null -ne $PrivilegeChannel) {
            $brokerActivationStarted=$true
            $PrivilegeChannel.Activated=$true
            $verificationStep = 'Broker'
            $failureStage='BROKER_PROTOCOL'
            Write-BoundedCollectionChannelFrame -Stream $PrivilegeChannel.Stream -Json (@{kind='ActivateSystemPlan';configuration=$configuration}|ConvertTo-Json -Compress -Depth 5) -MaximumBytes 16384 -CancellationToken $deadline.Token
            $ready=Read-BoundedCollectionChannelFrame -Stream $PrivilegeChannel.Stream -MaximumBytes 16384 -CancellationToken $deadline.Token
            $ready=$ready|ConvertFrom-Json -Depth 3
            if (@($ready.PSObject.Properties).Count -ne 2 -or $ready.kind -cne 'SystemActivationReady' -or
                $ready.activationSid -isnot [string] -or $ready.activationSid.Length -gt 184 -or
                $ready.activationSid -cnotmatch '^S-1-[0-9-]+$') { throw 'The SYSTEM broker rejected activation.' }
            if (-not $validationFixture) {
                $verificationStep = 'TaskIntent'
                $service=New-Object -ComObject 'Schedule.Service'; $service.Connect()
                $definition=New-SystemCollectionTaskDefinition -Service $service -TaskName $taskName -Executable $approvedExecutable -EncodedWorker $startInfo.ArgumentList[4] -WorkingDirectory $PSHOME
                $journalVariable=Get-Variable -Name AssessmentRunJournalPath -Scope Script -ErrorAction SilentlyContinue
                if ($null -eq $journalVariable -or -not $journalVariable.Value) { throw 'SYSTEM activation requires durable initiating-user intent.' }
                Register-SystemCollectionTaskOwnership -JournalPath $journalVariable.Value -TaskName $taskName -Definition $definition -ActivationSid $ready.activationSid
                $brokerIntentRecorded=$true
            }
            $verificationStep = 'TaskStart'
            Write-BoundedCollectionChannelFrame -Stream $PrivilegeChannel.Stream -Json '{"kind":"SystemActivationAuthorized"}' -MaximumBytes 16384 -CancellationToken $deadline.Token
            $activated=(Read-BoundedCollectionChannelFrame -Stream $PrivilegeChannel.Stream -MaximumBytes 16384 -CancellationToken $deadline.Token)|ConvertFrom-Json -Depth 3
            if ($activated.kind -ceq 'SystemReleased' -and @($activated.PSObject.Properties).Count -eq 3 -and
                $activated.absent -is [bool] -and $activated.reason -cin @('ActivationDenied','ActivationFailed')) {
                $brokerAlreadyReleased=$true; $brokerReleaseVerified=$activated.absent
                $failureStage='ACTIVATION'
                if ($activated.reason -ceq 'ActivationDenied') { throw [UnauthorizedAccessException]::new('SYSTEM activation was denied.') }
                throw 'SYSTEM activation was unavailable.'
            }
            if (@($activated.PSObject.Properties).Count -ne 2 -or $activated.kind -cne 'SystemActivated' -or
                $activated.workerProcessId -isnot [long] -and $activated.workerProcessId -isnot [int] -or
                ($validationFixture -and $activated.workerProcessId -le 0) -or
                (-not $validationFixture -and $activated.workerProcessId -ne 0)) { throw 'Invalid SYSTEM process identity.' }
            $expectedWorkerId=[int]$activated.workerProcessId
        }
        elseif ($validationFixture) {
            $worker = [System.Diagnostics.Process]::Start($startInfo)
            $expectedWorkerId=$worker.Id
        }
        else {
            $taskActivation = Start-SystemCollectionTransientTask -TaskName $taskName `
                -Executable $approvedExecutable `
                -EncodedWorker $startInfo.ArgumentList[4] -WorkingDirectory $PSHOME `
                -InitiatingSid $initiatingSid
        }

        $verificationStep = 'Connection'
        $null = $server.WaitForConnectionAsync($deadline.Token).GetAwaiter().GetResult()
        $verificationStep = 'Hello'
        $failureStage = 'PEER_IDENTITY'
        $clientProcessId = [WinPCInfo.PrivilegedCollectionPlan.PipePeer]::GetClientProcessId($server)
        $hello = (Read-BoundedCollectionChannelFrame -Stream $server `
            -MaximumBytes ([int] $policy.channel.maximumMessageUtf8Bytes) `
            -CancellationToken $deadline.Token) | ConvertFrom-Json -Depth 10
        $helloNames = @($hello.PSObject.Properties.Name)
        if ($helloNames.Count -ne 10 -or @($helloNames | Sort-Object -Unique).Count -ne 10 -or
            $hello.kind -ne 'SystemWorkerHello' -or $hello.contractVersion -ne '1.0.0' -or
            $hello.nonce -ne $nonce -or [int] $hello.workerProcessId -ne $clientProcessId -or
            [int] $hello.coordinatorProcessId -ne $PID -or
            $hello.workerPayloadSha256 -ne $workerDigest -or
            $hello.executableSha256 -ne $executableDigest -or
            $hello.executionContext -ne $(if ($validationFixture) { 'Synthetic' } else { 'LocalSystem' }) -or
            [bool] $hello.localSystemSidVerified -ne (-not $validationFixture) -or
            $hello.treeControl -ne 'CoordinatorOwnedJobObject') {
            throw 'The SYSTEM worker hello failed identity validation.'
        }
        # Identification is based on the last frame read, and never trusts the
        # hello's own SID or Job claims as the source of kernel authority.
        $verificationStep = 'Peer'
        if ($null -ne $PrivilegeChannel) {
            if (($expectedWorkerId -gt 0 -and $clientProcessId -ne $expectedWorkerId) -or
                -not $ownedJob.ContainsProcess($clientProcessId)) { throw 'Unexpected SYSTEM Job peer.' }
            Write-BoundedCollectionChannelFrame -Stream $PrivilegeChannel.Stream -Json '{"kind":"VerifySystemPeer"}' `
                -MaximumBytes 16384 -CancellationToken $deadline.Token
            $proofJson=Read-BoundedCollectionChannelFrame -Stream $PrivilegeChannel.Stream -MaximumBytes 16384 -CancellationToken $deadline.Token
            Assert-SystemPeerProof -Json $proofJson -Nonce $nonce -PlanDigest $PlanDigest -ClientId $clientProcessId
            if (-not $ownedJob.ContainsProcess($clientProcessId) -or
                [WinPCInfo.PrivilegedCollectionPlan.PipePeer]::GetClientProcessId($server) -ne $clientProcessId) {
                throw 'The verified SYSTEM peer left the owned Job.'
            }
        } else {
            $admittedWorker=Get-SystemCollectionWorkerPeer -Server $server -OwnedJob $ownedJob `
                -ExpectedExecutable $approvedExecutable -ExpectedDigest $executableDigest `
                -ExpectedSid $(if ($validationFixture) { $initiatingSid } else { 'S-1-5-18' }) `
                -ExpectedProcessId $expectedWorkerId -IdentityHandle ([ref]$workerIdentityHandle)
            if ($null -ne $worker) { $worker.Dispose() }
            $worker=$admittedWorker
        }
        $peerVerified = $true
        $deadline.Token.ThrowIfCancellationRequested()
        $operationLimit = if ($null -ne $scenario.operationDeadlineMilliseconds) {
            [int] $scenario.operationDeadlineMilliseconds
        } else { [int] $policy.deadlines.operationMaximumMilliseconds }
        $deadline.CancelAfter($operationLimit)
        if ($null -ne $desk) {
            $desk.Value.State.ConsoleMilestone = 1 + [int]$desk.Value.State['ConsoleMilestone']
        }
        if (-not $validationFixture) {
            # LocalSystem provenance becomes true only after the authenticated
            # worker has proved SID S-1-5-18, its process identity, payload
            # digest, executable digest, nonce, and Job membership. Merely
            # asking Task Scheduler to start SYSTEM is not evidence that it did.
            $resultContext.ObservedExecutionContext = 'LocalSystem'
        }

        $verificationStep = 'Request'
        $failureStage = 'EXECUTION'
        $request = [pscustomobject][ordered]@{
            kind = 'ExecuteSystemPlan'
            contractVersion = '1.0.0'
            nonce = $nonce
            planDigest = $PlanDigest
            phaseId = [string] $Plan.phaseId
            operations = @($Plan.operations)
        }
        Write-BoundedCollectionChannelFrame -Stream $server `
            -Json ($request | ConvertTo-Json -Compress -Depth 10) `
            -MaximumBytes ([int] $policy.channel.maximumMessageUtf8Bytes) `
            -CancellationToken $deadline.Token
        # Exactly one provider read, at most five AppLocker classes, the OS
        # build and three policy classes. Match the exact, sequential wire
        # representation on the admitted peer's pipe before granting time.
        $completed = 0
        while ($true) {
            $verificationStep = 'Read'
            $failureStage = 'RESULT_READ'
            $resultJson = Read-BoundedCollectionChannelFrame -Stream $server `
                -MaximumBytes ([int] $policy.channel.maximumMessageUtf8Bytes) `
                -CancellationToken $deadline.Token
            $failureStage = 'RESULT_PROTOCOL'
            $deadline.Token.ThrowIfCancellationRequested()
            if (-not $resultJson.StartsWith('{"kind":"SystemProgress"', [StringComparison]::Ordinal)) { break }
            $verificationStep = 'Checkpoint'
            $completed++
            $expected = '{"kind":"SystemProgress","nonce":"' + $nonce + '","planDigest":"' + $PlanDigest + '","completed":' + $completed + '}'
            if ($completed -gt 10 -or -not $resultJson.Equals($expected, [StringComparison]::Ordinal)) {
                throw 'SYSTEM source progress violated the frozen plan.'
            }
            $deadline.CancelAfter($operationLimit)
            if ($null -ne $desk) {
                $desk.Value.State.ConsoleMilestone = 1 + [int]$desk.Value.State['ConsoleMilestone']
            }
        }
        # A complete frame from the authenticated worker is now untrusted input
        # to the closed result parser. Malformed JSON or an unexpected field is
        # protocol corruption, not ordinary worker loss, and therefore closes
        # the run's integrity boundary.
        $failureStage = 'RESULT_PROTOCOL'
        $verificationStep = 'Envelope'
        $result = $resultJson | ConvertFrom-Json -Depth 10
        $resultNames = @($result.PSObject.Properties.Name)
        $resultOperation = @($result.operations)[0]
        $expectedFieldDefinitionCount = @(Get-SystemPolicyResultFieldDefinitions -Policy $policy).Count
        if ($resultNames.Count -ne 7 -or @($resultNames | Sort-Object -Unique).Count -ne 7 -or
            $result.kind -ne 'SystemPlanResult' -or $result.contractVersion -ne '1.0.0' -or
            $result.nonce -ne $nonce -or $result.planDigest -ne $PlanDigest -or
            $result.phaseId -ne $Plan.phaseId -or
            $result.executionContext -ne $(if ($validationFixture) { 'Synthetic' } else { 'LocalSystem' }) -or
            @($result.operations).Count -ne 1 -or
            (@($resultOperation.PSObject.Properties.Name|Sort-Object)-join '|') -ne 'appLockerCsp|fields|operationId|policyCatalogId|providerAvailable|providerReasonCode|providerState|state' -or
            $resultOperation.operationId -ne $policy.operations[0].operationId -or
            $resultOperation.state -ne 'Completed' -or
            [string]$resultOperation.providerState -notin @('Complete','Unavailable','Denied') -or
            ([string]$resultOperation.providerState -eq 'Complete' -and
                ($resultOperation.providerAvailable -isnot [bool] -or
                 -not [string]::IsNullOrEmpty([string]$resultOperation.providerReasonCode))) -or
            ([string]$resultOperation.providerState -eq 'Unavailable' -and
                ($null -ne $resultOperation.providerAvailable -or
                 [string]$resultOperation.providerReasonCode -ne 'POLICY.MDM_PROVIDER_QUERY_UNAVAILABLE')) -or
            ([string]$resultOperation.providerState -eq 'Denied' -and
                ($null -ne $resultOperation.providerAvailable -or
                 [string]$resultOperation.providerReasonCode -ne 'POLICY.MDM_PROVIDER_QUERY_DENIED')) -or
            $resultOperation.policyCatalogId -isnot [string] -or
            @($resultOperation.fields).Count -ne $expectedFieldDefinitionCount) {
            throw 'The SYSTEM result failed its closed schema.'
        }
        $providerAvailable = if([string]$resultOperation.providerState -eq 'Complete'){
            [bool]$resultOperation.providerAvailable
        }else{$null}
        $verificationStep = 'Catalog'
        $knownCatalogIds = @($policy.operations[0].policyResultCatalogs | ForEach-Object catalogId)
        if ([string] $resultOperation.policyCatalogId -notin (@('') + $knownCatalogIds)) {
            throw 'The SYSTEM result selected an unknown Policy CSP catalog.'
        }
        $fieldDefinitions = @{}
        foreach ($fieldDefinition in @(Get-SystemPolicyResultFieldDefinitions -Policy $policy)) {
            $fieldDefinitions[[string] $fieldDefinition.fieldId] = $fieldDefinition
        }
        $verificationStep = 'Field'
        $parsedFields = [Collections.Generic.List[object]]::new()
        $seenFieldIds = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($fieldResult in @($resultOperation.fields)) {
            $names = @($fieldResult.PSObject.Properties.Name | Sort-Object)
            if (($names -join '|') -ne 'fieldId|reasonCode|scopeId|state|value|valueState') {
                throw 'The SYSTEM result field failed its closed schema.'
            }
            $fieldId = [string] $fieldResult.fieldId
            if (-not $fieldDefinitions.ContainsKey($fieldId) -or -not $seenFieldIds.Add($fieldId)) {
                throw 'The SYSTEM result field is not allowlisted.'
            }
            $definition = $fieldDefinitions[$fieldId]
            $allowedGapReasons = if ([string]$fieldResult.state -eq 'Unsupported') {
                @(
                    'POLICY.MDM_PROVIDER_UNAVAILABLE',
                    'POLICY.MDM_BUILD_UNSUPPORTED',
                    'POLICY.MDM_RESULT_CLASS_UNSUPPORTED'
                )
            }
            elseif ([string]$fieldResult.state -eq 'Unavailable') {
                @(
                    'POLICY.MDM_PROVIDER_QUERY_UNAVAILABLE',
                    'POLICY.MDM_RESULT_INSTANCE_AMBIGUOUS',
                    'POLICY.MDM_RESULT_NODE_UNAVAILABLE',
                    'POLICY.MDM_RESULT_PROPERTY_UNAVAILABLE',
                    'POLICY.MDM_RESULT_VALUE_MALFORMED',
                    'POLICY.MDM_RESULT_QUERY_UNAVAILABLE'
                )
            }
            elseif ([string]$fieldResult.state -eq 'Denied') { @('POLICY.MDM_PROVIDER_QUERY_DENIED','POLICY.MDM_RESULT_QUERY_DENIED') }
            else { @() }
            if ([string] $fieldResult.scopeId -ne [string] $definition.scopeId -or
                [string] $fieldResult.state -notin @('Complete', 'Unsupported', 'Unavailable', 'Denied') -or
                [string] $fieldResult.valueState -notin @('ObservedValue', 'ObservedAbsent') -or
                ([string] $fieldResult.state -eq 'Complete' -and
                    -not [string]::IsNullOrEmpty([string] $fieldResult.reasonCode)) -or
                ([string] $fieldResult.state -ne 'Complete' -and
                    ([string] $fieldResult.valueState -ne 'ObservedAbsent' -or
                     [string]$fieldResult.reasonCode -notin $allowedGapReasons)) -or
                ([string] $fieldResult.state -eq 'Complete' -and
                    [string] $fieldResult.valueState -eq 'ObservedValue' -and
                    (($definition.valueType -eq 'Boolean' -and $fieldResult.value -isnot [bool]) -or
                     ($definition.valueType -eq 'Integer' -and -not (
                        Test-SystemPolicyIntegralValue $fieldResult.value `
                            $definition.minimumValue $definition.maximumValue
                     )))) -or
                ([string] $fieldResult.valueState -eq 'ObservedAbsent' -and $null -ne $fieldResult.value)) {
                throw 'The SYSTEM result field value is outside the release contract.'
            }
            $parsedFields.Add([pscustomobject][ordered]@{
                fieldId = $fieldId
                scopeId = [string] $fieldResult.scopeId
                state = [string] $fieldResult.state
                reasonCode = [string] $fieldResult.reasonCode
                valueState = [string] $fieldResult.valueState
                value = if ($definition.valueType -eq 'Integer' -and
                    [string] $fieldResult.valueState -eq 'ObservedValue') {
                    [int] $fieldResult.value
                }
                else { $fieldResult.value }
            })
        }
        $catalogId=[string]$resultOperation.policyCatalogId
        $providerState=[string]$resultOperation.providerState
        $allFieldsMatch={
            param([string]$ExpectedState,[string]$ExpectedReason)
            @($parsedFields|Where-Object {
                [string]$_.state -ne $ExpectedState -or
                [string]$_.reasonCode -ne $ExpectedReason -or
                [string]$_.valueState -ne 'ObservedAbsent' -or
                $null -ne $_.value
            }).Count -eq 0
        }
        $verificationStep = 'Provider'
        $stateMachineAccepted = if($providerState -eq 'Denied'){
            [string]::IsNullOrEmpty($catalogId) -and
                (& $allFieldsMatch 'Denied' 'POLICY.MDM_PROVIDER_QUERY_DENIED')
        }
        elseif($providerState -eq 'Unavailable'){
            [string]::IsNullOrEmpty($catalogId) -and
                (& $allFieldsMatch 'Unavailable' 'POLICY.MDM_PROVIDER_QUERY_UNAVAILABLE')
        }
        elseif(-not [bool]$providerAvailable){
            [string]::IsNullOrEmpty($catalogId) -and
                (& $allFieldsMatch 'Unsupported' 'POLICY.MDM_PROVIDER_UNAVAILABLE')
        }
        elseif([string]::IsNullOrEmpty($catalogId)){
            & $allFieldsMatch 'Unsupported' 'POLICY.MDM_BUILD_UNSUPPORTED'
        }
        else{
            @($parsedFields|Where-Object {
                [string]$_.reasonCode -in @(
                    'POLICY.MDM_PROVIDER_QUERY_UNAVAILABLE',
                    'POLICY.MDM_PROVIDER_QUERY_DENIED',
                    'POLICY.MDM_PROVIDER_UNAVAILABLE',
                    'POLICY.MDM_BUILD_UNSUPPORTED'
                )
            }).Count -eq 0
        }
        if(-not $stateMachineAccepted){
            throw 'The SYSTEM result contains a contradictory provider, catalog, or field state.'
        }
        $verificationStep = 'AppLocker'
        if(-not (Test-SystemAppLockerCspResult $resultOperation.appLockerCsp)){
            throw 'The SYSTEM AppLocker result failed its closed schema.'
        }
        $privatePolicyCspResults = [pscustomobject][ordered]@{
            catalogId = $catalogId
            fields = @($parsedFields)
            appLockerCsp = $resultOperation.appLockerCsp
        }
        $assessmentEvidenceCrossed = $true
        $observationCollectedAt = [System.DateTimeOffset]::UtcNow
        $attemptCompletedAt = $observationCollectedAt
        if([string]$resultOperation.providerState -eq 'Complete'){
            $state = 'Completed';$reasonCode = 'SYSTEM.COMPLETED';$coverageState = 'Complete'
        }
        else{
            $state='CompletedWithGaps';$reasonCode=[string]$resultOperation.providerReasonCode
            $coverageState=[string]$resultOperation.providerState
        }
    }
    catch [System.OperationCanceledException] {
        $attemptCompletedAt = [System.DateTimeOffset]::UtcNow
        if ($CancellationToken.IsCancellationRequested) {
            $state = 'Cancelled'
            $reasonCode = 'SYSTEM.CANCELLED'
            $coverageState = 'Cancelled'
        }
        else {
            $state = 'TimedOut'
            $reasonCode = 'SYSTEM.DEADLINE_EXCEEDED'
            $coverageState = 'TimedOut'
        }
    }
    catch {
        # Retain the coordinator location before nested cleanup catches replace $_.
        # Do not relay exception text, worker input or Windows identity information.
        $verificationLine = if ($null -ne $_.InvocationInfo) { [int]$_.InvocationInfo.ScriptLineNumber } else { 0 }
        $attemptCompletedAt = [System.DateTimeOffset]::UtcNow
        $workerExited = $false
        if ($failureStage -eq 'RESULT_READ' -and $null -ne $worker) {
            try { $workerExited = $worker.HasExited -or $worker.WaitForExit(100) } catch {}
        }
        elseif ($failureStage -eq 'RESULT_READ' -and $peerVerified -and $null -ne $PrivilegeChannel -and
            $_.Exception.GetBaseException() -is [IO.EndOfStreamException]) {
            # The broker owns the root handle. An empty Job after authenticated
            # EOF also requires the broker's exact exit proof during release.
            $workerExited=Wait-PrivilegedCollectionOwnedTreeAbsent -OwnedJob $ownedJob -WorkerRoot $null -MaximumMilliseconds 100
        }
        $disposition = Get-SystemCollectionFailureDisposition `
            -FailureStage $failureStage -Exception $_.Exception -WorkerExited $workerExited `
            -WorkerLossExpected ([bool] $scenario.workerLossExpected)
        $state = [string] $disposition.state
        $reasonCode = [string] $disposition.reasonCode
        $coverageState = [string] $disposition.coverageState
        $runIntegrityCompromised = [bool] $disposition.runIntegrityCompromised
        if ($runIntegrityCompromised -and $null -ne $desk) {
            if ($verificationStep -ceq 'Peer') {
                $detail = $_.Exception.Data['SystemPeerStep']
                if ($detail -is [string]) { $verificationStep = $detail }
                $location = $_.Exception.Data['SystemPeerLine']
                if ($location -is [int]) { $verificationLine = $location }
                $nativeError = $_.Exception.GetBaseException()
                if ($nativeError -is [ComponentModel.Win32Exception]) {
                    $desk.Value.State.ConsoleSystemError = [int]$nativeError.NativeErrorCode
                }
            }
            $desk.Value.State.ConsoleSystemStop = $verificationStep
            $desk.Value.State.ConsoleSystemLine = $verificationLine
        }
        if ($failureStage -eq 'ACTIVATION') {
            $activationCleanupUnverified =
                $_.Exception.Data.Contains('SystemTaskCleanupUnverified')
        }
    }
    finally {
        if ($null -ne $server) { $server.Dispose(); $pipeAbsent = $true }
        $workerTreeAbsent = Wait-PrivilegedCollectionOwnedTreeAbsent -OwnedJob $ownedJob `
            -WorkerRoot $worker -WorkerIdentityHandle $workerIdentityHandle -MaximumMilliseconds ([int] $policy.deadlines.cancellationGraceMilliseconds)
        if (-not $workerTreeAbsent -and $null -ne $ownedJob) {
            $terminationIssued = $ownedJob.Terminate()
            # TerminateJobObject and KILL_ON_JOB_CLOSE initiate whole-tree
            # termination, but process signaling is asynchronous under load.
            # Close the Job now, retain the root handle, and spend the one
            # release-owned verification bound proving that exact process has
            # signaled. A pre-Job Task Scheduler engine is independently proved
            # absent below from its captured EnginePID.
            $ownedJob.Dispose()
            $ownedJob = $null
            $workerTreeAbsent = $terminationIssued -and (
                Wait-PrivilegedCollectionOwnedTreeAbsent -OwnedJob $null `
                    -WorkerRoot $worker -WorkerIdentityHandle $workerIdentityHandle `
                    -MaximumMilliseconds ([int] $policy.deadlines.terminationVerificationMilliseconds)
            )
        }
        if ($null -ne $worker) { $worker.Dispose() }
        if ($null -ne $workerIdentityHandle) { $workerIdentityHandle.Dispose() }
        if ($null -ne $ownedJob) { $ownedJob.Dispose() }
        $taskCleanup = Remove-SystemCollectionTransientTask -Activation $taskActivation `
            -TaskName $taskName `
            -MaximumMilliseconds ([int] $policy.deadlines.cleanupMaximumMilliseconds)
        $taskStage = 'SYSTEM.TASK_UNVERIFIED'
        $taskAbsent = [bool] $taskCleanup.Absent -and -not $activationCleanupUnverified
        if ($brokerActivationStarted) {
            $taskStage = 'SYSTEM.BROKER_RELEASE'
            # Allow the broker its full cleanup interval plus the bounded
            # exit verification window for the final acknowledgement.
            $releaseLimit = [int]$policy.deadlines.cleanupMaximumMilliseconds +
                [int]$policy.deadlines.terminationVerificationMilliseconds
            $brokerCleanup=[Threading.CancellationTokenSource]::new($releaseLimit)
            try {
                if ($brokerAlreadyReleased) {
                    $taskStage='SYSTEM.ACTIVATION_CLEANUP'
                    $taskAbsent=$brokerReleaseVerified
                }
                else {
                    $taskStage='SYSTEM.RELEASE_SEND'
                    Write-BoundedCollectionChannelFrame -Stream $PrivilegeChannel.Stream -Json '{"kind":"ReleaseSystemPlan"}' -MaximumBytes 16384 -CancellationToken $brokerCleanup.Token
                    $taskAbsent=$false
                    for ($replyIndex=0; $replyIndex -lt 3; $replyIndex++) {
                        $taskStage='SYSTEM.RELEASE_READ'
                        $released=(Read-BoundedCollectionChannelFrame -Stream $PrivilegeChannel.Stream -MaximumBytes 16384 -CancellationToken $brokerCleanup.Token)|ConvertFrom-Json -Depth 3
                        $taskStage='SYSTEM.RELEASE_INVALID'
                        if ($released.kind -ceq 'SystemReleased') {
                            if (@($released.PSObject.Properties).Count -ne 3 -or
                                $released.absent -isnot [bool] -or $released.reason -isnot [string]) { break }
                            if ($released.absent) {
                                $taskAbsent=$released.reason -cin @('None','ActivationDenied','ActivationFailed','ProtocolRejected')
                            } else {
                                # Negative proof can refine the support reference only.
                                $taskStage = switch -CaseSensitive ($released.reason) {
                                    'Engine' { 'SYSTEM.ENGINE_UNVERIFIED' }
                                    'Instance' { 'SYSTEM.INSTANCE_UNVERIFIED' }
                                    'Registration' { 'SYSTEM.REGISTRATION_UNVERIFIED' }
                                    default { 'SYSTEM.BROKER_CLEANUP' }
                                }
                            }
                            break
                        }
                        if ($released.kind -cnotin @('SystemActivationReady','SystemActivated','SystemPeerVerified','SystemPeerRejected')) { break }
                    }
                }
            } catch {
                $taskAbsent=$false
                if ($brokerCleanup.IsCancellationRequested) { $taskStage='SYSTEM.RELEASE_TIMEOUT' }
                elseif ($_.Exception.GetBaseException() -is [IO.EndOfStreamException]) { $taskStage='SYSTEM.RELEASE_EOF' }
            } finally { $brokerCleanup.Dispose() }
        }
        $journalVariable = Get-Variable -Name AssessmentRunJournalPath -Scope Script -ErrorAction SilentlyContinue
        if ($taskAbsent -and $workerTreeAbsent -and ($null -ne $taskActivation -or $brokerIntentRecorded) -and
            $null -ne $journalVariable -and $journalVariable.Value) {
            try {
                $taskStage = 'SYSTEM.INSTANCE_QUERY'
                if (@(Get-SystemTaskRecoveryInstances -TaskName $taskName).Count -ne 0) {
                    $taskStage = 'SYSTEM.INSTANCE_PRESENT'
                    throw 'An owned task instance remains.'
                }
                $taskStage = 'SYSTEM.JOURNAL_OWNER'
                $journal = Read-RunRecoveryJournal -LiteralPath $journalVariable.Value
                if (-not (Test-RunRecoveryJournalCurrentOwner -Journal $journal)) { throw 'The current journal owner changed.' }
                $taskStage = 'SYSTEM.JOURNAL_WRITE'
                Set-SystemCollectionTaskAbsenceVerified -Journal $journal -JournalPath $journalVariable.Value -TaskName $taskName
            }
            catch { $taskAbsent = $false }
        }
        if (-not $taskAbsent) {
            $desk = Get-Variable -Name StatusDeskTransport -Scope Script -ErrorAction SilentlyContinue
            if ($null -ne $desk) { $desk.Value.State.ConsoleTaskStop = $taskStage }
        }
        $cleanupRetries = [int] $taskCleanup.Retries
        if ($scenario.injectCleanupFailure -and $validationFixture) {
            $cleanupProbe = Invoke-SystemCollectionSyntheticCleanupProbe `
                -Name "Local\WINPCInfo-SystemCollection-Cleanup-v1-$($nonce.Substring(0, 32))" `
                -MaximumMilliseconds ([int] $policy.deadlines.cleanupMaximumMilliseconds
                )
            $syntheticCleanupAbsent = [bool] $cleanupProbe.Absent
            $cleanupRetries += [int] $cleanupProbe.Retries
        }
        $deadline.Dispose()
        $ceiling.Dispose()
        $cleanupVerified = $workerTreeAbsent -and $pipeAbsent -and $taskAbsent -and
            $syntheticCleanupAbsent
    }

    if (-not $cleanupVerified) {
        $state = 'CleanupIncomplete'
        $reasonCode = 'SYSTEM.CLEANUP_INCOMPLETE'
        $coverageState = 'Failed'
        $runIntegrityCompromised = $true
        $providerAvailable = $null
    }
    if (-not $assessmentEvidenceCrossed) {
        # No admitted worker frame means every field in this attempt shares
        # its actual failure, cancellation or timeout, rather than the initial
        # placeholder used while waiting for the authenticated result.
        $privatePolicyCspResults = New-SystemPrivatePolicyCspResults `
            -Policy $policy -State $coverageState -ReasonCode $reasonCode
    }
    New-SystemCollectorResult -Policy $policy -Plan $Plan -PlanDigest $PlanDigest `
        -State $state -ReasonCode $reasonCode -CoverageState $coverageState `
        -ObservedExecutionContext $resultContext.ObservedExecutionContext `
        -LocalSystemIdentityVerified ($resultContext.ObservedExecutionContext -eq 'LocalSystem') `
        -CleanupVerified $cleanupVerified -TaskAbsent $taskAbsent -PipeAbsent $pipeAbsent `
        -WorkerTreeAbsent $workerTreeAbsent -ProviderAvailable $providerAvailable `
        -PrivatePolicyCspResults $privatePolicyCspResults `
        -AssessmentEvidenceCrossed $assessmentEvidenceCrossed `
        -CleanupRetries $cleanupRetries -RunIntegrityCompromised $runIntegrityCompromised `
        -StartedAt $attemptStartedAt -CompletedAt $attemptCompletedAt `
        -CollectedAt $observationCollectedAt
}

function Read-SystemCollectionPlanFixture {
    param(
        [Parameter(Mandatory)] [string] $LiteralPath,
        [Parameter(Mandatory)] $ConvertFromJsonCommand
    )

    try {
        $resolved = [System.IO.Path]::GetFullPath($LiteralPath)
        $file = [System.IO.FileInfo]::new($resolved)
        if (-not $file.Exists -or $file.Length -gt 1024) {
            throw 'The SYSTEM fixture is unavailable or oversize.'
        }
        $json = [System.IO.File]::ReadAllText(
            $resolved, [System.Text.UTF8Encoding]::new($false, $true)
        )
        $options = [System.Text.Json.JsonDocumentOptions]::new()
        $options.MaxDepth = 4
        $document = [System.Text.Json.JsonDocument]::Parse($json, $options)
        try {
            $names = @($document.RootElement.EnumerateObject() | ForEach-Object Name)
            if ($document.RootElement.ValueKind -ne [System.Text.Json.JsonValueKind]::Object -or
                $names.Count -ne 2 -or @($names | Sort-Object -Unique).Count -ne 2) {
                throw 'The SYSTEM fixture is not lexically closed.'
            }
        }
        finally { $document.Dispose() }
        $fixture = & $ConvertFromJsonCommand -InputObject $json -ErrorAction Stop
        $properties = @($fixture.PSObject.Properties.Name | Sort-Object)
        if ($fixture.contractVersion -ne '1.0.0' -or $properties.Count -ne 2 -or
            $properties[0] -ne 'contractVersion' -or $properties[1] -ne 'scenario' -or
            $fixture.scenario -notin @((Get-SystemCollectionPlanPolicy).validationScenarios)) {
            throw 'The SYSTEM fixture is outside the release scenario set.'
        }
        $fixture
    }
    catch {
        $exception = [System.InvalidOperationException]::new(
            'The synthetic SYSTEM fixture is invalid.'
        )
        $exception.Data['ReasonCode'] = 'SYSTEM.FIXTURE_INVALID'
        throw $exception
    }
}

function Invoke-SystemCollectionPlanFixture {
    param(
        [Parameter(Mandatory)] [string] $LiteralPath,
        [Parameter(Mandatory)] $PreparationPlan,
        [Parameter(Mandatory)] [string] $PreparationPlanDigest,
        [Parameter(Mandatory)] $ConvertFromJsonCommand,
        [Parameter(Mandatory)] $ConvertToJsonCommand
    )

    try {
        $fixture = Read-SystemCollectionPlanFixture -LiteralPath $LiteralPath `
            -ConvertFromJsonCommand $ConvertFromJsonCommand
        $planResult = New-SystemCollectionPlan -PreparationPlan $PreparationPlan `
            -PreparationPlanDigest $PreparationPlanDigest
    }
    catch {
        Write-ContractRecord ([pscustomobject][ordered]@{
            recordType = 'win-pcinfo.terminal'
            contractVersion = '1.0.0'
            outcome = 'NotStarted'
            exitCode = 20
            reasonCode = 'SYSTEM.FIXTURE_INVALID'
            phase = 'SystemCollection'
            collectionStarted = $false
            validationFixture = $true
            coverage = @()
            cleanup = [pscustomobject][ordered]@{ required = $false; verified = $true }
        }) -ConvertToJsonCommand $ConvertToJsonCommand
        return 20
    }

    $scenario = [string] $fixture.scenario
    $scenarioPolicy = Get-SystemCollectionValidationScenario -Name $scenario
    $systemPlan = $planResult.Plan
    $systemPlanDigest = $planResult.Digest
    if ($scenarioPolicy.planMutation -eq 'UnknownOperation') {
        $systemPlan = $systemPlan | ConvertTo-Json -Depth 20 | ConvertFrom-Json -Depth 20
        $systemPlan.operations[0].operationId = 'op:validation.unknown-system-operation'
        $systemPlanDigest = Get-ObjectDigest -Value $systemPlan `
            -ConvertToJsonCommand $ConvertToJsonCommand
    }
    elseif ($scenarioPolicy.planMutation -eq 'InvalidParameters') {
        $systemPlan = $systemPlan | ConvertTo-Json -Depth 20 | ConvertFrom-Json -Depth 20
        $systemPlan.operations[0].parameters | Add-Member -NotePropertyName command `
            -NotePropertyValue 'synthetic-prohibited-marker'
        $systemPlanDigest = Get-ObjectDigest -Value $systemPlan `
            -ConvertToJsonCommand $ConvertToJsonCommand
    }

    $fixtureCancellation = if ($null -ne $scenarioPolicy.cancellationDelayMilliseconds) {
        [System.Threading.CancellationTokenSource]::new()
    }
    else { $null }
    try {
        if ($null -ne $fixtureCancellation) {
            $fixtureCancellation.CancelAfter([int] $scenarioPolicy.cancellationDelayMilliseconds)
        }
        $systemResult = Invoke-SystemCollectionPlan -Plan $systemPlan `
            -PlanDigest $systemPlanDigest -ValidationScenario $scenario `
            -CancellationToken $(if ($null -ne $fixtureCancellation) {
                $fixtureCancellation.Token
            }
            else { [System.Threading.CancellationToken]::None })
    }
    finally {
        if ($null -ne $fixtureCancellation) { $fixtureCancellation.Dispose() }
    }
    $assessmentRecord = $null
    if ($systemResult.state -eq 'Completed') {
        $testJsonCommand = $ExecutionContext.InvokeCommand.GetCommand(
            'Test-Json', [System.Management.Automation.CommandTypes]::Cmdlet
        )
        if ($null -eq $testJsonCommand -or
            $testJsonCommand.ModuleName -ne 'Microsoft.PowerShell.Utility') {
            throw 'The Assessment Record schema command does not have built-in provenance.'
        }
        $assessmentRecord = New-SystemAssessmentRecord -SystemResult $systemResult
        $assessmentReason = Get-SystemAssessmentRecordValidationReason `
            -Record $assessmentRecord -Policy (Get-SystemCollectionPlanPolicy) `
            -ConvertFromJsonCommand $ConvertFromJsonCommand `
            -ConvertToJsonCommand $ConvertToJsonCommand -TestJsonCommand $testJsonCommand
        if ($assessmentReason) {
            throw "The SYSTEM Assessment Record failed validation: $assessmentReason"
        }
    }
    Write-ContractRecord (Copy-SystemCollectionPublicResult -SystemResult $systemResult) `
        -ConvertToJsonCommand $ConvertToJsonCommand
    if ($null -ne $assessmentRecord) {
        Write-ContractRecord $assessmentRecord -ConvertToJsonCommand $ConvertToJsonCommand
    }

    # A source-scoped SYSTEM failure does not gain authority over the rest of
    # the Assessment Run. Safe standard-user work continues after activation
    # failure, denial, verified worker loss, or a bounded timeout. Only operator
    # cancellation, plan/channel integrity loss, or unverifiable cleanup closes
    # scheduling. Packaging is still unavailable in this tracer bullet, so the
    # terminal result never converts synthetic evidence into Completed.
    $standardResult = if ([bool] $systemResult.standardUserWorkMayContinue) {
        Invoke-ApprovedCollectorProcess -OperationId 'op:synthetic.windows.os.success'
    }
    else { $null }
    $cleanupVerified = [bool] $systemResult.cleanup.verified -and (
        $null -eq $standardResult -or (
            [bool] $standardResult.Supervision.completeOwnedTreeAbsent -and
            [bool] $standardResult.Supervision.temporaryArtifactsAbsent
        )
    )
    $outcome = if (-not $cleanupVerified) {
        'CleanupIncomplete'
    }
    elseif ($systemResult.state -eq 'Cancelled') {
        'Cancelled'
    }
    else { 'IntegrityFailed' }
    $reasonCode = if (-not $cleanupVerified) {
        'RUN.CLEANUP_INCOMPLETE'
    }
    elseif ($outcome -eq 'Cancelled') {
        'RUN.CANCELLED'
    }
    elseif ([bool] $systemResult.runIntegrityCompromised) {
        [string] $systemResult.reasonCode
    }
    else { 'RUN.PACKAGE_INTEGRITY_FAILED' }

    $terminal = [pscustomobject][ordered]@{
        recordType = 'win-pcinfo.terminal'
        contractVersion = '1.0.0'
        outcome = $outcome
        exitCode = Get-AssessmentRunExitCode -Outcome $outcome
        reasonCode = $reasonCode
        phase = 'Terminal'
        collectionStarted = @($systemResult.collectorResult.Observations).Count -gt 0 -or
            $systemResult.state -in @('Failed', 'TimedOut', 'Cancelled') -or $null -ne $standardResult
        validationFixture = $true
        planDigest = $PreparationPlanDigest
        system = [pscustomobject][ordered]@{
            state = $systemResult.state
            reasonCode = $systemResult.reasonCode
            localSystemIdentityVerified = $systemResult.activation.localSystemIdentityVerified
        }
        coverage = @($systemResult.collectorResult.Coverage) + $(if ($null -ne $standardResult) {
            @($standardResult.Coverage)
        }
        else { @() })
        collectorResults = @($systemResult.collectorResult.Envelope) + $(if ($null -ne $standardResult) {
            @($standardResult.Envelope)
        }
        else { @() })
        package = [pscustomobject][ordered]@{
            state = 'IntegrityFailed'
            verified = $false
            protection = 'None'
            recoverable = $false
        }
        cleanup = [pscustomobject][ordered]@{
            required = $true
            verified = $cleanupVerified
            taskAbsent = [bool] $systemResult.cleanup.taskAbsent
            workerTreeAbsent = [bool] $systemResult.cleanup.workerTreeAbsent
            pipeAbsent = [bool] $systemResult.cleanup.pipeAbsent
        }
        scheduling = [pscustomobject][ordered]@{
            systemOperationCount = @($systemResult.collectorResult.Envelope).Count
            standardOperationStarted = $null -ne $standardResult
            schedulingClosed = $true
        }
    }
    Write-ContractRecord $terminal -ConvertToJsonCommand $ConvertToJsonCommand
    [int] $terminal.exitCode
}
