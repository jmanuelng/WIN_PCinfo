[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$App,
    [switch]$Spanish,
    [switch]$StopEarly,
    [switch]$DemoDenied,
    [switch]$ServiceReview,
    [switch]$LocalOnlyPilot,
    [switch]$TimeoutReview,
    [switch]$ExpectUnsigned,
    [switch]$ExpectTampered
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$App=(Resolve-Path -LiteralPath $App).Path
$root = Split-Path -Parent $PSScriptRoot
$evidence = Join-Path $root ('.test-output/console-review-' + [guid]::NewGuid().ToString('N'))
$folder = Join-Path $evidence 'results'
$null = [IO.Directory]::CreateDirectory($folder)
Write-Output ('Review folder ' + [IO.Path]::GetFileName($evidence))
Add-Type -AssemblyName PresentationFramework
foreach ($dll in @('Microsoft.Web.WebView2.Core.dll','Microsoft.Web.WebView2.Wpf.dll')) {
    $null=[Reflection.Assembly]::LoadFrom((Join-Path $App $dll))
}
$name = if ($ExpectUnsigned) { 'WIN-PCInfo' } else { 'WIN-PCInfo-Evaluation' }
$assembly = [Reflection.Assembly]::LoadFrom((Join-Path $App ($name+'.dll')))
$application = [Windows.Application]::new()
$application.ShutdownMode = 'OnExplicitShutdown'
[Threading.SynchronizationContext]::SetSynchronizationContext([Windows.Threading.DispatcherSynchronizationContext]::new())
$engine = [WinPCInfo.ConsoleEngine]::new()
if (-not $engine.IsDemo -and -not $ExpectUnsigned) { throw 'This test only drives the synthetic app.' }
$window = [WinPCInfo.MainWindow]::new($engine)
[Windows.EventManager]::RegisterClassHandler([Windows.Window],[Windows.FrameworkElement]::LoadedEvent,[Windows.RoutedEventHandler]{
    param($sender,$eventArgs)
    if ($sender -is [Windows.Window] -and $sender -ne $window) {
        $sender.ShowInTaskbar=$false
        $sender.Left=-12000
    }
})
$window.ShowActivated=$false
$window.ShowInTaskbar=$false
$window.WindowStartupLocation='Manual'
$window.Left=-12000
$window.Top=0
$window.Width=1184
$window.Height=740
$clock=[Diagnostics.Stopwatch]::StartNew()
$events=[Collections.Generic.List[object]]::new()
$engine.add_Updated([Action[WinPCInfo.EngineUpdate]]{
    param($item)
    $events.Add($item)
    [Console]::WriteLine("$($clock.ElapsedMilliseconds) $($item.Kind) $($item.Message) gaps=$($item.Gaps)")
})
function Invoke-WindowEvents {
    $application.Dispatcher.Invoke([Action]{},[Windows.Threading.DispatcherPriority]::ApplicationIdle)
    Start-Sleep -Milliseconds 45
}
function Wait-ConsoleState([scriptblock]$Ready,[int]$Timeout=120) {
    $wait=[Diagnostics.Stopwatch]::StartNew()
    while(-not (& $Ready)){
        if ($wait.Elapsed.TotalSeconds -gt $Timeout -or ($events.Count -and $events[-1].Kind -eq 'Failed')) {
            throw "Expected $Ready. Current screen $($window.FindName('Headline').Text)"
        }
        Invoke-WindowEvents
    }
}
function Click-ConsoleButton([string]$Name) {
    $control=$window.FindName($Name)
    if (-not $control -or -not $control.IsEnabled) { throw "Unavailable $Name" }
    $control.RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Button]::ClickEvent))
    Invoke-WindowEvents
}
function Assert-ExitButton {
    $exitButton=$window.FindName('Exit')
    $label=if ($Spanish) { 'Cerrar' } else { 'Close' }
    if (!$exitButton -or !$exitButton.IsVisible -or !$exitButton.IsEnabled -or
        [Windows.Automation.AutomationProperties]::GetName($exitButton) -cne $label) {
        throw 'Expected a visible, localized Close button.'
    }
}
function Assert-ReviewDestinations([bool]$Enabled) {
    if (!$window.FindName('Approve') -or !$window.FindName('Decline')) { throw 'Expected the consent page.' }
    # Inspect rendered labels, including scrollable content, before any approval.
    function Get-ReviewText([Windows.DependencyObject]$Node) {
        if ($Node -is [Windows.Controls.TextBlock] -and $Node.IsVisible) { $Node.Text }
        for ($i=0; $i -lt [Windows.Media.VisualTreeHelper]::GetChildrenCount($Node); $i++) {
            Get-ReviewText ([Windows.Media.VisualTreeHelper]::GetChild($Node,$i))
        }
    }
    $content = (Get-ReviewText ($window.FindName('PageContent'))) -join "`n"
    if ([string]::IsNullOrWhiteSpace($content)) { throw 'No consent text rendered.' }
    foreach ($hostName in 'enterpriseenrollment-s.manage.microsoft.com','enterpriseregistration.windows.net',
        'login.microsoftonline.com','outlook.office.com','officecdn.microsoft.com','security.microsoft.com') {
        if ($content.Contains($hostName) -ne $Enabled) { throw "Incorrect pre-approval target disclosure for $hostName." }
    }
}
function Save-ConsoleScreen([string]$Name) {
    Invoke-WindowEvents
    $surface=$window.Content
    $bitmap=[Windows.Media.Imaging.RenderTargetBitmap]::new([int]$surface.ActualWidth,[int]$surface.ActualHeight,96,96,[Windows.Media.PixelFormats]::Pbgra32)
    $bitmap.Render($surface)
    $encoder=[Windows.Media.Imaging.PngBitmapEncoder]::new()
    $encoder.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($bitmap))
    $stream=[IO.File]::Create((Join-Path $evidence ($Name+'.png')))
    try { $encoder.Save($stream) } finally { $stream.Dispose() }
}
function Assert-NoTemp {
    if (@(Get-ChildItem -LiteralPath $folder -Force | Where-Object Extension -ne '.winpcinfo').Count) {
        throw 'Viewing workspace, plaintext or journal retained.'
    }
}
try {
    $window.Show()
    Invoke-WindowEvents
    $window.FindName('AppLanguage').SelectedIndex = [int][bool]$Spanish
    if ($ExpectUnsigned -or $ExpectTampered) {
        $reason=if ($ExpectUnsigned){'Unsigned'}else{'Integrity'}
        if ($engine.Blocker -cne $reason -or $window.FindName('GetStarted')) { throw 'Expected refusal before start.' }
        Save-ConsoleScreen $reason
        "Refused $reason"
        return
    }
    if ($engine.Blocker) { throw $engine.Blocker }
    if ($TimeoutReview) {
        # Presentation-only injection in the synthetic host. Never request a
        # live worker or make a decision on behalf of an operator.
        $notify=$window.GetType().GetMethod('OnUpdate',[Reflection.BindingFlags]'NonPublic,Instance')
        # Presentation only. Use the actual admission filter, then simulate
        # elapsed time between milestones without starting an assessment.
        $flags=[Reflection.BindingFlags]'NonPublic,Instance'
        $progressType=$assembly.GetType('WinPCInfo.AssessmentProgress',$true)
        $progress=[Activator]::CreateInstance($progressType,$true)
        $advance=$progressType.GetMethod('Advance',$flags)
        foreach ($sample in @(
            ,@('Preparing',0,$true)
            ,@('Preparing',0,$false)
            ,@('WorkerLaunch',0,$true)
            ,@('WorkerConnect',0,$true)
            ,@('WorkerLaunch',4,$false)
            ,@('WorkerChecks',0,$true)
            ,@('WorkerChecks',1,$true)
            ,@('WorkerChecks',1,$false)
            ,@('WorkerChecks',0,$false)
            ,@('WorkerChecks',-1,$false)
            ,@('Other',10,$false)
            ,@('WorkerSystem',0,$true)
            ,@('WorkerSystem',1,$false)
            ,@('WorkerSystem',2,$true)
        )) {
            $admitted=$advance.Invoke($progress,@([string]$sample[0],[long]$sample[1]))
            if ($admitted -ne $sample[2]) { throw "Incorrect milestone admission $sample" }
        }
        $go=$window.GetType().GetMethod('Go',$flags)
        $page=$go.GetParameters()[0].ParameterType
        $window.GetType().GetField('localOnly',$flags).SetValue($window,$true)
        $window.GetType().GetField('reportSpanish',$flags).SetValue($window,[bool]$Spanish)
        $null=$go.Invoke($window,@([Enum]::Parse($page,'Running')))
        $last=$window.GetType().GetField('lastAdvance',$flags)
        $refresh=$window.GetType().GetMethod('ShowProgress',$flags)
        $step=[WinPCInfo.EngineUpdate]::new('Progress','WorkerSystem',-1,'',$false,'')
        $null=$notify.Invoke($window,@($step))
        foreach ($seconds in 59,60,179,180,299) {
            $null=$refresh.Invoke($window,@([TimeSpan]::FromSeconds($seconds)))
            $notice=$window.FindName('IdleNotice')
            if ($seconds -lt 60) {
                if ($notice.Visibility -ne 'Collapsed') { throw 'Premature idle warning' }
            } elseif ($notice.Visibility -ne 'Visible' -or !$notice.Text) {
                throw 'Missing slow activity notice'
            } elseif (($seconds -ge 180) -ne $notice.Text.Contains($window.FindName('CancelRun').GetValue([Windows.Automation.AutomationProperties]::NameProperty))) {
                throw 'Wrong inactivity guidance'
            }
        }
        Save-ConsoleScreen 'NoProgress'
        # The presentation fixture never starts the run stopwatch. Offset the
        # last activity time while exercising the real cancellation navigation.
        $last.SetValue($window,[TimeSpan]::FromMinutes(-3))
        Click-ConsoleButton CancelRun
        if (!$window.FindName('ConfirmCancel') -or $window.FindName('IdleNotice').Visibility -ne 'Collapsed') {
            throw 'Idle warning interfered with cancellation review'
        }
        Click-ConsoleButton KeepRunning
        if ($window.FindName('IdleNotice').Visibility -ne 'Visible') { throw 'Navigation reset idle time' }
        $step.GetType().GetProperty('Milestone').SetValue($step,3L)
        if (!$advance.Invoke($progress,@($step.Message,$step.Milestone))) { throw 'New milestone not delivered' }
        $null=$notify.Invoke($window,@($step))
        if ($window.FindName('IdleNotice').Visibility -ne 'Collapsed' -or
            $window.FindName('Log').Text.Contains([Environment]::NewLine)) { throw 'Milestone did not clear warning in place' }
        'PASS: forward progress, duplicate rejection and minute-based inactivity notices without running a worker.'
        foreach ($site in 'Peer','PeerOpen W5','PeerToken W5','PeerDigest','TaskIntent','Checkpoint','Catalog') {
            $failed=[WinPCInfo.EngineUpdate]::new('Failed',"Assessment IDENTITY.SYSTEM_INTEGRITY_FAILED $site L123",-1,'',$false,'')
            $null=$notify.Invoke($window,@($failed))
            Invoke-WindowEvents
            if ($window.FindName('Headline').Text -cnotmatch 'SYSTEM' -or !$window.FindName('Exit') -or
                $window.FindName('Approve') -or $window.FindName('ReviewLocalOnly') -or $window.FindName('OpenReport')) {
                throw 'SYSTEM verification must stop without retrying or offering a result'
            }
            if ($site -eq 'Peer') { Save-ConsoleScreen 'SystemVerification' }
        }
        'PASS: SYSTEM verification refusals explain the stop without continuing the failed session.'
        $fault=[WinPCInfo.EngineUpdate]::new('Failed','Assessment FIRMWARE.PRIVILEGE_INTEGRITY_FAILED WorkerInterrupted L123',-1,'',$false,'')
        $null=$notify.Invoke($window,@($fault))
        Invoke-WindowEvents
        if ($window.FindName('Headline').Text -notmatch 'interrupt|interrump' -or $window.FindName('ReviewLocalOnly') -or
            $window.FindName('OpenReport') -or $window.FindName('Approve')) { throw 'Unexpected interrupted administrator check screen' }
        foreach ($stage in 'WorkerConnect','WorkerHandshake','WorkerChecks','Connectivity') {
            $reference=if ($stage -eq 'Connectivity') { 'DEVICE_READINESS.MICROSOFT_CONNECTIVITY_FAILED' }
                else { "FIRMWARE.PRIVILEGE_TIMED_OUT $stage" }
            $fault=[WinPCInfo.EngineUpdate]::new('Failed',"Assessment $reference L123", -1,'',$false,'')
            $null=$notify.Invoke($window,@($fault))
            Invoke-WindowEvents
            if ($stage -eq 'Connectivity' -and ($window.FindName('Headline').Text -cnotmatch 'Microsoft' -or $window.FindName('OpenReport'))) {
                throw 'A connectivity failure must explain the stop and cannot offer a report'
            }
            if ($window.FindName('Approve') -or !$window.FindName('ReviewLocalOnly')) { throw 'Unsafe retry screen' }
            Click-ConsoleButton ReviewLocalOnly
            if ($window.FindName('Connectivity').IsChecked) { throw 'Retry retained connectivity' }
            Click-ConsoleButton Continue
            if (!$window.FindName('Approve') -or !$window.FindName('Decline')) { throw 'Consent did not reset' }
            Assert-ReviewDestinations $false
            Click-ConsoleButton Decline
            Click-ConsoleButton Restart
        }
        foreach ($code in 'TASK_PROOF_MISSING','RESTART_REQUIRED','ADMIN_REQUIRED','TASK_INSTANCE_PRESENT','READY_TO_FINISH','RECOVERED') {
            $canAct = $code -in @('TASK_PROOF_MISSING','RESTART_REQUIRED','READY_TO_FINISH')
            $binding = if ($canAct) { 'A'*64 } else { '' }
            $status = [WinPCInfo.EngineUpdate]::new('Inspected',$code,-1,'',$false,$binding)
            $null = $notify.Invoke($window,@($status))
            Invoke-WindowEvents
            if ([bool]$window.FindName('RecoveryAction') -ne $canAct -or $window.FindName('Approve') -or
                $window.FindName('GetStarted') -or !$window.FindName('Exit')) { throw 'Unexpected recovery choice' }
            if ($code -ne 'RECOVERED') { Click-ConsoleButton InspectionBack }
            elseif ($window.FindName('InspectionBack')) { throw 'Close after administrator review' }
        }
        if ($events.Count -or @(Get-ChildItem $folder -Force).Count) { throw 'Recovery review started work' }
        'PASS: synthetic inspection screens separate checkpoint, restart, administrator check, cleanup and close.'
        'PASS: timeout and connectivity recovery require a fresh Local Only review and approval.'
        return
    }
    if ($engine.IsLocalOnlyPilot -ne [bool]$LocalOnlyPilot -or ($LocalOnlyPilot -and $ServiceReview)) {
        throw 'Unexpected pilot mode or incompatible service review.'
    }
    if ($LocalOnlyPilot) {
        # Refuse both ways to opt into assessment traffic, even outside the UI.
        $probe=[WinPCInfo.ConsoleEngine]::new()
        $refusals=[Collections.Generic.List[object]]::new()
        $probe.add_Updated([Action[WinPCInfo.EngineUpdate]]{param($item) $refusals.Add($item)})
        foreach ($discovery in @($false,$true)) {
            $refusals.Clear()
            $probe.Start($discovery,'en',$folder,$false,$discovery)
            if ($refusals.Count -ne 1 -or $refusals[0].Kind -ne 'Failed' -or $refusals[0].Message -cne 'LocalOnlyPilot') {
                throw 'Host accepted a prohibited connection choice.'
            }
            $networkArgs=if ($discovery) { @('-Network','LocalOnly','-WindowsDiscovery') }
                         else { @('-Network','MicrosoftConnectivityEnabled') }
            # An inert path and digest prevent any collection if the guard regresses.
            $rejection=& pwsh -NoLogo -NoProfile -NonInteractive -File (Join-Path $App 'engine/Bridge.ps1') `
                -Action Run -Application 'missing.ps1' -ApplicationSha256 ('0'*64) @networkArgs
            $code=$LASTEXITCODE
            $result=$rejection|ConvertFrom-Json
            if ($code -ne 1 -or $result.kind -ne 'Failed' -or $result.message -cne 'LocalOnlyPilot') {
                throw 'The packaged bridge did not reject a prohibited connection choice before engine startup.'
            }
        }
        'PASS: pilot host and bridge refused connectivity and proxy discovery.'
    }
    function Assert-NetworkChoice {
        $choice=$window.FindName('Connectivity')
        if (!$choice -or $choice.IsChecked -ne (!$LocalOnlyPilot) -or $choice.IsEnabled -ne (!$LocalOnlyPilot)) {
            throw 'Incorrect default or editable pilot network choice.'
        }
        if ($LocalOnlyPilot -and $window.FindName('WindowsDiscovery').IsVisible) { throw 'Pilot offered proxy discovery.' }
    }
    Save-ConsoleScreen 'Welcome'
    Click-ConsoleButton GetStarted
    Assert-NetworkChoice
    Click-ConsoleButton Continue
    Assert-ReviewDestinations (!$LocalOnlyPilot)
    Save-ConsoleScreen 'ConnectivityConsent'
    Click-ConsoleButton Decline
    if ($events.Count -or @(Get-ChildItem $folder -Force).Count) { throw 'Decline permitted engine activity.' }
    Save-ConsoleScreen 'Declined'
    Assert-ExitButton
    Click-ConsoleButton Restart
    Click-ConsoleButton GetStarted
    Assert-NetworkChoice
    $window.FindName('Connectivity').IsChecked = [bool]$ServiceReview
    $window.FindName('ReportLanguage').SelectedIndex = [int][bool]$Spanish
    if ($DemoDenied) { $window.FindName('DemoDenied').IsChecked = $true }
    # Use a fresh private destination without opening a native folder picker.
    $window.GetType().GetField('folder','NonPublic,Instance').SetValue($window,$folder)
    Click-ConsoleButton Continue
    Assert-ReviewDestinations ([bool]$ServiceReview)
    Save-ConsoleScreen 'Consent'
    Click-ConsoleButton Approve
    Wait-ConsoleState { $events.Count -and $events.Message -contains 'Collecting' }
    if (-not $StopEarly) { Wait-ConsoleState { $events.Message -contains 'Identity' } }
    Save-ConsoleScreen 'Progress'
    if ($StopEarly) {
        Click-ConsoleButton CancelRun
        Click-ConsoleButton ConfirmCancel
        Wait-ConsoleState { $events[-1].Kind -eq 'Cancelled' }
        Save-ConsoleScreen 'Cancelled'
        Assert-ExitButton
        Assert-NoTemp
        'Cancellation verified'
        return
    }
    Wait-ConsoleState { $events[-1].Kind -eq 'Completed' }
    $inventory=$events[-1].Message
    if ($inventory -notmatch '^Inventory (Complete|Partial|Denied|Context|Timeout) [0-9]+( [0-9]+/[0-9]+){4}$') {
        throw 'Expected four inventory coverage totals on completion.'
    }
    Save-ConsoleScreen 'Result'
    Assert-ExitButton
    $package=$events[-1].Package
    $before=(Get-FileHash -LiteralPath $package).Hash
    Assert-NoTemp
    foreach ($pass in 1,2) {
        Click-ConsoleButton OpenReport
        Wait-ConsoleState { $events[-1].Kind -eq 'Opened' }
        if ($window.OwnedWindows.Count -ne 1) { throw 'Expected one report owned by the app.' }
        $display=$window.OwnedWindows[0]
        if (!$display.IsVisible -or $display.Topmost -or $window.FindName('Headline').IsKeyboardFocused) {
            throw 'The report must stay above the app without taking over the desktop.'
        }
        $file=@(Get-ChildItem -LiteralPath $folder -Recurse -Force -Filter '*.view')
        if ($file.Count -ne 1) { throw 'Expected a single registered viewing artifact.' }
        $html=[IO.File]::ReadAllText($file[0].FullName)
        if (-not $html.Contains('data-review="console-b"')) { throw 'Wrong projection.' }
        if ($ServiceReview) {
            if (!$html.Contains('id="services"') -or $html -notmatch 'HTTP 4/5 (succeeded|correctas)\. 1 (skipped|omitidas)\.') {
                throw 'Expected a service matrix with attempted and skipped HTTP separated.'
            }
        } elseif ($html -match 'Exact generic targets approved|login\.microsoftonline\.com|enterpriseregistration\.windows\.net|enterpriseenrollment-s\.manage\.microsoft\.com|outlook\.office\.com|officecdn\.microsoft\.com|security\.microsoft\.com') {
            throw 'Local Only report contains connectivity targets.'
        }
        if (!$ServiceReview -and ($html -notmatch '(Skipped by choice|Omitidas por elección) · 8' -or $html.Contains('id="services"'))) {
            throw 'Local Only must distinguish the eight skipped scopes and omit the service matrix.'
        }
        if ($DemoDenied -and $html -notmatch '(Denied|Denegados) [1-9]') { throw 'Missing admin denial coverage' }
        if ($pass -eq 1) {
            $web=$display.Content.CoreWebView2
            $read=$web.ExecuteScriptAsync('document.querySelector("#tools").hidden===false && document.querySelectorAll("#rows > *").length > 0')
            Wait-ConsoleState { $read.IsCompleted } 12
            if ($read.Result -cne 'true') { throw 'Embedded report controls unavailable.' }
            $expectedCount=if ($ServiceReview) { 307 + 6 * 24 } else { 307 }
            if (!$DemoDenied -and ([regex]::Matches($html, '<tr data-o=').Count -ne $expectedCount -or
                $html -notmatch '<td>Machine 32</td>' -or $html -notmatch '<td>User 64</td>')) {
                throw 'Incomplete synthetic inventory or observation projection.'
            }
            $inspect=$web.ExecuteScriptAsync(@'
(() => {
  const tabs = Array.from(document.querySelectorAll('#areas a[href^="#area"]'));
  if (tabs.length !== 8) return false;
  for (const link of tabs) {
    link.click();
    const panel = document.getElementById(link.hash.slice(1));
    if (!panel.querySelector('.book').getClientRects().length || !panel.querySelector('[data-c]')) return false;
  }
  tabs[4].click();
  const inventory = document.getElementById('inventory');
  if (!inventory.getClientRects().length) return false;
  if (document.documentElement.lang === 'en' && inventory.tBodies[0].rows.length === 4) {
    const scope = document.getElementById('scopeFilter');
    scope.value = 'Machine';
    scope.dispatchEvent(new Event('change'));
    if (inventory.querySelectorAll('tbody tr:not([hidden])').length !== 2) return false;
    document.getElementById('clear').click();
  }
  return !document.getElementById('area5').hidden;
})()
'@)
            Wait-ConsoleState { $inspect.IsCompleted } 12
            if ($inspect.Result -cne 'true') { throw 'Embedded area navigation or inventory unavailable.' }
            if ($ServiceReview) {
                $matrix=$web.ExecuteScriptAsync(@'
(() => {
  document.querySelector('#areas a[href="#area7"]').click();
  const labels=document.querySelectorAll('#brief .print-note,#brief .print-mode');
  if (labels.length!==3 || Array.from(labels).some(label=>getComputedStyle(label).display!=='none')) return false;
  const table=document.getElementById('services');
  if (!table || table.tBodies[0].rows.length !== 6 || !table.getClientRects().length) return false;
  const rows=Array.from(table.tBodies[0].rows);
  if (new Set(rows.map(r => r.querySelector('strong').textContent)).size !== 5) return false;
  return rows.every(r => ['DNS','TCP','TLS','Proxy','HTTP'].every(term => r.textContent.includes(term)));
})()
'@)
                Wait-ConsoleState { $matrix.IsCompleted } 12
                if ($matrix.Result -cne 'true') { throw 'Service evidence is incomplete or hidden' }
                Invoke-WindowEvents
            }
            if (!$DemoDenied) {
                $printState=$web.ExecuteScriptAsync(@'
(() => {
  const table = document.getElementById('inventory');
  const parent = table.parentElement;
  const count = table.tBodies[0].rows.length;
  const brief = document.querySelector('#decision');
  if (!brief || brief.getClientRects().length || !count) return false;
  window.dispatchEvent(new Event('beforeprint'));
  const moved = table.closest('#appAppendix') && table.tBodies[0].rows.length===count;
  window.dispatchEvent(new Event('afterprint'));
  return !!moved && table.parentElement===parent && !!table.closest('#area5') && table.tBodies[0].rows.length===count;
})()
'@)
                Wait-ConsoleState { $printState.IsCompleted } 12
                if ($printState.Result -cne 'true') { throw 'Inventory did not move to the appendix and back.' }
            }
            if (!$DemoDenied) {
                # Synthetic only. Exercise the report controls without opening a system print dialog.
                $pages = @{}
                foreach ($mode in 'consultant','all','short') {
                    $select = $web.ExecuteScriptAsync("window.print=()=>{}; document.getElementById('$mode').click(); document.body.classList.contains('evidence') ? 'all' : document.body.classList.contains('summary') ? 'short' : 'consultant'")
                    Wait-ConsoleState { $select.IsCompleted } 12
                    if ($select.Result -cne ('"'+$mode+'"')) { throw "Incorrect print mode $mode" }
                    $pdf = Join-Path $evidence "$mode.pdf"
                    $job = $web.PrintToPdfAsync($pdf)
                    Wait-ConsoleState { $job.IsCompleted } 45
                    if (!$job.Result) { throw "Print failed for $mode" }
                    $pages[$mode] = [regex]::Matches([Text.Encoding]::Latin1.GetString([IO.File]::ReadAllBytes($pdf)),'/Type\s*/Page\b').Count
                    Write-Output "$mode PDF pages $($pages[$mode])"
                    $reset = $web.ExecuteScriptAsync("window.dispatchEvent(new Event('afterprint')); delete window.print; !document.body.matches('.summary,.evidence')")
                    Wait-ConsoleState { $reset.IsCompleted } 12
                    if ($reset.Result -cne 'true') { throw 'Print layout persisted after dismissal.' }
                }
                if (!$pages.short -or $pages.short -ge $pages.consultant -or $pages.consultant -ge $pages.all) {
                    throw 'Print options did not produce distinct PDF sizes.'
                }
            }
            $preview=[IO.File]::Create((Join-Path $evidence 'Report.png'))
            try {
                $snapshot=$web.CapturePreviewAsync([Microsoft.Web.WebView2.Core.CoreWebView2CapturePreviewImageFormat]::Png,$preview)
                Wait-ConsoleState { $snapshot.IsCompleted } 12
                if (-not $snapshot.IsCompletedSuccessfully) { throw 'Could not capture protected report.' }
            } finally { $preview.Dispose() }
        }
        if ($pass -eq 1) { $display.Close() }
        else { Click-ConsoleButton CloseReport }
        Wait-ConsoleState { $events[-1].Kind -eq 'Closed' }
        if ($window.OwnedWindows.Count) { throw 'Report window remained open.' }
        Assert-ExitButton
        if ($events[-1].Message -cne $inventory) { throw 'Reopened inventory summary changed.' }
        Assert-NoTemp
        if ((Get-FileHash -LiteralPath $package).Hash -ne $before) { throw 'Package changed.' }
    }
    Save-ConsoleScreen 'Reopened'
    $window.Width=$window.MinWidth
    $window.Height=$window.MinHeight
    Save-ConsoleScreen 'CompactResults'
    foreach ($id in 'OpenReport','Restart','Exit') {
        $button=$window.FindName($id)
        $position=$button.TranslatePoint([Windows.Point]::new(0,0),$window.Content)
        if ($position.X -lt 0 -or $position.Y -lt 0 -or
            $position.X+$button.ActualWidth -gt $window.Content.ActualWidth -or
            $position.Y+$button.ActualHeight -gt $window.Content.ActualHeight) {
            throw "Result button $id requires scrolling at the minimum window size."
        }
    }
    Click-ConsoleButton Exit
    if ($window.IsVisible) { throw 'Close did not exit the app.' }
    Assert-NoTemp
    if ((Get-FileHash -LiteralPath $package).Hash -ne $before) { throw 'Exit changed the package.' }
    'Two protected view cycles and Close verified'
}
finally {
    if ($window.IsVisible) { $window.Close() }
    $end=[Diagnostics.Stopwatch]::StartNew()
    while ($window.IsVisible -and $end.Elapsed.TotalSeconds -lt 60) { Invoke-WindowEvents }
    $application.Shutdown()
}
