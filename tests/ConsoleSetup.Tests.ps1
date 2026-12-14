[CmdletBinding()]
param([Parameter(Mandatory)][string]$App, [string]$PreviewPath, [string]$UpdatedRuntime)
# In-process presentation fixture only. It can introduce a blocker but never
# runs an assessment, opens a download, modifies trust or supplies a ready state.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if($PreviewPath){
    [AppContext]::SetSwitch('Switch.System.Windows.Media.ShouldRenderEvenWhenNoDisplayDevicesAreAvailable',$true)
}
Add-Type -AssemblyName PresentationFramework
$appRoot=(Resolve-Path -LiteralPath $App).Path
$assembly=[Reflection.Assembly]::LoadFrom((Join-Path $appRoot 'WIN-PCInfo.dll'))
$instance=[Reflection.BindingFlags]'NonPublic,Instance'
$static=[Reflection.BindingFlags]'NonPublic,Static'
$files=$assembly.GetType('WinPCInfo.EngineFiles')
$checker=[Activator]::CreateInstance($files,$true)
$probe=$files.GetMethod('CheckRuntime',$instance)
$exe=Join-Path $appRoot 'WIN-PCInfo.exe'
$classify=$files.GetMethod('ClassifyVersion',$static)
$reader=[IO.StreamReader]::new($assembly.GetManifestResourceStream('Engine.inventory'))
try { $inventory=$reader.ReadToEnd()|ConvertFrom-Json } finally { $reader.Dispose() }
$minimum=[version]$inventory.MinimumRuntimeVersion
if($minimum -ne [version]'7.6.7'){throw 'Unexpected Console floor'}
foreach($case in @(
    @('7.6.7',$false,'Ready'),@('7.6.10 SHA: build',$false,'Ready'),@('7.7.0',$false,'Ready'),
    @('7.6.6',$false,'TooOld'),@('7.5.12',$false,'TooOld'),@('8.0.0',$false,'Unsupported'),
    @('7.7.0-preview.1',$false,'Unsupported'),@('7.7.0',$true,'Unsupported'),@('7.6',$false,'Unsupported')
)){
    $actual=$classify.Invoke($null,@($case[0],$case[1],$minimum))
    if([string]$actual -cne $case[2]){throw "Unexpected disposition $actual for $($case[0])"}
}
$installed=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'PowerShell/7/pwsh.exe'
try {
    foreach($case in @(
        @{path=$installed; floor=$minimum; expected='Ready'}
        @{path=$installed; floor=[version]'7.999.0'; expected='TooOld'}
        @{path=$exe; floor=$minimum; expected='Unverified'}
        @{path=(Join-Path $PSHOME 'pwsh.dll'); floor=$minimum; expected='Unsupported'}
        @{path=(Join-Path $appRoot 'no-such-power-shell.exe'); floor=$minimum; expected='Missing'}
        if($UpdatedRuntime){@{path=$UpdatedRuntime; floor=$minimum; expected='Ready'}}
    )) {
        $actual=$probe.Invoke($checker,@([string]$case.path,$case.floor))
        if([string]$actual -cne $case.expected){ throw "Runtime disposition $actual instead of $($case.expected) for $([IO.Path]::GetFileName($case.path))" }
    }
} finally { $checker.Dispose() }
$signature=Get-AuthenticodeSignature -LiteralPath $exe
if ($signature.Status -eq 'Valid') {
    $native=$assembly.GetType('WinPCInfo.PrivatePublisher').GetMethod('NeedsTrust',$static)
    $expected=$signature.SignerCertificate.GetCertHashString('SHA256')
    if($native.Invoke($null,@([string]$exe,[string]$expected))){throw 'Valid publisher misidentified'}
    $refused=$false
    try { $null=$native.Invoke($null,@([string]$exe,('0'*64))) }
    catch { $refused=$_.Exception.GetBaseException() -is [IO.InvalidDataException] }
    if(!$refused){throw 'Incorrect publisher admitted'}
}
$application=[Windows.Application]::new()
$application.ShutdownMode='OnExplicitShutdown'
[Threading.SynchronizationContext]::SetSynchronizationContext([Windows.Threading.DispatcherSynchronizationContext]::new())
$engine=[WinPCInfo.ConsoleEngine]::new()
$initial=$engine.Blocker
if($initial -notin 'Unsigned','Integrity'){throw 'In-process loading must fail normal host validation'}
$engineType=$engine.GetType()
$runtime=$assembly.GetType('WinPCInfo.RuntimeState')
$requirements=$assembly.GetType('WinPCInfo.Requirements')
function Set-SetupFixture([string]$Mode, [bool]$Viewer, [string]$Signer) {
    $inputs=[object[]]@([version]'7.6.7',[Enum]::Parse($runtime,$Mode),$Viewer,$Signer,$false)
    $state=[Activator]::CreateInstance($requirements,$inputs)
    $engineType.GetProperty('Setup',$instance).SetValue($engine,$state)
    $engineType.GetProperty('Blocker').SetValue($engine,'Setup')
}
Set-SetupFixture 'Missing' $true ('A'*64)
$window=[WinPCInfo.MainWindow]::new($engine)
$window.ShowActivated=$false
$window.ShowInTaskbar=$false
$window.WindowStartupLocation='Manual'
$window.Left=-12000
$window.Top=0
$window.Width=1160
$window.Height=730
try {
    $window.Show()
    $window.FindName('AppLanguage').SelectedIndex=0
    $window.UpdateLayout()
    foreach ($id in 'GetPowerShell','ReviewPublisher','RetrySetup','Exit'){
        if(!$window.FindName($id)){throw "Missing setup action $id"}
    }
    if($window.FindName('GetWebView') -or $window.FindName('GetStarted') -or $window.FindName('Approve')){
        throw 'Unnecessary install action or assessment available during setup'
    }
    if($PreviewPath){
        $view=$window.Content
        $bitmap=[Windows.Media.Imaging.RenderTargetBitmap]::new([int]$view.ActualWidth,[int]$view.ActualHeight,96,96,[Windows.Media.PixelFormats]::Pbgra32)
        $bitmap.Render($view)
        $pixel=[byte[]]::new(4)
        $bitmap.CopyPixels([Windows.Int32Rect]::new(10,10,1,1),$pixel,4,0)
        if(!$pixel[3]){throw 'WPF preview did not render'}
        $png=[Windows.Media.Imaging.PngBitmapEncoder]::new()
        $png.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($bitmap))
        $stream=[IO.File]::Open($PreviewPath,'CreateNew','Write','None')
        try{$png.Save($stream)}finally{$stream.Dispose()}
    }
    Set-SetupFixture 'TooOld' $true ''
    $window.FindName('AppLanguage').SelectedIndex=1
    $window.UpdateLayout()
    if(!$window.FindName('GetPowerShell') -or $window.FindName('Approve')){throw 'Offer update for an older stable runtime'}
    $window.FindName('AppLanguage').SelectedIndex=0
    Set-SetupFixture 'Unverified' $false ''
    $window.FindName('AppLanguage').SelectedIndex=1
    $window.UpdateLayout()
    if($window.FindName('Headline').Text -cne 'Preparar este equipo' -or
        $window.FindName('GetPowerShell') -or $window.FindName('ReviewPublisher') -or !$window.FindName('GetWebView')){
        throw 'Mismatch must not offer a downgrade or unnecessary trust'
    }
    $window.FindName('RetrySetup').RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Button]::ClickEvent))
    $watch=[Diagnostics.Stopwatch]::StartNew()
    while(!$window.IsEnabled -and $watch.Elapsed.TotalSeconds -lt 15) {
        $null=$window.Dispatcher.Invoke([Action]{},[Windows.Threading.DispatcherPriority]::Background)
        Start-Sleep -Milliseconds 50
    }
    if(!$window.IsEnabled -or $engine.Blocker -ne $initial -or $window.FindName('GetStarted') -or $window.FindName('RetrySetup')){
        throw 'Recheck must perform full host verification and return to refusal'
    }
} finally { $window.Close() }
'PASS: runtime classification, conditional setup actions, bilingual rendering and full recheck.'
