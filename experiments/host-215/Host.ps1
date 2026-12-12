[CmdletBinding()]
param([switch]$Pipe)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

function Show-ProbeStage([string]$Stage,[string]$Choices,[string]$Text="") {
    $options=$Choices.Split(',')
    if ($Pipe) {
        [Console]::WriteLine("$Stage|$Choices|$Text")
        $answer=[Console]::ReadLine()
    }
    else {
        $status.Text="$Stage $Text"
        $button.Content=if (($Stage -eq 'Plan' -and $env:PROBE_CASE -eq 'Decline') -or
            ($Stage -eq 'Progress' -and $env:PROBE_CASE -eq 'Cancel')) { $options[1] } else { $options[0] }
        $window.Dispatcher.Invoke([Action]{},[Windows.Threading.DispatcherPriority]::ApplicationIdle)
        if ($env:PROBE_REPLAY -eq '1') { Start-Sleep -Milliseconds 1200 }
        $button.Tag=$null
        $button.RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Button]::ClickEvent))
        $answer=$button.Tag
        [Console]::WriteLine("$Stage")
    }
    if ($options -cnotcontains $answer) { throw 'Invalid host response' }
    if ($options.Count -gt 1) { $answer }
}

if ($Pipe) {
    . (Join-Path $PSScriptRoot 'Engine.ps1')
    return
}
Add-Type -AssemblyName PresentationFramework
$window=[Windows.Window]::new()
$window.Title='Synthetic host comparison'
$window.Width=430
$window.Height=150
$window.ShowActivated=$false
$window.ShowInTaskbar=$false
$window.Opacity=if ($env:PROBE_REPLAY -eq '1') {1} else {0}
$panel=[Windows.Controls.StackPanel]::new()
$status=[Windows.Controls.TextBlock]::new()
$status.Text='Starting'
$button=[Windows.Controls.Button]::new()
$button.Add_Click({$this.Tag=$this.Content})
$null=$panel.Children.Add($status)
$null=$panel.Children.Add($button)
$window.Content=$panel
$window.Add_ContentRendered({ [Console]::WriteLine('Rendered') })
try {
    $window.Show()
    $window.Dispatcher.Invoke([Action]{},[Windows.Threading.DispatcherPriority]::ApplicationIdle)
    . (Join-Path $PSScriptRoot 'Engine.ps1')
}
finally { $window.Close() }
