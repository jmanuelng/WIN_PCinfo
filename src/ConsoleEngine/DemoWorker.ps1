# Private evaluation worker only. The normal LaunchEngine is absent from this
# runspace. A fixed comprehensive fixture is the only entry into the scheduler.
# There is no trust override, no live fallback and no caller-supplied scenarios.
function Invoke-WinPCInfoLaunch {
    param($Request, $DemoRoot, [bool]$DemoDenied, $ConsoleReportLanguage,
        $Mode, $AcceptPreparation, $ConvertFromJsonCommand, $ConvertToJsonCommand, $TestJsonCommand)

    $transport = $script:StatusDeskTransport
    if ($Mode -cne 'Gui' -or $AcceptPreparation -or $Request.recipientSelection.mode -cne 'None' -or
        $Request.automationChoices.allowStaleRecovery -or $Request.networkBehavior -cnotin @('LocalOnly','MicrosoftConnectivityEnabled')) {
        throw 'Unrecognized evaluation request.'
    }
    $fixture = if ($Request.networkBehavior -ceq 'LocalOnly') { 'LocalOnly' } else { 'PartiallyReachable' }
    $fixturePath = Join-Path $DemoRoot ($fixture + '.json')
    $commands = @{ ConvertFromJsonCommand=$ConvertFromJsonCommand; ConvertToJsonCommand=$ConvertToJsonCommand }
    $definition = Get-PreparationDefinition @commands
    if (-not $definition.Valid -or
        (Read-MicrosoftConnectivityFixture -LiteralPath $fixturePath -ConvertFromJsonCommand $ConvertFromJsonCommand `
            -Policy $definition.Definition.microsoftConnectivity) -cne $fixture) {
        throw 'The evaluation inputs could not be verified.'
    }
    # The definition, local destination, disk space and Windows protector
    # checks are real. The unsigned package is never admitted for live use.
    $facts = Get-ActivePreparationFacts -Request $Request -Definition $definition.Definition -ArtifactTrustValid $false
    $recipient = Resolve-PreparationRecipientSelection -Request $Request
    $facts | Add-Member -MemberType NoteProperty -Name recipientSelection -Value $recipient
    $plan = New-PreparationPlan -Request $Request -Definition $definition.Definition `
        -PreparationFacts $facts -ConvertToJsonCommand $ConvertToJsonCommand
    $summary = New-PreparationSummary -PlanResult $plan -PrerequisiteChecks $facts.prerequisiteChecks
    Send-StatusDeskRecord $transport $summary
    $transport.DecisionReady.Wait()
    if (-not $summary.readyForApproval -or $transport.Cancellation.IsCancellationRequested -or
        $transport.State.Decision -cne 'Accepted' -or $transport.State.ApprovedDigest -cne $plan.Digest -or
        (Get-ObjectDigest -Value $plan.Plan -ConvertToJsonCommand $ConvertToJsonCommand) -cne $plan.Digest) {
        Write-DeviceReadinessTerminal -Outcome NotStarted -ExitCode 20 -ReasonCode PREPARATION.DECLINED `
            -RequestDigest $summary.requestDigest -PlanDigest $summary.planDigest -CollectionStarted $false `
            -ValidationFixture $true -CleanupVerified $true -ConvertToJsonCommand $ConvertToJsonCommand
        return 20
    }
    $transport.State.ConsoleDemo = $true
    $transport.State.ConsoleDemoDenied = $DemoDenied
    Invoke-DeviceReadinessSlice @commands -TestJsonCommand $TestJsonCommand `
        -MicrosoftConnectivityLiteralPath $fixturePath -ConsoleReportLanguage $ConsoleReportLanguage `
        -PreparationPlan $plan.Plan -ApprovedOutputDestination $plan.Plan.output.destination `
        -RequestDigest $summary.requestDigest -PlanDigest $summary.planDigest
}
