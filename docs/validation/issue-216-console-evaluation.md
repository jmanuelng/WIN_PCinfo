# Console B private evaluation for #216

The [owner selected Console B](https://github.com/jmanuelng/WIN_PCinfo/issues/214#issuecomment-7660263726) for the Windows app and HTML report. Implementation commit `ae0df68` starts from the [recovered baseline](issue-213-recovery-baseline.md) and follows the [host comparison](issue-215-host-decision.md). It supports a controlled private evaluation. The signed Windows 11 milestone is still open.

## Try the evaluation

1. Extract the entire evaluation ZIP on the build PC. Keep its files together. Double-click **WIN-PCInfo-Evaluation.exe**. Look for the synthetic-data label. A missing runtime, changed file or script-policy refusal requires an eligible package. Do not disable protections.
2. Review the choices and decline once. Start again. On Options, turn off **Check Microsoft connectivity** to choose **Local Only**. Choose English or Spanish for the report independently of the app. Use a private local folder.
3. Approve the example. The app uses fictional sources. You can stop it during collection. The checkbox for declining administrator access exercises gaps without elevation.
4. Open the protected result. Look for the first-day resource finding, follow the evidence and check what the assigned team should test before a wipe. Close the report and reopen it. The encrypted package can also be selected from the welcome screen with the same Windows account.

The evaluation requires Windows x64, the same installed Microsoft-signed PowerShell executable verified at packaging, a compatible script policy, and the Edge WebView2 runtime. The tested PowerShell version was 7.6.7. The self-contained publication includes the .NET desktop runtime. A PowerShell update can require rebuilding this private package. No automatic installation, signing or update is performed.

## Evidence boundary

The evaluation executable is compiled with a synthetic-only dispatcher. Its reviewed fixture selection is fixed. Existing device-readiness normalization, validation, encrypted packaging and registered viewing paths still run. A handle and SHA-256 check bind the staged inputs to the assembly. This is a consistency check for an unsigned build. Publisher trust requires an approved signed distribution.

The separate ordinary entry checks the host, managed entry, bridge and generated script for trusted signatures from the same publisher. The bridge checks the initiating Windows account, runtime, generated application and package inventory. It checks the prepared destination, network choice and approved requests before passing a decision to the existing session. There is no live approval flag in the evaluation executable. The ordinary unsigned build refused before consent.

The report is regenerated from the canonical record on open and compared byte for byte. The viewer checks the hash of its registered artifact. It serves that one document in memory to an InPrivate WebView2 window and blocks other requests, downloads and external navigation. The report policy allows a hash-pinned local script. Navigation, filters and search enhance the static HTML. The technical appendix retains the existing English terminology and source values. Closing the viewer invokes the existing journal cleanup. The app's viewer profile is separate from that evidence workspace. No forensic erasure or whole-system network claim follows.

The existing generated package still includes legacy maintainer workflows. The Console bridge excludes them from its dispatch. Complete distribution separation, final signing and clean-client verification remain outstanding. No fixture grants trust to a live assessment.

## Reproduce with controlled inputs

Use an isolated checkout, the .NET 10 SDK, the x64 Windows Desktop 10.0.11 runtime packs and the locked WebView2 SDK. Add `-Offline` when the required packages are already cached. The build creates a new output directory on each invocation. Keep generated output and screenshots local.

```powershell
$build = & ./build/BuildConsole.ps1 -Mode Evaluation
$folder = Split-Path -Parent $build.Executable
$package = Join-Path $folder 'engine/WIN-PCInfo-2.0.0-preview.1/WIN-PCInfo.ps1'
$bridge = Join-Path $folder 'engine/Bridge.ps1'
pwsh -NoProfile -File ./tests/Invoke-ConsoleEngineSmoke.ps1 -Application $package -Bridge $bridge
pwsh -NoProfile -STA -File ./tests/ConsoleApp.Smoke.ps1 -App $folder
pwsh -NoProfile -STA -File ./tests/ConsoleApp.Smoke.ps1 -App $folder -Spanish -DemoDenied
pwsh -NoProfile -STA -File ./tests/ConsoleApp.Smoke.ps1 -App $folder -StopEarly
$unsigned = & ./build/BuildConsole.ps1 -Mode Unsigned
pwsh -NoProfile -STA -File ./tests/ConsoleApp.Smoke.ps1 -App (Split-Path $unsigned.Executable) -ExpectUnsigned
```

Run the cases sequentially. The supervisor owns an exclusive assessment lock. The WPF smoke test loads the published assembly in a separate STA process, sets a fresh destination instead of automating a native folder picker, and drives its real controls. It uses Local Only. The explicitly optional connectivity fixture is outside this local test sequence.

## Facts-first revision on 12 December 2026

The owner approved the interface and asked for the actual evidence in each tab. This revision keeps the app workflow intact. The overview starts with device, Windows, join and collection facts. Each of the eight areas presents the recorded values, explicit absences, source and execution context, coverage states and reasons before guidance. Source identifiers, Windows field names and codes retain their technical terminology in both languages. The original appendix remains available.

Choose **Applications** to see one row per software registration. Search by publisher, sort by version and filter by scope or technology. Registrations can overlap. A registry view alone leaves the application architecture unknown. The example contains four fictional registrations. Separate test cases cover MSI, MSIX, overlapping names, a missing name, explicit absence, a denied check and untrusted text.

Keep the earlier evaluation alongside its own protected examples. The viewer checks the exact script and regenerated HTML bytes. The new viewer rejects a report generated by the previous renderer. To evaluate this revision, create a fresh synthetic example. No existing package was converted or overwritten.

The generated engine SHA-256 was `e880e709430d50b5bb8d96bd04bd7590e40acd2d8ceea88abf6addf9c912b363`. The evaluation ZIP SHA-256 was `0026f9740fa24511709d57b11b1b6a52fca9d76f4bbdbd64894ce508980d6262`.

| Local Only example | Observations | Scopes | Denied | Connectivity skipped | HTML bytes before export |
| --- | ---: | ---: | ---: | ---: | ---: |
| English | 307 | 99 | 0 | 8 | 189,198 |
| Spanish with simulated denial | 165 | 99 | 56 | 8 | 161,899 |

- Compared each exported observation's value or absence and source context with the protected record. All matched. Every observation and scope occurred exactly once in the tab tables. States and reason codes matched. The existing 262,144-byte limit remains. These samples do not establish capacity for a large real inventory.
- Windows UI Automation drove the extracted EXE through decline, restart, Local Only, approval and two protected view cycles. It exited normally after 34.8 seconds. The WPF checks visited all eight areas, exercised the English scope filter, verified cleanup and unchanged ciphertext in both languages, and checked cancellation in a separate run.
- Checked the exported examples in headless Chrome with web requests blocked. Search, registration sorting, scope and technology filters, narrow viewport width, print media and script-disabled access passed. No script errors or web requests were observed in that browser session.
- ConsoleReport, QualificationResourceBounds, QualificationWitnessInventory, ComprehensiveReport and RestrictedReportExport passed. This was a focused synthetic run. The earlier results below refer to the previous build.

## Earlier results on 12 December 2026

The generated application digest was `57f5ac2169bc21f6c0253253f6a86bb2cbf6087700297aac3f6bfd4b3ab49506`. The locally extracted evaluation ZIP digest was `ee9fa17df7fdca924579188c0020909377f25417d932512923a1874a12bac704`. Build outputs include machine-specific runtime pins and archive timestamps. Fresh ZIPs can differ.

| Check | Outcome |
| --- | --- |
| Direct EXE launch | Windows UI Automation invoked Get started, Continue, Decline and Restart on the extracted EXE. A second pass explicitly disabled connectivity after restart, approved the synthetic example, opened and closed the report twice, and exited normally in 33.0 seconds. Only a protected package was left in the fresh results location. |
| English Local Only | Published WPF components completed in 21.5 seconds. The synthetic record had 307 observations, eight connectivity scopes marked unattempted and no denied scopes. |
| Spanish Local Only with simulated denial | Completed in 17.6 seconds with 165 observations and 56 denied scopes. Eight connectivity scopes remained unattempted. |
| Both viewing paths | Each opened and closed twice with working embedded controls. Temporary files and journals were absent and the original ciphertext hashes were unchanged. First open took about six seconds. |
| Cancellation | The WPF test cancelled after collection started and observed the cancelled terminal with no workspace residue. |
| Bridge and refusal checks | Ten Local Only checks exercised refusal, drift, decline, cancellation, normal and denied outcomes, explicit close, parent EOF and tamper rejection. The ordinary unsigned Windows host refused. A modified evaluation input also blocked startup during integration. |
| Report and inventory regressions | QualificationResourceBounds, QualificationWitnessInventory, ConsoleReport, ComprehensiveReport, RestrictedReportExport, DeviceReadinessContract and LaunchContract passed. The updated candidate uses the same controlled writer set. Restricted export still reserves the combined banner and report length. |
| Prior controlled runs | Earlier synthetic connectivity tests covered a positive case and Spanish report. The combined connectivity-enabled and denied-access case was blocked by automatic approval review before execution and remains untested. |

The HTML examples are unencrypted and contain synthetic data only. The exported files and screenshots remain private. The timing observations are individual runs. The complete Windows qualification suite was not repeated. The pinned baseline predates the npm static gate on local main. Changed scripts, JSON and XML were parsed and Git whitespace checks passed. The prior #209 cleanup hold remains unresolved.

## Outstanding decisions and proof

#216 stays open for an explicitly authorized, signed private build and a real Windows 11 assessment. Record the exact signed package identity, validate the operating account and cleanup prerequisites, observe network behavior independently, compare real observations to the report and obtain the owner's usefulness assessment. A mapped drive and VPN profile alone do not prove a dependency. The example asks the network team and user to test access from home with a fallback device before retiring the original PC. That recommendation still needs real-world review.

No live collector, real elevation transition, signing, publisher trust change or client acceptance was exercised. Clean Windows 10 and 11 delivery remains under #221.
