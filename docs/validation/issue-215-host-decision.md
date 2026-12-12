# Host decision for #215

12 December 2026 · controlled engineering comparison against [#213](issue-213-recovery-baseline.md) at `fe8ee35`

**Use a self-contained .NET WPF executable for operator interaction. Keep the
PowerShell engine and its controlled child processes separate.** The executable
can explain an unavailable engine before a script can run. The tradeoff is
an extra process, a larger download and a second runtime to service. It did
not get to consent faster in this sample. A self-contained UI alone does
not meet the no-install requirement.

For #216 only, allow the private build to require a separately installed,
eligible PowerShell 7 runtime. Check eligibility and the approved signed
package before offering consent. A missing runtime needs distinct guidance
from an unsigned or policy-blocked package. Never send a user through a retry
loop or ask them to weaken policy. For #221, verify a redistributable,
serviced engine with its approved modules and executable children on clean
Windows 10 and 11 clients. Keep this a delivery blocker until demonstrated.

## What ran

[Compare.ps1](../../experiments/host-215/Compare.ps1) built an offline
win-x64 self-contained Windows Desktop host and extracted the unchanged
#213 ZIP. The PowerShell comparison uses the recovered Status Desk session
directly in a PowerShell WPF process. The .NET executable starts an explicit
PowerShell child and exchanges bounded, scripted decisions through its
standard streams. Both use neutral WPF controls. No production UI was changed.

The bridge loads six pinned generated regions for contracts, runtime
compatibility, Status Desk, contract validation, workspace and protection.
An initial five-region trial failed at package creation because the generated
protection code requires the trusted JSON command check. Including
`RuntimeCompatibility.ps1` restored that check.

A synthetic worker replaces the assessment dispatcher. It offers only the
fixed repository fixture, binds the decision to its digest, sends real
progress events, acknowledges cancellation before the child and finalizes
the Status Desk session. On approval, a fresh `$PSHOME/pwsh.exe` child
checks the fixture digest. The bridge and child check their executable
paths and initiating Windows user in process. No identities are returned.
This exercises the runtime dependency of collectors such as
`IdentityEnrollment.ps1`, `NetworkTopology.ps1` and
`ResourceDependencies.ps1`. Privileged and SYSTEM plans also launch
PowerShell. Their separate security contexts, cancellation of running
collectors and crash recovery remain untested here.

The successful path packages the synthetic record and a one-value HTML
report with the recovered protection code. It opens the protected report,
checks exact HTML, closes the view and repeats against the same ciphertext.
Both openings read the multilingual Windows display name from the fixture.
Each close verified absence of the viewing file and journal. The harness
removed the exact synthetic ciphertext and required an empty run directory.
Decline and acknowledged cancellation produced no package. This proves a
controlled seam, without proving the real scheduler, full report or a live
assessment. The cleanup hold from #209 remains.

## Results

One sequential sample per case on Windows build 26100 x64, PowerShell 7.6.7,
SDK 10.0.400 and cached Windows Desktop 10.0.11. Times are milliseconds
from process start in the driver to the observed stage or process exit.
Windows rendered at zero opacity. Startup includes process overhead and
cache effects. No cold-start benchmark or usability claim follows.

| Case | PowerShell WPF | Self-contained WPF with bridge |
| --- | --- | --- |
| Complete, render / plan / exit | 560 / 1,035 / 3,974 | 702 / 1,457 / 4,358 |
| Decline, render / plan / exit | 551 / 1,007 / 1,191 | 317 / 1,121 / 1,287 |
| Cancel, render / plan / exit | 538 / 1,000 / 1,251 | 304 / 1,049 / 1,279 |
| Missing executable path | No process could start | Rendered in 314, reported missing engine, exited in 341 |
| Extracted unsigned baseline | Verified inventory, refused assessment, exited in 4,580 | Same result, exited in 4,626 |
| Locally staged PowerShell | Policy refused the unsigned script before render | Window rendered, policy refused the bridge |

The missing-path test hid PowerShell from PATH, constrained module search
and supplied an absent executable path. The installed-runtime checks used
the exact current installation, with no fallback search. In a separate
trial, the driver staged 478 dependency-manifest and explicitly named
stock files from that installation, verified their hashes against the
source and checked the staged executable's Authenticode status (`Valid`).
No profiles or installation configuration were copied. The executable
started, but PowerShell reported that running scripts was disabled.
Even the separate read-only `Get-ExecutionPolicy` query could not load
the staged Security module's type data. No exact policy setting is inferred.
Neither staged bridge nor collector ran. No policy or trust changes were
made. These are simulations on a machine with installed runtimes. Clean
clients without PowerShell 7, Windows 10, ARM64 and signed success remain
unverified.

| Component | Extracted bytes | ZIP bytes |
| --- | ---: | ---: |
| Recovered ZIP shared by both | — | 5,009,492 |
| PowerShell test surface, script only | 1,961 | — |
| Additional self-contained .NET WPF publish | 146,146,710 | 80,367,665 |
| Optional staged PowerShell subset | 242,923,156 | 129,970,612 |

The two measured component ZIPs use .NET `Fastest` compression. The
baseline uses its own deterministic build. These component sizes exclude
shared probe scripts, fixture and developer tools. They are not a release
size forecast.

## Delivery boundary and reproduction

The driver checks the baseline ZIP and script SHA-256 against #213. The
ordinary launch in each host uses the extracted application, verifies
`PACKAGE.VERIFIED`, then requires `PREPARATION.INTEGRITY_FAILED`, exit 20
and no collection. This differs from the explicitly synthetic path. The
probe itself is unsigned and its environment and fixture files are trusted
test inputs. Never ship or use it as a launcher.

The driver also confirms that the recovered script **still includes**
`RunValidationRound`, `SignAndVerifyCandidate` and `PublishPreviewRelease`.
The probe excludes those regions from its worker. The published WPF
folder contains the UI and runtime only, with the bridge alongside the
folder. The proposed distribution should keep development, Azure
validation, signing and publication on the maintainer side. Include only
the signed operator host, engine, approved runtime and collector assets,
verification, protection and viewing capabilities. Validate the signed
inventory and publisher of the exact delivered executable, bridge,
modules and child paths before use. Check the extracted ZIP on each
supported client. This separation and signed admission remain production
work.

Run from the worktree root with the existing SDK and cached packs. NuGet
feeds are cleared. Generated comparison files stay under ignored
`.test-output/host-215-*` directories. The command below reproduces the
measured cases.

```powershell
& ./build/Build.ps1 | Out-Null
pwsh -NoLogo -NoProfile -NonInteractive -File ./experiments/host-215/Compare.ps1 -LocalRuntime
```

Omit `-LocalRuntime` to skip copying the optional runtime. Add `-Replay` for
visible scripted playback of both completion cases. The automatic actions
are unchanged. Visible playback adds delays and was not evaluated here.
