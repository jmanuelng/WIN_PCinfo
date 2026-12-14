# First private assessment checkpoint for #216

The owner approved the [Console B interface and facts-first report](https://github.com/jmanuelng/WIN_PCinfo/issues/216#issuecomment-7661071177). The [earlier evaluation](issue-216-console-evaluation.md) describes their behavior. The remaining acceptance checks must be tied to one signed Windows 11 run. No client evidence, private signing identifiers or local screenshots belong in this document.

## Final Windows 11 acceptance run

Use a fresh extraction of the signed candidate. Keep the candidate identifier, timings and outcome together. Keep the protected package, recordings and any printed copies on the approved private PC. A PDF is a separate plaintext copy. Use print preview and cancel unless a separate copy is necessary.

1. Double-click **WIN-PCInfo.exe** from the normal Windows session. Select **Get started**, turn off Microsoft connectivity and continue. Confirm **Local Only** and the expected results folder. Decline once. Check that collection did not start and no new result appeared.
2. Select **Start again** and explicitly switch off connectivity again. Check the plan before approving. Use the default results folder. Record elapsed time, progress, any pause and whether an approved administrator worker obscures the app. Windows itself must still show the normal permission prompt when elevation is required.
3. When available, use existing authorized network telemetry to verify assessment traffic independently. Record the observation window and whether any requests were attributable to the assessment. A zero-target plan, a skipped check and a quiet desktop are insufficient evidence of measured traffic. Leave this check unverified if monitoring is unavailable. Do not change audit settings.
4. Open the report. Check the Local Only label, eight intentionally skipped connectivity scopes and absence of approved service targets. Compare the application total with Results. Confirm the join, TPM or Secure Boot state and one protection fact against independent local observations. Compare the Consultant print preview with the corresponding HTML fields, limits and next action. Check that the inventory follows the migration plan.
5. Close the viewer, reopen the same report, then close the viewer again and select **Close**. Check foreground placement, the viewing cleanup message and whether any new temporary file, journal or workspace remains. Do not remove unexpected residue. Preserve the encrypted package. Record whether the recommendation helps decide what to keep, test or defer and why.

### What the engineering checks establish

The Local Only request boundary test exercises the collection dispatch path with a request counter and checks offline certificate-chain handling. The Console smoke test checks consent, service target omission, protected reopening, unchanged ciphertext and cleanup with synthetic data. It also renders summary, Consultant and full evidence PDFs. These checks do not measure traffic on the operator's PC. Report binding reconstructs the original report from the validated record and compares all bytes before opening. Historical definitions are used only to verify earlier reports. Previously saved reports keep their original layout.

The Consultant print view in renderer 1.1.5 puts the recommendation and selected recorded facts first. Counts describe observations, not unique software products, policy enforcement or a tenant verdict. The HTML tabs and full evidence view retain field-level observations and source context. The complete application registration table prints in the appendix, including rows hidden by interactive filters.

## First launch on a test PC

Extract the signed private ZIP into a fresh local directory. Open **WIN-PCInfo.exe** normally as the user being assessed. If **Set up this PC** appears, follow the items marked for attention and select **Check again**. No assessment or installer starts from this page. Use stable Microsoft PowerShell 7.6.7 or later in the 7.x line, x64, installed under `Program Files\PowerShell\7`. Newer patches such as 7.6.10 are eligible. If PowerShell is missing or too old, the app offers Microsoft's installation guide. For a signature or file verification failure, have IT check the installation. This private Console requirement leaves the engine's compatibility checks and separate release qualification rules in place. WebView2 uses the Microsoft download page.

For a private publisher, confirm the fingerprint with the sender independently. Only with approval, use **Review certificate** and compare the Windows certificate details before choosing **Install Certificate**. Use **Current User** and only the indicated store. Windows may require a separate Trusted Publishers decision for signed scripts after the certificate chain is trusted. Decline or close to stop. No trust change is automatic. Never override policy. After review, remove only the temporary entries you added, matching the fingerprint in the same stores. Removing trust can prevent later reopening.

The private build still requires installed PowerShell. The separate runtime-free distribution and two-reader workflow remain under #221. The setup presentation test uses controlled missing prerequisites. It does not install software, grant trust or qualify a clean client.

## How to resume

Use the approved, installed code-signing identity under the initiating user's normal Windows account. Keep the private key in its provider. The private build needs the installed Microsoft-signed stable x64 PowerShell 7.x executable at 7.6.7 or later and the cached dependencies described in the evaluation notes. Use the following command only for an authorized private build with the selected certificate thumbprint in a local variable.

```powershell
$build = & ./build/BuildConsole.ps1 -Mode Private -Offline -SigningThumbprint $approvedThumbprint
```

1. The private path checks the selected certificate's purpose, private key availability and validity period. It signs the generated launcher before binding it into the engine, then signs the engine and bridge before embedding their file inventory. It signs the managed entry and executable last. It checks the extracted archive's signatures against the same identity and verifies the engine package. The original generated digest remains distinct from the signed digest. There is no timestamp service or distribution claim. Honor any signing or publisher prompt. Stop if the signature or cleanup prerequisites fail.
2. Keep the ZIP hash, extracted executable identity, signed engine hash and validation evidence private. Extract the complete ZIP into a new local folder and start **WIN-PCInfo.exe** as the initiating user. The standard unsigned build must refuse. The separate **Evaluation** build is synthetic only. Neither can prove a live result.
3. Decline once. Verify no collection or output. Start fresh and explicitly disable connectivity. Verify **Local Only**, an empty request plan, local protection, the expected private folder and informed consent. Preserve any required interactive elevation decision and verify the user context. Check the absence of assessment traffic independently. A report statement alone cannot prove this.
4. Record actual progress and elapsed time. Compare the report with the same package's validated record and independent source observations. Inspect denial, gaps and all eight skipped connectivity scopes. Open, close and reopen. Verify unchanged ciphertext and cleanup of registered plaintext and journals. Respect the restricted export warning. Test cancellation separately.
5. Review one operational decision with the owner. For a mapped drive and VPN, establish whether the user needs both after replacement, identify the responsible team and define the first-day test. Do not infer dependency from coexistence. Retain the fallback device and verify recovery before considering any reset. No reset or tenant change is part of this test.

## Waiting for a check

Elapsed time covers the whole run. After one minute without a new stage or a verified work milestone, the activity panel lets you know the current step is taking longer. After three minutes you can keep waiting or use **Cancel assessment** to review the stop decision. Choosing **Keep running** returns to the same assessment. It does not restart the inactivity timer. If Windows is waiting for permission, review that prompt directly.

The activity log lists each new stage once. A milestone within a stage clears the warning without adding a duplicate log entry. The progress animation and the clock never reset the inactivity timer. The worker controls individual check timeouts and cleanup. The application separately watches for 45 minutes of silence from the assessment engine, with time waiting for the Windows administrator decision excluded.

## What to verify on the client

These are source capabilities and limits. **The required Windows 11 demonstration remains outstanding.** Check missing, denied, unsupported, partial and unattempted scopes separately from observed absence. Keep raw values in the private record.

| Area | Compare with the source | Remaining deployment questions |
| --- | --- | --- |
| Device and Windows | Model, OS edition, build, activation, firmware, Secure Boot, TPM and memory | Confirm disk capacity, Windows lifecycle, recovery readiness, Autopilot registration and profile assignment. |
| Identity and access | Initiating session, domain and Entra join versus registration, direct local administrators | Confirm the target tenant, user ownership, sign-in and recovery. Direct membership cannot prove effective rights. |
| Management | Cached Group Policy, Windows Update configuration and available MDM Bridge values by context | Establish Intune enrollment, current check-in, conflicting policy owners and co-management workloads. |
| Endpoint security | Defender Antivirus mode, provider registrations, firewall, BitLocker, application control and runtime security state | Verify Defender for Endpoint onboarding and sensor reporting in Defender XDR. Confirm key escrow, coexistence and recovery before tightening access. |
| Applications | Compare separate registry views, MSI and MSIX registrations by subject, scope, version, publisher, installer state and observed architecture. Check all eight scopes and their bounds. | Establish actual use, entitlement, Intune packaging, detection, dependencies and standard-user launch. A registry view does not establish binary architecture. |
| Resources | Mapped drives, UNC connections, VPN profiles, printers, driver and peripheral information in the right user context | Test fresh user access, file recovery, replacement hardware, remote connectivity and driver delivery in the pilot. |
| Connectivity | Compare adapters, routes, DNS, proxies and local connections. Local Only must skip all active service checks and show no approved endpoint list. | User and SYSTEM service reachability and enrollment remain untested. Obtain separate authorization before probes. |
| Certificates | Compare purpose-specific matches, store, dates, offline trust observations and key-presence indicators | Confirm actual service dependency, enrollment, renewal and revocation behavior without handling private keys. |

For progressive Zero Trust, validate recovery and reporting first. Establish a pilot for native Entra join and Intune management, test access for that group, then evaluate Conditional Access in report-only mode with the tenant owner. No local result alone establishes cloud compliance or justifies enforcement.

## Engineering verification

The initial attempt stopped before signing because the approved signing prerequisite was unavailable. That checkpoint is historical. Do not use an unsigned copy for acquisition.

### Signed private checkpoint

Revision `68874fb` passed extracted signature checks and a private Local Only engineering exercise. The exercise covered decline and fresh consent, progress, cancellation, protected packaging, two viewing cycles, restricted HTML export and comparison of report rows with the protected record. The required export warning is the only addition to the HTML. Keep the build, performance measurements, captures, findings and result private.

An already elevated launch now explains the loss of standard user evidence before consent. A missing application or certificate inventory is explicitly unavailable. Do not interpret it as an empty list or use a privileged identity in place of the assessment user. An elevated run cannot validate the interactive UAC refusal path. The negative fixture remains separate.

The Task Scheduler correction recognizes the specific missing-registration exception translated by PowerShell. The reviewed privilege worker digest includes that change. Existing process, instance, ownership and journal checks still apply. A successful later run cannot retroactively establish cleanup of an earlier invocation.

### Prior controlled checks

- The legacy software fixture fit in 208,407 bytes. Before the correction its Console projection took 792,326 bytes for 128 registrations, exceeding the former 262,144-byte limit. The new regression retains all 128 registrations, protects the 1,460,257-byte record and 792,427-byte HTML report, reopens the package, regenerates the report exactly and verifies the complete inventory in the warned export. This tests the maximum software fixture, not simultaneous maximum inputs in every domain.
- [Package policy 1.2.0](../protected-evidence-package.md) keeps the existing combined plaintext ceiling, encryption, authenticated chunk count, exact artifact set and local account binding. HTML may use up to 1 MiB within that ceiling. Restricted export uses the same input limit. The paired maximum-size record and maximum-size HTML cannot fit together. Their combination fails closed. Both older package policies keep their original limits. The two approved facts-first examples still verified. The earlier pre-redesign projection still needs its originating viewer.
- PrivateConsole tested refusal and manifest accounting without signing. ConsoleReport covered unknown, hybrid and native join, untrusted text and deterministic reopening. ProtectedPackagePolicy, RecipientSharingPolicy, ProtectedPackageNegative, RestrictedReportExport, SoftwareInventoryContract, ComprehensiveReport, DeviceReadinessContract, QualificationResourceBounds and QualificationWitnessInventory passed. The generated ProtectedPackageApplication scenarios passed without residue. No full qualification run was attempted.
- Before the packaged documentation correction, generated engine `0f48bd7f7c422e3ed06138962ac1ef931c5287423e92011c257c1e3551dbeb0b` refused unsigned ordinary startup in its WPF host. The separate synthetic evaluation completed the English and Spanish Local Only runs in 23.7 and 16.9 seconds. The latter recorded 56 simulated denials. Both cases skipped eight service scopes, matched the private record in all eight tabs, and verified two viewing cycles, unchanged ciphertext and cleanup. The cancellation case stopped at 6.6 seconds. Headless browser checks covered search, filter, sorting, narrow layout, script-free access and print media.
- The refreshed documentation changed the governing resource digest. Final synthetic engine `7564c3b093bcad0e2e19862480fb3e068ad5494d89b8b3a1dbefd541f9d81f21` and evaluation ZIP `86355ee9f98eaaeb35ae4b6e191d33caa9473d6a8fe9e45f8f5e4cf5e7e91b4d` passed extracted engine verification. The published WPF assembly declined before collection, restarted, selected Local Only and completed in 23.1 seconds. Two protected viewing cycles completed by 35.2 seconds with unchanged ciphertext and no registered plaintext residue. All 307 observation values or absence states, sources and all 99 checks matched. The two resource qualification checks passed on the final engine. These timings are observations of individual synthetic runs.
- The repository checker from the primary checkout found one inherited metadata discrepancy. This recovery branch has ISC in the npm metadata and its lockfile while the documented license is MIT. No licensing files were changed. The earlier [cleanup hold](issue-213-recovery-baseline.md) remains attached to the original invocation. None of these runs proves its cleanup.

## User inventory after recovery

Close any administrator window after checking a previous run. From the assessed user's normal Explorer session, double-click `WIN-PCInfo.exe`, choose Local Only and review the plan. Approve the separate Windows administrator prompt when requested. If Welcome says that administrator mode limits the assessment, close that window before starting. A deliberate limited run requires an extra confirmation and cannot supply the four user-dependent inventories.

On Results, compare completed checks with total checks for applications, resources, local network and certificates. Software registrations count distinct evidence subjects, so several registrations can refer to one product. Active Microsoft service checks are separate. Reopen the package, compare the Applications list and coverage with those figures and close the viewer. The figures should be unchanged. Reopening cannot add missing observations to a previous run.

The next acceptance gate remains an authorized Local Only demonstration on Windows 11 from a standard user session and an owner-reviewed migration decision. Evidence expansion comes after that decision.
