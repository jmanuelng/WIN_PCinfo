# Privileged Collection Plan

WIN-PCInfo has a narrow Privileged Collection Plan runner that executes the four Administrator operations already shown in the approved Preparation Summary as one contiguous Privileged Collection Phase. The plan is immutable and run-bound. Its original no-evidence tracer remains the default validation operation. Requested firmware, direct-administrator, Effective Policy and machine MSIX slices may return only their exact private release projections; the runner is not a general assessment-evidence channel and cannot make Preview/Supported claims. Certificate Trust is deliberately outside this worker because its selected stores are observed read-only in the standard-user phase.

The prepared LocalSystem operation is not added to this administrator worker. It is reduced again into a separate [SYSTEM Collection Sub-plan](system-collection-sub-plan.md), because Administrator and LocalSystem are different Windows trust contexts. The administrator worker carries only the frozen operations, including the direct local-administrator SID projection, and cannot become a SYSTEM command channel.

The generated application exposes the same contract through hidden synthetic validation fixtures and integrates the firmware projection through canonical validation, reporting, and packaging. A local development build is unsigned and therefore fails Preparation integrity before ordinary collection. These limitations prevent repository validation from becoming an accidental product-completion claim.

The optional all-users MSIX result follows the verified policy frame in the same authenticated channel. Each batch carries the plan digest, nonce and sequence number. The coordinator checks the complete transfer and accepts only package metadata in the machine scope. The operation never reads a different user's profile or requests a second elevation.

## What happens at elevation

Preparation remains in the standard-user coordinator. It owns consent, the Assessment User Context, the Local Package Protector, the Assessment Run lifecycle, and eventual package finalization.

After approval:

1. The coordinator verifies the full Preparation Plan digest and extracts exactly four `Administrator` operations. A mismatch stops before UAC.
2. If the coordinator already has an eligible Administrator token, it launches the worker directly and requests no elevation.
3. Otherwise it uses Windows `runas` once. There is no retry and no second product prompt.
4. Before launch, the coordinator creates and retains a protected kill-on-close Windows Job Object. The elevated worker joins that exact object before connecting or receiving the plan.
5. Both processes verify the other process and PowerShell artifact through the connected named-pipe handle.
6. The worker validates the nonce, plan digest, exact ordered operation IDs, and closed parameters. It runs the requested checks in one phase and returns operation status plus only the specifically requested release-shaped firmware, direct-administrator, or Effective Policy projection.
7. Both processes close the one-use pipe. The coordinator queries its Job Object until the complete owned tree is empty, then closes the handle and permits standard-user work to continue.

If the operator denies UAC, all four privileged operations become explicitly `Unavailable` with `PRIVILEGE.ELEVATION_DENIED`. Safe standard-user work continues and WIN-PCInfo never asks again.

## Why an alternate administrator does not become the assessed user

Windows may let the operator enter a different administrator account in the UAC dialog. That account is only the **privileged worker principal**. The coordinator never sends the Assessment User Context or Local Package Protector through the privilege channel, so the worker cannot substitute its own account for either role. The sanitized result describes only the relationship `AlternateAdministrator`; it does not publish an account name or SID.

## The local channel, in beginner terms

A Windows named pipe is a short-lived local connection, not a file and not a network listener. WIN-PCInfo creates a new unpredictable pipe for each run and allows one client only.

The pipe has several independent checks:

- **ACL:** Windows grants access only to the initiating user and local Administrators. This permits a deliberately selected alternate administrator while excluding ordinary unrelated users.
- **Nonce:** 32 random bytes bind every message to this one run. Replayed or misdirected messages fail validation.
- **Kernel peer PID:** each side asks Windows which process is attached to its pipe handle. A PID written inside JSON is never trusted by itself.
- **Artifact identity:** the coordinator validates Microsoft-signed `pwsh.exe`, hashes the actual peer image, and verifies the exact release-owned worker template digest. The worker independently hashes the coordinator image.
- **Framing:** every UTF-8 JSON message has a four-byte length prefix and a 16 KiB maximum. Duplicate, extra, missing, oversized, malformed, or out-of-order fields fail closed.
- **One purpose:** the worker accepts no executable path, script, command, credential, environment value, evidence object, or open-ended parameter bag.

The pipe name and nonce are anti-confusion values, not passwords. The design trusts Windows ACL, pipe-peer, process, Job Object, UAC, and Authenticode behavior, plus the reviewed release worker source. If any trust check is unavailable or inconsistent, no operation is accepted.

## What may cross

Coordinator to worker:

- protocol version;
- random run nonce;
- approved Preparation Plan digest; and
- the four release-owned operation IDs, each with a closed empty typed parameter object.

Worker to coordinator:

- protocol version and the same nonce/digest;
- sanitized peer/artifact proof; and
- status for each operation in one phase; and
- only for requested approved operations, the bounded firmware, direct-administrator, Effective Policy or machine MSIX projection with stable source states.

No arbitrary Assessment Record, user identity fact, package-protector fact, raw error, path, credential, secret, hardware/policy identifier, script text, or command text can cross the pipe. Private projections are Restricted Diagnostic Evidence until the standard-user coordinator validates and reprojects them into the canonical contract; public progress and terminal records omit them. The reviewed worker is compressed into a fixed inline PowerShell argument in memory, without a writable script path or shell intermediary.

## Cancellation, deadlines, and cleanup

Connection and operation waits are finite. The Windows permission decision precedes the connection timer. After process creation the worker has five minutes to connect and prove its identity. A verified hello renews the five-minute window once for plan acceptance. Opening the pipe alone cannot extend the wait. The worker joins the owned Job before connecting and compiles the administrator and policy helpers after authenticated execution begins. A validated execution frame starts a five-minute inactivity window. The coordinator renews it once for each expected firmware and administrator membership completion, in order, bound to the current nonce and plan digest. Repeated or unexpected frames fail validation. The SYSTEM handoff has its own bounded operation and cleanup allowance. The linked cancellation token remains active across all transitions. The deliberate hang fixture uses a five-second operation limit so the synthetic worker is still blocked at expiry.

A worker that exits before connecting is a worker loss. An interrupted operation with both cancellation and deadline tokens still live stops as an integrity failure. Only an expired timer is a timeout. A timeout before a verified result still stops the run. After verified cleanup the private console can offer a fresh Local Only review with new consent. No automatic retry or elevation fallback occurs. The firmware reference is a historical orchestrator category and does not identify the failing source. The console adds a fixed stage name without device data.

One cancellation closes scheduling. If the trusted worker does not finish during the 750 ms grace, the coordinator terminates its Job Object and waits at most two seconds for the complete kernel-tracked process list to become empty. The coordinator creates and retains this handle before UAC, so a later high-integrity worker cannot take termination authority away from it. Any descendant inherits the same lifetime. A failed Job query or termination becomes `PRIVILEGE.TERMINATION_INCOMPLETE`; closing the kill-on-close handle remains a final safety action but is never presented as verified absence. This slice creates no staging directory.

Timeout, cancellation, worker loss, wrong-client connection, and altered-plan fixtures all return typed sanitized results. Raw PowerShell or native error text never enters progress, evidence, or terminal output.

## Automated validation limitation

Repository and generated-application fixtures intentionally remain unelevated, so automated CI cannot honestly claim that a UAC dialog was accepted, denied, or supplied an alternate administrator. Every synthetic privilege result therefore carries `validation.mode = SyntheticUnelevated` and the typed `PRIVILEGE.LIVE_ELEVATION_VALIDATION_UNAVAILABLE` limitation with remediation to repeat the scenario on an approved disposable or controlled Windows client. The live runner uses `runas` at most once and reports a real Windows denial, but this ticket had no supported controlled client on which to record private live evidence.

See [issue #43 validation evidence](validation/issue-43-privileged-collection-plan.md) for the public-safe test matrix and commands.
