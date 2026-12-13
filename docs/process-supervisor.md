# Process Supervisor

WIN-PCInfo uses one Process Supervisor whenever an Approved Collector Executable must run outside the main PowerShell process. It supervises the original synthetic safety probe, the historical eight-field Device Readiness collector, and the versioned 17-field device-context collector. These slices still do not by themselves create a Preview/Supported claim.

## Why a supervisor is necessary

Starting a process is easy. Starting only reviewed code, bounding everything it can do through the launch channel, stopping its descendants, and reporting failure honestly are the difficult parts. A direct `Start-Process`, shell command, plug-in path, or collector-selected script would bypass those controls, so collectors receive no executable, command, script, argument, environment, working-directory, timeout, or output-limit parameter.

The exported interface accepts only a release-defined operation ID and, when needed, a cancellation token. The hidden device-context validation parameter accepts only 18 release-owned scenario names and cannot carry evidence or commands:

```powershell
$result = Invoke-ApprovedCollectorProcess `
    -OperationId 'op:synthetic.windows.os.success' `
    -CancellationToken $cancellationToken
```

The result contains a Collector Result Envelope, normalized observations, Evidence Coverage State, stable diagnostics, and sanitized process accounting. It never returns raw standard output, raw standard error, executable paths, working paths, native error text, or environment values.

## What the release fixes in advance

The schema-validated [Approved Collector Catalog](spec/releases/2.0.0-preview.1-approved-collectors.json) fixes:

- the collector and operation identities;
- resolution to the literal active `pwsh.exe` under `PSHOME` and a valid Microsoft Authenticode signer;
- the exact embedded collector-payload digest and fixed `-EncodedCommand` argument vector;
- a replacement environment with four approved variables and, for live device operations, a fifth carrying only the supervisor-created progress pipe write handle;
- the validated active `PSHOME` as a non-writing working boundary;
- five minutes of inactivity for live device checks and a five-second deadline for the synthetic safety probe, per-operation stdout bounds (4 KiB for the original probe, 8 KiB for historical Device Readiness, and 16 KiB for device context), a 4 KiB stderr bound, and a 750 ms cooperative-cancellation grace interval;
- a two-second hard-termination verification bound; and
- suspended startup, mandatory Windows Job Object assignment, kill-on-close behavior, and `NotStarted` when Job assignment is incompatible.

The deterministic build validates this catalog against [its Draft 2020-12 schema](../schemas/approved-collector-catalog.schema.json), embeds the exact canonical bytes in the generated application, and records both resources in the application manifest. The supervisor verifies the embedded digest before policy can influence a launch.

## Process-tree control

The supervisor calls the Windows process API with `CREATE_SUSPENDED`. While the new process cannot execute, it creates and configures a run-owned Job Object, assigns the process, and only then resumes the first thread. This order closes the ordinary spawn-to-assignment race in which a fast collector could create an unowned child.

Every compatible descendant inherits Job membership. When the root finishes, times out, is cancelled, or exceeds an output bound, the supervisor terminates any remaining Job members and queries kernel Job accounting until the active-process count reaches zero. Closing the Job also has kill-on-close protection.

If Job assignment is incompatible, the safe fallback is no execution: the still-suspended candidate is terminated and the envelope reports `PROCESS.JOB_INCOMPATIBLE`, `NotStarted`, and `IncompatibleNoLaunch`. WIN-PCInfo does not fall back to root-only termination or claim tree control it does not have.

## Cancellation and deadlines

Cancellation signals a run-unique named Windows event whose name is supplied through the fixed environment contract. The synthetic collector may only open that event. If it exits within 750 ms, the result records cooperative cancellation. If it ignores the event, the supervisor terminates the complete Job Object and records hard cancellation. Every wait after a termination request is bounded by two seconds; failure to prove absence becomes `PROCESS.TERMINATION_INCOMPLETE` rather than an infinite wait or a false cleanup claim. Both ordinary cancellation paths acknowledge within the parent specification's two-second budget and return only after cleanup verification.

The native runner starts a monotonic clock when it resumes the worker. For supervised checks with a progress channel, each new completed step renews the five-minute inactivity window. Device Readiness has three steps covering computer, processor and Windows queries. Device context adds licensing, enclosure and battery checks. A completed query may reveal an evidence gap. A worker blocked on its first query still times out.

Only the child write end of an anonymous pipe is inherited for progress. The worker sends one byte per completed step. The supervisor reads at most 64 bytes per poll and accepts only increasing ordinals within the reviewed range. An optional skipped step is allowed. Zero, repeated, backward and out-of-range ordinals, elapsed time, stdout and stderr cannot renew the window. The outer console receives only a cumulative activity counter. Both ends close with the run and progress never enters the evidence payload.

The absolute ceiling is one window plus one per declared checkpoint. Even an eight-source inventory cannot exceed 45 minutes, and a repeated checkpoint earns no time. Expiry of either limit terminates the Job and produces `TimedOut` coverage with `PROCESS.DEADLINE_EXCEEDED`. Cancellation and output limits remain independent. Synthetic probes and controlled tests retain short limits to exercise cleanup without waiting for live budgets.

## Untrusted output and privacy

Authenticode verifies executable provenance, not live output. Stdout and stderr are drained concurrently into separately capped buffers so one full pipe cannot deadlock the other. Passing either cap terminates the Job and produces `PROCESS.OUTPUT_LIMIT_EXCEEDED`.

Only an approved success payload is decoded as strict UTF-8 and checked against its fixed JSON shape. Historical Device Readiness accepts exactly eight bounded properties. Device context accepts exactly 19 transport properties—bounded source values plus three source-availability controls—or the one-property unavailable shape. Two additional record fields are derived only after the source observations pass contract validation. A key-like property name is rejected before `PrivatePayload` admission and produces only a typed prohibited-material marker. Raw pipe text is never copied into progress or diagnostics, and it is not hashed: unexpected Prohibited Secret Material must not gain a second representation through a digest. Retained buffers are zeroed after normalization or failure handling as best-effort memory hygiene, without making a forensic secure-erasure claim.

## Files and other residue

The supervisor creates no script file or working directory. The reviewed source remains commented in the repository; its deterministic compact representation is digest-verified and encoded directly into the fixed PowerShell argument, closing the validate-then-execute file-replacement window while staying below the Windows launch bound. The active `PSHOME` is validated as the working directory and treated as non-writing. The run-unique cancellation event disappears when the last owned handle closes. No scheduled task, service, persistent process, marker, log, or lock is created. Every success, rejection, overflow, timeout, cancellation, child-process, and incompatibility fixture verifies the owned process tree and named event absent before return.

For the public-safe validation matrix and commands, see [Issue #41 validation evidence](validation/issue-41-process-supervisor.md).
