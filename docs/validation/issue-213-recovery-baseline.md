# Recovery baseline for #213

12 December 2026 · controlled engineering checkpoint for #212

## Decision

Use the product and build sources from `origin/main` at
`e588a2db157ad1d343325e50b527eb92289c72b5`. The isolated checkout
reproduced both unsigned artifacts recorded in
[the historical functional gate](afk-full207-functional-gate.json).
The only changes in this checkpoint are tests, the test inventory and this note.
Start #215 here. A successful package inventory still leaves the publisher
untrusted. No signed assessment or product acceptance follows from this run.

| Compared source | What stays separate |
| --- | --- |
| Local main `143ee04` | Documentation and repository checks include changes to packaged inputs. The local candidate digest starts with `0015fc56`, which differs from the reviewed candidate. Reconcile the packaged files and inventory before reusing tests on that tree. |
| [Draft #205](https://github.com/jmanuelng/WIN_PCinfo/pull/205) `d3847de` | Keep signing, startup and progress changes on their original branch. Carry only the deterministic child input behavior and regression from #203. |
| [Draft #211](https://github.com/jmanuelng/WIN_PCinfo/pull/211) `bc68bd7` | Includes #205 plus candidate preparation, process ownership and GUI work. Carry the #206 replay defaults and assertions from `09a76aa` and adapt the #210 privacy controls. Exclude the newer candidate, broad harness changes and private diagnostics. |
| Uncommitted integration work on top of #211 | Preserve the numbered Status Desk changes and the native application, choices, opening and opening-context test edits in their existing worktree. No edits or generated evidence were moved from it. |

## Reproduce the checkpoint

Use an isolated checkout of this change with an eligible PowerShell 7
host on Windows (tested with `pwsh` 7.6.7). Run from the repository root. Keep generated
files local. Stop if an existing qualification hold blocks execution.

```powershell
$ErrorActionPreference = 'Stop'
& ./build/Build.ps1 | Out-Null
Get-FileHash ./artifacts/WIN-PCInfo.ps1, ./artifacts/WIN-PCInfo-2.0.0-preview.1-portable.zip
foreach ($name in @(
    'GeneratedApplicationInput', 'LaunchContract',
    'QualificationCleanup', 'QualificationRecoveryFixtureProof',
    'QualificationFixtureSignalIsolation', 'QualificationResourceBounds',
    'QualificationWitnessInventory', 'PortableDistributionApplication',
    'EffectivePolicyPrivacy'
)) {
    & pwsh -NoLogo -NoProfile -NonInteractive -File "./tests/$name.Tests.ps1"
    if ($LASTEXITCODE) { throw "$name failed" }
}
& ./tests/EffectivePolicyApplication.Tests.ps1 -Scenario @(
    'Workgroup', 'RemoteManagementCombinations', 'DeniedSystem'
)
```

| Unsigned artifact | Observed SHA-256 |
| --- | --- |
| WIN-PCInfo.ps1 | `249255a7508071f46affa96813227662b9d4670bddbb037f970bad194b162e74` |
| WIN-PCInfo-2.0.0-preview.1-portable.zip | `57823d2f35ca028996bda23f3133b17ee041f2b95a437c1b3b74296e523073d0` |

A separate build in the portable test produced the same archive. Both extracts
returned `PACKAGE.VERIFIED`. Ordinary Guided admission on the unsigned extract
returned exit 20, one `NotStarted` terminal with `PREPARATION.INTEGRITY_FAILED`,
`validationFixture=false`, `collectionStarted=false` and no approval summary.
Mutation and host refusal controls passed. No signing, trust changes or live
assessment were attempted.

## What the focused checks establish

- **Input and replay (#203, #206).** Omitted and empty input close the child's
  pipe even with its parent's pipe open. Explicit approval and refusal survive.
  Launch contracts passed. Restoring the ordinary replay arguments makes the
  retention tests check the actual sampler and serialization failures. Cleanup
  and recovery proof passed, including six callers preserving an unrelated hold.
  The signal guard passed 41 injected finalizer replays and still surfaced
  an outer failure.
- **Inventory (#210).** The historical 210/213 result remains failed. The
  inventory failures did not recur on the pinned main candidate. The two
  draft inventories target other candidates (prefixes `53a04d68` and
  `e3dd447c`). These are manifest values, not new builds. The bounds and
  witness checks passed before and after carrying the input fix. Only the
  normalized `tests/TestHarness.ps1` pin changed. Deliberate candidate drift
  still failed admission. Do not repin an unrelated candidate to force a pass.
- **Privacy (#210).** The original raw matcher reproducibly rejected valid
  producer timestamps, counters and a real synthetic digest containing 5985
  or 5986. The original failed stdout is unavailable, so its exact cause
  remains unresolved. The adapted assertion permits these digits only at
  known metadata paths with the expected record, version and shape. It
  rejects restricted siblings, duplicate decoded keys, the other original
  markers and an additional escaped-digit control that initially failed.
  Generated Workgroup and RemoteManagementCombinations completed. DeniedSystem
  completed with gaps. All three passed package, privacy and cleanup checks.
  The remote-management case passed again after the escaped-digit fix.
- **Outstanding holds (#158, #209).** The later 239-file result cannot prove
  cleanup for the three recovery helpers lacking original-creator binding.
  Their current presence or absence cannot be inferred. Preserve the original
  evidence and hold. Neither a new replay nor a clean checkout certifies that
  invocation. No unknown resources were touched. Prior timing, trust and live
  acceptance obligations remain open.

This is a focused checkpoint. The original full runs belong to their own
inputs. No full regression, signed delivery, client compatibility or visual
acceptance claim is made here.
