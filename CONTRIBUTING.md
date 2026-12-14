# Contributing to WIN-PCInfo

An easy first contribution is to [try the demo](https://github.com/jmanuelng/WIN_PCinfo/releases) and tell us which fact you needed before a device reset and where you expected to find it.

## Share feedback

[Search existing issues](https://github.com/jmanuelng/WIN_PCinfo/issues) first. Add new details to a matching issue or choose a form.

| If you want to… | Start here |
| --- | --- |
| Describe something that failed | [Report a bug](https://github.com/jmanuelng/WIN_PCinfo/issues/new?template=bug.yml) |
| Suggest a new capability | [Request a feature](https://github.com/jmanuelng/WIN_PCinfo/issues/new?template=feature.yml) |
| Tell us what helped or confused you | [Give product feedback](https://github.com/jmanuelng/WIN_PCinfo/issues/new?template=feedback.yml) |
| Report a vulnerability or data exposure | [Read the security policy](SECURITY.md) |

**Issues, comments, pull requests and commit history are public.** Use fictional examples. Never attach real reports, screenshots, logs, assessment records, `.winpcinfo` packages, recipient profiles or infrastructure state. Omit personal details, paths, device and tenant identifiers, network addresses, keys, credentials and certificates.

For example, “In the English demo, clearing the search in Applications left the list empty” gives us a starting point without exposing a real PC.

## Submit a change

1. Read the [code of conduct](https://github.com/jmanuelng/WIN_PCinfo/blob/main/CODE_OF_CONDUCT.md). Discuss substantial changes in an issue first. Small corrections can go straight to a pull request.
2. [Fork](https://docs.github.com/en/get-started/quickstart/fork-a-repo) and clone the repository. Start a short-lived branch from the latest `main`. Keep each change focused. Include a regression test for changed behavior and pin any new dependencies.
3. [Configure Git signing](https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-commits). Use `git commit -S -s -m "Describe the change"` to sign the commit and add a [Developer Certificate of Origin](https://developercertificate.org/) sign-off.
4. Push to your fork and open a draft pull request against `main`. Link the issue when applicable, describe the user impact and list the checks you ran. A clear title becomes useful history after a squash merge.

## Test locally

Use a separate Windows x64 development PC with the [demo prerequisites](https://github.com/jmanuelng/WIN_PCinfo#try-a-fictional-pc). Building the app also requires the .NET 10 SDK. Run the relevant commands from the repository root.

| Check | PowerShell 7 command |
| --- | --- |
| Documentation and links | `pwsh -NoProfile -File ./tests/GuidedRunwayDocumentation.Tests.ps1` |
| Report behavior | `pwsh -NoProfile -File ./tests/ConsoleReport.Tests.ps1` |
| Synthetic demo | `./build/BuildConsole.ps1 -Mode Evaluation` |
| Full Windows suite | `pwsh -NoLogo -NoProfile -File ./tests/Run-Tests.ps1` |

For documentation edits, check the changed links and run the documentation test. For implementation changes, run the full suite before requesting review. See the [demo walkthrough](https://github.com/jmanuelng/WIN_PCinfo/blob/main/docs/validation/issue-216-console-evaluation.md) for synthetic testing. Keep raw output local. If blocked, leave the PR in draft and describe the gap.

Do not collect live data, change Windows trust, sign application builds, provision cloud resources or publish releases as part of a contribution. Stop if a test requests unexpected access.

## Governance

The maintainer reviews changes under the [MIT license](https://github.com/jmanuelng/WIN_PCinfo/blob/main/LICENSE). Maintenance is best effort. Resolve review conversations before merging. Maintainers and agents use the same pull request process. Delete merged branches in your fork.

Automated checks do not establish product acceptance. [Release gates](docs/release-gates.md), [qualification](docs/preview-qualification.md) and [publication](docs/preview-publication.md) are separate maintainer responsibilities. Never replace a published tag.
