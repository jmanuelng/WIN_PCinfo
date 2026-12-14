# WIN-PCInfo

What would break if you reset a Windows PC and enrolled it through Autopilot tomorrow? WIN-PCInfo helps you review the applications, access, security settings and user dependencies that matter for native Microsoft Entra join, Intune and Defender XDR.

**[Download the V2 Windows x64 demo](https://github.com/jmanuelng/WIN_PCinfo/releases/download/v2.0.0-demo.1/WIN-PCInfo-v2.0.0-demo.1-win-x64.zip)** · [Release notes and SHA-256](https://github.com/jmanuelng/WIN_PCinfo/releases/tag/v2.0.0-demo.1) · [Give feedback](https://github.com/jmanuelng/WIN_PCinfo/issues/new?template=feedback.yml)

## Try a fictional PC

This unsigned prerelease uses sample data. The app checks local prerequisites and saves an encrypted example under your Windows account. It simulates administrator access and Microsoft connectivity. It cannot tell you whether your own PC is ready. Real assessments remain in private evaluation.

1. Use a Windows 11 x64 test PC with Edge WebView2 and a stable Microsoft-signed PowerShell 7.x x64 installation, version 7.6.7 or later, under `Program Files\PowerShell\7`. Windows 10 testing is pending.
2. Extract the entire download. Open **WIN-PCInfo → WIN-PCInfo-Evaluation.exe** as a standard user. You need no publisher certificate for this demo. If Windows or company policy blocks it, stop and tell us which step failed. Keep your security settings in place.
3. Choose **Local Only**, review the plan and approve the example. Open **Applications** in the report and find a dependency you would check before a reset. Compare the consultant view, close the report and reopen the result on the same PC.
4. Tell us what was hard to find, what surprised you and what you would change. Keep real reports, screenshots, identifiers, keys and logs out of public issues. [Report security concerns privately](SECURITY.md).

## Get involved

[Report a bug](https://github.com/jmanuelng/WIN_PCinfo/issues/new?template=bug.yml) · [Request a feature](https://github.com/jmanuelng/WIN_PCinfo/issues/new?template=feature.yml) · [Contribute code or documentation](CONTRIBUTING.md) · [Code of conduct](CODE_OF_CONDUCT.md)

## Build and inspect V2

The [Windows app](src/ConsoleApp) calls the [assessment bridge](src/ConsoleEngine). The engine turns observations into a [protected package](docs/protected-evidence-package.md) and an [offline HTML report](src/ConsoleReport.ps1). Windows protects local access. An optional [consultant profile](docs/recipient-sharing.md) is separate from the certificate used to sign a private build.

Use the .NET 10 SDK and the PowerShell version above. Run `./build/BuildConsole.ps1 -Mode Evaluation` for the sample app. See [evaluation checks](docs/validation/issue-216-console-evaluation.md), [contributing](CONTRIBUTING.md) and [open limitations](docs/validation/issue-213-recovery-baseline.md). The [earlier validation records](https://github.com/jmanuelng/WIN_PCinfo/tree/3a568f4b55b956e9199f30ca24bac7a84e542ea2/docs/validation) remain available in Git history.

## V1 archive

**Do not run the legacy script.** It starts collecting immediately, can export saved Wi-Fi passwords and the Windows OEM product key in clear text, and invokes a privileged helper. The [original V1 source](https://github.com/jmanuelng/WIN_PCinfo/blob/2b952751971d824ceb097a5d93cc511f534d2631/ComputerInfo.ps1) is available for historical inspection only.

## License

[MIT](LICENSE) · Manuel Nieto
