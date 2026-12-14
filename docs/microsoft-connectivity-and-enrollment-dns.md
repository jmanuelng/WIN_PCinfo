# Microsoft service connectivity and enrollment discovery

WIN-PCInfo can run a small, read-only set of unauthenticated connectivity probes after the operator approves `MicrosoftConnectivityEnabled`. The release freezes the targets, ports, HTTP method, deadlines, redirect behavior, evidence limits, and privacy rules before collection. `LocalOnly` returns before any endpoint is materialized and performs zero outbound requests.

## Exact Preview.1 catalog

Catalog version `2026-12-13` covers six exact destinations in the standard user's context. Review shows the purpose and full HTTPS URI before consent. Each destination permits one DNS, TCP, TLS and HTTP phase, up to 24 phase attempts. HTTP uses HEAD on port 443 without credentials, redirects or a response body.

| Service | Purpose | Destination |
| --- | --- | --- |
| Microsoft 365 | Exchange Online entry point | `outlook.office.com/` |
| Microsoft Entra | Device registration | `enterpriseregistration.windows.net/` |
| Microsoft Entra | Shared sign-in prerequisite | `login.microsoftonline.com/` |
| Microsoft 365 Apps | Office delivery CDN | `officecdn.microsoft.com/` |
| Intune | Enrollment discovery | `enterpriseenrollment-s.manage.microsoft.com/EnrollmentServer/Discovery.svc` |
| Microsoft Defender | Defender portal | `security.microsoft.com/` |

Sources include the [Microsoft 365 worldwide endpoint list](https://learn.microsoft.com/en-us/microsoft-365/enterprise/urls-and-ip-address-ranges?view=o365-worldwide), [Windows enrollment and registration guidance](https://learn.microsoft.com/en-us/intune/device-enrollment/windows/create-cname-autodiscovery) and [Defender for Endpoint connectivity requirements](https://learn.microsoft.com/en-us/defender-endpoint/standard-device-connectivity-urls-commercial). An unauthenticated portal response cannot establish sensor connectivity. A CDN response cannot prove a download or installation will succeed. An HTTP redirect is recorded with its status and never followed.

## How the catalog changes

The [release catalog](spec/releases/2.0.0-preview.1-microsoft-connectivity.json) is the source for the collector, the consent screen and the report. The console builder extracts the catalog from the generated engine. The bridge compares the entire approved plan definition to a fresh copy of the embedded policy. The preparation schema pins that same version. A release update requires review of the policy, exact preparation snapshot, source references, bounds and synthetic tests before packaging and signing. The reader verifies the previous three-target report projection separately. Retain a copy of each prior definition and test old packages before replacing or reordering a destination.

### Planned independent refresh in #219

1. On a consultant or release workstation, check the [Microsoft 365 endpoints web service](https://learn.microsoft.com/en-us/microsoft-365/enterprise/microsoft-365-ip-web-service?view=o365-worldwide) version for the selected cloud. On change, stage a comparison with the last accepted snapshot. Review Intune and Defender guidance separately. Feed changes cannot authorize probes.
2. Show added, changed and retired destinations by service and purpose. Require exact host, approved path, reviewed source, context and protocol bounds. Never expand wildcards, allow arbitrary imports or infer a tenant host. Require review and sign the approved data-only catalog with a designated publisher.
3. Verify publisher, signature, validity, cloud, monotonic version, full schema and probe limits offline before atomic activation. Reject rollback or incomplete updates. Retain a last known good snapshot, indicate staleness and support offline import. If no valid catalog is available, offer Local Only.
4. Bind the approved catalog digest to consent and evidence. Freeze it for the run. Require fresh approval for any change. Verify historical reports using the exact original snapshot. Test tampering, expiry, rollback, interruption, changed context and Local Only with zero update traffic.

The private build uses the embedded snapshot. No assessed PC contacts an update feed or accepts external endpoint files.

## What is observed

The protected Assessment Record keeps DNS, TCP, TLS handshake, offline certificate-chain evaluation, negotiated protocol/cipher, Windows proxy behavior, HTTP response metadata, and enrollment-discovery DNS as separate Evidence Scopes. This separation matters: a DNS failure does not claim a TCP failure was attempted, a TCP block does not become a certificate verdict, and an HTTP redirect is recorded without following it.

The report separates direct transport from the Windows HTTP route. A skipped HTTP check is outside the success denominator. If no HTTP request was attempted the report says so. Unavailable proxy evidence does not identify which policy or automatic discovery setting caused it.

Per-endpoint values, addresses, certificate fingerprints and chain status, negotiated cipher, proxy outcomes, and HTTP metadata are Restricted Diagnostic Evidence. Public output contains only bounded counts, catalog/network mode, one aggregate TLS-inspection state, privacy booleans, and validation/package/cleanup proof.

TLS inspection has four deliberately narrow outcomes:

- `Confirmed` requires independent proxy-policy and certificate-path corroboration.
- `Suspected` can record a direct/proxy certificate-path difference, but that difference alone is not confirmation.
- `NotObservedWithinCompletedTests` applies only when completed paths agree.
- `Indeterminate` preserves insufficient or incomplete evidence.

## Privacy and safety boundary

Preparation only reads local settings. Local Only makes no assessment requests, including discovery. The static proxy parser never evaluates a script. It accepts a confirmed direct route or an explicit credential-free proxy. Missing, contradictory or malformed settings leave HTTP untested.

Console B offers a separate Windows proxy discovery choice, off by default. Enable it only on a trusted network. Review discloses that Windows may use DHCP and DNS to find a network-selected configuration server, retrieve a proxy script and resolve a route for each catalog URL. The frozen plan includes the Windows-WPAD request only with this approval. Explicit PAC URLs and mixed automatic and manual settings remain unsupported.

After approval, WinHTTP can resolve each automatically configured destination once as the standard user, with automatic logon disabled. Each lookup has a 20-second limit inside the existing collector deadline. Only an explicit direct result or a supported first HTTP proxy can proceed. Failure, timeout, cancellation or changed context prevents the send. The app never retries a failed proxy with a direct connection. Service attempt counts cover DNS, TCP, TLS and HTTP. They exclude the traffic Windows generates to resolve names and proxy routes.

The service probe sends no credentials, tenant identifiers, cookies, evidence or request body. It follows no redirects, downloads no certificate-chain material, performs no packet capture and changes no device configuration.

Failed, blocked, redirected, or timed-out endpoint attempts are evidence gaps, not a reason to discard other successful scopes. The app still validates the canonical record, creates the beginner report, protects and reopens the package, and returns `CompletedWithGaps` where appropriate. Cleanup uncertainty takes precedence over a normal diagnostic result.

## Limits and troubleshooting

These probes do not authenticate, enroll or register the device, prove Intune/Defender onboarding or compliance, verify service health, validate tenant intent, or cover every regional Microsoft endpoint. They intentionally do not test the organization's tenant-specific `EnterpriseEnrollment` or `EnterpriseRegistration` CNAME because doing so would require a tenant/domain identifier that this release is forbidden to transmit. Confirm those values through the responsible tenant administrator's approved workflow.

Read the per-protocol coverage and diagnostic reason codes before changing anything. A DNS gap points to name resolution; a TCP gap points to the bounded port path; a TLS/chain gap points to negotiation or offline trust evidence; a proxy or HTTP gap remains separate. Do not disable a firewall, proxy, TLS inspection product, or certificate control merely to obtain Complete coverage.

Repository maintainers can reproduce the closed validation matrix with:

```powershell
pwsh -NoLogo -NoProfile -File ./tests/MicrosoftConnectivityPolicy.Tests.ps1
pwsh -NoLogo -NoProfile -File ./tests/MicrosoftConnectivity.Tests.ps1
pwsh -NoLogo -NoProfile -File ./tests/MicrosoftConnectivityContract.Tests.ps1
pwsh -NoLogo -NoProfile -File ./tests/MicrosoftConnectivityApplication.Tests.ps1
```

The fixtures are synthetic; they never claim facts about the test computer.
