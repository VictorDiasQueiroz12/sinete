# Code signing policy

Windows release signing uses [SignPath.io](https://about.signpath.io/) with
a certificate from [SignPath Foundation](https://signpath.org/) once configured.
Stable releases require Authenticode signing. While SignPath is unconfigured,
prereleases ship `sinete-windows-x86_64-unsigned.msi`. Windows SmartScreen will
warn. Verify its SHA-256 against `SHA256SUMS` and verify its GitHub build
provenance with
`gh attestation verify sinete-windows-x86_64-unsigned.msi --repo ryro-hq/sinete`.

## Roles

- **Authors and committers** are the maintainers with write access to the
  public [Sinete repository](https://github.com/ryro-hq/sinete).
- **Reviewers** are repository maintainers. A maintainer reviews each change
  proposed by a contributor outside the committer group before merging it.
- **Signing approver** is [Gabriel Pelizzaro](https://github.com/fullzer4),
  a Ryro organization owner. He reviews the protected release tag, the
  source and build provenance and approves the SignPath release requests.

Members use multi-factor authentication for GitHub and SignPath. Signing
requests originate from GitHub-hosted runners in the public repository and
use SignPath's trusted build integration to verify the source and artifact
origin. The release job signs the Sinete payload and then the MSI built
from that payload. See [Binary releases](releases.md#windows-signing-and-release-validation)
for the protected release process.

## Privacy

The Windows client does not transfer information to other networked systems
unless the person installing, operating or using it explicitly requests it.
The user enters their organization's Sinete address. Pairing and operations
use that server, and account sign-in opens the identity provider configured
by the organization's operator. The client does not send telemetry or crash
reports to Ryro. Windows and the browser handle platform trust and sign-in
according to their own settings and policies.
