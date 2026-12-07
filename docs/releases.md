# Binary releases

A release ships Linux x86_64 server archives for glibc and musl and a
Windows x64 installer. Stable releases require a signed installer.
Prereleases also ship the desktop preview archives and include an unsigned
installer when SignPath is unconfigured.

| Platform | Asset | How to start |
| --- | --- | --- |
| macOS Apple Silicon | `sinete-macos-arm64-preview.zip` | Extract the archive and open **Sinete Preview.app**. |
| Windows 10/11 x64 | `sinete-windows-x86_64.msi` | Open the MSI as administrator, then open **Sinete** from Start. |
| Windows 10/11 x64 (unsigned prerelease) | `sinete-windows-x86_64-unsigned.msi` | Verify the download as described below, then open the MSI as administrator. |
| Windows x64 preview | `sinete-windows-x86_64-preview.zip` | Extract the archive and run **Sinete Preview - Demo.cmd** (simulated UI) or **Sinete Preview - Real.cmd** (the real device flow) from the extracted folder. |

Starting with alpha.3, both ZIPs also contain `sinete-agent portal` and its
operator instructions. Since alpha.8 a person opens the app and types only the
address of the company's Sinete: there is no agent profile or sample file, and
an administrator releases each paired computer (see the
[agent setup](../crates/sinete-agent/README.md) and [upgrade.md](upgrade.md)).
The macOS launcher starts the real mode by default; pass `--demo` for the
simulated UI. The Windows archive has a separate launcher for each mode. It
also contains a `SHA256SUMS` of its files and `verify.ps1`, which checks the
archive against the release's `SHA256SUMS`, the files against the bundled list
and that the
executables are x64:

```powershell
.\verify.ps1 -Archive sinete-windows-x86_64-preview.zip -Checksums SHA256SUMS
```

The desktop archives ship without publisher signing or macOS notarization.
Windows SmartScreen therefore warns on the first start of the unsigned
executables ("Windows protected your PC": choose **More info**, then **Run
anyway**, after verifying the checksum). Signing needs the publisher's
code-signing certificate and is not part of the preview. The package workflow
unpacks the Windows ZIP on a Windows runner and runs what it ships (the CLI's
version and refusal of a missing profile, and the app in both modes with a
window). SmartScreen, antivirus and a browser profile with enterprise policies
are not tested. What CI covers and what it does not is listed in the
[agent's Windows notes](../crates/sinete-agent/README.md#windows).

An operator upgrading a Custody installation follows [upgrade.md](upgrade.md):
the order of operations, the keys that changed and the rollback limits. Each
release that changes configuration or the database adds its steps there.

A pull request that touches a packaging input or a manual run of **package**
validates and uploads the archives and an unsigned MSI to the workflow run.

To prepare a release, set the workspace package version in `Cargo.toml` and
refresh `Cargo.lock`. Push a protected tag matching the version, such as
`v1.2.3` or `v1.2.3-rc.1`. After selecting the MSI and obtaining Windows
client approval, the workflow creates a GitHub release draft with the
archives, the MSI, `SHA256SUMS` and an SPDX SBOM. A version with a prerelease
suffix produces a prerelease draft with the desktop previews. A maintainer reviews the draft and
publishes it to make the assets available to the Sinete console.

Artifact attestations run for public repositories. For a private repository on
a plan with GitHub artifact attestations, set the Actions variable
`ENABLE_PRIVATE_ATTESTATIONS=true`. The same variable enables GitHub
attestations for container images. The runtime image is published on Docker Hub
as `docker.io/ryro/sinete` (replace `ryro` with the publishing namespace).
Container images are signed with Cosign regardless of repository visibility.
See the [upgrade guide](upgrade.md#container-images-move-to-docker-hub) for
signature and attestation verification by digest.

On systems with `sha256sum`, verify the downloaded archives against the release's
`SHA256SUMS` file with `sha256sum --check SHA256SUMS`. On macOS, use
`shasum -a 256 -c SHA256SUMS`. Where attestations are available, verify the
archive's provenance with `gh attestation verify <archive> --repo ryro-hq/sinete`.

Windows SmartScreen will warn on the unsigned prerelease MSI. Before
installing, compare the output of
`Get-FileHash sinete-windows-x86_64-unsigned.msi -Algorithm SHA256` with its
entry in `SHA256SUMS`. Verify its build provenance with
`gh attestation verify sinete-windows-x86_64-unsigned.msi --repo ryro-hq/sinete`.

## Windows signing and release validation

Follow the [Windows installer instructions](../deploy/windows-preview/msi/README.md)
to install, upgrade or uninstall. All three operations require admin. Once
installed, users open Sinete from Start or let it start at interactive login.
SmartScreen reputation, Smart App Control and WDAC policy can affect a
signed download.

Restrict creation, update and deletion of `v*` tags with a GitHub ruleset.
Configure the `release` Actions environment for those tags with required
reviewers. Add `SIGNPATH_API_TOKEN` as an environment secret for the SignPath
submitter. Add `SIGNPATH_ORGANIZATION_ID`, `SIGNPATH_PROJECT_SLUG` and
`SIGNPATH_SIGNING_POLICY_SLUG` as repository variables in GitHub Actions.

Apply to [SignPath Foundation](https://signpath.org/terms) with the project's
[Code signing policy](code-signing-policy.md). Authorize the
[GitHub trusted build integration](https://docs.signpath.io/trusted-build-systems/github)
for this public repository. Restrict the SignPath pipeline policy to
GitHub-hosted runners, the protected version tags and the release workflow.
Import these ZIP-root artifact configurations in the signing project using
the listed slugs:

- [`windows-payload`](../deploy/windows-preview/msi/signpath/windows-payload.xml)
  verifies the product metadata and signs the three EXEs and the KSP DLL.
- [`windows-msi`](../deploy/windows-preview/msi/signpath/windows-msi.xml)
  checks the package subject and author and signs the assembled MSI.

Use the same publicly trusted publisher certificate with SHA-256 Authenticode
and RFC 3161 timestamps for both configurations.
The workflow verifies the signed payload, packages it, signs the MSI and
verifies it with `signtool verify /pa /all /tw`. Hosted smoke installs the
same MSI on Windows Server 2022 and 2025 and verifies the installed signatures.
If SignPath is unconfigured, a prerelease uses
`sinete-windows-x86_64-unsigned.msi` in the release assets, checksums and
GitHub build provenance. Its release notes warn about SmartScreen and explain
how to verify the download. Stable releases fail if the signed MSI is missing.
A configured SignPath pipeline must produce the signed MSI for either type of
release.

Set up licensed x64 client VMs for Windows 10 and 11. Use a supported servicing
channel or Windows 10 ESU as applicable. Configure `windows-client-validation`
as a GitHub Actions environment for protected version tags with required
reviewers, then set its environment variable
`WINDOWS_CLIENT_VALIDATION_ENABLED=true`. Reviewers must download the selected
MSI from the release run and record its SHA-256 from `SHA256SUMS` before
installing the same bytes on both clients. Verify interactive login autostart,
Chrome and Edge certificate selection and TLS client authentication,
upgrade, and uninstall with a browser holding the DLL open. Complete any
pending restart and confirm cleanup. Record the results on the release run
before approving the environment. Evaluate Smart App Control and any
supported WDAC policy on the clients used for deployment.

After publishing a stable release, use the [WinGet template](../deploy/winget/README.md)
to prepare the catalog entry.
