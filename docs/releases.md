# Binary releases

A release ships Linux x86_64 server archives for glibc and musl.
A published preview release can also offer these desktop archives.

| Platform | Asset | How to start |
| --- | --- | --- |
| macOS Apple Silicon | `sinete-macos-arm64-preview.zip` | Extract the archive and open **Sinete Preview.app**. |
| Windows x64 | `sinete-windows-x86_64-preview.zip` | Extract the archive and run **Sinete Preview - Demo.cmd** (simulated UI) or **Sinete Preview - Real.cmd** (your agent profile) from the extracted folder. |

The macOS launcher shows the simulated UI. Starting with alpha.3, both ZIPs
also contain `sinete-agent portal` and its operator instructions. With the
agent profile enabled on the server, members can pair their provisioned device
in the Console and use an approved A1 on a configured TLS portal. See the
[agent setup](../crates/sinete-agent/README.md). Starting with alpha.5, the
macOS launcher also opens the app on a real agent profile when started with
`--real`; without it the launcher still shows the simulated UI. The Windows
archive has had a separate launcher for each mode since the first release
after alpha.5. It also contains a sample `agent.sample.toml`, a `SHA256SUMS`
of its files and `verify.ps1`, which checks the archive against the
release's `SHA256SUMS`, the files against the bundled list and that the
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

A pull request that touches a build input or a manual run of the **release**
workflow validates and uploads the archives to that workflow run.

To prepare a release, set the workspace package version in `Cargo.toml` and
refresh `Cargo.lock`. Push a tag matching the version, such as `v1.2.3` or
`v1.2.3-rc.1`. The workflow creates a GitHub release draft with the archives,
`SHA256SUMS` and an SPDX SBOM. A version with a prerelease suffix produces a
prerelease draft with the desktop previews. A maintainer reviews the draft and
publishes it to make the assets available to the Sinete console.

Artifact attestations run for public repositories. For a private repository on
a plan with GitHub artifact attestations, set the Actions variable
`ENABLE_PRIVATE_ATTESTATIONS=true`. The same variable enables GitHub
attestations for container images. Container images are signed with Cosign
regardless of repository visibility.

On systems with `sha256sum`, verify the downloaded archives against the release's
`SHA256SUMS` file with `sha256sum --check SHA256SUMS`. On macOS, use
`shasum -a 256 -c SHA256SUMS`. Where attestations are available, verify the
archive's provenance with `gh attestation verify <archive> --repo ryro-hq/sinete`.
