# WinGet manifest template

After publishing a stable signed MSI, confirm the `Ryro.Sinete` identifier
with the repository owner. Replace the placeholders in
`Sinete.template.yaml` with the release version, MSI SHA-256 from
`SHA256SUMS`, and the MSI ProductCode and ProductVersion. The latter can
be read by opening the MSI's Property table in Orca or from the installed
product's registry entry. Keep the MSI ProductVersion in
`AppsAndFeaturesEntries` so WinGet can correlate the installed version
with the release's SemVer.

Use [WinGet Create](https://github.com/microsoft/winget-create) on Windows.
For a first submission, run `wingetcreate new <published-msi-url>` and
compare the generated values with this template. Use
`wingetcreate update Ryro.Sinete --version <version> --urls <published-msi-url>`
for later releases. Run `winget validate --manifest <path>` and test install,
upgrade and uninstall on a disposable x64 client before the owner authorizes
`wingetcreate submit <path>`. The template has no catalog submission.
