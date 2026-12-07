# Sinete Windows installer

On x64 Windows 10 (1507, build 10240, or later) and Windows 11, open
`sinete-windows-x86_64.msi` and approve the admin prompt. The MSI works
offline. Open **Sinete** from Start to pair the device. Pairing and subsequent
use run under your Windows account. User-mode x64 Chrome and Edge are the
release validation targets.

The installer puts the app, CLI and KSP setup helper under
`%ProgramFiles%\Sinete` and the CNG DLL in `%SystemRoot%\System32`. The HKLM
Run entry launches the app, which hosts the agent, in each user's session at
interactive sign-in. Open an already running app from its tray icon. The Run
key uses MSI's normal registry rollback and removal. It requires no service,
scheduled task or stored Windows credential.

Close Sinete from its tray and close Chrome and Edge before an upgrade or
uninstall. Install the newer MSI over the old one to upgrade. Use
**Settings → Apps → Installed apps → Sinete → Uninstall** to remove it. Both
operations require admin. Windows Installer uses Restart Manager for files
in use and may request a reboot. Finish the reboot before using a replaced
provider. For managed deployment, run these from an elevated prompt:

```powershell
msiexec.exe /i ".\sinete-windows-x86_64.msi" /qn /norestart /l*v install.log
msiexec.exe /x ".\sinete-windows-x86_64.msi" /qn /norestart /l*v uninstall.log
```

Exit code 3010 means success with a reboot pending. Use the newer MSI for
upgrade and the installed version's MSI for removal.

Sign out of Sinete before uninstalling to clear your certificates immediately.
A running agent observes removal of the installer's marker and signs out,
which cleans its marked entries from the current user's Personal and
Intermediate Certification Authorities stores. Restart Manager can close
the app before it observes the marker. A logged-out or crashed agent cannot
process the notice. Its stale certificates may remain visible in that
profile and signing through them fails once the provider is removed. A user
can clear them by reinstalling Sinete, opening the app in that profile and
signing out before removing it again. Uninstall leaves per-user pairing
data in place.

The old diagnostic MSI used the same UpgradeCode and a lower MSI
ProductVersion. The production installer detects and replaces it. With the
ZIP preview, quit the app and remove the extracted folder when moving to
the MSI.

Verify the MSI's publisher and SHA-256 before installing. A valid signature
can still prompt SmartScreen while the download builds reputation. Contact
your administrator if Smart App Control or enterprise policy blocks it.
Unsigned PR builds are for disposable test machines.

## Packaging

`install-wix.ps1` installs WiX and WixUI 7.0.1 and records acceptance of WiX's
OSMF EULA for that build account. Confirm the [WiX terms](https://docs.firegiant.com/wix/osmf/)
before using it. From the parent directory, run
`./build-msi.ps1 -BinaryDirectory <payload> -OutputDirectory <dist>` with
the three EXEs and one DLL from the locked x64 Rust release build.

Windows Installer compares three fields. The mapping reserves 1,024 values
per SemVer patch in the third field. In order, alpha.N uses N, beta.N uses
256+N, rc.N uses 512+N and a stable release uses 1023. Supported ranges are
major/minor 0–255, patch 0–63 and prerelease N 1–255. For example,
`0.1.0-alpha.8` maps to `0.1.8` and `0.1.0` maps to `0.1.1023`.

Release signing configuration and the Windows client approval are in
[Binary releases](../../../docs/releases.md#windows-signing-and-release-validation).
