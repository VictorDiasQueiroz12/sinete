# Sinete device agent

The agent pairs a computer with the company's Sinete and holds the computer's
device session. On Windows with the MSI installed, it registers authorized
A1 certificates in the user's certificate store and requests signatures
from the Vault. Set up the app with the address of the company's Sinete.

## First run

The desktop app is the way people use the agent ([its README](../sinete-agent-ui/README.md)).
The steps are:

1. Download the agent and open it.
2. Type the address of the company's Sinete, such as `sinete.company.com`.
3. The agent shows a code.
4. Sign in to Sinete with SSO, choose **Computadores**, type the code and
   confirm. The page shows the computer's name, system, address and time.
5. An administrator releases the computer on the same page. One administrator
   is enough.

What the agent does for you, with no file written by a person:

- It asks `https://<address>/.well-known/sinete` for the Sinete's settings: the
  Edge address, the public CA of the Edge, the public CA of the portals, the
  default portal and the two pairing paths. It uses HTTPS verified with the
  system's roots, follows no redirect and refuses a document that names another
  host. At the first pairing it stores the document, and never replaces it from a
  later fetch.
- It makes a P-256 key on the computer and sends only the public key, the
  computer's name and its operating system. The Vault gives the computer a
  24-hour device certificate for that key. The key never leaves the computer.

The agent keeps one folder per Sinete under its data folder, written only by the
agent: `site.json` (the stored settings), `device-key.pem` (mode 0600, in a
folder of mode 0700) and `device-cert.pem`. The default data folder is
`~/Library/Application Support/Sinete` on macOS, `%APPDATA%\Sinete` on Windows
and `$XDG_DATA_HOME/sinete` (or `~/.local/share/sinete`) elsewhere. Deleting a
Sinete's folder makes the computer a new device that has to be released again.
A new pairing with the same key keeps the release.

The token of a paired session lives in memory only, ends with the approving
browser session and lasts at most 8 hours, so a person types a code about once a
day.

## The `pair` command (labs and CI)

`sinete-agent pair` runs the pairing in a terminal. People use the app; this
command is for labs, CI and operators who want to check an installation. Its
`--sinete`, `--data-dir` and `--extra-ca` options are hidden from `--help`
because the app never takes them.

```sh
"./Sinete Preview.app/Contents/MacOS/sinete-agent" pair --sinete sinete.company.com
```

```powershell
.\sinete-agent.exe pair --sinete sinete.company.com
```

- `--sinete <address>` is the address of the Sinete.
- `--data-dir <folder>` is the folder that holds one folder per Sinete (the
  per-user default when omitted).
- `--extra-ca <pem>` is the only CA trusted for the Sinete's HTTPS, in place of
  the system's roots, for a lab whose certificates no public CA signed. The app
  does not read it.

The command prints the code and opens the pairing page in your usual browser
(pass `--manual-pairing` to open it yourself), waits until the pairing is
approved, reports that a session was opened and exits.

The session lives in memory. A person can revoke their own computer from
**Computadores**, and an administrator can revoke any computer. The desktop app
runs the same flow in its own process (see the
[desktop app README](../sinete-agent-ui/README.md)).

## Local integration test

The server `test` job runs `tests/portal-smoke.mjs` against the Custody Vault,
Console and production NGINX templates. The real agent CLI discovers and pairs.
A native protocol client exercises listing, six RSA schemes, access denials and
ledger verification through the same gateway. See [CI and supply chain](../../docs/ci.md)
for dependencies. On Linux with the smoke prerequisites, start the disposable
PostgreSQL service from `compose.yaml` and run with its loopback
`DATABASE_URL` and binaries built from the same checkout:

```sh
node crates/sinete-agent/tests/portal-smoke.mjs target/debug/sinete target/debug/sinete-agent
```

## Windows

For native certificates on Windows x64, install the release MSI as an
administrator and launch **Sinete** from Start.
Alpha.9 ships `sinete-windows-x86_64-unsigned.msi` with an unsigned payload,
so SmartScreen warns.
See the [installer guide](../../deploy/windows-preview/msi/README.md).

For the Windows preview, the release ZIP `sinete-windows-x86_64-preview.zip`
holds `sinete-agent.exe`, the desktop app `sinete-agent-ui.exe`, a launcher
for each mode, `verify.ps1` and a `SHA256SUMS` of its files. Extract it before
running anything.

- **Data folder.** The agent keeps its settings, device key and device
  certificate in one folder per Sinete under `%APPDATA%\Sinete`
  (`C:\Users\<you>\AppData\Roaming\Sinete`), where only your account reads.
  `sinete-agent-ui.exe` and `sinete-agent.exe pair` take `--data-dir <folder>`
  for another location. There is no configuration file.
- **Start.** `Sinete Preview - Demo.cmd` starts the simulated UI.
  `Sinete Preview - Real.cmd` starts the app in its real mode; extra
  arguments go to the app (`"Sinete Preview - Real.cmd" --data-dir D:\sinete`).
  On the first run the app asks for the address of the company's Sinete.
- **Pairing page.** The pairing page opens through
  `rundll32.exe url.dll,FileProtocolHandler <https url>`, the same way from
  the CLI and from the app. Use `--manual-pairing` to open it yourself.
- **Log.** The app has no console window. Its log is
  `%LOCALAPPDATA%\Sinete\agent-ui.log` (the previous one is
  `agent-ui.log.1`); open it when the window does not appear or closes. The
  log holds the version, the start mode, the data folder and setup errors,
  never keys or tokens. `RUST_LOG` sets the level of
  the app's own messages; in the file, other crates stay at `info` or below
  whatever it says. `sinete-agent.exe` prints to its console.
- **Unsigned.** The executables carry no Authenticode signature. SmartScreen
  warns on the first start ("Windows protected your PC"): check the
  checksum with `verify.ps1`, then choose **More info** and **Run anyway**.
  Signing needs the publisher's code-signing certificate and is not part of
  this build.
- **Check the download.** `.\verify.ps1 -Archive sinete-windows-x86_64-preview.zip -Checksums SHA256SUMS`
  compares the archive with the release's `SHA256SUMS`, the files with the
  bundled list and confirms both executables are x64.
- **Tested.** CI runs on a `windows-2025` runner. The engine's and the
  app's test suites pass, with a fake Console. The `package` workflow unpacks the shipped ZIP and runs its
  executables: the version, the refusal of a missing profile, and the app
  alive with a top-level window in demo mode and in real mode (real mode on
  a missing profile, which shows the first-run message).
- **Verification.** Linux CI exercises the HTTP path through the Custody
  gateway. Windows MSI CI exercises installation and CNG through the
  registered provider. Desktop browser and SmartScreen behavior require
  validation on Windows client machines.
