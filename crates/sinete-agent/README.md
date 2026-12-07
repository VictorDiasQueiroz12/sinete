# Sinete device agent

The agent connects a computer to the portals that the company's Sinete lets a
person open, with the person's A1 certificate used by the organization's Vault.
A person needs one thing: the address of the company's Sinete. There is no
configuration file, no certificate to copy and no password to type.

## First run

The desktop app is the way people use the agent ([its README](../sinete-agent-ui/README.md)).
The six steps are:

1. Download the agent and open it.
2. Type the address of the company's Sinete, such as `sinete.company.com`.
3. The agent shows a code.
4. Sign in to Sinete with SSO, choose **Computadores**, type the code and
   confirm. The page shows the computer's name, system, address and time.
5. An administrator releases the computer on the same page. One administrator
   is enough.
6. Choose **Open portal**.

What the agent does for you, with no file written by a person:

- It asks `https://<address>/.well-known/sinete` for the Sinete's settings: the
  Edge address, the public CA of the Edge, the public CA of the portals, the
  default portal and the two pairing paths. It uses HTTPS verified with the
  system's roots, follows no redirect and refuses a document that names another
  host. At the first pairing it stores the document, and never replaces it from a
  later fetch: if the Sinete's CAs change, the connection fails and you pair
  again.
- It makes a P-256 key on the computer and sends only the public key, the
  computer's name and its operating system. The Vault gives the computer a
  24-hour device certificate for that key. The key never leaves the computer.
- After the computer is released, it asks the Vault which portals you may open
  (`POST /agent/portals`): one opens at once, several are offered, and with none
  it says that nothing is available yet and asks again every 15 seconds.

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

## The `portal` command (labs and CI)

`sinete-agent portal` runs the same flow in a terminal. People use the app; this
command is for labs, CI and operators who want to check an installation. Its
`--sinete`, `--data-dir` and `--extra-ca` options are hidden from `--help`
because the app never takes them.

```sh
"./Sinete Preview.app/Contents/MacOS/sinete-agent" portal --sinete sinete.company.com
```

```powershell
.\sinete-agent.exe portal --sinete sinete.company.com
```

- `--sinete <address>` is the address of the Sinete.
- `--data-dir <folder>` is the folder that holds one folder per Sinete (the
  per-user default when omitted).
- `--extra-ca <pem>` is the only CA trusted for the Sinete's HTTPS, in place of
  the system's roots, for a lab whose certificates no public CA signed. The app
  does not read it.

The command prints the code and opens the pairing page in your usual browser
(pass `--manual-pairing` to open it yourself), waits until an administrator
releases the computer and a portal is available, takes the first portal, sends
one GET through the Edge and prints its HTTP status. To save a successful
response body, pass `--output <new-file>`.

For interactive use, pass `--browser <path-to-Chromium-executable>` with Chrome
or a compatible Chromium browser. The agent builds a temporary browser profile
and a loopback proxy that accepts only the portal and the hosts the Sinete lists
for it. The proxy asks for a random password; the agent answers it over the
browser's private control pipe (`--remote-debugging-pipe`), so nobody types or
sees it and no terminal is needed. Use the displayed confirmation address in
your usual browser when the certificate rule asks for MFA, then reload the portal
in the isolated browser. Close the isolated browser or stop the agent to end the
local proxy.

### Portal certificate in the isolated browser

Inside the tunnel, the Edge presents the browser a certificate for the portal
host that it issues from the organization's portal CA, followed by that CA
certificate. The Sinete publishes that CA's certificate in its discovery
document (`portal_ca`), and the agent stores it with the Sinete's other
settings: no file is configured.

The agent starts the browser with
`--ignore-certificate-errors-spki-list=<base64 SHA-256 of each CA's
SubjectPublicKeyInfo>`. Chromium skips certificate verification for any
chain the server presents that contains a certificate with one of those
keys: it does not check that the CA signed the portal certificate, nor the
host name. The switch applies only to the browser process the agent starts,
with the temporary profile it creates and removes; your usual browser and
the operating system's trust store are not touched. The agent never passes
the generic `--ignore-certificate-errors`. Chromium may warn that the
command line uses an unsupported flag.

This is acceptable here because the browser's TLS never leaves the tunnel:
the loopback proxy only accepts `CONNECT` to the portal and the hosts the
Sinete lists for it, with the ephemeral proxy credentials, and forwards it over
the mTLS connection that the agent has already verified against the Edge CA
the Sinete published. The Edge terminates the browser's TLS itself, so the
chain the browser checks always comes from the Edge. Everything the Edge
enforces still applies: hosts outside the application's pack are refused, and
each request is recorded (as metadata only) before it goes to the portal.

The session lives in memory. A person can revoke their own computer from
**Computadores**, and an administrator can revoke any computer. Once the Edge no
longer accepts the session (for example, the device was revoked or the user
disabled), it marks its refusal with `X-Sinete-Auth-Result: session-invalid`,
without the reason, and the agent asks you to pair the device again. A computer
that is paired but not released gets `X-Sinete-Auth-Result: device-not-released`
and the agent says that it waits for an administrator. In browser mode the agent
also closes the isolated browser and removes its temporary profile when the
session is invalid or expires. An ordinary policy refusal carries no marker and
leaves the session and the browser open. The desktop app runs the same flow in
its own process (see the [desktop app README](../sinete-agent-ui/README.md)).

## Local integration test

The portal smoke test (`tests/portal-smoke.mjs`) runs in CI, in the job `smoke`,
and can be run by hand. It starts the layout of one public origin behind the
gateway: a synthetic OIDC issuer, the Vault (which serves discovery, sign-in,
passkey registration, device pairing, the portal list and the A1 upload, and
signs device certificates with a device CA the script makes), the Console (which
asks the Vault who the person is over mutual TLS), the Edge, a real NGINX built
from `deploy/custody-gateway`, the real agent CLI and a TLS portal that verifies
the client certificate fingerprint. It registers two software WebAuthn
authenticators through the Vault and applies rules by Vault quorum. No corporate
SSO account or certificate is needed.

The agent is started as `portal --sinete console.localhost:8443 --data-dir
<folder> --extra-ca <lab CA>`, with no file. The Edge address in the discovery
document is a loopback relay in front of the gateway, which lets the script hold
the agent's connection to the Edge while it changes a rule or revokes the
computer.

You need Docker (the gateway image of `deploy/custody-gateway`), OpenSSL 3, Node.js
20 or later, `psql` and the two binaries built from the same checkout. The names
`console.localhost` and `idp.localhost` must resolve to `127.0.0.1` (add
`127.0.0.1 console.localhost idp.localhost` to `/etc/hosts`), and TCP 8443 and
8444 must be free, because the gateway template fixes them.

Start an isolated PostgreSQL 18 fixture with a port other than 5432:

```sh
docker run --rm --detach --name sinete-agent-test-db \
  --tmpfs /var/lib/postgresql \
  -e POSTGRES_DB=a3_agent_fixture -e POSTGRES_HOST_AUTH_METHOD=trust \
  -p 127.0.0.1:35432:5432 postgres:18-alpine

node crates/sinete-agent/tests/portal-smoke.mjs \
  target/debug/sinete target/debug/sinete-agent 35432

docker stop sinete-agent-test-db
```

The test connects only to loopback, checks for the dedicated
`a3_agent_fixture` database, and creates its own disposable database and
runtime roles. It uses an ephemeral CA, ephemeral keys and an encrypted PFX
created at run time, and its failure output redacts tokens and cookies. It
verifies that:

- the gateway serves the discovery document and fences the machine routes;
- sign-in through the gateway reaches the Vault (a refused identity, the first
  administrator's MFA, sign-out);
- the agent makes its key (mode 0600) and the Vault derives the device id from
  it, the person pairs the computer by typing the code and confirming on a
  `POST`, and the device certificate names that id and chains to the device CA;
- a paired computer reaches no Edge or portal until one administrator releases
  it, a member cannot release, and the release is in the ledger;
- a draft, a withdrawn rule or a replaced A1 leaves the person with no portal,
  and a withdrawn rule is refused by the Edge on a connection already in flight;
- the normal SSO session can use a published A1, recent MFA is required only
  under the matching rule, and a portal 403 cannot make the agent ask for MFA;
- each certificate-use event in the ledger names the user, certificate, A1
  version, portal, device and rule revision;
- revoking the computer in **Computadores**, or disabling the user, makes the
  agent report an invalid session, and no new use is recorded.

## Windows

Windows x64 is a preview. The release ZIP `sinete-windows-x86_64-preview.zip`
holds `sinete-agent.exe`, the desktop app `sinete-agent-ui.exe`, a launcher
for each mode, `verify.ps1` and a `SHA256SUMS` of its files. Extract it before
running anything.

- **Data folder.** The agent keeps its settings, device key and device
  certificate in one folder per Sinete under `%APPDATA%\Sinete`
  (`C:\Users\<you>\AppData\Roaming\Sinete`), where only your account reads.
  `sinete-agent-ui.exe` and `sinete-agent.exe portal` take `--data-dir <folder>`
  for another location. There is no configuration file.
- **Browser.** The app's isolated browser is the first existing of: Chrome in `%ProgramFiles%`,
  `%ProgramFiles(x86)%` and `%LOCALAPPDATA%` (the per-user install), then Edge
  in the same three places. If none of those exists, the app asks the
  `App Paths` registry keys of `chrome.exe` and `msedge.exe` (HKLM, HKLM
  WOW6432Node, HKCU) by running `reg.exe query`. For
  `sinete-agent.exe portal` pass `--browser <path>` to use another
  Chromium-based browser.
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
  never keys, tokens or the proxy password. `RUST_LOG` sets the level of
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
  app's test suites pass, with fakes for the Console, the Edge and the
  portal. The `package` workflow unpacks the shipped ZIP and runs its
  executables: the version, the refusal of a missing profile, and the app
  alive with a top-level window in demo mode and in real mode (real mode on
  a missing profile, which shows the first-run message). Real Chrome and
  Edge load a portal page with the proxy challenge answered over the
  browser's control pipe: on Windows the agent starts `sinete-agent.exe` as
  a launcher that hands the pipe's two handles to the browser
  (`--remote-debugging-io-pipes`), so the bundle must keep both executables
  side by side.
- **Not tested.** SmartScreen and antivirus behaviour (the executables are
  unsigned), a browser profile with enterprise policies, a Windows that is
  not in English. The end-to-end run (pairing, release and a portal through a
  real Edge) is checked in CI on Linux only (the `smoke` job); on Windows it is
  not proven, and the device key is a file with no protection beyond the
  permissions of `%APPDATA%`.
- **Not supported on Windows.** The background service and its local channel
  (`sinete-agent.exe --demo` is Linux and macOS only; the app runs the engine
  in its own process), and token mode (`sinete-ksp`, `sinete-pkcs11` are not
  functional yet).
