# Sinete device agent

The `portal` command connects an approved computer to a configured HTTPS
portal. The organization's Vault uses the A1 certificate, and the browser can
continue an existing company SSO session during pairing.

## Device setup

Ask your operator for the device certificate and its corresponding private key.
The certificate must include a single URI SAN of the form
`urn:sinete:device:<id>`. Keep the key in an OS-protected file readable by your
account. Use the trust anchors and exact portal URL provided by the operator.

Save an `agent.toml` file. For the `portal` command, relative file paths
resolve from the directory in which the command runs. The desktop app reads
the same file (see [its README](../sinete-agent-ui/README.md) for the default
location) and resolves relative paths from the file's own directory.

```toml
console_origin = "https://sinete.example.com"
# console_ca = "console-ca.pem" # for a Console with a private CA
edge_address = "sinete.example.com:443"
# edge_server_name = "sinete.example.com" # to verify a name other than edge_address
edge_ca = "edge-ca.pem"
device_cert = "device-chain.pem"
device_key = "device-key.pem"
portal_ca = "company-portal-ca.pem"
portal_url = "https://portal.example.com/"
# browser_portal_ca = "company-portal-ca.pem" # for --browser, see below
# browser = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" # desktop app only
```

`browser` names the Chromium-compatible executable the desktop app starts as
the isolated browser; without it the app looks in a few standard install
locations. The `portal` command ignores it and uses `--browser`.

The Edge connection uses device mTLS and ALPN `sinete-edge`. An installation
that uses a dedicated Edge address can configure it in `edge_address`. The
Console uses ordinary HTTPS. When present, `console_ca` supplies its trust
anchors in place of the operating system's roots.

## Connect to the portal

On a Mac, run the CLI from the extracted application bundle.

```sh
"./Sinete Preview.app/Contents/MacOS/sinete-agent" portal --config agent.toml
```

On Windows, run the CLI in the directory that contains the packaged executables.

```powershell
.\sinete-agent.exe portal --config agent.toml
```

The agent opens **Computadores** in your usual browser. Compare the device ID and
the displayed code before approving. Pass `--manual-pairing` to open that
page yourself. The CLI sends one GET through the Edge and
prints the portal's HTTP status. To save a successful response body, pass
`--output <new-file>`.

For interactive use, pass `--browser <path-to-Chromium-executable>` with
Chrome or a compatible Chromium browser. The agent builds a temporary browser
profile and a loopback proxy that accepts only the configured portal. Use the
ephemeral proxy credentials printed to your terminal when the browser prompts.
Use the displayed confirmation address in your usual browser when the
certificate rule asks for MFA, then reload the portal in the isolated
browser. Close the isolated browser or stop the agent to end the local proxy.

### Portal certificate in the isolated browser

Inside the tunnel, the Edge presents the browser a certificate for the portal
host that it issues from the organization's portal CA, followed by that CA
certificate. Set `browser_portal_ca` to that CA's PEM file, usually the same
file as `portal_ca`, so that the isolated browser accepts it. Every
certificate in the file is accepted, which lets an operator list the old and
the new CA during a rotation. The agent refuses to start with
`cannot load browser_portal_ca` if the file is missing or holds no valid
X.509 certificate.

The agent then starts the browser with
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
the loopback proxy only accepts `CONNECT` to the configured portal, with the
ephemeral proxy credentials, and forwards it over the mTLS connection that
the agent has already verified against `edge_ca`. The Edge terminates the
browser's TLS itself, so the chain the browser checks always comes from the
Edge. Everything the Edge enforces still applies: hosts outside the
application's pack are refused, and each request is recorded before it goes
to the portal. Without `browser_portal_ca` the browser verifies the chain
against its usual trust store, and your operator must distribute the portal
CA, for example with managed browser settings.

The agent keeps its paired session in memory. You can revoke it from
**Computadores** in the Sinete Console. Once the Edge no longer accepts the
session (for example, the device was revoked or the user disabled), it marks
its refusal with `X-Sinete-Auth-Result: session-invalid`, without the reason,
and the agent asks you to pair the device again. In browser mode the agent
also closes the isolated browser and removes its temporary profile, as it does
when the session expires. An ordinary policy refusal carries no marker and
leaves the session and the browser open. The `portal` CLI runs the live
device flow in a terminal. The desktop app runs the same flow in its own
process by default; the macOS preview launcher starts it with `--real` and
opens the simulated UI otherwise (see the
[desktop app README](../sinete-agent-ui/README.md)).

## Local integration test

The portal smoke test (`tests/portal-smoke.mjs`) runs in CI, in the job `smoke`,
and can be run by hand. It starts the layout of one public origin behind the
gateway: a synthetic OIDC issuer, the Vault (which serves sign-in, passkey
registration, device pairing and the A1 upload), the Console (which asks the
Vault who the person is over mutual TLS), the Edge, a real NGINX built from
`deploy/custody-gateway`, the real agent CLI and a TLS portal that verifies the
client certificate fingerprint. It registers two software WebAuthn
authenticators through the Vault and applies rules by Vault quorum. No corporate
SSO account or certificate is needed.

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
verifies that sign-in through the gateway reaches the Vault (a refused identity,
the first administrator's MFA, sign-out), that the person pairs a device by
typing the code and confirming on a `POST`, that an unpublished or withdrawn
rule blocks use, that the normal SSO session can use a published A1, that
recent MFA is required only under the matching rule, and that replacing the A1
does not carry forward an old permission until a rule for the new version is
published. Each certificate-use event in the ledger must name the user,
certificate, A1 version, portal, device and rule revision. Revoking the device
in **Computadores**, or disabling the user, makes the agent report an invalid
session, and no new use is recorded.

## Windows

Windows x64 is a preview. The release ZIP `sinete-windows-x86_64-preview.zip`
holds `sinete-agent.exe`, the desktop app `sinete-agent-ui.exe`, a launcher
for each mode, `agent.sample.toml`, `verify.ps1` and a `SHA256SUMS` of its
files. Extract it before running anything.

- **Profile.** The desktop app reads `%APPDATA%\Sinete\agent.toml`
  (`C:\Users\<you>\AppData\Roaming\Sinete\agent.toml`) unless started
  with `--config <path>`. `sinete-agent.exe portal` always needs
  `--config <path>`. Copy `agent.sample.toml` there and uncomment what you
  need; every key in it is commented out.
- **Path escaping.** TOML strings in single quotes are literal, so write
  `device_key = 'C:\Sinete\device-key.pem'`. In double quotes every
  backslash must be doubled: `device_key = "C:\\Sinete\\device-key.pem"`.
  Forward slashes (`C:/Sinete/device-key.pem`) work in both. A relative path
  resolves from the profile's folder in the app and from the current folder
  in `portal`.
- **Browser.** The app's isolated browser is the profile's `browser`, or else
  the first existing of: Chrome in `%ProgramFiles%`,
  `%ProgramFiles(x86)%` and `%LOCALAPPDATA%` (the per-user install), then Edge
  in the same three places. If none of those exists, the app asks the
  `App Paths` registry keys of `chrome.exe` and `msedge.exe` (HKLM, HKLM
  WOW6432Node, HKCU) by running `reg.exe query`. To use another
  Chromium-based browser, set `browser = 'C:\Path\To\browser.exe'`. For
  `sinete-agent.exe portal` pass `--browser <path>`.
- **Start.** `Sinete Preview - Demo.cmd` starts the simulated UI.
  `Sinete Preview - Real.cmd` starts the app on the real profile; extra
  arguments go to the app (`"Sinete Preview - Real.cmd" --config D:\agent.toml`).
  Without a profile the window shows the first-run message that names the file
  to create.
- **Pairing page.** The pairing page opens through
  `rundll32.exe url.dll,FileProtocolHandler <https url>`, the same way from
  the CLI and from the app. Use `--manual-pairing` to open it yourself.
- **Log.** The app has no console window. Its log is
  `%LOCALAPPDATA%\Sinete\agent-ui.log` (the previous one is
  `agent-ui.log.1`); open it when the window does not appear or closes. The
  log holds the version, the start mode, the profile path and setup errors,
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
  Edge, installed on the runner and started headless, load a portal page
  through the agent's proxy with the pinned portal CA, refuse a portal CA
  that is not pinned, are refused for hosts outside the portal, and when the
  session becomes invalid the whole browser process tree ends and the
  temporary profile is removed.
- **Not tested.** SmartScreen and antivirus behaviour (the executables are
  unsigned), a browser profile with enterprise policies, a Windows that is
  not in English, and a person typing the proxy password into the browser's
  prompt (the tests answer it over the DevTools protocol). Real use from end
  to end is not proven either: it needs a deployed Edge and a device
  certificate, which today is an operator-provisioned PEM file with no
  issuance tool and no key protection at rest.
- **Not supported on Windows.** The background service and its local channel
  (`sinete-agent.exe --demo` is Linux and macOS only; the app runs the engine
  in its own process), and token mode (`sinete-ksp`, `sinete-pkcs11` are not
  functional yet).
