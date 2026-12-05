# Sinete device agent

The `portal` command connects an approved computer to a configured HTTPS
portal. The organization's Vault uses the A1 certificate, and the browser can
continue an existing company SSO session during pairing.

## Device setup

Ask your operator for the device certificate and its corresponding private key.
The certificate must include a single URI SAN of the form
`urn:sinete:device:<id>`. Keep the key in an OS-protected file readable by your
account. Use the trust anchors and exact portal URL provided by the operator.

Save an `agent.toml` file. Relative file paths resolve from the directory in
which the command runs.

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
```

The Edge connection uses device mTLS and ALPN `sinete-edge/1`. An installation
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
Trust the organization's portal CA in the browser through your usual
administration process. For example, your operator can distribute the CA
with managed browser settings. Use the displayed confirmation address in your
usual browser when the certificate rule asks for MFA, then reload the portal
in the isolated browser. Close the isolated browser or stop the agent to end
the local proxy.

The agent keeps its paired session in memory. You can revoke it from
**Computadores** in the Sinete Console. Once the Edge no longer accepts the
session (for example, the device was revoked or the user disabled), it marks
its refusal with `X-Sinete-Auth-Result: session-invalid`, without the reason,
and the agent asks you to pair the device again. An ordinary policy refusal
carries no marker and leaves the session open. The desktop preview launcher
opens the simulated UI. The `portal` CLI runs the live device flow.

## Local integration test

The portal smoke test runs a synthetic OIDC issuer, a TLS portal that verifies
the client certificate fingerprint, and the three Sinete processes on
loopback. It registers two software WebAuthn authenticators through the
Console, applies rules through the Vault, and runs the agent CLI. No corporate
SSO account or certificate is needed.

On macOS or Linux, use Node.js, OpenSSL with `req -addext`, `psql` and the
two binaries built from the same checkout. The name `console.localhost`
must resolve to loopback for the agent.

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
runtime roles. It uses an ephemeral CA and encrypted PFX created at run
time. The script verifies that an unpublished or withdrawn rule blocks
use, the normal SSO session can use a published A1, recent MFA is required
only under the matching rule, and replacing the A1 does not carry forward
an old permission until a rule for the new version is published. Each
certificate-use event in the ledger must name the user, certificate, A1
version, portal, device and rule revision. Revoking the device in
**Computadores** makes the agent report an invalid session, and no new use
is recorded.
