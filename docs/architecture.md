# Architecture

## Goal

Companies and accounting offices hold many A1 certificates (e-CNPJ, e-CPF)
and share them among staff. Sinete keeps every private key on the server,
decides each signing request by policy, and records the signing decision and
the context it can verify.

## Signing paths on `main`

| Path | Used by | What authorizes use |
|---|---|---|
| Native (alpha.9) | Windows applications using the system certificate store | The Vault checks the session, device proof and release, native grant, assurance and limits. It receives a digest, not a destination. |
| Legacy proxy (if deployed) | A tunnel client; the current desktop agent does not use it | Edge authenticates the device, checks the portal host and asserts the context to the Vault. The private signing gRPC interface accepts only authorized internal identities over mTLS. |

There is no supported general-purpose document signing API or third-party
client contract on this baseline. [ADR 0016](adr/0016-native-first-vault-boundary.md)
sets out the as-built and proposed client and deployment boundaries.

For A1 inventory and sign-in, a single-origin Custody deployment exposes one
HTTPS gateway (NGINX) on one hostname, `public_origin`. The gateway selects a
route by exact method and raw request URI and sends it to the Console or to the
Vault. It streams upload requests, sends the sign-in, passkey, user-disable and
device-pairing routes, and the agent's pairing calls, to the Vault's private
listener with its own client certificate, and sends every page to the Console.
It forwards a fixed set of headers per route and nothing else. The gateway and
the browser UI are trusted during import. See the
[Custody decision](adr/0009-integrated-installation.md) and the
[gateway README](../deploy/custody-gateway/README.md).

## Processes

| Process | Does | Never does |
|---|---|---|
| `sinete vault` | Holds certificate keys (envelope-encrypted under the KEK), checks policy and quorum, signs digests, and serves native machine routes behind the gateway. It alone handles OIDC at runtime and owns sessions, device pairings and the passkey registry | Accept public connections directly or connect to the user's destination |
| `sinete edge` | Optional legacy TLS proxy to portals; authenticates tunnel clients and asks the Vault to sign TLS client handshakes | Hold A1 private keys or the custody KEK |
| `sinete console` | Admin UI and downloads (server-rendered with Maud and axum, small plain JavaScript files, no HTMX). Started only when `[console]` is configured; there is one console profile. It reads who is signed in from the Vault | Hold keys, hold login code, create or change a session, verify an ID token or contact the identity provider, change policy without an admin's passkey signature |

## Who serves which browser-facing route

In a Custody deployment the gateway decides. A route is selected by method and
exact URI, never by prefix (`GET /devices` is the Console's page, `POST /devices`
is the Vault's form). The names are those of the gateway template
(`deploy/custody-gateway/default.conf.template`).

| Routes | Served by | Gateway location |
|---|---|---|
| `GET /a1/upload` and its `.css` and `.js`, `POST /a1` | Vault | `/a1` (forwards `Authorization`, hides `Set-Cookie`) |
| `POST /auth/oidc/login`, `GET /auth/oidc/callback`, `POST /auth/oidc/reauth`, `POST /auth/logout`, `POST /admin/users/{id}/disable`, `POST /account/passkeys/start`, `POST /account/passkeys`, `POST /devices` | Vault | `@vault_login` (forwards `Host`, `Content-Type`, `Origin`, `Cookie`, `Sec-Fetch-Site`, `Accept`; lets `Set-Cookie` through) |
| `POST /agent/pair/start`, `POST /agent/pair/token`, `POST /agent/native/certificates`, `POST /agent/native/sign` | Vault | `@vault_machine` (no `Cookie`; the gateway answers `403` to a request that has one; JSON, 3 KiB) |
| Pages and the rest: `/`, `/login`, `/account`, `/auth/session-status`, `/auth/reauth`, `/admin/users`, `/admin/sso`, `GET /devices`, `/history`, `/approvals`, `/downloads`, `/certificates`, the console assets, usage pages, `POST /account/passkey-proposals/{id}` | Console | `/` |

A path in neither map gets `404` from the gateway. Nothing is routed under
`/vault/`; that prefix is reserved. The Vault serves the sign-in pages and the
device confirmation page itself; the Console renders every other page.

## The Console and the Vault

The Console has no OIDC client and no login code, and nothing in it names a JWT
library (`crates/sinete/tests/boundaries.rs` scans for both). It learns who is
signed in by asking the Vault over the private mTLS channel it already uses for
certificate deletion. The Vault's custody listener serves these routes to the
peer whose certificate has the DNS name `sinete-custody-console`, and no other
peer:

| Route | What the Console gets |
|---|---|
| `POST /internal/login/session` | The session behind a cookie hash and origin: identity, issuer, role and lease times, or no session |
| `GET /internal/login/ready` | `200` only when this Vault carries login and its policy is the active revision; the Console's `/readyz` depends on it |
| `POST /internal/login/approval` | Verification of an approval assertion and the advance of the passkey counter, in one Vault transaction |
| `POST /internal/login/devices` | The signed-in person's devices and pending pairings, for the `/devices` page |
| `GET /internal/login/policy` | The facts of the active SSO policy, for `/admin/sso` |
| `POST /a1/delete` | Deletion of an A1 certificate, with a one-time grant |

The gateway peer (`sinete-custody-gateway`) is served the browser and machine
routes above and the upload routes, and nothing internal. Contracts:
[`docs/protocol/internal-session.md`](protocol/internal-session.md),
[`internal-approval.md`](protocol/internal-approval.md),
[`internal-devices.md`](protocol/internal-devices.md),
[`internal-policy.md`](protocol/internal-policy.md). The Console and the Vault
are released together; a change to a contract changes both.

What the Console does with its database role is a separate matter from what its
code does. In code it creates no session, link, pairing, agent token or passkey,
and does not set `enabled`; the Vault writes all of those. Its database role,
`sinete_console`, still holds the grants it had, because the migrations that
revoke them ship in the following release (plan 0003, K1 to K3). So today the
Console's credential can still write the login tables, the group and user tables
the quorum reads, and credential rows at the SQL level. It cannot make a
passkey count toward a quorum: `counts` can be set only by the owner commands
and by a function only the Vault role may execute. It can still read
non-secret session and link facts, and it still appends to the ledger. The
Console's check of a session is a request to the Vault made before its own
transaction, so a check and the write that follows are not atomic (decision D6);
the Vault re-checks at the moments that matter (`custody.lock_a1_usage_rule`,
`custody.vault_a1_authorize`, `custody.apply_passkey_change`); the Console
publishes a usage rule only through `custody.publish_a1_usage_rule`, which checks
the administrator lease itself. See the
[threat model](threat-model-v2.md).

## Crates

| Crate | Role |
|---|---|
| `sinete-core` | Domain types, audit events, ledger chain, crypto primitives (Apache-2.0) |
| `sinete-proto` | Generated gRPC code (Apache-2.0) |
| `sinete-packs` | Country packs and the application registry |
| `sinete-keys` | The only server crate that loads or uses certificate private keys: KEK slot (it also derives the login pending-state key from the mounted KEK), imported A1 certificates, signing |
| `sinete-rc2-ffi` | RC2-40 decryption for legacy PKCS#12, used by `sinete-keys` |
| `sinete-reneg-ffi` | TLS 1.2 client over AWS-LC's libssl (renegotiation, signature delegated to the Vault), used by the Edge for portals marked `renegotiates` in the pack |
| `sinete-db` | Migrations, per-process roles, ledger store |
| `sinete-vault` | The `vault` process, including the `login` module (OIDC client and fetch guard, sessions, passkey registry and approval verification, pairing, policy commands) |
| `sinete-portal` | The `edge` process |
| `sinete-site` | The `console` process: pages only, reads sessions through the Vault |
| `sinete-tasks` | Upload, checkpoint, export and verify tasks; not run by any process yet |
| `sinete` | The binary and CLI |
| `sinete-agent`, `sinete-agent-ui`, `sinete-ksp`, `sinete-pkcs11` | PC side (Apache-2.0) |
| `sinete-agent-testkit` | Test support for the PC side (Apache-2.0): the PKI and a fake Console (discovery and pairing) |

`crates/sinete/tests/boundaries.rs` pins every dependency between workspace
crates. [ADR 0016](adr/0016-native-first-vault-boundary.md) reconciles the
earlier proposals in ADRs 0011 to 0014 and [`plans/`](plans/) with this
baseline.

## State

- **Postgres** holds all state: metadata, policies, sessions, queues, and the
  ledger. Each process has its own role; ledger tables are insert-only. Browser
  sessions, pending logins, pairings and the passkey registry are rows the Vault
  owns. The one login secret that is not a row, the key that seals a pending
  login, is derived from the mounted KEK, so every Vault replica derives the same
  one and a login begun on one replica completes on another.
- **S3 with Object Lock** (compliance mode) holds encrypted session content,
  signed checkpoints and backups.
- No local disk, no Redis, no Kafka.

## The ledger

Every audit event is linked into a hash chain
(`sinete_core::ledger`) inside the same Postgres transaction as the action it
records. The Vault releases no native signature if its audit commit fails.
The legacy Edge records the request before forwarding it; the outcome is
recorded after streaming and cannot undo a remote action. `sinete-tasks` is
written to upload content to S3, close Merkle checkpoints stamped by an
RFC 3161 TSA and export events to an OpenTelemetry collector, but no process
runs it yet.

Audit events (`sinete_core::audit::AuditEvent`) implement neither `Debug`,
`Display` nor `Serialize`, so they cannot be logged by mistake. Telemetry
(spans, metrics) goes through `tracing` and never carries audit data or
personal data.

## Configuration

One file, `sinete.toml`, named by `--config` or `SINETE_CONFIG`; a named file
must exist. Keys that more than one process reads are at the top level, once:
`public_origin` (the installation's one HTTPS origin, whose host is the WebAuthn
relying party id), `[login]` (the OIDC policy file and the provider's CA bundle)
and `[unsafe]` (every switch that weakens a security property, all off, a
warning at start for each that is on). `[vault]`, `[edge]` and `[console]` hold
only what their process reads. A key that is not listed is refused as an unknown
field, including a key an earlier release had. There is no version in any
configuration file, path, name or token, and no compatibility path: an old shape
is refused, not translated (decision record P8 and P9). The server crates read
three environment variables, `RUST_LOG`, `SINETE_CONFIG` and `SINETE_LOG_FORMAT`;
none carries a path or switches a behaviour. See the
[upgrade guide](upgrade.md).

## Deployment

One binary, one image:

- **Single container**: `sinete all` runs the three processes as separate
  child processes. For small offices and testing.
- **Kubernetes**: each process is its own Deployment; vault and edge in one
  namespace, console in another, NetworkPolicy between them. Postgres with a
  synchronous replica. The Custody chart runs two Vault replicas and one
  Console by default, and only the Vault (and the policy Job) may reach the
  identity provider.

## Further reading

- [Threat model](threat-model.md) and [threat model v2](threat-model-v2.md)
- [Architecture decision records](adr/) and the [plans](plans/)
- [Upgrading](upgrade.md)
