# Sinete

Central vault for digital certificates. The private key is imported once,
stays encrypted on the server and never reaches the user's computer. Every
use is decided by policy (who, which certificate, on which site, when) and
recorded in a tamper-evident history.

Sinete starts with ICP-Brasil A1 certificates on e-CAC, gov.br, SEFAZ and
eSocial. The core knows nothing about any country: each country is a data
pack in `packs/`.

**Try the local lab.** The Docker Compose lab includes Keycloak SSO, a
certificate inventory with direct A1 upload to the vault, scoped history
and a client download page. See the [local setup](deploy/local-sso/README.md).
The desktop release pipeline packages previews for macOS Apple Silicon and
Windows x64. Starting with alpha.3, the archives also include the
`sinete-agent portal` command. An admitted SSO user pairs a provisioned
computer and uses the published grant for a specific A1 version and portal.
The desktop preview UI uses simulated data. Each government portal still
needs interoperability testing with its own certificate and account.
See [binary releases](docs/releases.md).

**Install Custody with one public hostname.** A single HTTPS gateway serves the
console, sends sign-in (SSO) and A1 uploads to the Vault, and the console reads
who is signed in from the Vault over private mTLS. The
gateway can read the PFX and its password during import. Use the
[Compose deployment](deploy/custody-gateway/) or the
[Kubernetes chart](deploy/helm/sinete-custody/). This profile requires a build
from this source tree. The alpha.1 binaries support the separate-origin flow.

## How it works

Three processes from one binary:

| Process | Role | Holds keys |
|---|---|---|
| `sinete vault` | Keys, Cedar policies, signing; SSO sign-in, sessions and the SSO policy; records its own events | yes, only one |
| `sinete edge` | TLS proxy to portals, token relay, signing API; the only process exposed to PCs | no |
| `sinete console` | Custody console: admin UI and client downloads. It holds no login code and learns who is signed in by asking the Vault. Starts only when `[console]` is configured | no |

All state lives in **Postgres** (including the insert-only, hash-chained
ledger) and **S3** with Object Lock (session content, checkpoints, backups).
The same image runs as a single container or replicated on Kubernetes.

For the paired desktop command, see the [agent setup](crates/sinete-agent/README.md).
An operator supplies the device mTLS identity, trusted CAs and an allowed
portal. The optional browser mode uses an isolated Chromium profile.

See [docs/architecture.md](docs/architecture.md) and the decisions in
[docs/adr](docs/adr).

## Configuration

One file, `sinete.toml`, named by `--config` or `SINETE_CONFIG` (a named file
must exist; without either, `sinete.toml` in the working directory is read if it
exists). The keys that more than one process reads are at the top level, once:

- `public_origin`, the installation's one public HTTPS origin. The WebAuthn
  relying party id is its host.
- `[login]`, the OIDC policy file (`policy_file`) and the identity provider's CA
  bundle (`ca_file`).
- `[unsafe]`, every switch that weakens a security property:
  `database_tls_disabled` and `private_idp_addresses`.
  All are off, and each one that is on is logged as a warning at start.

`[vault]`, `[edge]` and `[console]` hold only what their process reads. A key
that is not listed is refused as an unknown field, and so is a key that an
earlier release had. The binary reads three environment
variables, `SINETE_CONFIG`, `SINETE_LOG_FORMAT` (`text` or `json`) and
`RUST_LOG`; none carries a path or switches a behaviour. The doc comments of
the configuration types and of
[`crates/sinete-vault/src/config.rs`](crates/sinete-vault/src/config.rs) are the
reference.

## Upgrading

Every key, variable and chart value removed or renamed, from this release and
from the one before it:

| Was | Now |
|---|---|
| `console.origin`, `vault.custody.console_origin`, `vault.custody.public_origin` | top-level `public_origin` |
| `console.vault_origin` and the two-hostname mode | removed; the Vault is served on `public_origin` |
| `vault.approvals.rp_id`, `vault.approvals.origins` | removed; the relying party id is the host of `public_origin`, its only origin is `public_origin` |
| `vault.custody.oidc_config_file`, `vault.custody.oidc_ca_file` | top-level `[login]` `policy_file`, `ca_file` |
| env `SINETE_VAULT_OIDC_CONFIG`, `SINETE_VAULT_OIDC_CA_FILE` | removed; use `[login]` |
| `vault.custody.allow_private_addresses` | `[unsafe] private_idp_addresses` |
| `database.disable_tls_for_local_dev`, `vault.database.disable_tls_for_local_dev`, `vault.custody.disable_database_tls_for_local_dev` | `[unsafe] database_tls_disabled` (the `--disable-tls-for-local-dev` option of the owner commands stays) |
| env `SINETE_VAULT_CUSTODY_DB_DISABLE_TLS_FOR_LOCAL_DEV` | `[unsafe] database_tls_disabled` |
| `console.allow_insecure_loopback` | removed; the console serves only HTTPS |
| env `SINETE_RELEASE_CACHE_DIR` | `console.release_cache_dir` (an absolute path to an existing directory) |
| env `SINETE_DATABASE_URL_FILE` | removed; pass `--database-url-file` |
| `vault.custody.gateway_client_ca` (optional) | required: the custody listener serves the one origin behind the gateway and requires mTLS |
| `console_services.kek_file` | removed; the console has no audit key |
| `edge.proxy.apps[].legacy_tls` | removed; no connector exists for TLS renegotiation |
| the hidden `sinete init` command | removed |
| OIDC policy file `version = 1` | removed; delete the line (the registration fingerprint of the same policy is unchanged, so an active registration stays valid) |
| OIDC `[provider]` file (static endpoints, `trusted_acr`, inline `client_secret`) | removed; use `[oidc]`, `[admission]`, `[roles]` and `[assurance]`, with `client_secret_file` for a confidential client |
| sample `oidc-v1.toml` | `oidc.toml` |
| `SINETE_LOG_FORMAT` other than `text` or `json` | refused at start |
| `--config` or `SINETE_CONFIG` naming a missing file | refused at start (it used to mean defaults) |
| chart value `vault.oidcAllowPrivateAddresses` | `unsafe.privateIdpAddresses` |
| `console.sso_only`, `console.session_source` | removed (earlier release) |
| chart value `console.sessionSource`, chart value `gateway.loginUpstream`, gateway variable `LOGIN_UPSTREAM`, Compose variable `SINETE_CUSTODY_LOGIN_UPSTREAM` | removed (earlier release) |
| chart `secrets.consoleOidc`, `secrets.consoleOidcCa`, `secrets.consoleOidcClientSecret` | `secrets.oidcPolicy`, `secrets.oidcCa`, `secrets.oidcClientSecret` (earlier release) |
| env `SINETE_CONSOLE_OIDC_CONFIG`, `SINETE_CONSOLE_OIDC_CA_FILE` | `[login]` (earlier release) |
| `/internal/login/v1/session`, `/internal/login/v1/ready`, `/internal/login/v1/approval`, `/internal/login/v1/devices` | `/internal/login/session`, `/internal/login/ready`, `/internal/login/approval`, `/internal/login/devices`. Internal between the Console and the Vault, which are released together. a hand-written `console.custody_gateway.session_url` must now end in `/internal/login/session` |
| gRPC package `sinete.v1` (`/sinete.v1.Vault/Sign` and the other service paths) | package `sinete` (`/sinete.Vault/Sign`). Internal between the Edge, the Console and the Vault, which are released together |
| TLS ALPN `sinete-edge/1` | `sinete-edge`. Update the agent and the server together: an agent that offers the old name is not routed to the Edge |
| agent token prefix `sat1.` | `sat.`. The Vault stores the SHA-256 of the whole token, prefix included, so every token issued before the upgrade stops validating and its agent pairs again (a session lasts 8 hours at most) |
| sign-ins in flight at the upgrade | start again: the sealing label and the associated data of a pending login lost their `v1`, so a login begun before the restart cannot be resumed |
| any key, variable or value in this table that is still in your files | fails as an unknown key or value, with no hint of what replaced it |
| a `public_origin` that is not a lowercase DNS name with a dot (an IP address, `localhost`, a single label, uppercase letters) | refused at start; `*.localhost` names still pass |
| `vault.approvals.required` or `console.usage_approval_quorum` above 10, or the two different when one file holds both (the Vault's default, 2, counts when its table does not set it) | refused at start |
| `vault.database.max_connections` or `vault.custody.database_max_connections` of 0 or above 100 | refused at start |
| `application_ids` (console or Vault) that names an application the pack does not have, or repeats one | refused at start |
| `console.release_cache_dir` that is relative or names a directory that does not exist | refused at start (the Compose profile now sets `/run/sinete/releases`: create `console/releases/` in its state directory) |
| an installation whose active policy revision is 0 | has no sign-in until `activate-policy` runs; there is no configuration that works at revision 0 |

## Development

Everything runs in Docker; nothing else is needed on the host.

```sh
docker compose run --rm dev just check    # fmt, clippy, tests, cargo-deny
docker compose run --rm dev just test
docker compose up -d postgres             # database (used from phase 1)
docker build -t sinete:dev .              # runtime image
```

To run the three processes from the dev container, use
`docker compose run --rm --service-ports dev just run` with a `sinete.toml`
that listens on `0.0.0.0` (see `deploy/sinete.dev.toml`). The development
configuration starts the vault and the edge only. The console needs an
identity provider; to run it, use the Keycloak lab in
[deploy/local-sso](deploy/local-sso/README.md).

If you prefer the host toolchain, `rustup` installs the Rust version pinned
in `rust-toolchain.toml`, and the same `just` recipes work.

## Repository

```
crates/
  sinete-core      shared types, audit events, ledger chain   Apache-2.0
  sinete-db        migrations, roles, ledger store            AGPL-3.0-only
  sinete-proto     internal gRPC contracts                    AGPL-3.0-only
  sinete-vault     vault process                              AGPL-3.0-only
  sinete-portal    edge process                               AGPL-3.0-only
  sinete-site      console process (custody console, no login) AGPL-3.0-only
  sinete-rc2-ffi   legacy PKCS#12 decryption in the vault     AGPL-3.0-only
  sinete           the binary                                 AGPL-3.0-only
  sinete-agent     device agent and paired portal CLI          Apache-2.0
  sinete-agent-ui  agent app, iced (phase 4)                  Apache-2.0
  sinete-ksp       Windows KSP (phase 4)                      Apache-2.0
  sinete-pkcs11    PKCS#11 module (phase 4)                   Apache-2.0
proto/             internal gRPC contracts between processes
packs/             country data packs
deploy/            compose, Helm, observability
docs/              architecture, threat model, ADRs
```

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

AGPL-3.0-only for the server, Apache-2.0 for shared and PC-side code. See
[LICENSE](LICENSE).

Contributions follow the [contributor license agreement](CLA.md). The Sinete
name and logo follow the [trademark policy](TRADEMARKS.md). Ryro can license
the server under other terms to an organization that cannot meet the AGPL.
