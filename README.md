# Sinete

Sinete keeps digital certificate private keys in a central Vault. The Vault
authorizes each use and records it in a tamper-evident ledger.

- Import and manage ICP-Brasil A1 certificates in the Custody Console.
- Sign in with the organization's identity provider, pair a computer, and
  release it from the Console.
- On Windows x64, use authorized A1 certificates from the system certificate
  picker in compatible applications. Each signature is made in the Vault.
  Administrators control native use by organization and grant access per
  certificate.

## Install

**Server.** Deploy Custody with one HTTPS hostname using the
[Compose deployment](deploy/custody-gateway/) or the
[Kubernetes chart](deploy/helm/sinete-custody/). The runtime image is
`ghcr.io/ryro-hq/sinete`. The gateway routes sign-in, A1 upload, pairing and
native signing to the Vault. It can read the PFX and password during import.

**Windows x64.** Download the alpha.9 installer,
`sinete-windows-x86_64-unsigned.msi`, and verify its SHA-256 against the
release's `SHA256SUMS`. Install it as an administrator, then open
**Sinete** from Start under your own account and pair with your organization's
Sinete. The alpha.9 MSI and its payload are unsigned, so expect a SmartScreen
warning. Native certificate support on macOS has yet to ship. See the
[installer guide](deploy/windows-preview/msi/README.md) and
[binary releases](docs/releases.md).

**Local lab.** The [Compose lab](deploy/local-sso/README.md) includes Keycloak
SSO, certificate inventory and direct A1 upload, scoped history and a client
download page.

## How it works

Three processes from one binary:

| Process | Role | Holds keys |
|---|---|---|
| `sinete vault` | Keys, Cedar policies, signing; SSO sign-in, sessions and the SSO policy; records its own events | yes, only one |
| `sinete edge` | Optional TLS proxy to portals, dormant for native use and off by default in the Custody chart | no |
| `sinete console` | Custody console: admin UI and client downloads. It holds no login code and learns who is signed in by asking the Vault. Starts only when `[console]` is configured | no |

All state lives in **Postgres** (including the insert-only, hash-chained
ledger) and **S3** with Object Lock (session content, checkpoints, backups).
The same image runs as a single container or replicated on Kubernetes.

For desktop pairing and device sessions, see the [agent setup](crates/sinete-agent/README.md).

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

The [upgrade guide](docs/upgrade.md) covers the alpha.9 migrations, gateway
routes, native grants and Windows MSI. It also lists changes from earlier releases.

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
  sinete-proto     internal gRPC contracts                    Apache-2.0
  sinete-db        migrations, roles, ledger store            AGPL-3.0-only
  sinete-packs     country packs, application registry        AGPL-3.0-only
  sinete-keys      the only server crate that uses private keys AGPL-3.0-only
  sinete-vault     vault process (keys, sign-in, sessions)    AGPL-3.0-only
  sinete-portal    edge process                               AGPL-3.0-only
  sinete-site      console process (pages, no login code)     AGPL-3.0-only
  sinete-tasks     background tasks (not run by a process yet) AGPL-3.0-only
  sinete-rc2-ffi   legacy PKCS#12 decryption                  AGPL-3.0-only
  sinete           the binary                                 AGPL-3.0-only
  sinete-agent     device agent and pairing CLI               Apache-2.0
  sinete-agent-ui  agent app, iced                  Apache-2.0
  sinete-agent-testkit
                   test support for the agent                 Apache-2.0
  sinete-ksp       Windows native certificate provider                      Apache-2.0
  sinete-pkcs11    PKCS#11 module (phase 4)                   Apache-2.0
proto/             internal gRPC contracts between processes
packs/             country data packs
deploy/            compose, Helm, observability
docs/              architecture, threat model, ADRs
website/           public product site (separate from the Custody Console)
```

See [website/README.md](website/README.md) to build and review the public site.

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

AGPL-3.0-only for the server, Apache-2.0 for shared and PC-side code. See
[LICENSE](LICENSE).

Contributions follow the [contributor license agreement](CLA.md). The Sinete
name and logo follow the [trademark policy](TRADEMARKS.md). Ryro can license
the server under other terms to an organization that cannot meet the AGPL.
