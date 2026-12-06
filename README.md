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
