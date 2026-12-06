# Architecture

## Goal

Companies and accounting offices hold many A1 certificates (e-CNPJ, e-CPF)
and share them among staff. Sinete keeps every private key on the server,
decides each use by policy, and records everything each person did with each
certificate.

## Three ways in, one door

| Path | Used by | What the vault knows for sure | Phase |
|---|---|---|---|
| Proxy | Browser: e-CAC, gov.br, SEFAZ, eSocial | User, device, and the portal host, verified by the edge itself | 2 |
| Token | Desktop programs through KSP or PKCS#11 | User, attested device, calling program (hash, Authenticode publisher) | 4 |
| API | ERP, legal systems | Calling service and the whole document | 5 |

All three signing paths are meant to enter through the **edge** (today only
the proxy path exists). The signing gRPC
interface accepts only authorized internal identities over mTLS.

For A1 inventory, a single-origin Custody deployment exposes an HTTPS gateway.
It routes the Console UI and the upload form under one hostname. The gateway
streams upload requests to the private Custody listener using its client
certificate. The Console uses a separate client identity to delete a
certificate. The gateway and browser UI are trusted during import.
See the [Custody decision](adr/0009-integrated-installation.md).

## Processes

| Process | Does | Never does |
|---|---|---|
| `sinete vault` | Holds keys (envelope encryption, KEK in HSM/KMS), evaluates Cedar policies, signs hashes, verifies WebAuthn quorum on changes | Talk to PCs or portals |
| `sinete edge` | TLS proxy to portals, device sessions, asks the vault to sign TLS client handshakes | Hold keys |
| `sinete console` | Admin UI and downloads (server-rendered with Maud and axum, small plain JavaScript files, no HTMX), OIDC SSO. Started only when `[console]` is configured; there is one console profile | Hold keys or change policy without an admin's passkey signature |

## Crates

| Crate | Role |
|---|---|
| `sinete-core` | Domain types, audit events, ledger chain, crypto primitives (Apache-2.0) |
| `sinete-proto` | Generated gRPC code (Apache-2.0) |
| `sinete-packs` | Country packs and the application registry |
| `sinete-keys` | The only server crate that loads or uses certificate private keys: KEK slot, imported A1 certificates, signing |
| `sinete-rc2-ffi` | RC2-40 decryption for legacy PKCS#12, used by `sinete-keys` |
| `sinete-db` | Migrations, per-process roles, ledger store |
| `sinete-vault` | The `vault` process |
| `sinete-portal` | The `edge` process |
| `sinete-site` | The `console` process |
| `sinete-tasks` | Upload, checkpoint, export and verify tasks; not run by any process yet |
| `sinete` | The binary and CLI |
| `sinete-agent`, `sinete-agent-ui`, `sinete-ksp`, `sinete-pkcs11` | PC side (Apache-2.0) |

`crates/sinete/tests/boundaries.rs` pins every dependency between workspace
crates. The proposed next architecture is in ADRs 0011 to 0014 and in
[`plans/`](plans/); it is not described here.

## State

- **Postgres** holds all state: metadata, policies, sessions, queues, and the
  ledger. Each process has its own role; ledger tables are insert-only.
- **S3 with Object Lock** (compliance mode) holds encrypted session content,
  signed checkpoints and backups.
- No local disk, no Redis, no Kafka.

## The ledger

Every audit event is linked into a hash chain
(`sinete_core::ledger`) inside the same Postgres transaction as the action it
records. If the commit fails, the action does not happen: the vault returns
no signature and the edge forwards no request. `sinete-tasks` is written to
upload content to S3, close Merkle checkpoints stamped by an RFC 3161 TSA and
export events to an OpenTelemetry collector, but no process runs it yet.

Audit events (`sinete_core::audit::AuditEvent`) implement neither `Debug`,
`Display` nor `Serialize`, so they cannot be logged by mistake. Telemetry
(spans, metrics) goes through `tracing` and never carries audit data or
personal data.

## Deployment

One binary, one image:

- **Single container**: `sinete all` runs the three processes as separate
  child processes. For small offices and testing.
- **Kubernetes**: each process is its own Deployment; vault and edge in one
  namespace, console in another, NetworkPolicy between them. Postgres with a
  synchronous replica.

## Further reading

- [Threat model](threat-model.md)
- [Architecture decision records](adr/)
