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

All three signing paths enter through the **edge**. The signing gRPC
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
| `sinete edge` | TLS proxy to portals, token relay, REST signing API and document assembly (PAdES, XAdES, NF-e) | Hold keys |
| `sinete console` | Admin API and UI (Maud, axum, sqlx, HTMX), OIDC SSO, background tasks, OTLP exporter, TSA checkpoints | Hold keys or change policy without an admin's passkey signature |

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
no signature and the edge forwards no request. After the commit, console
tasks upload content to S3, close Merkle checkpoints stamped by an RFC 3161
TSA, and export events to the customer's OpenTelemetry collector.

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
