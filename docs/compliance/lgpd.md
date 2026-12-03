# LGPD (Lei nº 13.709/2018)

How Sinete handles personal data, for the controller (the customer: company
or accounting office) and for Sinete's operator role when it is run as a
service. This is engineering documentation, not legal advice; each
organization's DPO (encarregado) decides the legal bases and retention.

## Roles

- **Controller** (controlador): the organization that runs Sinete and
  decides who uses which certificate.
- **Operator** (operador): whoever hosts Sinete for the organization
  (the organization itself, or a provider).
- **Data subjects** (titulares): certificate holders (e-CPF holders, legal
  representatives of e-CNPJ), staff who use certificates, console users,
  and people whose data appears in recorded portal sessions.

## Data inventory

| Data | Where | Whose | Protection |
|---|---|---|---|
| Certificate holder name, CPF/CNPJ (`holder_name`, `holder_document`), certificate chain | `certificates` (Postgres) | Holder | Console reads metadata only; never deleted (trigger) |
| Private key of the certificate | `certificates.envelope_*` | Holder | AES-256-GCM per-certificate DEK, wrapped by the KEK outside the database; console cannot read the columns |
| Console users: e-mail, display name, password hash, TOTP secret, passkey public keys, SSO `(iss, sub)` | `console_users`, `console_totp`, `console_webauthn_credentials`, `console_sso_identities` | Staff | Argon2id; TOTP sealed with the KEK; passkeys are public keys |
| Sessions, login failures | `console_sessions` (hashed ids), `console_login_failures` (hashed keys) | Staff | Short-lived |
| Audit events: actor id, device id, source IP, application, host, request path, method, status, sizes, file names, approval data | `ledger_entries` (Postgres), `export_outbox`, exported to OTLP destinations | Staff, holders | Hash chain, insert-only; masking per OTLP destination (`sinete_tasks::mask`) |
| Recorded portal content: request and response bodies of proxied sessions (may include tax data of third parties, login forms) | `content_staging` → S3 with Object Lock | Anyone in the content | Per-session DEK, AES-256-GCM; access only with a second person's approval; every read recorded |
| Checkpoints (hashes, signatures, TSA tokens) | `ledger_checkpoints`, S3 | — | No personal data |
| Process logs (telemetry) | stderr → cluster logging | — | No audit data or personal data by design (`AGENTS.md`) |

Telemetry and logs carry no audit or personal data. User ids
(`user:<slug>`) are chosen by the organization; prefer opaque slugs over
names or CPF so the ledger holds pseudonyms.

## Purposes and legal bases (art. 7)

| Processing | Purpose | Suggested basis |
|---|---|---|
| Custody of certificates and keys | Provide the service of signing on the holder's behalf | Art. 7, V (contract) with the holder; or II (legal or regulatory obligation) for tax obligations performed with the certificate |
| Policy decisions and the audit ledger | Prove who used which certificate, when and why; security | Art. 7, II (obligations to keep records, e.g. tax and labor rules), IX (legitimate interest in security and fraud prevention, with a balancing test); art. 7, VI (regular exercise of rights in proceedings) |
| Recording of portal content | Evidence of what was done in the portal on behalf of the holder | Art. 7, IX or VI; needs a documented legitimate-interest assessment because third-party data is captured |
| Console accounts and authentication | Access control | Art. 7, V or IX |
| Export to SIEM/SOC | Security monitoring | Art. 7, IX; masking `standard` or `strict` for third-party SOCs |

No sensitive data (art. 11) is processed by design; recorded portal content
may contain it incidentally (e.g. health data in eSocial), which is a reason
to keep content access under quorum.

## Retention

| Data | Default | Mechanism |
|---|---|---|
| Ledger entries | Kept for the life of the installation | Insert-only by design; required for chain verification |
| Recorded content in S3 | Object Lock retention set per deployment (compliance mode: cannot be shortened) | `sinete_tasks::upload` sets retain-until = now + retention |
| Checkpoints in S3 | Object Lock, same retention as content or longer | `sinete_tasks::checkpoint` |
| Certificates | Never deleted; revoked certificates stay as metadata | `certificates_guard` trigger |
| Console sessions, OIDC pre-auth, login failures | Minutes to hours | Deleted on expiry |
| OTLP destinations | Whatever the destination's retention is | Outside Sinete |

Choose the S3 retention with the DPO before going live: compliance mode
cannot be undone, and records kept beyond their purpose violate art. 15–16.
Tax rules (e.g. five years from the tax event, CTN art. 173/174) are a common
reference for the evidence period.

## Data subject requests (art. 18)

| Right | How | Limits |
|---|---|---|
| Confirmation and access (I, II) | Console history search by actor or certificate; report export (planned) | Searching is itself a ledger event |
| Correction (III) | Console users: edit in the console. Certificate data comes from the certificate itself; re-import a new certificate | The ledger is never edited; corrections are new events |
| Anonymization, blocking, deletion (IV, VI) | Disable the console user; revoke the certificate; crypto-erase content (below) | Ledger entries and certificate metadata are kept on the bases above (art. 16, I and II); answer with the legal basis for keeping them |
| Portability (V) | Export of the history for the subject (planned) | — |
| Information about sharing (VII) | List of OTLP destinations and S3 provider in the record of processing | — |
| Review of automated decisions (art. 20) | Policy denials name the rule (`reason`, `policies`); the console shows the rule | Rules are written by people; there is no profiling |

Requests are handled by the controller; Sinete provides the search and
export. Each request handled should itself be recorded (a `ReportExported`
or `HistorySearched` event exists already).

## Crypto-erase

What exists today:

- **Recorded content.** Every session has its own DEK, wrapped by the audit
  KEK and stored in the header of each S3 object. The objects are under
  Object Lock and cannot be deleted before their retention ends.
  Retiring an audit KEK version (`SealedFileKek::retire`) makes every
  object wrapped by that version unreadable: erasure for a whole period,
  not for one person.
- **Private keys.** Destroying the KEK version that wraps a certificate's
  DEK makes that key unrecoverable from backups; for one certificate,
  revocation keeps the envelope (immutable by trigger).

What is missing (gaps):

1. Per-subject or per-session crypto-erase: the session DEK is stored only
   inside locked objects, so it cannot be destroyed separately. A design
   that keeps wrapped DEKs in a deletable table (and only ciphertext in S3)
   would allow it.
2. Erasure of a single certificate's envelope after revocation (the guard
   trigger forbids it today).
3. Pseudonymization of actors in the ledger after an employee leaves
   (actor ids are in the hashed payload and cannot change; only the
   mapping from id to person can be deleted).
4. Report and portability export are not built.

## Security measures (art. 46–49)

Envelope encryption with KEK outside the database, Shamir-sealed KEK,
per-process database roles, mTLS between processes, passkey quorum for
sensitive changes, tamper-evident ledger with TSA checkpoints, encrypted
content, masking for third-party collectors. Details:
[threat model](../threat-model.md), [ASVS mapping](asvs.md).

## Incident response (art. 48)

The ledger and its OTLP export give the timeline needed for the ANPD
communication (Resolução CD/ANPD nº 15/2024: three working days). Alerts in
`deploy/observability/alerts/` cover chain verification failures, repeated
blocks and out-of-pattern use.

## Gaps

1. Crypto-erase per subject or session (above).
2. Retention configuration is per deployment and not enforced by Sinete for
   the ledger.
3. No built-in record of processing activities (ROPA) export.
4. Report/portability export for data subjects.
5. Legitimate-interest assessment template for portal content recording.
6. Masking is pattern-based (CPF, CNPJ, paths); names and e-mails in free
   text are not detected.
