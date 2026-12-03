# ISO/IEC 27001:2022 Annex A (short mapping)

Which Annex A controls (ISO/IEC 27002:2022 numbering) the product helps an
organization meet, and where. Most organizational, people and physical
controls are the operator's responsibility and are not listed.

| Control | Sinete support | Where |
|---|---|---|
| 5.15 Access control | Cedar policies, deny by default, per certificate and application | `sinete_core::policy`, ADR 0005 |
| 5.16 Identity management | Console users, OIDC `(iss, sub)`, no identity by e-mail | `sinete_console::auth` |
| 5.17 Authentication information | Argon2id, TOTP sealed by the KEK, passkeys | `auth/password.rs`, `auth/totp.rs` |
| 5.18 Access rights | Grants and rules changed only with quorum approval | `sinete_console::approvals`, `sinete_core::change` |
| 5.28 Collection of evidence | Hash-chained ledger, TSA checkpoints, S3 Object Lock, offline verification | `sinete_core::ledger`, `sinete_tasks::checkpoint`, `verify`, `bundle` |
| 5.33 Protection of records | Insert-only tables with triggers, Object Lock compliance mode | `crates/sinete-db/migrations/` |
| 5.34 Privacy and PII | Masking on export, encrypted content, LGPD mapping | `sinete_tasks::mask`, [lgpd.md](lgpd.md) |
| 8.2 Privileged access rights | Admin role only by local membership; quorum; break-glass (planned) | ADR 0006 |
| 8.3 Information access restriction | Per-process database roles; content access with a second person | `20261127000001_roles.sql` |
| 8.5 Secure authentication | Passkeys, MFA always, step-up for SSO | ADR 0006 |
| 8.9 Configuration management | Strict config parsing, secure defaults, Helm chart | `deny_unknown_fields`, `deploy/helm/sinete` |
| 8.12 Data leakage prevention | Audit types cannot be logged; secrets redacted | `sinete_core::audit` |
| 8.15 Logging | Every use, denial, login, search, read and change in the ledger | `docs/architecture.md` |
| 8.16 Monitoring activities | OTLP export, alert rules, dashboard | `deploy/observability/` |
| 8.20 / 8.22 Network security, segregation | Three processes, mTLS, NetworkPolicies, data/control plane namespaces | `sinete_core::pki`, chart |
| 8.24 Use of cryptography | aws-lc-rs, envelope encryption, Shamir-sealed KEK, TLS 1.3 internal | `crypto.rs`, `sealed_kek.rs` |
| 8.25–8.29 Secure development and testing | CI with clippy, tests, `cargo deny`, CodeQL, Scorecard, zizmor | `docs/ci.md` |
| 8.28 Secure coding | No `unsafe`, no panics outside tests | `AGENTS.md` |
| 8.30 Outsourced development | Signed images, provenance, SBOM | `docs/ci.md` |
| 8.32 Change management | Quorum-approved changes with base version | `sinete_core::change` |
| 8.13 Information backup | Postgres synchronous standby; S3 for content and checkpoints | Chart `cnpg`; ADR 0003 |
| 8.14 Redundancy | ≥ 2 replicas per process, zone spread, PDBs | Chart |

## Gaps

1. 5.17 / 8.5: authenticator recovery and break-glass not built.
2. 8.24: no HSM/KMS key custody yet (sealed file only); checkpoint and
   company CA keys in process memory or files.
3. 8.13: no backup and restore procedure for Postgres documented with the
   chart (CNPG backup left to the operator).
4. 8.16: no process metrics (`/metrics`).
5. 5.33 vs. 5.34: immutable records conflict with deletion requests; see
   the crypto-erase gaps in [lgpd.md](lgpd.md).
6. 8.18 Use of privileged utility programs: the `operator` identity (CLI)
   has no per-person attribution in the ledger yet.
