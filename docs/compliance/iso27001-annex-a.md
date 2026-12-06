# ISO/IEC 27001:2022 Annex A (short mapping)

Which Annex A controls (ISO/IEC 27002:2022 numbering) the product helps an
organization meet, and where. Most organizational, people and physical
controls are the operator's responsibility and are not listed.

| Control | Sinete support | Where |
|---|---|---|
| 5.15 Access control | Cedar policies, deny by default, per certificate and application | `sinete_core::policy`, ADR 0005 |
| 5.16 Identity management | Console users, OIDC `(iss, sub)`, no identity by e-mail | `sinete_custody_console::oidc`, `user_id.rs` |
| 5.17 Authentication information | Passkeys for approvals; sign-in by the OIDC provider. Argon2id passwords and TOTP existed only in the removed workspace console and are no longer present | `sinete_custody_console::webauthn` |
| 5.18 Access rights | A1 usage proposals applied only with quorum approval. The generic approval of rule, certificate and content-access changes has no client since the workspace console was removed (the vault still enforces quorum on those change kinds) | `sinete_custody_console::approvals`, `sinete_core::change` |
| 5.28 Collection of evidence | Hash-chained ledger, TSA checkpoints, S3 Object Lock, offline verification | `sinete_core::ledger`, `sinete_tasks::checkpoint`, `verify`, `bundle` |
| 5.33 Protection of records | Insert-only tables with triggers, Object Lock compliance mode | `crates/sinete-db/migrations/` |
| 5.34 Privacy and PII | Masking on export, encrypted content, LGPD mapping | `sinete_tasks::mask`, [lgpd.md](lgpd.md) |
| 8.2 Privileged access rights | Admin role only by local membership; quorum; break-glass (planned) | ADR 0006 |
| 8.3 Information access restriction | Per-process database roles. Content access with a second person and a time box was only in the removed workspace console and is no longer present | `20261127000001_roles.sql` |
| 8.5 Secure authentication | Passkeys, MFA always, step-up for SSO | ADR 0006 |
| 8.9 Configuration management | Strict config parsing, secure defaults, Helm chart | `deny_unknown_fields`, `deploy/helm/sinete-custody` |
| 8.12 Data leakage prevention | Audit types cannot be logged; secrets redacted | `sinete_core::audit` |
| 8.15 Logging | Every use, denial, login, search, read and change in the ledger | `docs/architecture.md` |
| 8.16 Monitoring activities | OTLP export, alert rules, dashboard | `deploy/observability/` |
| 8.20 / 8.22 Network security, segregation | Three processes, mTLS, NetworkPolicies, data/control plane namespaces | `sinete_core::pki`, `deploy/helm/sinete-custody` |
| 8.24 Use of cryptography | aws-lc-rs, envelope encryption, Shamir-sealed KEK, TLS 1.3 internal | `crypto.rs`, `sealed_kek.rs` |
| 8.25–8.29 Secure development and testing | CI with clippy, tests, `cargo deny`, CodeQL, Scorecard, zizmor | `docs/ci.md` |
| 8.28 Secure coding | No `unsafe`, no panics outside tests | `AGENTS.md` |
| 8.30 Outsourced development | Signed images, provenance, SBOM | `docs/ci.md` |
| 8.32 Change management | Quorum-approved changes with base version | `sinete_core::change` |
| 8.13 Information backup | Postgres synchronous standby; S3 for content and checkpoints | ADR 0003. The CloudNativePG cluster of the removed workspace chart is no longer present; the custody chart expects an operator-provided PostgreSQL |
| 8.14 Redundancy | The high-availability settings of the removed workspace chart (CloudNativePG cluster, zone spread, PDBs) are no longer present; replica counts of the custody chart are in its `values.yaml` | `deploy/helm/sinete-custody` |

## Gaps

1. 5.17 / 8.5: authenticator recovery and break-glass not built.
2. 8.24: no HSM/KMS key custody yet (sealed file only); checkpoint and
   company CA keys in process memory or files.
3. 8.13: no backup and restore procedure for Postgres documented with the
   chart (the custody chart expects an operator-provided PostgreSQL).
4. 8.16: no process metrics (`/metrics`).
5. 5.33 vs. 5.34: immutable records conflict with deletion requests; see
   the crypto-erase gaps in [lgpd.md](lgpd.md).
6. 8.18 Use of privileged utility programs: the `operator` identity (CLI)
   has no per-person attribution in the ledger yet.
