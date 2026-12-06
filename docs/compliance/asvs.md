# OWASP ASVS 5.0, level 3

Target: [OWASP Application Security Verification Standard
5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0) level 3, for the console
(the only component with a browser UI), plus the vault and edge APIs where a
chapter applies to them.

This is a mapping at **section** level to where each control lives, with
explicit gaps. It is not an audit: no requirement is "passed" until a
reviewer checks it against its requirement text. Section names follow ASVS
5.0.0; check requirement ids against the published release before citing
them.

Status: **Implemented** (code and tests exist), **Partial**, **Gap**, **N/A**.

## V1 Encoding and Sanitization

| Section | Status | Where |
|---|---|---|
| Output encoding (HTML) | Implemented | Maud escapes by default (`crates/sinete-custody-console/src/ui.rs`); `crates/sinete-custody-console/tests/markup_guards.rs` checks no unescaped output and no inline style or event handlers. The old console's page-level escaping tests were removed with it |
| Injection (SQL) | Implemented | sqlx bound parameters only (`crates/sinete-db/src/`, `crates/sinete-custody-console/src/store.rs`) |
| Injection (OS command, LDAP, XPath) | N/A | No shell, LDAP or XPath |
| Safe deserialization | Implemented | `serde(deny_unknown_fields)` on every config; strict canonical decoders (`sinete_core::audit::decode`, `change::decode`) with garbage tests |
| Memory-safe string handling | Implemented | Rust, `unsafe` forbidden outside FFI crates |

## V2 Validation and Business Logic

| Section | Status | Where |
|---|---|---|
| Input validation | Implemented | Typed ids and CHECK constraints in migrations (`crates/sinete-db/migrations/`); pack and config validation (`sinete_packs::packs`, `sinete_vault::config::Config::validate`) |
| Business logic security | Implemented | Quorum approval of A1 usage proposals (`sinete_custody_console::approvals`; the vault verifies with `sinete_core::webauthn::verify_quorum`), base version check, fail-closed ledger append (`sinete_db::ledger`). The generic quorum approval of rule, certificate-import and content-access changes had only the removed workspace console as a client and is no longer present in any console (the vault still accepts those change kinds) |
| Anti-automation | Gap | The password login rate limit went with the removed workspace console; custody sign-in is OIDC only and relies on the identity provider. No rate limit per user on the edge proxy or the signing path |

## V3 Web Frontend Security

| Section | Status | Where |
|---|---|---|
| Security headers, CSP | Implemented | `harden_response` and `page_headers` in `crates/sinete-custody-console/src/http.rs`; tests `the_content_policy_never_allows_inline_or_eval_code`, `hardening_headers_are_on_every_response_of_an_https_console` |
| Cookie setup | Implemented | `__Host-` cookie, `Secure`, `HttpOnly`, `SameSite=Strict` (`crates/sinete-custody-console/src/auth.rs`) |
| Cross-origin requests, CSRF | Partial | Exact `Origin` check and `Sec-Fetch-Site` refusal (`auth.rs`, `http.rs`); tests `a_cross_origin_post_is_refused_by_the_origin_check`, `a_cross_site_post_is_refused_by_fetch_metadata_despite_the_right_origin`. **Gap**: the custody console has no CSRF synchronizer token (the old console had one) |
| Third-party content | Implemented | Scripts and styles served from the console's own origin under a CSP of `default-src 'none'; script-src 'self'; style-src 'self'`. The old console's pinned-hash check of vendored htmx and fonts is no longer present |
| Browser origin separation | Partial | Console on its own origin; **gap**: edge block page served on portal hosts is self-contained but not reviewed against this section |

## V4 API and Web Service

| Section | Status | Where |
|---|---|---|
| Generic web service security | Implemented | gRPC over mTLS only, per-RPC identity allow list (`sinete_vault::server::authorize`, `tests/mtls_server.rs`) |
| HTTP message structure | Partial | Edge request limits (`max_request_body`, 413), `host_header_must_name_the_app`; **gap**: no review of HTTP request smuggling between browser, edge and portal |
| GraphQL, WebSocket | N/A | Not used |

## V5 File Handling

| Section | Status | Where |
|---|---|---|
| File upload | Implemented | PKCS#12 import only: size limit `max_pfx_bytes`, MAC required, algorithm allow list (`sinete_core::pkcs12`; `file_without_mac_is_rejected`) |
| File storage and download | Partial | Session content encrypted per object (`sinete_portal::content`), S3 keys built server-side; **gap**: report export (`ReportExported`) not built yet |

## V6 Authentication

| Section | Status | Where |
|---|---|---|
| Documentation | Implemented | ADR 0006 (describes the removed password and TOTP login), `crates/sinete-custody-console/src/oidc_routes.rs` |
| Password security | N/A | The custody console has no password login. The Argon2id password and TOTP login existed only in the removed workspace console |
| General authentication security | Implemented | Sign-in is delegated to the OIDC provider; the custody console records admissions in the ledger. The old console's login rate limit is no longer present |
| Factor lifecycle and recovery | **Gap** | No self-service recovery or passkey revocation flow reviewed; break-glass account (ADR 0006) not built |
| Multi-factor | Implemented | Passkeys with UV required for approvals (`crates/sinete-custody-console/src/webauthn.rs`). TOTP existed only in the removed workspace console and is no longer present |
| Out-of-band | N/A | No SMS or e-mail factors (by design) |
| Cryptographic authentication | Implemented | WebAuthn ES256, counter check, attestation "none" (`crates/sinete-custody-console/src/webauthn.rs`); device mTLS on the edge (`sinete_portal::identity`) |
| Authentication with an IdP | Implemented | OIDC with PKCE S256, nonce, `iss`/`aud`/`azp`, alg allow list, `amr`/`acr` step-up (`crates/sinete-custody-console/src/oidc.rs`, `src/oidc/`) |

## V7 Session Management

| Section | Status | Where |
|---|---|---|
| Fundamental session security | Implemented | Opaque random id, stored as SHA-256 (`crates/sinete-custody-console/src/store.rs`, table `custody.console_sessions`) |
| Session timeout | Partial | Absolute expiry per session (`expires_at` in `custody.console_sessions`). **Gap**: no idle timeout; the old console's idle and absolute timeout settings are no longer present |
| Session termination | Partial | Logout and id rotation on privilege change; **gap**: "log out all sessions" and termination on account disable not verified |
| Defenses against session abuse | Partial | `SameSite=Strict`, exact `Origin` check, session rotation. No CSRF synchronizer token in the custody console |
| Federated re-authentication | Partial | `max_auth_age_secs`; ADR 0005 `auth.age_minutes` in policies; **gap**: forced re-authentication before approvals not specified |

## V8 Authorization

| Section | Status | Where |
|---|---|---|
| Documentation | Implemented | ADR 0005, `policy/sinete.cedarschema` |
| General authorization design | Implemented | Cedar deny by default, errors deny (`sinete_core::policy`; `certificate_outside_the_grant_is_denied`, `denied_policy_returns_permission_denied_and_records_policy_denied`) |
| Operation-level authorization | Implemented | Vault re-verifies sessions and quorum itself; content access needs a second person |
| Other authorization considerations | **Gap** | Console-managed admin groups and passkeys are trusted by the vault (threat model, residual risk 1) |

## V9 Self-contained Tokens

| Section | Status | Where |
|---|---|---|
| Token source and integrity | Implemented | ID tokens: RS256/ES256 only, JWKS, no `none`/HMAC (`crates/sinete-custody-console/src/oidc.rs`) |
| Token content | Implemented | `exp`, `nbf`, `iat`, `aud`, `nonce` checks |
| Sinete session tokens | **Gap** | Production `SessionVerifier` not wired (`sinete_vault::session`); format not decided |

## V10 OAuth and OIDC

| Section | Status | Where |
|---|---|---|
| Client | Implemented | Code flow + PKCE, state in constant time, pre-auth cookie (`crates/sinete-custody-console/src/oidc.rs`) |
| Resource server, authorization server | N/A | Sinete is only an OIDC client |
| Consent | N/A | — |

## V11 Cryptography

| Section | Status | Where |
|---|---|---|
| Inventory and documentation | Partial | Module docs (`crypto.rs`, `sealed_kek.rs`, `pki.rs`, `tsa.rs`, `merkle.rs`); **gap**: no single crypto inventory document |
| Secure implementation | Implemented | aws-lc-rs only (`deny.toml` bans `openssl`/`ring`); own Shamir with constant-time field arithmetic (`shamir.rs`) |
| Encryption algorithms | Implemented | AES-256-GCM with AAD; wrong-key and wrong-AAD tests (`crypto.rs`, `content.rs`) |
| Hashing | Implemented | SHA-256 chain, domain-separated Merkle (`leaves_and_nodes_are_domain_separated`) |
| Random values | Implemented | System CSPRNG for keys, nonces, ids |
| Public key cryptography | Implemented | ECDSA P-256, RSA ≥ 2048; RSA-PSS and SHA-1 rejected for TSA |
| In-use data | Partial | `zeroize`/`secrecy`; **gap**: `p12-keystore` keeps unzeroized copies (documented in `pkcs12.rs`); unsealed KEK in memory |

## V12 Secure Communication

| Section | Status | Where |
|---|---|---|
| General TLS | Implemented | TLS 1.3 internally (`pki.rs`), TLS 1.2+ outbound (`sinete_tasks::http`) |
| HTTPS with external services | Implemented | Verified roots for S3, TSA, OTLP, OIDC, portals (`upstream_roots`) |
| Service-to-service | Partial | mTLS edge/console ↔ vault, verified TLS to Postgres; the custody console serves native TLS or sits behind the custody gateway (`deploy/custody-gateway/`) |

## V13 Configuration

| Section | Status | Where |
|---|---|---|
| Documentation | Implemented | Config module docs, `deploy/helm/sinete-custody/README.md`, `deploy/custody-gateway/README.md` |
| Backend communication configuration | Implemented | Per-process Postgres roles (`20261127000001_roles.sql`), secrets from files |
| Secret management | Partial | Files from Kubernetes Secrets, no secrets inline; **gap**: no HSM/KMS integration yet (sealed file only) |
| Unintended information leakage | Implemented | No `Debug` on audit types, redacted secret `Debug` (`destination_debug_hides_header_values`) |
| Dependencies and build | Implemented | `cargo deny`, pinned actions, SBOM, signed images (`docs/ci.md`) |

## V14 Data Protection

| Section | Status | Where |
|---|---|---|
| Documentation | Implemented | `docs/compliance/lgpd.md` |
| General data protection | Implemented | Envelope encryption, content encrypted, masking on export (`sinete_tasks::mask`) |
| Client-side data | Implemented | Nothing sensitive in the browser beyond the session cookie |
| Deletion | **Gap** | Certificates and ledger are never deleted; crypto-erase not built (see `lgpd.md`) |

## V15 Secure Coding and Architecture

| Section | Status | Where |
|---|---|---|
| Documentation, architecture | Implemented | `docs/architecture.md`, ADRs, threat model |
| Security architecture and dependencies | Implemented | Three processes on security boundaries; Apache/AGPL split checked |
| Defensive coding | Implemented | No `unwrap`/`panic` outside tests (clippy config), `unsafe` forbidden |
| Safe concurrency | Implemented | Advisory locks per task (`advisory_locks_have_one_owner`), head-row lock for the ledger |

## V16 Security Logging and Error Handling

| Section | Status | Where |
|---|---|---|
| Documentation | Implemented | `docs/architecture.md` ("The ledger"), `deploy/observability/` |
| General logging | Implemented | Audit events only to the ledger (type system), telemetry without personal data |
| Security events | Implemented | Logins, failures, searches, content reads, changes, uses and denials are ledger events |
| Log protection | Implemented | Insert-only tables with triggers (`ledger_entries_reject_update_delete_truncate_even_for_the_owner`), checkpoints with TSA in S3 Object Lock, verification (`forged_signature_and_token_are_reported`) |
| Error handling | Implemented | Fail closed when the ledger append fails (`failing_recorder_blocks_forwarding`) |

## V17 WebRTC

N/A: not used.

## Gaps (summary)

1. Authentication factor lifecycle and recovery, break-glass account (V6).
2. Production session token format and verifier (V9).
3. Admin identities trusted from the console (V8; threat model risk 1).
4. Per-user rate limits on the edge and signing path (V2).
5. Console TLS on the pod network (V12), now addressed by the custody console's native TLS and the gateway; re-review.
6. CSRF synchronizer token and idle session timeout, present in the removed workspace console and not in the custody console (V3, V7).
7. Single cryptographic inventory; HSM/KMS (V11, V13).
8. Deletion and crypto-erase (V14).
9. HTTP smuggling review of the proxy (V4).
10. No independent verification of any section yet: a level 3 claim needs a
   reviewer walking every requirement.
