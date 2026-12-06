# Plan 0001: re-modularization

Status: proposed

Checked against: v0.1.0-alpha.5. The plan starts from `main` after pull request 14 (the alpha.5 merge); see section 2.

This is the first implementation step of the architecture v2 decisions (A11, B19). It moves code into the target crates. It does not change behaviour, the protocol, the login flow or tenancy.

Provenance: citations written `path:line` were read in the checkout while editing this version. A citation the author did not open is marked "(from the code survey, not re-read)".

Decisions cited as P<n>, A<n>, B<n> and C<n> are in the [decision record](0000-decision-record.md).

## 1. Goal and rule

Move today's code into the A11 modules so that later steps (the protocol, DPoP, login move, tenancy) land in the right place. Every slice is one pull request and keeps `just ci` green. No slice changes a wire format, a SQL schema, a config key, a CLI flag, a Helm value or a process name. If a slice needs one of those, it is out of this step.

Behaviour-preserving means: the existing tests pass with unchanged assertions (a test may change its `use` paths or its fixture setup, not what it asserts), and the smoke scripts that CI runs pass unchanged. One slice (S4) changes the call shape of a database function; it says so and lists the tests whose setup changes.

Licensing rule (B19): nothing moves from an Apache-2.0 crate into an AGPL-3.0-only crate. Only code that is already AGPL moves into `sinete-keys`.

## 2. Starting point

- Licensing is merged on `main` (B22): ADR 0010, the CLA, the trademark policy and the Apache-2.0 `sinete-proto`. At the alpha.5 tag `docs/adr` stops at `0009-integrated-installation.md` and `crates/sinete-proto/Cargo.toml:4` still says `AGPL-3.0-only`, so the alpha.5 branch does not have them yet.
- The alpha.5 branch is being merged into `main` in pull request 14. This plan starts from `main` after that merge. Unverified: what `main` contains after the merge, and that `sinete-proto` is Apache-2.0 there.
- In the checkout, `git rev-list --count main..HEAD` gave 129 commits. Local `main` (`9583e52`) and `origin/main` (`b1d3725`) are different commits, so the 129 is against the local ref only.
- Other custody branches exist locally (`feat/custody-oidc-policy-v1`, `feat/custody-provider-session-admin`, `feat/custody-single-origin`, `feat/sinete-native-vault`). They touch `sinete-custody-console`, which slices S8 to S9 move or rename. Land or close them first, or the moves conflict. Unverified: their relation to the merged `main`.
- No move starts until `just ci` is green on `main`.

## 3. Target crates and allowed dependencies

### 3.1 Ownership

| Crate | License | Owns |
|---|---|---|
| `sinete-core` | Apache-2.0 | Domain types, audit events, ledger chain, Merkle, TSA parsing, policy, change encoding, WebAuthn verification, internal PKI (until A4 removes it). Also the key and crypto primitives and interfaces, which all stay: `signing.rs`, `pkcs12.rs`, `crypto.rs` (including `LocalKekProvider`), `sealed_kek.rs`, `shamir.rs`. Gains the `KeyProvider` trait (new code). |
| `sinete-proto` | Apache-2.0 (AGPL at the alpha.5 tag, see section 2) | The public protocol. Generated gRPC code today; the protocol later. |
| `sinete-packs` | AGPL-3.0-only for now (C14) | Country pack data and loaders: application registry, certificate profile, trust anchors, portal catalogue. |
| `sinete-keys` | AGPL-3.0-only | The server-side providers, all moved from `sinete-vault` (already AGPL): the imported PKCS#12 provider with its RC2 compatibility, the KEK slot. Later remote signing and pkcs11. Rule: only `sinete-keys` loads or uses certificate private keys on the server (see 3.5). |
| `sinete-db` | AGPL-3.0-only | sqlx migrations, database roles, stores, ledger store, queues, locks. |
| `sinete-portal` | AGPL-3.0-only | The exposed part: connectors, tunnel, recording. Renamed from `sinete-edge`. |
| `sinete-vault` | AGPL-3.0-only | The decisions: rules, quorum, ledger commit, signing orchestration. Later also login, tenants. Runs the tasks (depends on `sinete-tasks`, B19). |
| `sinete-tasks` | AGPL-3.0-only | Periodic tasks, run by the Vault. The dependency edge is added in this step; starting the tasks is not (section 7). |
| `sinete-site` | AGPL-3.0-only | The admin UI. Renamed from `sinete-custody-console`. |
| `sinete` | AGPL-3.0-only | The binary and CLI. |
| `sinete-rc2-ffi` | AGPL-3.0-only | The single FFI crate (PKCS#12 RC2). Used only by `sinete-keys`. |
| `sinete-agent`, `sinete-agent-ui` | Apache-2.0 | PC side. Unchanged. |
| `sinete-ksp`, `sinete-pkcs11` | Apache-2.0 | PC-side crates that would offer certificates to desktop programs. Out of v1 and untouched. This does not concern the `device` and `pkcs11` key providers of the data model, which are implemented later in the Brazil order (B19). |

### 3.2 Today's graph (read from the `Cargo.toml` files)

- `sinete-core`, `sinete-agent`, `sinete-proto` (no sinete deps), `sinete-rc2-ffi`: no sinete dependencies.
- `sinete-db` -> core (`crates/sinete-db/Cargo.toml:16`).
- `sinete-vault` -> core, proto, db, rc2-ffi (`crates/sinete-vault/Cargo.toml:17-20`).
- `sinete-edge` -> core, db, proto (`crates/sinete-edge/Cargo.toml:16-18`).
- `sinete-console` -> core, db, proto (`crates/sinete-console/Cargo.toml:16-18`).
- `sinete-custody-console` -> console, core, db (`crates/sinete-custody-console/Cargo.toml:17-19`).
- `sinete-tasks` -> core, db (`crates/sinete-tasks/Cargo.toml:16-17`).
- `sinete` -> core, vault, edge, console, custody-console, db (`crates/sinete/Cargo.toml:16-21`).
- `sinete-agent-ui` -> agent (`crates/sinete-agent-ui/Cargo.toml:21`).

No Apache-2.0 crate depends on an AGPL crate today. The agent has no dependency on core or proto. No crate depends on `sinete-tasks` (it is listed only as a workspace member and in `[workspace.dependencies]`, `Cargo.toml:15,35`).

### 3.3 Target graph

An arrow means "may depend on". Anything not listed is forbidden.

| Crate | May depend on (sinete crates) |
|---|---|
| `sinete-core` | none |
| `sinete-proto` | none |
| `sinete-packs` | core |
| `sinete-keys` | core, rc2-ffi |
| `sinete-db` | core |
| `sinete-portal` | core, db, proto, packs |
| `sinete-vault` | core, keys, db, proto, packs, tasks |
| `sinete-tasks` | core, db |
| `sinete-site` | core, db (temporary, see below), proto |
| `sinete` | all server crates |
| `sinete-agent` | none |
| `sinete-agent-ui` | agent |

Temporary exceptions, each removed by a later step and listed in the boundary test with a comment:

- `sinete-site` -> `sinete-db`. The custody console reads and writes `custody.*` tables with raw sqlx today (from the code survey, not re-read). Removing this edge is the login move, not this step.
- `sinete-vault`, `sinete-site` and `sinete-portal` all use the gRPC mTLS from `sinete_core::pki` today (`crates/sinete-vault/src/server.rs:34` imports `sinete_core::pki`). A4 replaces it later.

### 3.4 Forbidden edges

1. Any Apache-2.0 crate -> any AGPL crate (core, proto, agent, agent-ui, ksp, pkcs11 must not name `sinete-packs`, `sinete-keys`, `-db`, `-vault`, `-portal`, `-site`, `-tasks`, `-rc2-ffi`). `sinete-packs` is AGPL-3.0-only for now (C14).
2. Any crate except `sinete-vault` and `sinete` -> `sinete-keys`. `sinete-db` must not depend on `sinete-keys` (see S4: `certificates.rs` has to be split).
3. `sinete-portal` -> `sinete-keys`, `-vault`, `-site`, `-tasks`. The exposed part holds no certificate private key and no KEK (B1). It still holds short-lived leaf keys and today's audit content key (section 7).
4. `sinete-site` -> `sinete-vault`, `-portal`, `-keys`, `-tasks`. The site is a client with no power of its own.
5. `sinete-vault` -> `sinete-portal`, `-site`. (The edge to `-tasks` is allowed, B19.)
6. `sinete-db`, `sinete-packs`, `sinete-keys`, `sinete-core` -> anything above them.
7. `sinete-rc2-ffi` -> any sinete crate; only `sinete-keys` may depend on it.
8. No crate -> `sinete-console` after S9.

Test code is covered by the same rules for normal dependencies. A `[dev-dependencies]` edge does not count for rules 2 and 3 only where this plan says so; today none is needed (see 3.5, test helpers).

### 3.5 Private keys and test helpers

Private-key rule (B19): only `sinete-keys` loads or uses certificate private keys on the server. In this step the types `sinete_core::signing::SigningKey` and `sinete_core::pkcs12::ImportedCertificate` stay in `sinete-core`, because they are Apache-2.0 and because `crates/sinete-edge/tests/proxy.rs:41,365` builds a `SigningKey` in a test. The rule is enforced by a source scan (S6): in non-test code, `SigningKey` and `ImportedCertificate`, and calls to the `sinete_core::pkcs12` parser, appear only in `sinete-keys` and in `sinete-core` itself. The plain enums `KeyAlgorithm` and `SignatureAlgorithm` carry no key material and may be named anywhere (`crates/sinete-edge/src/grpc.rs:55` and `crates/sinete-db/src/certificates.rs:25` import `KeyAlgorithm`).

Private keys that are not certificate keys, listed as known exceptions with the step that handles them:

- The checkpoint signing key: `LocalP256Signer` in `crates/sinete-tasks/src/signer.rs:46-48` holds an ECDSA P-256 key in memory; `crates/sinete-tasks/Cargo.toml:18` depends on `aws-lc-rs`. The `CheckpointSigner` trait (`signer.rs:34`) already allows a vault-backed signer. Routing it through `sinete-keys` belongs to the step that wires `sinete-tasks` into the Vault (section 7), not to this one.
- The company CA key: `DevCa` in `crates/sinete-edge/src/ca.rs:4-5` keeps a CA key in memory for development and tests; the doc says production belongs in the vault or an HSM. The per-tenant CA of B2 replaces it in a later step.
- The internal PKI in `sinete-core/src/pki.rs`, until A4.

Test helpers: `LocalKekProvider` stays in `sinete-core` (`crypto.rs`). It is used by tests in `sinete-edge` (`src/content.rs:255-258`, `src/ledger.rs:453,481,538`, `tests/postgres.rs:14`, `tests/proxy.rs:40`), `sinete-db` (`tests/custody_a1_grants.rs:6`, `tests/vault_stores.rs:18`), `sinete-vault` (`tests/vault_service.rs:21`), the binary (`crates/sinete/src/admin.rs:12`) and `sinete-core` itself (`sealed_kek.rs:709`). Leaving it where it is keeps all of them unchanged and needs no edge from `portal` or `db` to `keys`. The vault-private test fixture `synthetic_pkcs12` (`crates/sinete-vault/src/a1.rs:239`, compiled only under `cfg(all(test, sinete_db_tests))`) moves with the `a1` code; S5 exposes it from `sinete-keys` behind a `test-support` feature enabled by a `[dev-dependencies]` entry of `sinete-vault`.

## 4. Move map

Line counts are from `wc -l` on v0.1.0-alpha.5 and were re-counted for every file in 4.2 and 4.3 that is cited here. Counts for files not re-counted are marked. Paths relative to repo root.

### 4.1 `sinete-core`: nothing moves out

Nothing is moved from `sinete-core` (B19). Files `signing.rs` (347, from the code survey), `pkcs12.rs` (544, from the code survey), `crypto.rs` (597, from the code survey), `sealed_kek.rs` (873, from the code survey), `shamir.rs` (489, from the code survey) and the rest stay. Changes in core:

- Add the `KeyProvider` trait (S5). This is new code, not a move. It lives in core so that `sinete-vault` can call it without naming a concrete provider.
- Add pack interfaces only if S2 needs them. Unverified: whether S2 needs any.
- Unverified: whether `SigningKey` and `ImportedCertificate` need any change for the S6 scan to pass (for example, the db layer must stop calling `pkcs12::parse`, see S4).

### 4.2 `sinete-vault`

| Source | Lines | Target | Untangle first |
|---|---|---|---|
| `crates/sinete-vault/src/kek.rs` | 458 | `sinete-keys` (KEK slot) | `KekSlot` is used by `pg.rs:31,144,224,280`, `service.rs:61,114`, `changes.rs:18,64,81,152`, `server.rs:50,159,200,207,277`, `admin.rs:30,63`. Vault keeps `pub use sinete_keys::kek;` so those files and the vault tests change nothing; S10 removes the re-export. |
| `crates/sinete-vault/src/a1.rs` | 239 | `sinete-keys` (imported provider) | Used by `custody.rs:19`, `custody/health.rs:8`, `custody/agent.rs:29`, `custody/http.rs:20`, `custody/store.rs:9` and tests (`custody/tests.rs:311`, `custody/agent/tests.rs:8,155`). `CertificateContext` and `SignRequest` are public types in this file (lines 21, 49). Same re-export approach. |
| `src/a1/envelope.rs` 185, `src/a1/pkcs12.rs` 207, `src/a1/pkcs12/compat.rs` 519, `src/a1/tests.rs` 341 | | `sinete-keys` | Brings the `sinete-rc2-ffi` dependency with it (`compat.rs:422` calls `sinete_rc2_ffi::decrypt_rc2_40_cbc`). All of it is AGPL today; no relicensing. |
| `src/service.rs` | 657 | stays | `sign_workspace` opens the envelope with `crypto::open` and calls `SigningKey::from_pkcs8` and `sign_digest` (`service.rs:225-236`). S6 replaces this with a call into `sinete-keys`. |
| `src/store.rs` 138, `src/pg.rs` 287 | | stay | `store.rs:11-13` names `crypto`, `ImportedCertificate`, `KeyAlgorithm`. S6 reduces the store to opaque envelope bytes. |
| `src/custody/agent.rs` | 634 (from the code survey) | stays; its private `Pack`/`PortalHosts` parser (from the code survey, not re-read) moves to `sinete-packs` as a second, verbatim module (S2) | Two pack parsers exist (edge and vault). Do not merge them in this step: merging risks a behaviour change. |
| `server.rs`, `config.rs`, `changes.rs`, `policy.rs`, `session.rs`, `client.rs`, `admin.rs`, `custody/*` | | stay | None. OIDC, device pairing and login do not live in the vault yet. |

The vault gains one dependency, `sinete-tasks` (S1 adds it to the allowed list; nothing calls it yet).

### 4.3 `sinete-edge` -> `sinete-portal` (rename) and `sinete-packs`

| Source | Lines | Target | Untangle first |
|---|---|---|---|
| `crates/sinete-edge/src/packs.rs` | 568 | `sinete-packs` | None beyond exports (re-export of `ApplicationPack` at `lib.rs:47`, from the code survey, not re-read). |
| `crates/sinete-edge/src/apps.rs` | 376 | `sinete-packs` | `AppId` is used by `identity.rs:38`, `signer.rs:36`, `recorder.rs:34`, `ledger.rs`, `proxy/mod.rs:74`, `proxy/upstream.rs:30` (from the code survey, not re-read). Edge keeps `pub use` aliases so those files change only by import path. |
| `proxy/mod.rs`, `proxy/chooser.rs`, `proxy/block.rs`, `proxy/tee.rs`, `proxy/upstream.rs` | | `sinete-portal` | Rename only. |
| `signer.rs`, `grpc.rs`, `identity.rs`, `ca.rs`, `recorder.rs`, `ledger.rs`, `content.rs`, `config.rs`, `lib.rs` | | `sinete-portal` | `content.rs` and `ledger.rs` use the `KekProvider` trait and an audit content key; this stays in the portal in this step (section 7). |

The process name `edge`, the config table `[edge]`, the role `sinete_edge`, and the Helm values stay as they are in this step.

### 4.4 `sinete-custody-console` -> `sinete-site` (rename, first port out of `sinete-console`)

| Source | Lines | Target | Untangle first |
|---|---|---|---|
| Whole crate | 12,847 (from the code survey) | `sinete-site` | Rename. Depends on `sinete-console` today (`crates/sinete-custody-console/Cargo.toml:17`). |
| `crates/sinete-console/src/downloads.rs` | 431 (from the code survey) | `sinete-site` (`downloads`) | Used at `custody-console/src/downloads.rs:8-9`, `ui.rs:5` (from the code survey, not re-read). |
| `crates/sinete-console/src/auth/webauthn.rs` | 680 (from the code survey) | registration code (`verify_registration`, line 282, from the code survey) into `sinete-site` (C14: it stays in an AGPL crate; it moves to `sinete-vault` with the login step); helper `b64` and types used at `custody-console/src/review.rs:13`, `approval_keys.rs:15` move to site | Core already has `verify_assertion`. Two assertion verifiers exist. Keep both until a parity test passes the same vectors through each; do not merge in this step. |
| `crates/sinete-console/src/vault.rs` | 177 (from the code survey) | `sinete-site` (`vault_client`) | `VaultClient` trait and `GrpcVault` used at `custody-console/src/lib.rs:180`, `http.rs:42,56,102`, `sinete/src/admin.rs:215-218` (from the code survey, not re-read). |
| `crates/sinete-console/src/approvals.rs` | 713 (from the code survey) | `SignedApproval` to site; rest deleted in S9 | `review/apply.rs:3-7` uses `SignedApproval` and `Applied` (from the code survey, not re-read). |

### 4.5 `sinete-db`, `sinete-tasks`, `sinete`

- `crates/sinete-db/src/certificates.rs` (734): split in S4. It imports `crypto`, `pkcs12::{self, Pkcs12Error}` and `KeyAlgorithm` (lines 19-25), and `CertificateRepo` has `import_pkcs12`, `import_pkcs12_in`, `rewrap_all` (lines 240, 260, 462). The db side keeps rows, the ledger event and opaque envelope bytes. PKCS#12 parsing and the first sealing move behind `sinete-keys`, called by the vault. `sinete-db/src/changes.rs:32` also uses `ImportRequest`. This is the hardest untangle in the plan.
- `sinete-db/src/console_store.rs` (1535, from the code survey) and the `console_*` migrations stay until S9. Custody reads `public.console_proposals`, `console_proposal_approvals`, `console_users` (`custody-console/src/review.rs:124-129`, from the code survey, not re-read), so the tables cannot be dropped in this step.
- `sinete-tasks`: no code moves. `crates/sinete-tasks/src/lib.rs:1` says "Background tasks of the Sinete console process"; S1 fixes the comment. The vault gains a dependency on it (S1), unused until the wiring step.
- `sinete`: only import paths and the `ConsoleConfig` enum change (S9). `crates/sinete/src/admin.rs:18-22` is the untagged `Workspace`/`Custody` enum (read).

## 5. What is deleted

Only `sinete-console` (the workspace profile) and its chart. Inventory (console inventory code survey; verified in part by reading `admin.rs:205-245` and `main.rs:176-214`). Unverified: the whole list below, beyond those lines. It is from the code surveys and must be re-checked by an inventory before S9.

Would be lost (must be accepted by the owner, section 8):

- Overview dashboard and ledger status page.
- Session replay and content-access requests with quorum and time box. Unverified: the code survey says that in production these run on an empty in-memory archive, so no real data is lost.
- Rules pages and rule-change proposals. Unverified: same claim, empty in-memory rule book in production.
- Certificate import as a quorum-approved proposal with a sealed `.pfx`. Custody uploads straight to the Vault origin instead.
- Refusing a proposal (`/approvals/{id}/refuse`).
- History detail, content reads and chain proof. Custody has a read-only list.
- Account page: revoke own sessions.
- Groups and just-in-time provisioning.
- Generic quorum approval of rule, access and certificate changes. Custody covers A1 usage proposals only.
- Config knobs `content_access_quorum`, `content_access_secs`, `approval_quorum`, `max_pfx_bytes`.
- Dead code: password, TOTP, second-factor, rate-limit (local login routes are closed, per the code survey).
- The Helm chart `deploy/helm/sinete` and `deploy/helm/sinete/README.md`.
- The default `[console]` section used by `just run` and `deploy/sinete.dev.toml`, and the `console` child spawned by `sinete all` (`main.rs:179-181`, names `vault`, `edge`, `console`).

Must be ported first (otherwise a security property or a decision-record need has no home):

1. The HTTP security tests: CSRF, Origin and Sec-Fetch-Site, headers, escaping, no inline code, pinned htmx hash (`crates/sinete-console/tests/http.rs`, `pages.rs`, `raw_html.rs`). Custody has no HTTP flow tests (code survey: only in-source tests and node tests). Port them to `sinete-site` before deleting, or A2/A3 lose their regression net.
2. Quorum flow tests (`tests/flows.rs`: quorum applies change, Vault refusal keeps proposal waiting).
3. The generic `Change`/`ProposalKind` approval path and refuse (A3 admin actions, A8 per-tenant quorum). Decision needed: port, or accept that only A1 usage changes exist until the protocol step.
4. Ledger and chain status view (A4 ledger).
5. Content-access quorum with time box (A9 time-boxed access).
6. Groups and JIT (A8 admins per tenant).
7. `console_store.rs` tests (`crates/sinete-db/tests/console_store.rs`): keep, since custody still touches `public.console_*`.

Items 3 to 6 are product decisions, not move work. If the owner defers them, S9 only deletes what is listed as lost and records the rest in the ADR.

Note, 2026-12-06: the inventory was redone against the code. `crates/sinete-console` and the chart `deploy/helm/sinete` were removed in the first half of S9 (pull request "refactor!: retire the workspace console and its chart"; ADR 0015 records what was lost). The server-side workspace capabilities stay without a client.

## 6. Order of work

Each slice is one pull request and keeps `just ci` green (fmt, clippy, nextest, doctest, docs, msrv, deny, typos) and, when it touches the PC side, `just pc`. DB tests need `DATABASE_URL`.

Smoke checks that CI runs (`.github/workflows/ci.yml:98-115`, read): `node --test crates/sinete-custody-console/tests/*.test.cjs`, `python3 -m unittest discover -s deploy/local-sso -p 'test_*.py'`, `python3 deploy/custody-gateway/test-startup.py`, and `bash deploy/helm/sinete-custody/ci/test-render.sh`, then `cargo nextest run`. These must pass unchanged where relevant.

Not run by CI (B24): `crates/sinete-agent/tests/portal-smoke.mjs`. A search of `.github`, `justfile` and `crates/sinete-agent/README.md` finds it only in the file itself and at `crates/sinete-agent/README.md:136`. No CI check covers the agent-to-edge path. Any acceptance below that depends on it says "run by hand": it needs built binaries and a disposable Postgres (see the README at that line; the exact prerequisites were not re-read).

### S0. Merge prerequisites

- Scope: confirm pull request 14 is merged into `main`; confirm licensing (ADR 0010, Apache-2.0 `sinete-proto`) is on `main`; decide the fate of the other custody branches (section 2).
- Dependencies: none.
- Acceptance: `just ci` green on `main`.
- Risk: low if pull request 14 is merged; medium otherwise (129 commits, conflicts in `docs/` and `Cargo.toml` licenses).

### S1. Boundary checks and doc fixes

- Scope: add a test `crates/sinete/tests/boundaries.rs` that runs `cargo metadata` and checks section 3.3 (allowed edges, with the temporary exceptions listed in the test) and section 3.4 rule 1 (Apache crates do not depend on AGPL crates). The initial allowed set is today's graph plus the new vault -> tasks edge; add that edge to `crates/sinete-vault/Cargo.toml` here with no code using it (confirm `cargo deny` and `cargo machete`-style lints, if CI has them, accept an unused dependency; Unverified). Add `[bans]` `wrappers` entries in `deny.toml` as a second check. Fix the `sinete-tasks` doc comment. Add a rule to `CLAUDE.md` pointing to this plan.
- Files: `crates/sinete/tests/boundaries.rs`, `deny.toml`, `crates/sinete-vault/Cargo.toml`, `crates/sinete-tasks/src/lib.rs`, `CLAUDE.md`, `docs/architecture.md`.
- Dependencies: S0.
- Acceptance: new test passes; flipping any edge makes it fail (include a unit test of the checker on a synthetic graph). All existing tests unchanged.
- Risk: low. Unverified: whether `cargo deny` `wrappers` applies to workspace path crates.

### S2. Extract `sinete-packs`

- Scope: create the crate under AGPL-3.0-only (C14: the moved code is AGPL today and this step relicenses nothing); move `crates/sinete-edge/src/apps.rs` and `packs.rs`; move the vault's private pack parser verbatim as a second module. Edge and vault re-export the old names.
- Files: `crates/sinete-packs/*`, `crates/sinete-edge/src/{apps,packs,lib}.rs`, `crates/sinete-vault/src/custody/agent.rs`, `Cargo.toml`. `packs/` data stays at its path.
- Dependencies: S1.
- Acceptance: `crates/sinete-edge/tests/proxy.rs`, `sinete-vault` unit tests (`custody/agent/tests.rs`) and `test-startup.py` unchanged. New test: `sinete-packs` has no sinete dependency except core (checked by the S1 test) and loads `packs/br-icp/pack.toml` through both parsers with the same host verdict on a fixed host list.
- Risk: low to medium (two parsers keep different behaviour on purpose).

### S3. KEK slot into `sinete-keys`

- Scope: create `sinete-keys` (AGPL-3.0-only, depends on core). Move `crates/sinete-vault/src/kek.rs` (458 lines) into it. The vault re-exports `sinete_keys::kek`. Core is untouched: `LocalKekProvider`, `sealed_kek.rs`, `shamir.rs` and the `KekProvider` trait stay (B19).
- Files: `crates/sinete-keys/*`, `crates/sinete-vault/src/{kek,lib}.rs`, `crates/sinete-vault/Cargo.toml`, `Cargo.toml`.
- Dependencies: S1.
- Acceptance: `sinete-vault/tests/vault_service.rs`, `mtls_server.rs` and `sinete-db/tests/vault_stores.rs` unchanged (they do not move, and `LocalKekProvider` is where they import it). Boundary test now asserts only vault and the binary depend on `sinete-keys`.
- Risk: low. No license change.

### S4. Split `sinete-db/src/certificates.rs`

- Scope: the db layer stops calling the PKCS#12 parser. `CertificateRepo::import_pkcs12` and `import_pkcs12_in` take an already parsed and sealed record (metadata, algorithm, envelope bytes, KEK reference) instead of a bundle and password; the parse-and-seal step becomes a function the vault calls. In this slice that function lives in `sinete-vault` and calls `sinete_core::pkcs12`; S5 moves it to `sinete-keys`. The ledger event is still written in the same transaction as the insert. `rewrap_all` keeps working on envelope bytes with the `KekProvider` trait. Callers: `sinete-db/src/changes.rs:32` and the vault stores. Unverified: the full list of callers of `import_pkcs12*` (only `changes.rs` and `tests/vault_stores.rs:24,96` were found by search).
- Files: `crates/sinete-db/src/{certificates,changes}.rs`, `crates/sinete-db/tests/vault_stores.rs` and `custody_a1_grants.rs` (setup code only), `crates/sinete-vault/src/{pg,store}.rs`.
- Dependencies: S3 (for the vault to hold the call), but could precede it; keep after S3 to avoid conflicts in `pg.rs`.
- Acceptance: assertions of `sinete-db/tests/stores.rs`, `vault_stores.rs` and `custody_a1_grants.rs` unchanged; only fixture setup that built an `ImportRequest` changes. The stored bytes do not change: an envelope sealed before and after the slice for the same fixture and fixed randomness hooks is identical, or, if randomness cannot be fixed, the open-and-compare test passes in both directions (Unverified: whether the envelope code allows a fixed nonce in tests). `cargo metadata` shows `sinete-db` has no `sinete-keys` edge.
- Risk: high. It touches the import path and the stored envelope.

### S5. Imported provider into `sinete-keys`

- Scope: move `crates/sinete-vault/src/a1.rs` and its submodules (`a1/envelope.rs`, `a1/pkcs12.rs`, `a1/pkcs12/compat.rs`, `a1/tests.rs`) and the `sinete-rc2-ffi` dependency into `sinete-keys`. Add the `KeyProvider` trait to `sinete-core` and implement it in `sinete-keys` for the imported provider. Move the parse-and-seal function from S4 into `sinete-keys`. Expose `synthetic_pkcs12` behind a `test-support` feature, enabled by a `[dev-dependencies]` entry in `sinete-vault`. The vault re-exports `sinete_keys::a1` so `custody/*` changes nothing.
- Files: `crates/sinete-keys/*`, `crates/sinete-vault/src/{a1,lib}.rs` and `a1/*`, `crates/sinete-vault/Cargo.toml`, `crates/sinete-core/src/{lib}.rs` plus a new `key_provider.rs`, `Cargo.toml`.
- Dependencies: S3, S4.
- Acceptance: the `a1` tests move with the code and pass; `custody/agent/tests.rs`, `custody/tests.rs`, vault tests and the db tests unchanged; the stored envelope test vectors unchanged. `sinete-rc2-ffi` has `sinete-keys` as its only dependent.
- Risk: medium. No license change (all moved code is AGPL).

### S6. Vault signs through `sinete-keys`; scan for key types

- Scope: replace `SigningKey::from_pkcs8` and `sign_digest` in `crates/sinete-vault/src/service.rs:225-236` with a call into `sinete-keys`; reduce `crates/sinete-vault/src/store.rs` (lines 11-13) to opaque envelope bytes. Add the source scan to `boundaries.rs`: in non-test code, `SigningKey`, `ImportedCertificate` and `sinete_core::pkcs12` calls appear only under `crates/sinete-keys` and `crates/sinete-core`. Test code (`tests/`, `#[cfg(test)]`) is exempt; the known exceptions of 3.5 are listed in the scan with comments.
- Files: `crates/sinete-vault/src/{service,store,pg}.rs`, `crates/sinete-keys/src/*`, `crates/sinete/tests/boundaries.rs`, `crates/sinete-edge/src/grpc.rs:55` (only if the scan flags the `KeyAlgorithm` import, which should not happen).
- Dependencies: S5.
- Acceptance: `sinete-vault/tests/vault_service.rs` unchanged. New test: a signature produced before and after the move over the same fixture key and digest is identical (RSA PKCS#1 v1.5 is deterministic; for ECDSA, verify instead of compare). The scan fails when a deliberately added `SigningKey` use is placed in `sinete-db` (checker unit test).
- Risk: medium. It touches signing.

### S7. Rename `sinete-edge` to `sinete-portal`

- Scope: crate and directory rename; depend on `sinete-packs`. No config, process, role or Helm change.
- Files: `crates/sinete-portal/*`, `Cargo.toml`, `crates/sinete/Cargo.toml`, `crates/sinete/src/admin.rs`, docs.
- Dependencies: S2.
- Acceptance: edge tests (`tests/proxy.rs`, `tests/postgres.rs`) unchanged; `sinete edge` subcommand and `[edge]` config unchanged. The boundary test checks forbidden rule 3. By hand: `crates/sinete-agent/tests/portal-smoke.mjs` (not CI), to see the agent still reaches the renamed process.
- Risk: low. It no longer touches `grpc.rs:55` at the same time as another slice, because S6 does not change that line.

### S8. Port shared pieces out of `sinete-console`

- Scope: move downloads, `VaultClient`/`GrpcVault`, `SignedApproval` and the registration part of the WebAuthn code (section 4.4); remove the `sinete-console` dependency from the custody crate. Do not delete `sinete-console` yet. If the diff is too large for one reviewer, split into one pull request per moved file (downloads; vault client; approvals; WebAuthn registration).
- Files: `crates/sinete-custody-console/src/*`, `crates/sinete-console/src/{downloads,vault,approvals,auth/webauthn}.rs`, `crates/sinete/src/admin.rs`.
- Dependencies: S0 and the custody branches (section 2). Independent of S2 to S7.
- Acceptance: `sinete-console/tests/*` (still present) pass; custody node tests and `test-startup.py` pass; a parity test runs the same WebAuthn vectors through both verifiers. The registration code stays in an AGPL crate (C14).
- Risk: medium (the custody console is the newest code and has the most open branches).

### S9. Retire `sinete-console`, rename the custody crate

- Scope: after the owner accepts the lost list and the port list (section 5): port the HTTP security tests (section 5, item 1) into `sinete-site`; delete the crate, `ConsoleConfig::Workspace`, the workspace Helm chart; change `sinete all` and the dev config; rename `sinete-custody-console` to `sinete-site`. Keep the `console` subcommand and `[console]` config key, the `sinete_console` role and the `console_*` tables.
- Files: `crates/sinete-console/` (deleted), `crates/sinete-custody-console/` (renamed), `crates/sinete/src/{admin,main}.rs`, `deploy/helm/sinete/` (deleted), `deploy/sinete.dev.toml`, `compose.yaml`, `deploy/compose.yaml`, `justfile`, `CLAUDE.md`, `AGENTS.md`, `README.md`, `docs/architecture.md`. If the pull request is too large, split into two: port the tests; then delete and rename.
- Dependencies: S8, S1.
- Acceptance: all ported tests pass in `sinete-site`; custody Helm render test and `test-startup.py` unchanged; `sinete-db/tests/console_store.rs` unchanged; boundary rule 8 added.
- Risk: high for product (lost features); low for code.

### S10. Documentation and cleanup

- Scope: update `docs/architecture.md`, `CLAUDE.md` crate table, ADR 0002 notes; remove the temporary re-exports from S2, S3, S5 and S7.
- Dependencies: S2 to S9.
- Acceptance: `just ci` green; `typos` clean.
- Risk: low.

### 6.1 Parallelism

- After S1: S2, S3 and S8 can run in parallel (different files). S8 conflicts with S9 only.
- S4 follows S3, S5 follows S4, S6 follows S5 (all touch `sinete-vault/src/pg.rs` or `store.rs`). S7 follows S2.
- S9 follows S8. S10 is last.

## 7. Not in this step

Out of scope and the later step each belongs to:

- B17, the exposed part losing database access (ledger events and recorded content going to the key part over the socket, with a throughput measurement first): belongs to the step that introduces the socket link between exposed and key parts. Today `sinete-portal` keeps its `sinete-db` edge (section 3.3).
- B5, the signing input (the key part never signs a caller-supplied digest; TLS 1.3 transcript hash, TLS 1.2 handshake messages): belongs to the protocol and signing step that follows the socket link. In this step the vault keeps signing a digest sent over gRPC, as today.
- B3, encrypting recorded content to a per-tenant public key, and B2, the per-tenant CA: later steps (tenancy and key part). The audit content key in `sinete-portal` stays (`content.rs`, `ledger.rs`).
- Protocol changes: the protocol, discovery document, DPoP, device authorization grant, removal of device certificates and the device CA, removal of ALPN `sinete-edge`, the WebSocket tunnel.
- Login move: OIDC, passkeys and device pairing into the Vault; removing the `sinete-site` -> `sinete-db` edge.
- Tenancy: tenant resolution, row-level security, per-tenant KEK, ledger chains, policy and quorum; the singleton tables stay.
- The operator API (ADR 0014): a process mode of the same binary, `sinete operator`, deployed only in SaaS as its own Deployment, with its own database role limited to the tenant life-cycle tables. It is neither the exposed part nor the key part and is not a new crate in this step.
- Tenant resolution (ADR 0014): the exposed part asks the key part over the socket and caches the answer for at most 60 seconds; it never queries the database.
- Unix-domain-socket link between exposed and key parts; removal of `pki.rs` and gRPC mTLS.
- Starting `sinete-tasks` inside the Vault (the dependency edge exists after S1; no task runs), moving the checkpoint signer behind `sinete-keys`, `sinete init` and `sinete migrate` (B18: today only `sinete database migrate` exists and `sinete init` fails by design; both are work for the deployment plan), schema-version refusal at start.
- Merging the two pack parsers or the two WebAuthn verifiers.
- Helm, Compose and systemd redesign; renaming process names, roles, config keys or the Helm values.
- New key providers (remote signing, `device`, `pkcs11`), packs or connectors.
- `sinete-ksp` and `sinete-pkcs11` (PC-side crates).

## Open questions

1. Relicensing, for the owner and for later: this step relicenses nothing (C14). `sinete-packs` is created as AGPL-3.0-only and the WebAuthn registration code stays in an AGPL crate. Moving either to Apache-2.0, so that clients can use them, is a separate decision.
2. `sinete-console` losses (section 5): which of items 3 to 6 of the port list are product commitments, and which can wait for the protocol step? Needs the owner.
3. The `sinete-site` -> `sinete-db` temporary edge: confirm it is acceptable until the login move. Needs the owner.
4. Whether the `KeyProvider` trait shape (S5) is enough for the remote-signing provider, which declares signature schemes and holder authorization (A10). This needs a prototype against a PSC API, which is itself unverified.

Settled by the decision records and no longer open: licensing and the license of `sinete-keys` and `sinete-packs` (B19, B22); where the audit content key lives in this step (stays in the portal, replaced later by B3, B17); the order of merge (pull request 14, B22); the sinete-tasks wiring (the Vault runs them, B19; wiring is a later step); the contradictions between code and A2/A4 (the gRPC mTLS listener and the client certificate for the custody console are replaced by the socket link and the protocol step, section 7; the Vault gRPC default port is `DEFAULT_GRPC_PORT = 7411` at `crates/sinete-vault/src/config.rs:42`).

## Unverified

- What `main` contains after pull request 14, and whether `sinete-proto` is Apache-2.0 there.
- Relations of the other local custody branches to the merged `main`.
- Whether `cargo deny` `wrappers` checks workspace path crates, and whether an unused workspace dependency (vault -> tasks in S1) passes the CI lints.
- Whether the full list of callers of `CertificateRepo::import_pkcs12*` is `changes.rs` and the db tests.
- Whether the envelope code can be made deterministic in a test for the S4 comparison.
- Whether every item in the lost list is complete (the console inventory is from the code surveys; `admin.rs`, `main.rs` and, from the earlier draft, `console/vault.rs`, `console/auth/webauthn.rs` and the Cargo files were read).
- Line numbers and line counts marked "(from the code survey, not re-read)" in sections 4.2 to 4.5.
- Whether `sinete-edge` and `sinete-console` refuse an incompatible schema at start (not part of this step).
- Whether any process outside `crates/` (a separate binary, CI) runs `sinete-tasks`.

## Status (2026-12-06)

All slices S1 to S10 are merged or in review. S1 (#16), S2 (#17), S3 (#18), S4 (#19), S5 (#20), S6 (#21), S7 (#22), S8 (#23), S9 (#26 and #27); S10 is the pull request that removes the temporary re-exports and updates the current documentation.

Deviations from the plan above:

- S5 did not add the `KeyProvider` trait to `sinete-core`; the imported certificate code moved to `sinete-keys` without it.
- `sinete-packs` is AGPL-3.0-only (C14), and the proto crate was relicensed to Apache-2.0 separately.
- S8 inverted the dependency (`sinete-console` depended on the custody crate and re-exported the moved pieces) and moved the whole WebAuthn file, not only the registration part.
- S9 was preceded by a hardening change to the custody console (#25: security headers, `Sec-Fetch-Site` check, rendered-page guard) and was split into two pull requests: retire `sinete-console` (#26), then rename the crate to `sinete-site` (#27).
- `StoredCertificate::seal` was deleted in S6.
