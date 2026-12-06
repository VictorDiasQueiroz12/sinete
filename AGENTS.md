# Working on Sinete

Rules for anyone changing this repository, human or AI agent. Read
`docs/architecture.md` and the ADRs in `docs/adr/` first.

## Architecture in one paragraph

Three processes from one binary: `vault` (`sinete-vault`, the only one with
keys), `edge` (`sinete-portal`, the only one exposed to PCs and portals) and
`console` (`sinete-site`, SSO admin UI and client downloads; one console
profile, started only when `[console]` is configured). `sinete-keys` is the
only server crate that loads or uses certificate private keys. All state is
in Postgres and S3. Every audit event is linked into the ledger chain in the
same Postgres transaction as the action it records; if the commit fails, the
action does not happen.

## Crates

| Crate | Owns | License |
|---|---|---|
| `sinete-core` | Domain types, `audit`, `ledger` chain, crypto primitives. No network, no database. | Apache-2.0 |
| `sinete-db` | sqlx migrations, per-process roles, ledger store, queues | AGPL-3.0-only |
| `sinete-proto` | Generated gRPC code from `proto/` | Apache-2.0 |
| `sinete-vault` / `sinete-portal` / `sinete-site` | One process each (`vault`, `edge`, `console`); the console also holds the release catalog and the vault client; it holds no login code | AGPL-3.0-only |
| `sinete-packs` | Country pack data loaders and the application registry; used by `sinete-portal` and `sinete-vault` | AGPL-3.0-only |
| `sinete-tasks` | Background tasks (upload, checkpoints, export, verify); not run by any process yet | AGPL-3.0-only |
| `sinete-keys` | The only server crate that loads or uses certificate private keys: the KEK slot (`kek`), imported A1 certificates (`a1`, `import`) and signing (`sign`) | AGPL-3.0-only |
| `sinete-rc2-ffi` | RC2-40 compatibility for legacy PKCS#12 imports (FFI) | AGPL-3.0-only |
| `sinete` | The binary and CLI | AGPL-3.0-only |
| `sinete-agent*`, `sinete-ksp`, `sinete-pkcs11` | PC side | Apache-2.0 |

Apache-2.0 crates must never depend on AGPL-3.0 crates. The test
`crates/sinete/tests/boundaries.rs` enforces this and pins every edge between
workspace crates; a new dependency between workspace crates must be added to
its `ALLOWED_EDGES` list in the same pull request.

## Dependencies

- Declare every third-party crate once in the root `[workspace.dependencies]`
  and use `name.workspace = true` (add features per crate).
- Prefer the standard library or an existing dependency. Every new one must
  pass `cargo deny check`.
- Crypto goes through `aws-lc-rs` (including rustls, rcgen and sqlx TLS).
  Never add `openssl` or `ring`.
- `proto/` is compiled with `tonic-prost-build` + `protox` (no `protoc`).

## Code rules

- No `unsafe` (workspace lint `forbid`), except in the FFI crates, each block
  with a `// SAFETY:` comment.
- No `unwrap`/`expect`/`panic` outside tests. Errors with `thiserror` in
  libraries, `anyhow` only in the binary.
- Audit events (`sinete_core::audit::AuditEvent`) go only to the ledger.
  Never log them, never derive `Debug`/`Serialize` on anything that holds one.
- Secrets (keys, DEKs, passwords, tokens, cookies) use `zeroize`/`secrecy`,
  never appear in logs or `Debug` output.
- Listen on loopback by default. Secure defaults; loosening anything must be
  explicit in configuration.
- Public items have doc comments. Code, identifiers and docs in English.

## Tests

- Unit tests next to the code; integration tests in `crates/<crate>/tests/`.
- Database tests use the Postgres from `compose.yaml` via `DATABASE_URL`
  and `#[sqlx::test]`; they must skip cleanly when `DATABASE_URL` is unset
  only if CI provides it.
- Security properties get explicit tests (tampering, wrong key, wrong AAD,
  denied policy, missing CSRF token, ...).

## Before you finish

```sh
just ci        # or: docker compose run --rm dev just ci
```

`just ci` mirrors the CI jobs: the server crates (default members) and the
PC-side crates are checked separately, because the PC app needs desktop
system libraries (see `crates/sinete-agent-ui/README.md`). Commits follow Conventional
Commits (`feat(vault): ...`), one topic per commit.
