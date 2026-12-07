# 4. Everything in Rust

Status: accepted

## Decision

All server and PC code is Rust:

- Console: the MASH stack (Maud, axum, sqlx, HTMX), with HTMX vendored and
  no frontend build.
- Agent app on the PC: iced.
- Crypto: aws-lc-rs (FIPS 140-3 mode available).

The macOS CryptoTokenKit extension and its host use Swift (plan 0006,
decision H10). Swift exposes the operating-system APIs for token
configuration, Keychain and code identity. The Rust agent owns the broker,
session, confirmation and Vault calls.

## Consequences

- No npm supply chain; one ecosystem to audit with `cargo-deny` and
  `cargo-vet`.
- Shared types across processes; Cedar policies are evaluated by the same
  code in the vault and the console.
- The console is server-rendered; very rich interactions are out of scope.
- iced accessibility (screen readers) must be checked before phase 4.
