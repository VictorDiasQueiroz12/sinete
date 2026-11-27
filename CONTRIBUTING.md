# Contributing

Thank you for helping. Code, identifiers and technical docs are in English.

## Before you start

- For anything bigger than a small fix, open an issue first.
- Changes to the architecture need an ADR in `docs/adr/`.
- Security-sensitive changes (keys, policies, the ledger, login) need review
  from two maintainers.

## Rules the CI enforces

- `cargo fmt`, `cargo clippy` with no warnings, all tests passing.
- No `unsafe` outside the FFI crates (`sinete-ksp`, `sinete-pkcs11`, and the
  agent's TPM and IPC code), each block with a `// SAFETY:` comment.
- New dependencies must pass `cargo deny`. Prefer the standard library or an
  existing dependency.
- Audit events (`sinete_core::audit`) go only to the ledger. Never log them.

Run `just check` before opening a pull request.

## Commits

Sign your commits (`git commit -S`) and keep each one focused on one change.
By contributing you agree your work is licensed under the license of the
crate you change (see `LICENSE`).
