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

## License of your contribution

Your work is licensed under the license of the crate or directory you change
(see `LICENSE`).

Before a first contribution from outside Ryro is merged, its author agrees to
the [contributor license agreement](CLA.md) by ticking the box in the pull
request. You keep the copyright of your work. The agreement lets Ryro
distribute it under the project's licenses and under other terms, which keeps
commercial licensing possible (see ADR 0010).

The Sinete name and logo follow the [trademark policy](TRADEMARKS.md).
