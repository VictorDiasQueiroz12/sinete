## What and why

<!-- One topic per pull request. Link the issue or ADR. -->

## How it was tested

<!-- `just ci`, new tests, manual steps. -->

## Security checklist

- [ ] No `unsafe` outside the FFI crates; every `unsafe` block has a `// SAFETY:` comment.
- [ ] No `unwrap`/`expect`/`panic` outside tests.
- [ ] Secrets (keys, DEKs, passwords, tokens, cookies) use `zeroize`/`secrecy` and never reach logs or `Debug` output.
- [ ] Audit events go only to the ledger, in the same transaction as the action; nothing logs or serializes them.
- [ ] Crypto goes through `aws-lc-rs`; no `openssl` or `ring`.
- [ ] New dependencies are declared once in `[workspace.dependencies]`, are justified below and pass `cargo deny check`.
- [ ] Apache-2.0 crates do not depend on AGPL-3.0 crates.
- [ ] Defaults stay secure (loopback listeners, nothing loosened without explicit configuration).
- [ ] Security properties touched by this change have explicit tests (tampering, wrong key, denied policy, ...).
- [ ] Workflow changes: actions pinned by commit SHA, least-privilege `permissions`, `zizmor` clean.
- [ ] Changes to keys, policies, the ledger, login or the supply chain have two maintainer reviews.

## Contributor license agreement

<!-- First contribution from outside Ryro only. Delete otherwise. -->

- [ ] I have read the [contributor license agreement](https://github.com/ryro-hq/sinete/blob/main/CLA.md) and I agree to it.

## New dependencies

<!-- Name, why the standard library or an existing dependency is not enough. Delete if none. -->
