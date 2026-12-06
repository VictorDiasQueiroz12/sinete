# 15. Retire the workspace console

Status: accepted

## Context

Sinete had two console profiles in one binary: the workspace console
(`crates/sinete-console`, chart `deploy/helm/sinete`) and the custody console
(`crates/sinete-custody-console`, chart `deploy/helm/sinete-custody`). Decision
A5 of the decision record makes the custody profile the only one. The
inventory was redone against the code before this change. Nothing in the
custody deployment started the workspace console. The default `[console]`
section, used by the development files, started an in-memory console that
nobody could sign in to.

## Decision

- Delete `crates/sinete-console` with its tests, and `deploy/helm/sinete` with
  its values and README. The custody gateway README now holds the PostgreSQL
  role setup it used to link to.
- `[console]` in `sinete.toml` is the custody configuration and is optional.
  `sinete console` without `console.origin` and `database.console_url_file`
  fails at start and names the missing keys. There is no in-memory fallback.
- `sinete all` starts `vault` and `edge`, and starts `console` only when
  `[console]` is configured. Otherwise it logs one line and carries on.
- The subcommand name `console`, the `[console]` section, the
  `sinete_console` database role and every `console_*` table stay.
  `sinete-custody-console` is not renamed here.
- The `argon2` dependency goes with the crate.

## What an operator of the workspace profile loses

- History detail and the chain proof view. The custody console has a
  read-only list.
- Generic quorum approval, and refusal, of rule, certificate and content-access
  changes. The custody console approves A1 usage proposals only.
- The overview page.
- Revoke-own-sessions.
- Group sync and just-in-time provisioning.
- Password and TOTP login, and the login rate limit. Sign-in is OIDC only.
- The workspace Helm chart with its high-availability settings
  (CloudNativePG cluster, replicas, zone spread, disruption budgets).

## Server-side capabilities that now have no client

These stay in place and are not changed: the vault's Cedar rule path,
`sign_workspace`, the `RuleSet`, and the `CertificateImport` and
`ContentAccess` change kinds; `sinete-db`'s `console_store.rs` and its tests;
every migration and table. Content access with a time box and session replay
no longer have any console. Whether to reconnect or delete them is a later
decision.

## Security properties that are not carried over

The security headers, the `Origin` and `Sec-Fetch-Site` checks and the markup
guards were ported to the custody console. Two properties were not:

- The custody console has **no CSRF synchronizer token**. It relies on the
  exact `Origin` check, `Sec-Fetch-Site` and `SameSite=Strict` cookies.
- The custody console has **no idle session timeout**. A session lives until
  its absolute expiry or until it is revoked.

The compliance documents and the threat model say so.

## Consequences

- One console, one profile, one chart. The development setup starts no
  console. To run one with a local identity provider, use `deploy/local-sso`.
- A configuration that relied on an empty or missing `[console]` to start a
  console now starts none (`all`) or fails (`console`).
- Closing the CSRF token and idle timeout differences, if wanted, is work on
  the custody console.
