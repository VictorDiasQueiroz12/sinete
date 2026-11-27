# 2. Three processes from one binary

Status: accepted

## Context

The scope is small and closed. Earlier drafts had a separate service each for
the ledger, the exporter, the workers and the CLI.

## Decision

Three processes, split along security boundaries: `vault` (holds keys),
`edge` (exposed to PCs and portals), `console` (exposed to admins). The ledger
is a module in `sinete-core` that writes to Postgres in the caller's
transaction; the exporter and tasks run in the console. One binary with a
subcommand per process.

## Consequences

- Fewer moving parts and no network hop to record an event.
- Each process gets its own Postgres role and network policy.
- Ledger ordering relies on locking the chain head row; throughput must be
  measured (fallback: one chain per organization).
