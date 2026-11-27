# 3. Postgres and S3 are the only state

Status: accepted

## Decision

Postgres holds all state, including the ledger, queues (`FOR UPDATE SKIP
LOCKED`), sessions and change notifications (`LISTEN/NOTIFY`). S3 with Object
Lock in compliance mode holds session content, checkpoints and backups. No
process uses local disk.

## Consequences

- The same image runs as a single container or replicated on Kubernetes.
- Production Postgres needs a synchronous replica so a committed audit event
  survives failover.
- For local testing we still need an S3 with Object Lock: MinIO was archived
  in 2026; SeaweedFS and RustFS are candidates to evaluate.
