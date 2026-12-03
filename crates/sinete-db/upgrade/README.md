# Upgrading the browser custody database

The unified server recognizes browser custody schema version 8. Stop the old
console and vault before upgrading. Back up Postgres and retain the original
vault KEK and its identifier for the encrypted certificate envelopes.

Run the unified server's database migration command with the schema owner.
The command validates the original migration journal against the SQL in
`v8/`. It moves custody objects in place to the `custody` schema, applies
the primary SQLx migrations, and imports the original audit entries with
their sequence numbers, hashes and payloads intact. The migration commits
only after all steps complete. Retrying a completed migration is safe.

The primary chain continues from the imported head and queues new audit
events through the primary export outbox. The original ledger tables and
migration journal are owner-only records of the upgrade.

The upgrade applies to the original version 8 database or a restore of that
database. It does not join two independently active audit chains. An older
browser custody database must reach version 8 with the original server
before this upgrade.
