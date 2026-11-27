-- Export of ledger events to the customer's OpenTelemetry collector.
--
-- Every append inserts one export_outbox row per entry, in the same
-- transaction, so an event is queued for export if and only if it was
-- recorded. Each destination keeps its own cursor (the last seq it
-- acknowledged); the console reads outbox rows after the cursor, joins
-- ledger_entries for the payload, and deletes outbox rows once every
-- destination is past them. The outbox is a queue, not evidence: deleting
-- its rows never touches ledger_entries.

CREATE TABLE export_outbox (
    chain       text        NOT NULL,
    seq         bigint      NOT NULL,
    enqueued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (chain, seq),
    FOREIGN KEY (chain, seq) REFERENCES ledger_entries (chain, seq)
);

CREATE TABLE export_cursors (
    destination text        NOT NULL
                            CHECK (destination ~ '^[a-z0-9][a-z0-9_.-]{0,62}$'),
    chain       text        NOT NULL REFERENCES ledger_head (chain),
    last_seq    bigint      NOT NULL DEFAULT 0 CHECK (last_seq >= 0),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (destination, chain)
);

REVOKE ALL ON TABLE export_outbox, export_cursors FROM PUBLIC;

-- Every process that appends also enqueues.
GRANT INSERT (chain, seq) ON TABLE export_outbox
    TO sinete_vault, sinete_edge, sinete_console;

-- Only the console exports.
GRANT SELECT, DELETE ON TABLE export_outbox TO sinete_console;
GRANT SELECT, INSERT, UPDATE ON TABLE export_cursors TO sinete_console;
