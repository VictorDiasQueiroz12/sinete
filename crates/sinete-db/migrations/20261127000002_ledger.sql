-- The ledger: a hash chain of audit events (sinete_core::ledger).
--
-- ledger_head has one row per chain and is the serialization point: an
-- append locks it with SELECT ... FOR UPDATE, links the new entries after it,
-- inserts them and moves the head, all inside the transaction of the action
-- being recorded. The chain "main" is created here; further chains (one per
-- organization, if throughput requires it) are added by later migrations.
--
-- Protection, in layers:
--
-- 1. Grants: no application role has UPDATE, DELETE or TRUNCATE on
--    ledger_entries. They may only move ledger_head forward (UPDATE on its
--    seq, hash and updated_at columns).
-- 2. Triggers, which also bind the owner role: any UPDATE, DELETE or
--    TRUNCATE of ledger_entries is rejected; ledger_head cannot be deleted or
--    truncated, and an update must move it forward onto a stored entry.
-- 3. The chain itself: every entry commits to the previous one, so editing,
--    removing or reordering entries is detected by sinete_core::ledger::verify.
--
-- What remains possible, and how it is caught: the owner role can drop or
-- disable these triggers (ALTER TABLE ... DISABLE TRIGGER), and a superuser
-- can additionally bypass them with session_replication_role = replica, edit
-- the catalogs, or rewrite files on disk. Such a user can therefore edit or
-- delete entries and even rehash the rest of the chain so that it verifies
-- again. That rewrite is detected by the Merkle checkpoints that the console
-- stamps with an RFC 3161 TSA and stores in S3 with Object Lock: the stamped
-- roots no longer match the chain. This is why the owner role must never be
-- used by a running process, and why checkpoints are part of the design
-- rather than an option.

CREATE TABLE ledger_head (
    chain      text        PRIMARY KEY
                           CHECK (chain ~ '^[a-z0-9][a-z0-9_.-]{0,62}$'),
    seq        bigint      NOT NULL DEFAULT 0 CHECK (seq >= 0),
    hash       bytea       NOT NULL DEFAULT decode(repeat('00', 32), 'hex')
                           CHECK (octet_length(hash) = 32),
    updated_at timestamptz NOT NULL DEFAULT now(),
    -- An empty chain points at the genesis hash.
    CHECK (seq > 0 OR hash = decode(repeat('00', 32), 'hex'))
);

-- recorded_at is informational and not covered by the hash; seq is the order.
CREATE TABLE ledger_entries (
    chain       text        NOT NULL REFERENCES ledger_head (chain),
    seq         bigint      NOT NULL CHECK (seq >= 1),
    event_id    uuid        NOT NULL UNIQUE,
    kind        text        NOT NULL CHECK (kind <> ''),
    prev_hash   bytea       NOT NULL CHECK (octet_length(prev_hash) = 32),
    hash        bytea       NOT NULL CHECK (octet_length(hash) = 32),
    payload     bytea       NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (chain, seq),
    -- The first entry links to the genesis hash.
    CHECK (seq > 1 OR prev_hash = decode(repeat('00', 32), 'hex'))
);

CREATE FUNCTION ledger_reject_change() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION '% on % rejected: the ledger is append-only', TG_OP, TG_TABLE_NAME
        USING ERRCODE = 'restrict_violation';
END
$$;

CREATE TRIGGER ledger_entries_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON ledger_entries
    FOR EACH STATEMENT
    EXECUTE FUNCTION ledger_reject_change();

CREATE TRIGGER ledger_head_no_delete
    BEFORE DELETE OR TRUNCATE ON ledger_head
    FOR EACH STATEMENT
    EXECUTE FUNCTION ledger_reject_change();

-- Runs with the privileges of the updating role, which therefore needs
-- SELECT on ledger_entries (chain, seq, hash); granted below without payload.
CREATE FUNCTION ledger_head_advance() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.chain IS DISTINCT FROM OLD.chain THEN
        RAISE EXCEPTION 'ledger head % cannot be renamed', OLD.chain
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF NEW.seq <= OLD.seq THEN
        RAISE EXCEPTION 'ledger head % can only move forward (% to %)', OLD.chain, OLD.seq, NEW.seq
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM ledger_entries e
        WHERE e.chain = NEW.chain
          AND e.seq = NEW.seq
          AND e.hash = NEW.hash
    ) THEN
        RAISE EXCEPTION 'ledger head % must point at a stored entry', OLD.chain
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER ledger_head_forward_only
    BEFORE UPDATE ON ledger_head
    FOR EACH ROW
    EXECUTE FUNCTION ledger_head_advance();

INSERT INTO ledger_head (chain) VALUES ('main');

-- Privileges. Functions are executable by PUBLIC by default; triggers do
-- not need EXECUTE at fire time, so nobody else needs to call them.
REVOKE ALL ON TABLE ledger_head, ledger_entries FROM PUBLIC;
REVOKE ALL ON FUNCTION ledger_reject_change(), ledger_head_advance() FROM PUBLIC;

-- Every process records events. SELECT ... FOR UPDATE needs UPDATE on at
-- least one column; the head can only be moved forward (trigger above).
GRANT SELECT ON TABLE ledger_head TO sinete_vault, sinete_edge, sinete_console;
GRANT UPDATE (seq, hash, updated_at) ON TABLE ledger_head
    TO sinete_vault, sinete_edge, sinete_console;

-- Insert-only: recorded_at is always set by the server.
GRANT INSERT (chain, seq, event_id, kind, prev_hash, hash, payload) ON TABLE ledger_entries
    TO sinete_vault, sinete_edge, sinete_console;

-- vault and edge never read event payloads; they only need what the head
-- trigger checks. The console reads the history and verifies the chain.
GRANT SELECT (chain, seq, hash) ON TABLE ledger_entries TO sinete_vault, sinete_edge;
GRANT SELECT ON TABLE ledger_entries TO sinete_console;
