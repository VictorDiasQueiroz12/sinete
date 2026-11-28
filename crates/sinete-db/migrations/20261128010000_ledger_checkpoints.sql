-- Ledger checkpoints: signed, time-stamped Merkle roots over ranges of the
-- chain (sinete_core::merkle, sinete_core::tsa, sinete_tasks::checkpoint).
--
-- Each checkpoint covers the entries from_seq..to_seq of one chain. The
-- ranges are contiguous and never overlap: a checkpoint starts right after
-- the previous one (or at 1), which the insert trigger below enforces. The
-- row stores:
--
--   prev_hash    chain hash of entry from_seq - 1 (genesis for the first),
--   head_hash    chain hash of entry to_seq,
--   merkle_root  RFC 6962 root over the entry hashes from_seq..to_seq,
--   key_id, signature
--                ECDSA P-256 signature over the checkpoint statement
--                (chain, range, prev_hash, head_hash, merkle_root),
--   tsa_token    RFC 3161 token over SHA-256 of that statement,
--   tsa_time     the token's genTime, for display; the token is authoritative.
--
-- Rows are evidence: insert-only for every role (grants), and UPDATE, DELETE
-- and TRUNCATE are rejected by trigger even for the owner. A copy of every
-- checkpoint also goes to S3 with Object Lock (ledger_checkpoint_uploads
-- records that it did), so a rewrite of the database by its owner or a
-- superuser still disagrees with the stamped copies outside it.

CREATE TABLE ledger_checkpoints (
    chain       text        NOT NULL REFERENCES ledger_head (chain),
    from_seq    bigint      NOT NULL CHECK (from_seq >= 1),
    to_seq      bigint      NOT NULL,
    prev_hash   bytea       NOT NULL CHECK (octet_length(prev_hash) = 32),
    head_hash   bytea       NOT NULL CHECK (octet_length(head_hash) = 32),
    merkle_root bytea       NOT NULL CHECK (octet_length(merkle_root) = 32),
    key_id      text        NOT NULL CHECK (key_id <> '' AND octet_length(key_id) <= 200),
    signature   bytea       NOT NULL CHECK (octet_length(signature) BETWEEN 8 AND 512),
    tsa_token   bytea       NOT NULL CHECK (octet_length(tsa_token) BETWEEN 1 AND 65536),
    tsa_time    timestamptz NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (chain, to_seq),
    UNIQUE (chain, from_seq),
    CHECK (to_seq >= from_seq),
    -- The first checkpoint links to the genesis hash.
    CHECK (from_seq > 1 OR prev_hash = decode(repeat('00', 32), 'hex')),
    FOREIGN KEY (chain, to_seq) REFERENCES ledger_entries (chain, seq)
);

-- Contiguity and agreement with the stored chain. Runs with the privileges
-- of the inserting role (the console), which can read both tables. Two
-- concurrent inserts of the same range both pass this check, and the
-- UNIQUE (chain, from_seq) constraint rejects the second.
CREATE FUNCTION ledger_checkpoint_check() RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    last_to   bigint;
    want_prev bytea;
    want_head bytea;
BEGIN
    SELECT max(c.to_seq) INTO last_to
    FROM ledger_checkpoints c
    WHERE c.chain = NEW.chain;

    IF NEW.from_seq <> coalesce(last_to, 0) + 1 THEN
        RAISE EXCEPTION 'checkpoint for % must start at %, not %',
            NEW.chain, coalesce(last_to, 0) + 1, NEW.from_seq
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF NEW.from_seq = 1 THEN
        want_prev := decode(repeat('00', 32), 'hex');
    ELSE
        SELECT e.hash INTO want_prev
        FROM ledger_entries e
        WHERE e.chain = NEW.chain AND e.seq = NEW.from_seq - 1;
    END IF;
    IF want_prev IS DISTINCT FROM NEW.prev_hash THEN
        RAISE EXCEPTION 'checkpoint for % does not link to entry %', NEW.chain, NEW.from_seq - 1
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT e.hash INTO want_head
    FROM ledger_entries e
    WHERE e.chain = NEW.chain AND e.seq = NEW.to_seq;
    IF want_head IS DISTINCT FROM NEW.head_hash THEN
        RAISE EXCEPTION 'checkpoint for % does not end at entry %', NEW.chain, NEW.to_seq
            USING ERRCODE = 'restrict_violation';
    END IF;

    RETURN NEW;
END
$$;

CREATE TRIGGER ledger_checkpoints_contiguous
    BEFORE INSERT ON ledger_checkpoints
    FOR EACH ROW
    EXECUTE FUNCTION ledger_checkpoint_check();

CREATE TRIGGER ledger_checkpoints_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON ledger_checkpoints
    FOR EACH STATEMENT
    EXECUTE FUNCTION ledger_reject_change();

-- One row per checkpoint copy confirmed stored in S3 (Object Lock). A
-- checkpoint without a row here is uploaded again by the checkpointer.
CREATE TABLE ledger_checkpoint_uploads (
    chain       text        NOT NULL,
    to_seq      bigint      NOT NULL,
    object_key  text        NOT NULL CHECK (object_key <> ''),
    version_id  text,
    uploaded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (chain, to_seq),
    FOREIGN KEY (chain, to_seq) REFERENCES ledger_checkpoints (chain, to_seq)
);

CREATE TRIGGER ledger_checkpoint_uploads_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON ledger_checkpoint_uploads
    FOR EACH STATEMENT
    EXECUTE FUNCTION ledger_reject_change();

REVOKE ALL ON TABLE ledger_checkpoints, ledger_checkpoint_uploads FROM PUBLIC;
REVOKE ALL ON FUNCTION ledger_checkpoint_check() FROM PUBLIC;

-- Only the console creates and reads checkpoints; created_at and
-- uploaded_at are always set by the server.
GRANT SELECT ON TABLE ledger_checkpoints, ledger_checkpoint_uploads TO sinete_console;
GRANT INSERT (chain, from_seq, to_seq, prev_hash, head_hash, merkle_root, key_id, signature,
              tsa_token, tsa_time)
    ON TABLE ledger_checkpoints TO sinete_console;
GRANT INSERT (chain, to_seq, object_key, version_id)
    ON TABLE ledger_checkpoint_uploads TO sinete_console;
