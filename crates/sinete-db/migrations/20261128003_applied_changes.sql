-- The record of changes the vault applied after a quorum of administrator
-- passkeys approved them (ADR 6, ApplySignedChange).
--
-- A change is identified by the SHA-256 of its canonical encoding
-- (sinete_core::change), which is also the WebAuthn challenge the approvers
-- signed: the primary key makes applying an approved change twice
-- impossible. The encoded change itself is not kept, since a
-- certificate.import carries the .pfx and its password; the ledger event of
-- the same transaction records what it did. Rows are insert-only.
--
-- The passkeys the vault verifies against are the console's
-- (console_webauthn_credentials, read-only for the vault).

CREATE TABLE applied_changes (
    change_sha256 bytea       PRIMARY KEY CHECK (octet_length(change_sha256) = 32),
    org           text        NOT NULL CHECK (org ~ '^[a-z0-9][a-z0-9_.-]{0,62}$'),
    kind          text        NOT NULL CHECK (kind <> ''),
    proposal_id   text        NOT NULL CHECK (proposal_id <> '' AND length(proposal_id) <= 200),
    proposed_by   text        NOT NULL CHECK (proposed_by <> ''),
    approved_by   text[]      NOT NULL CHECK (cardinality(approved_by) >= 1),
    ledger_seq    bigint      NOT NULL CHECK (ledger_seq >= 1),
    applied_at    timestamptz NOT NULL DEFAULT now()
);

CREATE FUNCTION applied_changes_reject_change() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION '% on applied_changes rejected: the record is append-only', TG_OP
        USING ERRCODE = 'restrict_violation';
END
$$;

CREATE TRIGGER applied_changes_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON applied_changes
    FOR EACH STATEMENT
    EXECUTE FUNCTION applied_changes_reject_change();

REVOKE ALL ON TABLE applied_changes FROM PUBLIC;
REVOKE ALL ON FUNCTION applied_changes_reject_change() FROM PUBLIC;

GRANT SELECT ON TABLE applied_changes TO sinete_vault, sinete_console;
GRANT INSERT (change_sha256, org, kind, proposal_id, proposed_by, approved_by, ledger_seq)
    ON TABLE applied_changes TO sinete_vault;
