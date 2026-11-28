-- Administrator passkeys and the record of applied changes (ADR 6).
--
-- admin_credentials holds the public keys whose WebAuthn assertions the
-- vault accepts as approvals of a change. The first administrators are
-- registered by `sinete init` with the owner role; after that, credentials
-- are only added or removed by a change approved by the quorum
-- (ApplySignedChange), so neither the console nor the identity provider
-- can grant itself approval power. The console reads them (to show who can
-- approve) but cannot write.
--
-- applied_changes records every applied change by the SHA-256 of its
-- canonical encoding, which is also the WebAuthn challenge: the primary key
-- makes replaying an approved change impossible. Rows are insert-only.

CREATE TABLE admin_credentials (
    credential_id bytea       PRIMARY KEY
                              CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
    org           text        NOT NULL CHECK (org ~ '^[a-z0-9][a-z0-9_.-]{0,62}$'),
    admin_id      text        NOT NULL CHECK (admin_id <> ''),
    -- Uncompressed SEC1 P-256 point (ES256).
    public_key    bytea       NOT NULL
                              CHECK (octet_length(public_key) = 65 AND get_byte(public_key, 0) = 4),
    sign_count    bigint      NOT NULL DEFAULT 0 CHECK (sign_count BETWEEN 0 AND 4294967295),
    created_at    timestamptz NOT NULL DEFAULT now(),
    revoked_at    timestamptz
);

CREATE INDEX admin_credentials_active_by_org ON admin_credentials (org)
    WHERE revoked_at IS NULL;

-- Keys are immutable, counters only grow, removal is final.
CREATE FUNCTION admin_credentials_guard() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP <> 'UPDATE' THEN
        RAISE EXCEPTION '% on admin_credentials rejected: revoke instead', TG_OP
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF NEW.credential_id IS DISTINCT FROM OLD.credential_id
        OR NEW.org IS DISTINCT FROM OLD.org
        OR NEW.admin_id IS DISTINCT FROM OLD.admin_id
        OR NEW.public_key IS DISTINCT FROM OLD.public_key
        OR NEW.created_at IS DISTINCT FROM OLD.created_at
    THEN
        RAISE EXCEPTION 'admin credential identity is immutable'
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF NEW.sign_count < OLD.sign_count THEN
        RAISE EXCEPTION 'admin credential signature counter cannot go back'
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
        RAISE EXCEPTION 'admin credential removal is final'
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER admin_credentials_guard_update
    BEFORE UPDATE ON admin_credentials
    FOR EACH ROW
    EXECUTE FUNCTION admin_credentials_guard();

CREATE TRIGGER admin_credentials_guard_delete
    BEFORE DELETE OR TRUNCATE ON admin_credentials
    FOR EACH STATEMENT
    EXECUTE FUNCTION admin_credentials_guard();

CREATE TABLE applied_changes (
    change_sha256 bytea       PRIMARY KEY CHECK (octet_length(change_sha256) = 32),
    org           text        NOT NULL CHECK (org ~ '^[a-z0-9][a-z0-9_.-]{0,62}$'),
    kind          text        NOT NULL CHECK (kind <> ''),
    proposed_by   text        NOT NULL CHECK (proposed_by <> ''),
    approved_by   text[]      NOT NULL CHECK (cardinality(approved_by) >= 1),
    change        bytea       NOT NULL,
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

REVOKE ALL ON TABLE admin_credentials, applied_changes FROM PUBLIC;
REVOKE ALL ON FUNCTION admin_credentials_guard(), applied_changes_reject_change() FROM PUBLIC;

GRANT SELECT ON TABLE admin_credentials, applied_changes TO sinete_vault, sinete_console;
GRANT INSERT (credential_id, org, admin_id, public_key) ON TABLE admin_credentials
    TO sinete_vault;
GRANT UPDATE (sign_count, revoked_at) ON TABLE admin_credentials TO sinete_vault;
GRANT INSERT (change_sha256, org, kind, proposed_by, approved_by, change, ledger_seq)
    ON TABLE applied_changes TO sinete_vault;
