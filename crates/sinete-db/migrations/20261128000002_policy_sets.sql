-- Versioned Cedar policy sets, one sequence of versions per organization.
--
-- A version is never edited or removed: a change inserts the next version.
-- The vault validates the text against the Cedar schema in Rust before it
-- inserts (sinete_db::policies::PolicyStore::insert), and validates again
-- when it loads, falling back to the newest version that still validates.
-- Only the vault inserts, and it does so only for a change approved by the
-- administrators' passkeys (ApplySignedChange), recorded in the ledger in
-- the same transaction.
--
-- Every insert notifies channel 'sinete_policies' with the payload
-- '<org>:<version>'; the notification is delivered on commit, so a
-- rolled-back change never reloads anything.

CREATE TABLE policy_sets (
    org           text        NOT NULL CHECK (org ~ '^[a-z0-9][a-z0-9_.-]{0,62}$'),
    version       bigint      NOT NULL CHECK (version >= 1),
    policies      text        NOT NULL,
    sha256        bytea       NOT NULL CHECK (octet_length(sha256) = 32),
    created_by    text        NOT NULL CHECK (created_by <> ''),
    change_sha256 bytea       CHECK (octet_length(change_sha256) = 32),
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org, version)
);

CREATE FUNCTION policy_sets_reject_change() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION '% on policy_sets rejected: policy versions are immutable', TG_OP
        USING ERRCODE = 'restrict_violation';
END
$$;

CREATE TRIGGER policy_sets_immutable
    BEFORE UPDATE OR DELETE OR TRUNCATE ON policy_sets
    FOR EACH STATEMENT
    EXECUTE FUNCTION policy_sets_reject_change();

-- Versions are contiguous: the next one is always max + 1.
CREATE FUNCTION policy_sets_next_version() RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    last bigint;
BEGIN
    SELECT coalesce(max(p.version), 0) INTO last FROM policy_sets p WHERE p.org = NEW.org;
    IF NEW.version <> last + 1 THEN
        RAISE EXCEPTION 'policy version for % must be %, not %', NEW.org, last + 1, NEW.version
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER policy_sets_contiguous
    BEFORE INSERT ON policy_sets
    FOR EACH ROW
    EXECUTE FUNCTION policy_sets_next_version();

CREATE FUNCTION policy_sets_notify() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    PERFORM pg_notify('sinete_policies', NEW.org || ':' || NEW.version::text);
    RETURN NULL;
END
$$;

CREATE TRIGGER policy_sets_notify_insert
    AFTER INSERT ON policy_sets
    FOR EACH ROW
    EXECUTE FUNCTION policy_sets_notify();

REVOKE ALL ON TABLE policy_sets FROM PUBLIC;
REVOKE ALL ON FUNCTION
    policy_sets_reject_change(), policy_sets_next_version(), policy_sets_notify()
FROM PUBLIC;

GRANT SELECT ON TABLE policy_sets TO sinete_vault, sinete_console;
GRANT INSERT (org, version, policies, sha256, created_by, change_sha256)
    ON TABLE policy_sets TO sinete_vault;
