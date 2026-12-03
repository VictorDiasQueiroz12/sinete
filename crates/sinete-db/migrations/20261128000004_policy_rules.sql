-- Cedar rules, the unit administrators edit and approve (`rule.set`).
--
-- Each rule has its own contiguous versions (1, 2, ...); a version is never
-- edited or removed. The organization's policy set (policy_sets) is the
-- concatenation of the newest version of every rule, ordered by rule id:
-- when the vault applies a rule.set change it inserts the rule version and
-- the policy set version it produced in the same transaction, together with
-- the ledger event and the applied_changes row. Every policy of a rule is
-- annotated @id("<rule_id>") or @id("<rule_id>/..."), checked in Rust
-- (sinete_core::policy::validate_rule) before the insert.

CREATE TABLE policy_rules (
    org            text        NOT NULL CHECK (org ~ '^[a-z0-9][a-z0-9_.-]{0,62}$'),
    rule_id        text        NOT NULL CHECK (rule_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$'),
    version        bigint      NOT NULL CHECK (version >= 1),
    cedar          text        NOT NULL CHECK (cedar <> ''),
    policy_version bigint      NOT NULL,
    created_by     text        NOT NULL CHECK (created_by <> ''),
    change_sha256  bytea       NOT NULL CHECK (octet_length(change_sha256) = 32),
    created_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org, rule_id, version),
    FOREIGN KEY (org, policy_version) REFERENCES policy_sets (org, version)
);

CREATE FUNCTION policy_rules_reject_change() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION '% on policy_rules rejected: rule versions are immutable', TG_OP
        USING ERRCODE = 'restrict_violation';
END
$$;

CREATE TRIGGER policy_rules_immutable
    BEFORE UPDATE OR DELETE OR TRUNCATE ON policy_rules
    FOR EACH STATEMENT
    EXECUTE FUNCTION policy_rules_reject_change();

CREATE FUNCTION policy_rules_next_version() RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    last bigint;
BEGIN
    SELECT coalesce(max(r.version), 0) INTO last FROM policy_rules r
        WHERE r.org = NEW.org AND r.rule_id = NEW.rule_id;
    IF NEW.version <> last + 1 THEN
        RAISE EXCEPTION 'version of rule % must be %, not %', NEW.rule_id, last + 1, NEW.version
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER policy_rules_contiguous
    BEFORE INSERT ON policy_rules
    FOR EACH ROW
    EXECUTE FUNCTION policy_rules_next_version();

REVOKE ALL ON TABLE policy_rules FROM PUBLIC;
REVOKE ALL ON FUNCTION policy_rules_reject_change(), policy_rules_next_version() FROM PUBLIC;

GRANT SELECT ON TABLE policy_rules TO sinete_vault, sinete_console;
GRANT INSERT (org, rule_id, version, cedar, policy_version, created_by, change_sha256)
    ON TABLE policy_rules TO sinete_vault;
