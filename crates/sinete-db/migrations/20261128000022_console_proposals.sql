-- Proposals waiting for a quorum of administrators' passkeys, and the
-- approvals collected for them.
--
-- A proposal carries the canonical bytes of a change. Approvers sign a
-- WebAuthn assertion whose challenge is SHA-256 of those bytes; once the
-- quorum is reached the console sends the bytes and the assertions to the
-- vault (ApplySignedChange), which verifies them again and applies the
-- change. Proposals that the console itself applies ('console': access to
-- recorded content) follow the same quorum rules.
--
-- - Changes that carry secrets (a .pfx and its password) are stored only
--   sealed with the console's KEK (change_sealed, a sinete_core::crypto
--   envelope bound to the proposal id); others in clear (change_plain).
-- - change_sha256 is fixed at insert and is what every approval signs.
-- - Approvals are insert-only, one per approver, and never by the proposer
--   (enforced by a trigger as well as by the console).
-- - Nothing is ever deleted; proposals only move forward through status.

CREATE TABLE console_proposals (
    id             uuid        PRIMARY KEY,
    kind           text        NOT NULL CHECK (kind IN ('rule-change', 'access-grant', 'certificate')),
    applies_in     text        NOT NULL CHECK (applies_in IN ('vault', 'console')),
    title          text        NOT NULL CHECK (length(title) BETWEEN 1 AND 300),
    target         text        CHECK (target IS NULL OR length(target) <= 300),
    subject        text        CHECK (subject IS NULL OR length(subject) <= 200),
    -- Lines prefixed with '+', '-' or ' ', for display.
    diff           text        NOT NULL DEFAULT '' CHECK (length(diff) <= 65536),
    -- JSON array of [label, value] pairs, for display.
    impact         text        NOT NULL DEFAULT '[]' CHECK (length(impact) <= 8192),
    proposed_by    text        NOT NULL REFERENCES console_users (id),
    proposed_at    timestamptz NOT NULL DEFAULT now(),
    required       smallint    NOT NULL CHECK (required BETWEEN 1 AND 10),
    change_plain   bytea,
    change_sealed  bytea,
    change_sha256  bytea       NOT NULL CHECK (octet_length(change_sha256) = 32),
    status         text        NOT NULL DEFAULT 'pending'
                               CHECK (status IN ('pending', 'quorum', 'applied', 'refused')),
    decided_by     text        REFERENCES console_users (id),
    decided_at     timestamptz,
    policy_version bigint,
    vault_seq      bigint,
    last_error     text        CHECK (last_error IS NULL OR length(last_error) <= 500),
    -- Access grants ('access-grant'): who may open which content, until when.
    grant_user     text        REFERENCES console_users (id),
    grant_target   text        CHECK (grant_target IS NULL OR length(grant_target) <= 300),
    grant_expires_at timestamptz,
    grant_opened_at  timestamptz,
    CHECK (num_nonnulls(change_plain, change_sealed) = 1),
    CHECK ((kind = 'access-grant') = (applies_in = 'console')),
    CHECK ((kind = 'access-grant') = (grant_user IS NOT NULL AND grant_target IS NOT NULL)),
    CHECK (status IN ('pending', 'quorum') OR decided_at IS NOT NULL)
);

CREATE INDEX console_proposals_open ON console_proposals (proposed_at)
    WHERE status IN ('pending', 'quorum');
CREATE INDEX console_proposals_grants ON console_proposals (grant_user, grant_target)
    WHERE kind = 'access-grant';

CREATE TABLE console_proposal_approvals (
    proposal_id        uuid        NOT NULL REFERENCES console_proposals (id),
    approver           text        NOT NULL REFERENCES console_users (id),
    credential_id      bytea       NOT NULL CHECK (octet_length(credential_id) BETWEEN 16 AND 1023),
    authenticator_data bytea       NOT NULL CHECK (octet_length(authenticator_data) BETWEEN 37 AND 4096),
    client_data_json   bytea       NOT NULL CHECK (octet_length(client_data_json) BETWEEN 1 AND 4096),
    signature          bytea       NOT NULL CHECK (octet_length(signature) BETWEEN 8 AND 512),
    approved_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (proposal_id, approver)
);

CREATE FUNCTION console_approval_check() RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    p record;
BEGIN
    SELECT proposed_by, status INTO p FROM console_proposals WHERE id = NEW.proposal_id;
    IF p.proposed_by = NEW.approver THEN
        RAISE EXCEPTION 'a proposal cannot be approved by its proposer'
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF p.status <> 'pending' THEN
        RAISE EXCEPTION 'proposal is no longer open for approval'
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER console_proposal_approvals_check
    BEFORE INSERT ON console_proposal_approvals
    FOR EACH ROW
    EXECUTE FUNCTION console_approval_check();

CREATE TRIGGER console_proposal_approvals_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON console_proposal_approvals
    FOR EACH STATEMENT
    EXECUTE FUNCTION ledger_reject_change();

CREATE TRIGGER console_proposals_no_delete
    BEFORE DELETE OR TRUNCATE ON console_proposals
    FOR EACH STATEMENT
    EXECUTE FUNCTION ledger_reject_change();

REVOKE ALL ON TABLE console_proposals, console_proposal_approvals FROM PUBLIC;
REVOKE ALL ON FUNCTION console_approval_check() FROM PUBLIC;

GRANT SELECT, INSERT ON TABLE console_proposals TO sinete_console;
GRANT UPDATE (status, decided_by, decided_at, policy_version, vault_seq, last_error,
              grant_expires_at, grant_opened_at)
    ON TABLE console_proposals TO sinete_console;
GRANT SELECT, INSERT ON TABLE console_proposal_approvals TO sinete_console;
