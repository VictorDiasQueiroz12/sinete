-- Decision G11 (2026-12-07): a certificate usage rule is published at once by
-- an administrator, with no second approver. Only an administrator could ever
-- propose a rule (`custody.a1_usage_proposer` needs `custody.primary_admin_org`),
-- so the quorum path for usage rules had no remaining use. The quorum stays for
-- passkey enrolment and the other places that use it.
--
-- Expand only: `custody.apply_a1_usage_grant`, `custody.a1_usage_proposals` and
-- `custody.a1_usage_proposer` stay in place for the previous release's
-- tests (`upgrade` job). No process of this release calls the first two, and
-- the Vault no longer accepts the `custody.a1_usage.set` change kind; the
-- contract release drops them.

-- A usage proposal still open can never be applied now. Close it with a
-- reason instead of leaving it on the review page.
UPDATE public.console_proposals AS proposal
SET status = 'refused',
    decided_at = pg_catalog.clock_timestamp(),
    last_error = 'Usage rules are now published by an administrator without a quorum.'
FROM custody.a1_usage_proposals AS bridge
WHERE bridge.proposal_id = proposal.id AND proposal.status IN ('pending', 'quorum');

-- The Console role cannot write the active grants table. This function checks
-- that the caller is an administrator with a live lease (the same check that
-- decided who could propose a rule) and writes the grant. The caller commits
-- the result with its ledger event in one transaction.
CREATE FUNCTION custody.publish_a1_usage_grant(
    p_org uuid, p_actor uuid, p_session uuid, p_issuer text,
    p_user uuid, p_certificate uuid, p_version uuid, p_application text,
    p_confirmation text, p_active boolean, p_base_revision bigint
) RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    revised bigint;
BEGIN
    IF custody.primary_admin_org(p_actor, p_org, p_session, p_issuer) IS NULL
        OR p_base_revision < 0
        OR p_confirmation NOT IN ('provider_session', 'verified_mfa')
        OR p_application IS NULL
        OR p_application COLLATE "C" !~ '^[a-z0-9_-]+(/[a-z0-9_-]+)*$'
        OR pg_catalog.octet_length(p_application) > 96
    THEN
        RETURN NULL;
    END IF;

    IF p_active THEN
        PERFORM 1 FROM custody.console_users AS u
        WHERE u.organization_id = p_org AND u.id = p_user AND u.disabled_at IS NULL
        FOR SHARE OF u;
        IF NOT FOUND THEN RETURN NULL; END IF;
        PERFORM 1 FROM custody.vault_a1_inventory AS c
        WHERE c.organization_id = p_org AND c.id = p_certificate AND c.version_id = p_version
        FOR SHARE OF c;
        IF NOT FOUND THEN RETURN NULL; END IF;
    END IF;

    IF p_base_revision = 0 THEN
        IF NOT p_active THEN RETURN NULL; END IF;
        INSERT INTO custody.a1_usage_grants
            (organization_id, user_id, certificate_id, version_id, application_id,
             confirmation, active, revision)
        VALUES (p_org, p_user, p_certificate, p_version, p_application, p_confirmation, TRUE, 1)
        ON CONFLICT DO NOTHING
        RETURNING revision INTO revised;
    ELSE
        UPDATE custody.a1_usage_grants AS g
        SET confirmation = p_confirmation, active = p_active, revision = g.revision + 1
        WHERE g.organization_id = p_org AND g.user_id = p_user AND g.certificate_id = p_certificate
          AND g.version_id = p_version AND g.application_id = p_application
          AND g.revision = p_base_revision AND (p_active OR g.active)
        RETURNING g.revision INTO revised;
    END IF;
    RETURN revised;
END;
$$;

REVOKE ALL ON FUNCTION custody.publish_a1_usage_grant(
    uuid, uuid, uuid, text, uuid, uuid, uuid, text, text, boolean, bigint
) FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;
GRANT EXECUTE ON FUNCTION custody.publish_a1_usage_grant(
    uuid, uuid, uuid, text, uuid, uuid, uuid, text, text, boolean, bigint
) TO sinete_console;
