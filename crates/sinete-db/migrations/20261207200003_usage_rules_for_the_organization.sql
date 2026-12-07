-- Decision G10 (2026-12-07): "todos os users da org da Musa têm que ter acesso
-- aos 3". A usage rule may name the whole organization instead of one person:
-- everyone admitted to this organization may use the certificate on the portal.
-- `user_id IS NULL` means the whole organization. A person who signs in through
-- the organization's SSO and is admitted is covered with no per-person row:
-- `custody.agent_session` already refuses a disabled or unadmitted user and a
-- user of another organization, and every rule is keyed by organization.
--
-- Expand only: both columns merely become nullable.

ALTER TABLE custody.a1_usage_grants ALTER COLUMN user_id DROP NOT NULL;
CREATE UNIQUE INDEX a1_usage_rules_for_the_organization
    ON custody.a1_usage_grants (organization_id, certificate_id, application_id)
    WHERE user_id IS NULL AND version_id IS NULL;

ALTER TABLE custody.console_a1_usage_drafts ALTER COLUMN user_id DROP NOT NULL;
CREATE UNIQUE INDEX console_a1_usage_drafts_for_the_organization
    ON custody.console_a1_usage_drafts (organization_id, certificate_id, application_id)
    WHERE user_id IS NULL AND version_id IS NULL;

-- Locks the person's own rule and the organization's rule for the certificate
-- and portal: either may authorize the use, and a simultaneous withdrawal of
-- either waits until the signing event commits.
CREATE OR REPLACE FUNCTION custody.lock_a1_usage_rule(
    p_org uuid, p_user uuid, p_certificate uuid, p_application text
) RETURNS TABLE (revision bigint, confirmation text)
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT g.revision, g.confirmation
    FROM custody.a1_usage_grants AS g
    WHERE g.organization_id = p_org AND g.certificate_id = p_certificate
      AND (g.user_id = p_user OR g.user_id IS NULL) AND g.application_id = p_application
      AND g.version_id IS NULL AND g.active
    FOR SHARE OF g NOWAIT;
$$;

-- `p_user IS NULL` publishes or withdraws the organization's rule.
CREATE OR REPLACE FUNCTION custody.publish_a1_usage_rule(
    p_org uuid, p_actor uuid, p_session uuid, p_issuer text,
    p_user uuid, p_certificate uuid, p_application text,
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
        IF p_user IS NOT NULL THEN
            PERFORM 1 FROM custody.console_users AS u
            WHERE u.organization_id = p_org AND u.id = p_user AND u.disabled_at IS NULL
            FOR SHARE OF u;
            IF NOT FOUND THEN RETURN NULL; END IF;
        END IF;
        PERFORM 1 FROM custody.vault_a1_inventory AS c
        WHERE c.organization_id = p_org AND c.id = p_certificate
        FOR SHARE OF c;
        IF NOT FOUND THEN RETURN NULL; END IF;
    END IF;

    IF p_base_revision = 0 THEN
        IF NOT p_active THEN RETURN NULL; END IF;
        INSERT INTO custody.a1_usage_grants
            (organization_id, user_id, certificate_id, application_id,
             confirmation, active, revision)
        VALUES (p_org, p_user, p_certificate, p_application, p_confirmation, TRUE, 1)
        ON CONFLICT DO NOTHING
        RETURNING revision INTO revised;
    ELSE
        UPDATE custody.a1_usage_grants AS g
        SET confirmation = p_confirmation, active = p_active, revision = g.revision + 1
        WHERE g.organization_id = p_org AND g.user_id IS NOT DISTINCT FROM p_user
          AND g.certificate_id = p_certificate
          AND g.application_id = p_application AND g.version_id IS NULL
          AND g.revision = p_base_revision AND (p_active OR g.active)
        RETURNING g.revision INTO revised;
    END IF;
    RETURN revised;
END;
$$;
