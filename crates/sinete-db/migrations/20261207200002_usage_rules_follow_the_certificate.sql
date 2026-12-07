-- Decision G12 (2026-12-07): "quando renovar o certificado tem que manter as
-- regras". A usage rule names the certificate. The version in use at signing
-- time is the current one in `custody.vault_a1_inventory`, and the ledger
-- event of each use records which version signed.
--
-- A rule is deleted together with its certificate (the foreign keys below):
-- deleting a certificate removes its rules and its drafts; importing the same
-- file again is a new certificate with no rules.
--
-- Expand only: `version_id` stays on both tables, nullable and unused, and the
-- previous release's function `custody.lock_a1_usage_grant` stays. The contract
-- release drops them. A row that still carries a version is a legacy row and
-- grants nothing: every read of this release filters `version_id IS NULL`.

-- A rule or draft for a version that is no longer current already granted
-- nothing and was invisible. Remove it; the current version's rows are kept.
DELETE FROM custody.a1_usage_grants AS grant_row
WHERE NOT EXISTS (
    SELECT 1 FROM custody.vault_a1_inventory AS cert
    WHERE cert.organization_id = grant_row.organization_id AND cert.id = grant_row.certificate_id
      AND cert.version_id = grant_row.version_id
);
DELETE FROM custody.console_a1_usage_drafts AS draft
WHERE NOT EXISTS (
    SELECT 1 FROM custody.vault_a1_inventory AS cert
    WHERE cert.organization_id = draft.organization_id AND cert.id = draft.certificate_id
      AND cert.version_id = draft.version_id
);

ALTER TABLE custody.a1_usage_grants DROP CONSTRAINT a1_usage_grants_pkey;
ALTER TABLE custody.a1_usage_grants
    ADD COLUMN id uuid NOT NULL DEFAULT gen_random_uuid(),
    ALTER COLUMN version_id DROP NOT NULL;
ALTER TABLE custody.a1_usage_grants ADD PRIMARY KEY (id);
UPDATE custody.a1_usage_grants SET version_id = NULL;
-- One rule per person, certificate and portal. The legacy index keeps the
-- previous release's rows (and its tests) behaving as before.
CREATE UNIQUE INDEX a1_usage_rules_by_user
    ON custody.a1_usage_grants (organization_id, user_id, certificate_id, application_id)
    WHERE version_id IS NULL;
CREATE UNIQUE INDEX a1_usage_grants_legacy_by_version
    ON custody.a1_usage_grants (organization_id, user_id, certificate_id, version_id, application_id)
    WHERE version_id IS NOT NULL;
ALTER TABLE custody.a1_usage_grants
    ADD FOREIGN KEY (organization_id, certificate_id)
        REFERENCES custody.vault_a1_inventory (organization_id, id) ON DELETE CASCADE;

ALTER TABLE custody.console_a1_usage_drafts ALTER COLUMN version_id DROP NOT NULL;
UPDATE custody.console_a1_usage_drafts SET version_id = NULL;
CREATE UNIQUE INDEX console_a1_usage_drafts_by_certificate
    ON custody.console_a1_usage_drafts (organization_id, certificate_id, user_id, application_id)
    WHERE version_id IS NULL;

-- A signing transaction holds the rule until its audit event commits. A
-- simultaneous withdrawal waits at this same row.
CREATE FUNCTION custody.lock_a1_usage_rule(
    p_org uuid, p_user uuid, p_certificate uuid, p_application text
) RETURNS TABLE (revision bigint, confirmation text)
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT g.revision, g.confirmation
    FROM custody.a1_usage_grants AS g
    WHERE g.organization_id = p_org AND g.certificate_id = p_certificate
      AND g.user_id = p_user AND g.application_id = p_application
      AND g.version_id IS NULL AND g.active
    FOR SHARE OF g NOWAIT;
$$;

REVOKE ALL ON FUNCTION custody.lock_a1_usage_rule(uuid, uuid, uuid, text)
    FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;
GRANT EXECUTE ON FUNCTION custody.lock_a1_usage_rule(uuid, uuid, uuid, text) TO sinete_vault;

-- The publication function of the previous migration, without the version.
DROP FUNCTION custody.publish_a1_usage_grant(
    uuid, uuid, uuid, text, uuid, uuid, uuid, text, text, boolean, bigint
);
CREATE FUNCTION custody.publish_a1_usage_rule(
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
        PERFORM 1 FROM custody.console_users AS u
        WHERE u.organization_id = p_org AND u.id = p_user AND u.disabled_at IS NULL
        FOR SHARE OF u;
        IF NOT FOUND THEN RETURN NULL; END IF;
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
        WHERE g.organization_id = p_org AND g.user_id = p_user AND g.certificate_id = p_certificate
          AND g.application_id = p_application AND g.version_id IS NULL
          AND g.revision = p_base_revision AND (p_active OR g.active)
        RETURNING g.revision INTO revised;
    END IF;
    RETURN revised;
END;
$$;

REVOKE ALL ON FUNCTION custody.publish_a1_usage_rule(
    uuid, uuid, uuid, text, uuid, uuid, text, text, boolean, bigint
) FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;
GRANT EXECUTE ON FUNCTION custody.publish_a1_usage_rule(
    uuid, uuid, uuid, text, uuid, uuid, text, text, boolean, bigint
) TO sinete_console;
