-- Preserve the source application when a conversion reactivates a grant.
CREATE OR REPLACE FUNCTION custody.publish_native_use_rule(
    p_org uuid, p_actor uuid, p_session uuid, p_issuer text,
    p_user uuid, p_certificate uuid, p_confirmation text, p_active boolean,
    p_base_revision bigint, p_converted_from text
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
        OR p_active IS NULL
        OR (p_converted_from IS NOT NULL
            AND (p_converted_from COLLATE "C" !~ '^[a-z0-9_-]+(/[a-z0-9_-]+)*$'
                 OR pg_catalog.octet_length(p_converted_from) > 96))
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
        INSERT INTO custody.native_use_grants
            (organization_id, user_id, certificate_id, confirmation, active, revision,
             converted_from_application)
        VALUES (p_org, p_user, p_certificate, p_confirmation, TRUE, 1, p_converted_from)
        ON CONFLICT DO NOTHING
        RETURNING revision INTO revised;
    ELSE
        UPDATE custody.native_use_grants AS g
        SET confirmation = p_confirmation, active = p_active, revision = g.revision + 1,
            converted_from_application = CASE WHEN p_active THEN
                COALESCE(p_converted_from, g.converted_from_application)
                ELSE g.converted_from_application END
        WHERE g.organization_id = p_org AND g.user_id IS NOT DISTINCT FROM p_user
          AND g.certificate_id = p_certificate
          AND g.revision = p_base_revision AND (p_active OR g.active)
        RETURNING g.revision INTO revised;
    END IF;
    RETURN revised;
END;
$$;
