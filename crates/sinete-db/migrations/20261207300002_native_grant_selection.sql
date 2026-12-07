-- Select the same unique grant for a list entry and a signature. The unique
-- indexes on native_use_grants allow at most one candidate for each audience.
CREATE FUNCTION custody.preferred_native_use_rule(p_org uuid, p_user uuid, p_certificate uuid)
RETURNS SETOF custody.native_use_grants
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT g.*
    FROM custody.native_use_grants AS g
    WHERE g.organization_id = p_org AND g.certificate_id = p_certificate
      AND (g.user_id = p_user OR g.user_id IS NULL) AND g.active
    ORDER BY (g.user_id IS NOT NULL) DESC
    LIMIT 1;
$$;

REVOKE ALL ON FUNCTION custody.preferred_native_use_rule(uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION custody.preferred_native_use_rule(uuid, uuid, uuid) TO sinete_vault;

CREATE FUNCTION custody.lock_preferred_native_use_rule(p_org uuid, p_user uuid, p_certificate uuid)
RETURNS TABLE (id uuid, organization boolean, revision bigint, confirmation text)
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT g.id, g.user_id IS NULL, g.revision, g.confirmation
    FROM custody.preferred_native_use_rule(p_org, p_user, p_certificate) AS selected
    JOIN custody.native_use_grants AS g ON g.id = selected.id
    WHERE g.active AND g.revision = selected.revision
    FOR SHARE OF g NOWAIT;
$$;

REVOKE ALL ON FUNCTION custody.lock_preferred_native_use_rule(uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION custody.lock_preferred_native_use_rule(uuid, uuid, uuid) TO sinete_vault;
