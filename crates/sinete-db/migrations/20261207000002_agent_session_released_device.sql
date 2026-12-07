-- Plan 0005, slice S1, expand step 2 of 2: an agent session is usable only
-- from a device an administrator released and nobody revoked.
--
-- `custody.agent_session` keeps its signature and its result columns. It gains
-- one join: the device record of the session's organization and device must be
-- released and not revoked. A session of a device with no record (every
-- session issued before this migration) therefore stops validating, which is
-- the intent: a computer is usable only after it is released.
--
-- The function never says why it returned nothing. `custody.agent_session_refusal`
-- does, and the Vault calls it only after `agent_session` returned no row, so
-- a caller that forgets it fails closed.

CREATE OR REPLACE FUNCTION custody.agent_session(p_hash bytea, p_device text)
RETURNS TABLE (
    session_id uuid,
    user_id uuid,
    organization_id uuid,
    use_confirmed_until timestamptz
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    active_registration bytea;
BEGIN
    IF pg_catalog.octet_length(p_hash) IS DISTINCT FROM 32
        OR p_device IS NULL OR NOT (p_device COLLATE "C" ~ '^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$')
    THEN
        RETURN;
    END IF;

    SELECT policy.registration INTO active_registration
    FROM custody.sso_policy AS policy
    WHERE policy.singleton AND policy.revision > 0
    FOR SHARE OF policy NOWAIT;
    IF NOT FOUND THEN
        RETURN;
    END IF;

    RETURN QUERY
    SELECT s.id, u.id, u.organization_id,
           CASE WHEN s.oidc_use_confirmed_until IS NOT NULL
                THEN LEAST(s.oidc_use_confirmed_until, a.expires_at) END
    FROM custody.agent_sessions AS a
    JOIN custody.console_sessions AS s ON s.id = a.session_id
    JOIN custody.console_users AS u ON u.id = s.user_id
    JOIN custody.console_installation AS i ON i.organization_id = u.organization_id AND i.singleton
    JOIN custody.console_oidc_links AS l ON l.issuer = a.issuer AND l.subject = a.subject
        AND l.user_id = u.id
    JOIN custody.devices AS d ON d.organization_id = u.organization_id AND d.device_id = a.device_id
    WHERE a.proof_hash = p_hash AND a.device_id = p_device AND a.revoked_at IS NULL
      AND a.registration = active_registration AND s.oidc_registration = active_registration
      AND a.expires_at > pg_catalog.clock_timestamp() AND s.expires_at > pg_catalog.clock_timestamp()
      AND u.disabled_at IS NULL AND l.last_oidc_admitted
      AND d.released_at IS NOT NULL AND d.revoked_at IS NULL
    FOR SHARE OF a, s, u, l, d NOWAIT;
END;
$$;

-- Why a session that is otherwise valid is not usable. NULL when the session
-- is not valid for any other reason (unknown token, expired, wrong device,
-- disabled user) or when nothing is wrong: the caller then reports a plain
-- invalid session.
CREATE FUNCTION custody.agent_session_refusal(p_hash bytea, p_device text)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    active_registration bytea;
    refusal text;
BEGIN
    IF pg_catalog.octet_length(p_hash) IS DISTINCT FROM 32
        OR p_device IS NULL OR NOT (p_device COLLATE "C" ~ '^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$')
    THEN
        RETURN NULL;
    END IF;

    SELECT policy.registration INTO active_registration
    FROM custody.sso_policy AS policy
    WHERE policy.singleton AND policy.revision > 0;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;

    SELECT CASE WHEN d.revoked_at IS NOT NULL THEN 'device_revoked'
                WHEN d.released_at IS NULL THEN 'device_not_released'
           END
    INTO refusal
    FROM custody.agent_sessions AS a
    JOIN custody.console_sessions AS s ON s.id = a.session_id
    JOIN custody.console_users AS u ON u.id = s.user_id
    JOIN custody.console_installation AS i ON i.organization_id = u.organization_id AND i.singleton
    JOIN custody.console_oidc_links AS l ON l.issuer = a.issuer AND l.subject = a.subject
        AND l.user_id = u.id
    LEFT JOIN custody.devices AS d ON d.organization_id = u.organization_id AND d.device_id = a.device_id
    WHERE a.proof_hash = p_hash AND a.device_id = p_device AND a.revoked_at IS NULL
      AND a.registration = active_registration AND s.oidc_registration = active_registration
      AND a.expires_at > pg_catalog.clock_timestamp() AND s.expires_at > pg_catalog.clock_timestamp()
      AND u.disabled_at IS NULL AND l.last_oidc_admitted;
    RETURN refusal;
END;
$$;

REVOKE ALL ON FUNCTION custody.agent_session_refusal(bytea, text)
    FROM PUBLIC, sinete_console, sinete_edge, sinete_vault;
GRANT EXECUTE ON FUNCTION custody.agent_session_refusal(bytea, text) TO sinete_vault;
