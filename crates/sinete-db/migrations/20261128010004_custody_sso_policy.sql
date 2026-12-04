-- Track each activated Custody SSO policy independently of its content.
-- Revision zero preserves the registration accepted by alpha.2.
CREATE TABLE custody.sso_policy (
    singleton boolean PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
    fingerprint bytea,
    registration bytea,
    CHECK (
        (revision = 0 AND fingerprint IS NULL AND registration IS NULL)
        OR (revision > 0
            AND fingerprint IS NOT NULL AND pg_catalog.octet_length(fingerprint) = 32
            AND registration IS NOT NULL AND pg_catalog.octet_length(registration) = 32)
    )
);

INSERT INTO custody.sso_policy DEFAULT VALUES;
REVOKE ALL ON custody.sso_policy FROM PUBLIC, sinete_console, sinete_edge, sinete_vault;
GRANT SELECT ON custody.sso_policy TO sinete_console;

-- Hold the policy lock from the start of a login write transaction. The
-- locking query needs elevated privileges that the console role lacks.
CREATE FUNCTION custody.sso_policy_lock(p_registration bytea)
RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT pg_catalog.octet_length(p_registration) = 32
        AND (policy.revision = 0 OR policy.registration = p_registration)
    FROM custody.sso_policy AS policy
    WHERE policy.singleton
    FOR SHARE OF policy NOWAIT;
$$;

REVOKE ALL ON FUNCTION custody.sso_policy_lock(bytea)
    FROM PUBLIC, sinete_console, sinete_edge, sinete_vault;
GRANT EXECUTE ON FUNCTION custody.sso_policy_lock(bytea) TO sinete_console;

-- A mixed deployment may include an old console that does not lock the
-- policy when issuing sessions. Fence that write after the first activation.
-- Existing session creation inserts and binds the row in one transaction.
CREATE FUNCTION custody.sso_policy_bind_session()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF NEW.oidc_registration IS NOT NULL
       AND custody.sso_policy_lock(NEW.oidc_registration) IS DISTINCT FROM TRUE THEN
        RAISE check_violation USING MESSAGE = 'inactive custody SSO registration';
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION custody.sso_policy_bind_session()
    FROM PUBLIC, sinete_console, sinete_edge, sinete_vault;

CREATE TRIGGER sso_policy_bind_session
    BEFORE INSERT OR UPDATE OF oidc_registration ON custody.console_sessions
    FOR EACH ROW EXECUTE FUNCTION custody.sso_policy_bind_session();

CREATE OR REPLACE FUNCTION custody.vault_a1_authorize(
    p_organization_id uuid, p_actor_user_id uuid, p_actor_session_id uuid, p_actor_issuer text
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    session_registration bytea;
    admin_issued_at bigint;
    privileged_until timestamptz;
BEGIN
    -- Lock the active policy before locking the user or session. A policy
    -- activation and an authorized vault mutation serialize at this row.
    PERFORM 1 FROM custody.sso_policy FOR SHARE NOWAIT;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    PERFORM 1
    FROM custody.console_users AS u
    WHERE u.organization_id = p_organization_id AND u.id = p_actor_user_id
      AND u.disabled_at IS NULL
    FOR SHARE OF u NOWAIT;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    SELECT s.oidc_registration, s.oidc_admin_issued_at, s.oidc_privileged_until
    INTO session_registration, admin_issued_at, privileged_until
    FROM custody.console_sessions AS s
    WHERE s.id = p_actor_session_id AND s.user_id = p_actor_user_id
      AND s.expires_at > pg_catalog.clock_timestamp()
    FOR SHARE OF s NOWAIT;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    IF p_actor_issuer IS NULL THEN
        RETURN FALSE;
    END IF;
    IF session_registration IS NULL OR admin_issued_at IS NULL OR privileged_until IS NULL THEN
        RETURN FALSE;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM custody.sso_policy AS policy
        WHERE policy.revision = 0 OR policy.registration = session_registration
    ) THEN
        RETURN FALSE;
    END IF;

    PERFORM 1 FROM custody.console_oidc_links AS l
    WHERE l.user_id = p_actor_user_id AND l.issuer = p_actor_issuer
      AND l.last_oidc_admin AND l.last_oidc_issued_at = admin_issued_at
    FOR SHARE OF l NOWAIT;
    RETURN FOUND AND privileged_until > pg_catalog.clock_timestamp();
END;
$$;

CREATE OR REPLACE FUNCTION custody.primary_admin_org(
    browser_user uuid, browser_org uuid, browser_session uuid, browser_issuer text
) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT org_map.primary_id
    FROM custody.console_sessions AS session
    JOIN custody.console_users AS browser ON browser.id = session.user_id
    JOIN custody.console_oidc_links AS link ON link.user_id = browser.id
    JOIN custody.primary_organizations AS org_map ON org_map.custody_id = browser.organization_id
    JOIN custody.primary_users AS user_map ON user_map.custody_id = browser.id
    JOIN public.console_sso_identities AS identity
        ON identity.issuer = link.issuer AND identity.subject = link.subject
        AND identity.user_id = user_map.primary_id
    JOIN public.console_users AS primary_user
        ON primary_user.id = user_map.primary_id AND primary_user.org_id = org_map.primary_id
    WHERE session.id = browser_session
      AND browser.id = browser_user AND browser.organization_id = browser_org
      AND browser.disabled_at IS NULL AND primary_user.enabled AND primary_user.origin = 'sso'
      AND link.issuer = browser_issuer AND link.last_oidc_admin
      AND session.oidc_registration IS NOT NULL
      AND EXISTS (
          SELECT 1 FROM custody.sso_policy AS policy
          WHERE policy.revision = 0 OR policy.registration = session.oidc_registration
      )
      AND session.oidc_admin_issued_at = link.last_oidc_issued_at
      AND session.expires_at > statement_timestamp()
      AND session.oidc_privileged_until > statement_timestamp()
      AND EXISTS (
          SELECT 1 FROM public.console_group_members AS membership
          JOIN public.console_groups AS quorum ON quorum.id = membership.group_id
          WHERE membership.user_id = primary_user.id AND membership.source = 'local'
            AND quorum.org_id = org_map.primary_id AND quorum.admin
      );
$$;
