ALTER TABLE public.console_sessions
    ADD COLUMN oidc_privileged_until timestamptz;

-- Existing privileged sessions already carry a shortened base expiration.
-- Keep their current deadline while separating the deadlines for new sessions.
UPDATE public.console_sessions
SET oidc_privileged_until = expires_at
WHERE oidc_admin_issued_at IS NOT NULL OR oidc_auditor_issued_at IS NOT NULL;

-- An old binary may still insert sessions during a coordinated update. A NULL
-- deadline confers no OIDC privileges in the updated console or vault.
ALTER TABLE public.console_sessions
    ADD CONSTRAINT console_sessions_oidc_lease_check CHECK (
        oidc_privileged_until IS NULL OR (
            oidc_registration IS NOT NULL
            AND (oidc_admin_issued_at IS NOT NULL OR oidc_auditor_issued_at IS NOT NULL)
            AND oidc_privileged_until <= expires_at
        )
    );
GRANT UPDATE (oidc_privileged_until) ON public.console_sessions TO sinete_console;

ALTER TABLE public.console_oidc_pending
    ADD COLUMN reauth_session_id uuid REFERENCES public.console_sessions (id) ON DELETE CASCADE,
    ADD CONSTRAINT console_oidc_pending_session_kind_check
        CHECK (link_session_id IS NULL OR reauth_session_id IS NULL);

CREATE INDEX console_oidc_pending_by_reauth_session
    ON public.console_oidc_pending (reauth_session_id) WHERE reauth_session_id IS NOT NULL;

CREATE OR REPLACE FUNCTION public.vault_a1_authorize(
    p_organization_id uuid, p_actor_user_id uuid, p_actor_session_id uuid, p_actor_issuer text
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    local_admin boolean;
    registration bytea;
    admin_issued_at bigint;
    privileged_until timestamptz;
BEGIN
    SELECT u.is_admin INTO local_admin
    FROM public.console_users AS u
    WHERE u.organization_id = p_organization_id AND u.id = p_actor_user_id
      AND u.disabled_at IS NULL
    FOR SHARE OF u NOWAIT;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    SELECT s.oidc_registration, s.oidc_admin_issued_at, s.oidc_privileged_until
    INTO registration, admin_issued_at, privileged_until
    FROM public.console_sessions AS s
    WHERE s.id = p_actor_session_id AND s.user_id = p_actor_user_id
      AND s.expires_at > pg_catalog.clock_timestamp()
    FOR SHARE OF s NOWAIT;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    IF p_actor_issuer IS NULL THEN
        RETURN registration IS NULL AND local_admin;
    END IF;
    IF registration IS NULL OR admin_issued_at IS NULL OR privileged_until IS NULL THEN
        RETURN FALSE;
    END IF;

    PERFORM 1 FROM public.console_oidc_links AS l
    WHERE l.user_id = p_actor_user_id AND l.issuer = p_actor_issuer
      AND l.last_oidc_admin AND l.last_oidc_issued_at = admin_issued_at
    FOR SHARE OF l NOWAIT;
    RETURN FOUND AND privileged_until > pg_catalog.clock_timestamp();
END;
$$;

REVOKE ALL ON FUNCTION public.vault_a1_authorize(uuid, uuid, uuid, text)
    FROM PUBLIC, sinete_vault, sinete_edge, sinete_console;
GRANT EXECUTE ON FUNCTION public.vault_a1_authorize(uuid, uuid, uuid, text) TO sinete_vault;
