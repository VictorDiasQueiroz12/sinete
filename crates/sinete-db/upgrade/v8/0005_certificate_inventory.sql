CREATE TABLE public.vault_a1_inventory (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES public.console_organizations (id),
    label text NOT NULL CHECK (char_length(label) BETWEEN 1 AND 120),
    version_id uuid NOT NULL UNIQUE,
    certificate_der bytea NOT NULL CHECK (octet_length(certificate_der) BETWEEN 1 AND 65536),
    envelope bytea NOT NULL CHECK (octet_length(envelope) BETWEEN 1 AND 1048576),
    fingerprint text NOT NULL CHECK (fingerprint ~ '^[a-f0-9]{64}$'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX vault_a1_inventory_by_org ON public.vault_a1_inventory (organization_id, id);

CREATE TABLE public.vault_a1_grants (
    proof_hash bytea PRIMARY KEY CHECK (octet_length(proof_hash) = 32),
    organization_id uuid NOT NULL,
    actor_user_id uuid NOT NULL,
    actor_session_id uuid NOT NULL REFERENCES public.console_sessions (id) ON DELETE CASCADE,
    actor_issuer text CHECK (octet_length(actor_issuer) BETWEEN 1 AND 1024),
    operation text NOT NULL,
    certificate_id uuid,
    version_id uuid,
    label text CHECK (char_length(label) BETWEEN 1 AND 120),
    granted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    FOREIGN KEY (organization_id, actor_user_id) REFERENCES public.console_users (organization_id, id),
    CHECK (expires_at <= granted_at + interval '2 minutes'),
    CHECK (
        (operation = 'create' AND certificate_id IS NULL AND version_id IS NULL AND label IS NOT NULL)
        OR (operation = 'update' AND certificate_id IS NOT NULL AND version_id IS NOT NULL AND label IS NOT NULL)
        OR (operation = 'delete' AND certificate_id IS NOT NULL AND version_id IS NOT NULL AND label IS NULL)
    )
);

CREATE INDEX vault_a1_grants_by_expiry ON public.vault_a1_grants (expires_at);
CREATE INDEX vault_a1_grants_by_session ON public.vault_a1_grants (actor_session_id);

-- Lock the actor before checking the effective lease. Login updates the OIDC
-- link under the user lock, and desactivation and logout change the locked user
-- or session. NOWAIT fails closed when another operation holds a conflicting
-- row lock, including operations that lock user and session in another order.
-- The caller keeps these locks until it commits the consumption or mutation.
CREATE FUNCTION public.vault_a1_authorize(
    p_organization_id uuid, p_actor_user_id uuid, p_actor_session_id uuid, p_actor_issuer text
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    local_admin boolean;
    registration bytea;
    admin_issued_at bigint;
BEGIN
    SELECT u.is_admin INTO local_admin
    FROM public.console_users AS u
    WHERE u.organization_id = p_organization_id AND u.id = p_actor_user_id
      AND u.disabled_at IS NULL
    FOR SHARE OF u NOWAIT;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    SELECT s.oidc_registration, s.oidc_admin_issued_at INTO registration, admin_issued_at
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
    IF registration IS NULL OR admin_issued_at IS NULL THEN
        RETURN FALSE;
    END IF;

    PERFORM 1 FROM public.console_oidc_links AS l
    WHERE l.user_id = p_actor_user_id AND l.issuer = p_actor_issuer
      AND l.last_oidc_admin AND l.last_oidc_issued_at = admin_issued_at
    FOR SHARE OF l NOWAIT;
    RETURN FOUND;
END;
$$;

REVOKE ALL ON FUNCTION public.vault_a1_authorize(uuid, uuid, uuid, text)
    FROM PUBLIC, sinete_vault, sinete_edge, sinete_console;
GRANT EXECUTE ON FUNCTION public.vault_a1_authorize(uuid, uuid, uuid, text) TO sinete_vault;

-- A3 inventory records describe external devices or providers. This table has
-- no field for a private key, certificate password, or device PIN.
CREATE TABLE public.console_a3_inventory (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES public.console_organizations (id),
    label text NOT NULL CHECK (char_length(label) BETWEEN 1 AND 120),
    reference text NOT NULL CHECK (char_length(reference) BETWEEN 1 AND 256),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX console_a3_inventory_by_org ON public.console_a3_inventory (organization_id, id);

REVOKE ALL ON public.vault_a1_inventory, public.vault_a1_grants, public.console_a3_inventory
    FROM PUBLIC, sinete_vault, sinete_edge, sinete_console;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.vault_a1_inventory TO sinete_vault;
GRANT SELECT (id, organization_id, label, version_id, fingerprint, created_at, updated_at)
    ON public.vault_a1_inventory TO sinete_console;
GRANT SELECT, DELETE ON public.vault_a1_grants TO sinete_vault;
GRANT INSERT (proof_hash, organization_id, actor_user_id, actor_session_id, actor_issuer, operation,
              certificate_id, version_id, label, expires_at)
    ON public.vault_a1_grants TO sinete_console;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.console_a3_inventory TO sinete_console;
