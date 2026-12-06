-- Plan 0003, L8: the Vault registers passkeys and verifies approval assertions.
--
-- No table grant is widened. The Vault still cannot update
-- `public.console_webauthn_credentials` or read `public.console_users` directly
-- (the previous release's tests pin that, and the upgrade harness runs them on
-- these migrations). Two definer functions, executable by the Vault role only,
-- carry exactly what the Vault needs.

-- The approver behind a browser session: the Workspace user, its organization
-- and its WebAuthn user handle. It applies the checks of
-- custody.a1_usage_proposer (an administrator session with a live lease, an
-- enabled SSO user with local admin-group membership) and keeps the user row
-- locked for the rest of the transaction.
CREATE FUNCTION custody.vault_approver(
    p_user uuid, p_org uuid, p_session uuid, p_issuer text
) RETURNS TABLE (primary_id text, workspace_org text, user_handle bytea)
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT u.id, u.org_id, u.webauthn_user_handle
    FROM public.console_users AS u
    WHERE u.id = custody.a1_usage_proposer(p_user, p_org, p_session, p_issuer)
      AND u.enabled AND u.origin = 'sso'
    FOR SHARE OF u;
$$;

REVOKE ALL ON FUNCTION custody.vault_approver(uuid, uuid, uuid, text)
    FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;
GRANT EXECUTE ON FUNCTION custody.vault_approver(uuid, uuid, uuid, text) TO sinete_vault;

-- Moves a passkey's signature counter forward, once. The caller read
-- `p_expected` and verified an assertion carrying `p_new` against it. The
-- update happens only if the stored counter still is `p_expected` and the
-- WebAuthn rule holds: the counter grew, or both are zero (authenticators with
-- no counter). It changes `sign_count` and `last_used_at` and nothing else, and
-- returns whether a row changed.
CREATE FUNCTION custody.vault_advance_passkey_counter(
    p_credential bytea, p_user text, p_expected bigint, p_new bigint
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    changed bigint;
BEGIN
    IF p_credential IS NULL OR p_user IS NULL OR p_expected IS NULL OR p_new IS NULL
        OR p_expected < 0 OR p_new < 0 OR p_new > 4294967295
        OR NOT (p_new > p_expected OR (p_new = 0 AND p_expected = 0)) THEN
        RETURN FALSE;
    END IF;
    UPDATE public.console_webauthn_credentials AS c
    SET sign_count = p_new, last_used_at = pg_catalog.clock_timestamp()
    WHERE c.credential_id = p_credential AND c.user_id = p_user AND c.sign_count = p_expected;
    GET DIAGNOSTICS changed = ROW_COUNT;
    RETURN changed = 1;
END;
$$;

REVOKE ALL ON FUNCTION custody.vault_advance_passkey_counter(bytea, text, bigint, bigint)
    FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;
GRANT EXECUTE ON FUNCTION custody.vault_advance_passkey_counter(bytea, text, bigint, bigint)
    TO sinete_vault;
