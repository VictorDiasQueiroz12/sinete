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

-- Assertions the Vault already accepted, by credential and a SHA-256 of the
-- assertion itself (authenticator data, client data hash and signature). An
-- authenticator with no counter (synced passkeys) reports 0 forever, so the
-- counter alone cannot stop the same assertion being presented again: this
-- table does. No application role can read or write it; only the function
-- below, which runs as the owner, touches it.
CREATE TABLE custody.passkey_assertions_seen (
    credential_id    bytea       NOT NULL,
    assertion_sha256 bytea       NOT NULL CHECK (pg_catalog.octet_length(assertion_sha256) = 32),
    seen_at          timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    PRIMARY KEY (credential_id, assertion_sha256)
);

REVOKE ALL ON custody.passkey_assertions_seen
    FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;

-- Moves a passkey's signature counter forward, once per assertion. The caller
-- read `p_expected` and verified an assertion, whose SHA-256 is
-- `p_assertion_sha256`, carrying `p_new`. In one statement sequence, so the
-- caller's ledger event commits or rolls back with all of it:
--   1. the credential row is locked and its counter must still be `p_expected`;
--   2. the WebAuthn rule must hold: the counter grew, or both are 0;
--   3. the pair (credential, assertion) must not have been accepted before;
--      a fresh assertion over the same challenge has other bytes and is a new
--      approval, so signing again after a failed record works;
--   4. the pair is recorded, rows of this credential older than 30 days are
--      deleted, and `sign_count` and `last_used_at` are updated.
-- It changes no other column and returns whether it changed anything; false
-- leaves the counter and the table as they were.
CREATE FUNCTION custody.vault_advance_passkey_counter(
    p_credential bytea, p_user text, p_expected bigint, p_new bigint, p_assertion_sha256 bytea
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    stored bigint;
    recorded bigint;
BEGIN
    IF p_credential IS NULL OR p_user IS NULL OR p_expected IS NULL OR p_new IS NULL
        OR p_assertion_sha256 IS NULL OR pg_catalog.octet_length(p_assertion_sha256) <> 32
        OR p_expected < 0 OR p_new < 0 OR p_new > 4294967295
        OR NOT (p_new > p_expected OR (p_new = 0 AND p_expected = 0)) THEN
        RETURN FALSE;
    END IF;
    SELECT c.sign_count INTO stored
    FROM public.console_webauthn_credentials AS c
    WHERE c.credential_id = p_credential AND c.user_id = p_user
    FOR UPDATE;
    IF NOT FOUND OR stored <> p_expected THEN
        RETURN FALSE;
    END IF;
    DELETE FROM custody.passkey_assertions_seen AS seen
    WHERE seen.credential_id = p_credential
      AND seen.seen_at < pg_catalog.clock_timestamp() - interval '30 days';
    INSERT INTO custody.passkey_assertions_seen (credential_id, assertion_sha256)
    VALUES (p_credential, p_assertion_sha256)
    ON CONFLICT DO NOTHING;
    GET DIAGNOSTICS recorded = ROW_COUNT;
    IF recorded <> 1 THEN
        RETURN FALSE;
    END IF;
    UPDATE public.console_webauthn_credentials AS c
    SET sign_count = p_new, last_used_at = pg_catalog.clock_timestamp()
    WHERE c.credential_id = p_credential AND c.user_id = p_user;
    RETURN TRUE;
END;
$$;

REVOKE ALL ON FUNCTION custody.vault_advance_passkey_counter(bytea, text, bigint, bigint, bytea)
    FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;
GRANT EXECUTE ON FUNCTION custody.vault_advance_passkey_counter(bytea, text, bigint, bigint, bytea)
    TO sinete_vault;
