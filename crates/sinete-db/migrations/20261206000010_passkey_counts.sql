-- Plan 0003, L10: a registered passkey counts toward a quorum only when the
-- quorum (or the owner) said so.
--
-- Until now every credential of an enabled local administrator counted the
-- moment it was registered, so one administrator session could register a
-- passkey and approve with it. `counts` separates "registered" from "counts
-- toward the quorum". A credential becomes counting in two ways only:
--   * an applied `custody.passkey.enrol` change (the Vault calls
--     custody.apply_passkey_change after verifying the quorum), or
--   * `sinete quorum-member`, which runs as the schema owner.
--
-- Expand step: purely additive for the previous release.

ALTER TABLE public.console_webauthn_credentials
    ADD COLUMN counts boolean NOT NULL DEFAULT false;

-- Exactly what counts today keeps counting, and nothing else: the join the
-- quorum query used before this migration (an enabled user of the organization
-- who is a local member of one of its admin groups). Passkeys of anyone else
-- (former administrators, disabled users, a non-member's session-registered
-- passkey) start as not counting; the owner marks them if they should.
-- backfill:begin
UPDATE public.console_webauthn_credentials AS credential
SET counts = true
WHERE EXISTS (
    SELECT 1
    FROM public.console_users AS u
    JOIN public.console_group_members AS m ON m.user_id = u.id AND m.source = 'local'
    JOIN public.console_groups AS g ON g.id = m.group_id
    WHERE u.id = credential.user_id AND u.enabled AND g.admin AND g.org_id = u.org_id
);
-- backfill:end

-- The column default is what protects a binary that does not know the column:
-- its INSERT names its columns without `counts`, so the row counts nothing.
-- A table-level INSERT privilege would also cover `counts`, so the table
-- grants of the site and the Vault become column grants that leave it out.
-- (Revoking a table privilege revokes its column privileges, so the revoke
-- comes first.) Neither role can then insert `counts = true`, and neither has
-- UPDATE on it: the sign counter columns stay the only updatable ones.
REVOKE INSERT ON public.console_webauthn_credentials FROM sinete_console, sinete_vault;
GRANT INSERT (credential_id, user_id, public_key_cose, public_key_sec1, sign_count, aaguid,
              label, created_at, last_used_at)
    ON public.console_webauthn_credentials TO sinete_console, sinete_vault;

-- The Vault reads `counts` for the quorum query (column grants: it holds
-- SELECT on named columns only). The site already has table-level SELECT.
GRANT SELECT (counts) ON public.console_webauthn_credentials TO sinete_vault;

-- Applies an approved passkey change. The Vault calls it after verifying the
-- WebAuthn quorum, in the transaction that also writes the ledger event and
-- the `applied_changes` row. It runs as the schema owner because no
-- application role may update `counts`.
--
-- THE CRYPTOGRAPHIC QUORUM IS NOT CHECKED HERE. The Vault's code verifies the
-- signatures (sinete_core::webauthn::verify_quorum) before it calls this, and
-- this function trusts the approver names it is given. Anyone who holds the
-- Vault's database role can call it directly with names of their choice, so
-- the checks below are the most the database alone can enforce: who may be
-- named, not that they signed.
--
-- It returns false, and changes nothing, unless all of this holds:
--   * the Workspace organization is the one mapped to `p_org`;
--   * the proposer is not an approver, and there is at least one approver;
--   * the proposer, every approver and the holder are enabled users of that
--     organization, not disabled on the custody side, and the proposer and the
--     approvers are local members of one of its admin groups (the holder must
--     be one too for an enrolment, not for a removal);
--   * every approver owns at least one counting credential now;
--   * the credential exists, belongs to the holder, and the SHA-256 of its
--     stored public key is `p_key_sha256` (the key that was reviewed);
--   * the credential is not already in the requested state;
--   * a removal leaves at least `p_required` distinct members with a counting
--     credential, so the organization cannot lock itself out.
CREATE FUNCTION custody.apply_passkey_change(
    p_workspace_org text, p_org uuid, p_user uuid, p_credential bytea, p_key_sha256 bytea,
    p_enrol boolean, p_proposer text, p_approvers text[], p_required integer
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    holder text;
    principal text;
    current_state boolean;
    remaining bigint;
BEGIN
    IF p_workspace_org IS NULL OR p_org IS NULL OR p_user IS NULL OR p_credential IS NULL
        OR p_key_sha256 IS NULL OR pg_catalog.octet_length(p_key_sha256) <> 32
        OR p_enrol IS NULL OR p_proposer IS NULL OR p_approvers IS NULL
        OR p_required IS NULL OR p_required < 1
        OR pg_catalog.cardinality(p_approvers) < 1 OR p_proposer = ANY (p_approvers) THEN
        RETURN FALSE;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM custody.primary_organizations AS mapping
        WHERE mapping.custody_id = p_org AND mapping.primary_id = p_workspace_org
    ) THEN
        RETURN FALSE;
    END IF;

    SELECT user_map.primary_id INTO holder
    FROM custody.primary_users AS user_map
    JOIN custody.console_users AS browser ON browser.id = user_map.custody_id
    WHERE user_map.custody_id = p_user AND browser.organization_id = p_org
      AND browser.disabled_at IS NULL
    FOR SHARE OF browser;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM public.console_users AS workspace
    WHERE workspace.id = holder AND workspace.org_id = p_workspace_org
    FOR SHARE OF workspace;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    -- Who proposed and approved must still be quorum members. The holder of
    -- the credential must be one to be enrolled (not to be removed).
    FOR principal IN
        SELECT DISTINCT actors.actor_id
        FROM pg_catalog.unnest(
            CASE WHEN p_enrol
                THEN pg_catalog.array_append(pg_catalog.array_append(p_approvers, p_proposer), holder)
                ELSE pg_catalog.array_append(p_approvers, p_proposer)
            END
        ) AS actors(actor_id)
        ORDER BY actors.actor_id
    LOOP
        PERFORM 1
        FROM public.console_users AS workspace
        JOIN custody.primary_users AS user_map ON user_map.primary_id = workspace.id
        JOIN custody.console_users AS browser ON browser.id = user_map.custody_id
        JOIN public.console_group_members AS membership ON membership.user_id = workspace.id
        JOIN public.console_groups AS admins ON admins.id = membership.group_id
        WHERE workspace.id = principal AND workspace.org_id = p_workspace_org AND workspace.enabled
          AND browser.organization_id = p_org AND browser.disabled_at IS NULL
          AND membership.source = 'local' AND admins.admin AND admins.org_id = p_workspace_org
        FOR SHARE OF workspace, browser, membership, admins;
        IF NOT FOUND THEN
            RETURN FALSE;
        END IF;
    END LOOP;

    -- An approver is somebody whose passkey counts now: a credential that was
    -- unmarked after the Vault read the quorum cannot have approved.
    FOREACH principal IN ARRAY p_approvers
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM public.console_webauthn_credentials AS owned
            WHERE owned.user_id = principal AND owned.counts
        ) THEN
            RETURN FALSE;
        END IF;
    END LOOP;

    SELECT credential.counts INTO current_state
    FROM public.console_webauthn_credentials AS credential
    WHERE credential.credential_id = p_credential AND credential.user_id = holder
      AND pg_catalog.sha256(credential.public_key_sec1) = p_key_sha256
    FOR UPDATE OF credential;
    IF NOT FOUND OR current_state = p_enrol THEN
        RETURN FALSE;
    END IF;

    IF NOT p_enrol THEN
        SELECT pg_catalog.count(DISTINCT other.user_id) INTO remaining
        FROM public.console_webauthn_credentials AS other
        JOIN public.console_users AS account ON account.id = other.user_id
        JOIN public.console_group_members AS membership
            ON membership.user_id = account.id AND membership.source = 'local'
        JOIN public.console_groups AS admins ON admins.id = membership.group_id
        WHERE other.counts AND other.credential_id <> p_credential
          AND account.enabled AND account.org_id = p_workspace_org
          AND admins.admin AND admins.org_id = p_workspace_org;
        IF remaining < p_required THEN
            RETURN FALSE;
        END IF;
    END IF;

    UPDATE public.console_webauthn_credentials AS credential
    SET counts = p_enrol
    WHERE credential.credential_id = p_credential;
    RETURN TRUE;
END;
$$;

REVOKE ALL ON FUNCTION custody.apply_passkey_change(text, uuid, uuid, bytea, bytea, boolean, text, text[], integer)
    FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;
GRANT EXECUTE ON FUNCTION custody.apply_passkey_change(text, uuid, uuid, bytea, bytea, boolean, text, text[], integer)
    TO sinete_vault;

-- The Workspace proposals that carry a passkey change, for the site's review
-- pages (the same role as custody.a1_usage_proposals for grants). Only a hint
-- for what to show and which proposals to offer for approval: the Vault
-- trusts neither this table nor the proposal rows, only the signed bytes.
CREATE TABLE custody.passkey_proposals (
    proposal_id   uuid    PRIMARY KEY REFERENCES public.console_proposals (id),
    credential_id bytea   NOT NULL CHECK (pg_catalog.octet_length(credential_id) BETWEEN 16 AND 1023),
    enrol         boolean NOT NULL
);

CREATE INDEX passkey_proposals_by_credential ON custody.passkey_proposals (credential_id);

REVOKE ALL ON custody.passkey_proposals FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;
GRANT SELECT, INSERT ON custody.passkey_proposals TO sinete_console;
