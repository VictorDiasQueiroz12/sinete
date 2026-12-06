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

-- Nothing that counts today stops counting.
UPDATE public.console_webauthn_credentials SET counts = true;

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

-- Applies an approved passkey change. The Vault calls it only after
-- verifying the WebAuthn quorum, in the transaction that also writes the
-- ledger event and the `applied_changes` row. It runs as the schema owner
-- because no application role may update `counts`. It returns false, and
-- changes nothing, unless all of this holds:
--   * the Workspace organization is the one mapped to `p_org`;
--   * the proposer and every approver are, now, enabled users of that
--     organization and local members of one of its admin groups, and the
--     proposer is not an approver;
--   * `p_user` is a user of `p_org` (enabled, and for an enrolment a local
--     admin-group member as well);
--   * the credential exists, belongs to that user, and the SHA-256 of its
--     stored public key is `p_key_sha256` (the key that was reviewed);
--   * the credential is not already in the requested state.
CREATE FUNCTION custody.apply_passkey_change(
    p_workspace_org text, p_org uuid, p_user uuid, p_credential bytea, p_key_sha256 bytea,
    p_enrol boolean, p_proposer text, p_approvers text[]
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    holder text;
    principal text;
    current_state boolean;
BEGIN
    IF p_workspace_org IS NULL OR p_org IS NULL OR p_user IS NULL OR p_credential IS NULL
        OR p_key_sha256 IS NULL OR pg_catalog.octet_length(p_key_sha256) <> 32
        OR p_enrol IS NULL OR p_proposer IS NULL OR p_approvers IS NULL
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
    FOR SHARE OF browser;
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
        JOIN public.console_group_members AS membership ON membership.user_id = workspace.id
        JOIN public.console_groups AS admins ON admins.id = membership.group_id
        WHERE workspace.id = principal AND workspace.org_id = p_workspace_org AND workspace.enabled
          AND membership.source = 'local' AND admins.admin AND admins.org_id = p_workspace_org
        FOR SHARE OF workspace, membership, admins;
        IF NOT FOUND THEN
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
    UPDATE public.console_webauthn_credentials AS credential
    SET counts = p_enrol
    WHERE credential.credential_id = p_credential;
    RETURN TRUE;
END;
$$;

REVOKE ALL ON FUNCTION custody.apply_passkey_change(text, uuid, uuid, bytea, bytea, boolean, text, text[])
    FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;
GRANT EXECUTE ON FUNCTION custody.apply_passkey_change(text, uuid, uuid, bytea, bytea, boolean, text, text[])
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
