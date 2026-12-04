-- The signed publication queue references Workspace proposals. Drafts stay
-- independently editable and a signed proposal carries its own snapshot.
CREATE TABLE custody.a1_usage_proposals (
    proposal_id uuid PRIMARY KEY REFERENCES public.console_proposals (id),
    draft_id uuid NOT NULL,
    active boolean NOT NULL,
    issuer text COLLATE "C" NOT NULL CHECK (issuer ~ '^https://' AND octet_length(issuer) <= 1024),
    sso_revision bigint NOT NULL CHECK (sso_revision >= 0)
);

CREATE INDEX a1_usage_proposals_by_draft
    ON custody.a1_usage_proposals (draft_id);

-- Grants remain scoped to an immutable certificate version. A replacement
-- cannot inherit permission for the previous private key.
CREATE TABLE custody.a1_usage_grants (
    organization_id uuid NOT NULL,
    user_id uuid NOT NULL,
    certificate_id uuid NOT NULL,
    version_id uuid NOT NULL,
    application_id text NOT NULL CHECK (
        octet_length(application_id) BETWEEN 1 AND 96
        AND application_id COLLATE "C" ~ '^[a-z0-9_-]+(/[a-z0-9_-]+)*$'
    ),
    confirmation text NOT NULL CHECK (confirmation IN ('provider_session', 'verified_mfa')),
    active boolean NOT NULL,
    revision bigint NOT NULL CHECK (revision >= 1),
    PRIMARY KEY (organization_id, user_id, certificate_id, version_id, application_id),
    FOREIGN KEY (organization_id, user_id)
        REFERENCES custody.console_users (organization_id, id)
);

REVOKE ALL ON custody.a1_usage_proposals, custody.a1_usage_grants
    FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;
GRANT SELECT, INSERT ON custody.a1_usage_proposals TO sinete_console;
GRANT SELECT ON custody.a1_usage_grants TO sinete_console, sinete_vault;

-- A signing transaction holds the scoped authorization until its audit
-- event commits. A simultaneous withdrawal waits at this same row.
CREATE FUNCTION custody.lock_a1_usage_grant(
    p_org uuid, p_user uuid, p_certificate uuid, p_version uuid, p_application text
) RETURNS TABLE (revision bigint, confirmation text)
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT g.revision, g.confirmation
    FROM custody.a1_usage_grants AS g
    WHERE g.organization_id = p_org AND g.user_id = p_user AND g.certificate_id = p_certificate
      AND g.version_id = p_version AND g.application_id = p_application AND g.active
    FOR SHARE OF g NOWAIT;
$$;

REVOKE ALL ON FUNCTION custody.lock_a1_usage_grant(uuid, uuid, uuid, uuid, text)
    FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;
GRANT EXECUTE ON FUNCTION custody.lock_a1_usage_grant(uuid, uuid, uuid, uuid, text) TO sinete_vault;

-- Keep organization and user projection private. Submitting a proposal is
-- a Workspace administrative action as well as a Custody administrative one.
CREATE FUNCTION custody.a1_usage_proposer(
    p_user uuid, p_org uuid, p_session uuid, p_issuer text
) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT projection.primary_id
    FROM custody.primary_users AS projection
    WHERE projection.custody_id = p_user
      AND custody.primary_admin_org(p_user, p_org, p_session, p_issuer) IS NOT NULL;
$$;

REVOKE ALL ON FUNCTION custody.a1_usage_proposer(uuid, uuid, uuid, text)
    FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;
GRANT EXECUTE ON FUNCTION custody.a1_usage_proposer(uuid, uuid, uuid, text) TO sinete_console;

-- The Vault calls this only after checking the WebAuthn quorum. The Console
-- role cannot call it or write the active grants table. The caller commits
-- the result with its ledger event and append-only applied_changes entry.
CREATE FUNCTION custody.apply_a1_usage_grant(
    p_workspace_org text, p_org uuid, p_user uuid, p_certificate uuid, p_version uuid,
    p_application text, p_confirmation text, p_active boolean, p_base_revision bigint,
    p_proposal uuid, p_hash bytea, p_proposer text, p_approvers text[]
) RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    revised bigint;
    proposal_issuer text;
    current_revision bigint;
    principal text;
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM custody.primary_organizations AS mapping
        WHERE mapping.custody_id = p_org AND mapping.primary_id = p_workspace_org
    ) OR p_base_revision < 0 THEN
        RETURN NULL;
    END IF;

    -- An old ceremony must never survive activation of a new login policy,
    -- even when the operator restores the same policy file. The queue stores
    -- the issuer and revision observed when it accepted the original bytes.
    SELECT policy.revision INTO current_revision
    FROM custody.sso_policy AS policy WHERE policy.singleton FOR SHARE OF policy NOWAIT;
    IF NOT FOUND THEN RETURN NULL; END IF;
    SELECT bridge.issuer INTO proposal_issuer
    FROM custody.a1_usage_proposals AS bridge
    JOIN public.console_proposals AS proposal ON proposal.id = bridge.proposal_id
    WHERE bridge.proposal_id = p_proposal AND bridge.active = p_active
      AND bridge.sso_revision = current_revision AND proposal.change_sha256 = p_hash
      AND proposal.proposed_by = p_proposer AND proposal.kind = 'rule-change'
      AND proposal.applies_in = 'vault' AND proposal.status IN ('pending', 'quorum')
    FOR SHARE OF bridge, proposal NOWAIT;
    IF NOT FOUND OR cardinality(p_approvers) < 1 OR p_proposer = ANY(p_approvers) THEN
        RETURN NULL;
    END IF;

    -- The cryptographic proof and durable local membership are independent
    -- of OIDC. Their holders must also still be admitted SSO administrators
    -- as observed by the current policy before this approval can take effect.
    FOR principal IN
        SELECT DISTINCT actor_id FROM pg_catalog.unnest(pg_catalog.array_append(p_approvers, p_proposer))
            AS actors(actor_id) ORDER BY actor_id
    LOOP
        PERFORM 1 FROM custody.primary_users AS user_map
        JOIN custody.console_users AS browser ON browser.id = user_map.custody_id
        JOIN custody.console_oidc_links AS link ON link.user_id = browser.id
        JOIN public.console_users AS workspace ON workspace.id = user_map.primary_id
        JOIN public.console_group_members AS membership ON membership.user_id = workspace.id
        JOIN public.console_groups AS admins ON admins.id = membership.group_id
        WHERE workspace.id = principal AND workspace.org_id = p_workspace_org AND workspace.enabled
          AND browser.organization_id = p_org AND browser.disabled_at IS NULL
          AND link.issuer = proposal_issuer AND link.last_oidc_admitted AND link.last_oidc_admin
          AND membership.source = 'local' AND admins.admin AND admins.org_id = p_workspace_org
        FOR SHARE OF browser, link, workspace, membership, admins NOWAIT;
        IF NOT FOUND THEN RETURN NULL; END IF;
    END LOOP;

    IF p_active THEN
        PERFORM 1 FROM custody.console_users AS u
        WHERE u.organization_id = p_org AND u.id = p_user AND u.disabled_at IS NULL
        FOR SHARE OF u;
        IF NOT FOUND THEN RETURN NULL; END IF;
        PERFORM 1 FROM custody.vault_a1_inventory AS c
        WHERE c.organization_id = p_org AND c.id = p_certificate AND c.version_id = p_version
        FOR SHARE OF c;
        IF NOT FOUND THEN RETURN NULL; END IF;
    END IF;

    IF p_base_revision = 0 THEN
        IF NOT p_active THEN RETURN NULL; END IF;
        INSERT INTO custody.a1_usage_grants
            (organization_id, user_id, certificate_id, version_id, application_id,
             confirmation, active, revision)
        VALUES (p_org, p_user, p_certificate, p_version, p_application, p_confirmation, TRUE, 1)
        ON CONFLICT DO NOTHING
        RETURNING revision INTO revised;
    ELSE
        UPDATE custody.a1_usage_grants AS g
        SET confirmation = p_confirmation, active = p_active, revision = revision + 1
        WHERE g.organization_id = p_org AND g.user_id = p_user AND g.certificate_id = p_certificate
          AND g.version_id = p_version AND g.application_id = p_application
          AND g.revision = p_base_revision AND (p_active OR g.active)
        RETURNING revision INTO revised;
    END IF;
    RETURN revised;
END;
$$;

REVOKE ALL ON FUNCTION custody.apply_a1_usage_grant(text, uuid, uuid, uuid, uuid, text, text, boolean, bigint, uuid, bytea, text, text[])
    FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;
GRANT EXECUTE ON FUNCTION custody.apply_a1_usage_grant(text, uuid, uuid, uuid, uuid, text, text, boolean, bigint, uuid, bytea, text, text[])
    TO sinete_vault;
