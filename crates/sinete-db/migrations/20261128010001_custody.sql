-- Integrated browser custody. Preserve an upgraded installation's objects
-- in place, or initialize the same schema for a fresh installation.
DO $initialize_custody$
BEGIN
    IF pg_catalog.to_regnamespace('custody') IS NULL THEN
        CREATE SCHEMA custody;
    ELSIF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_namespace
        WHERE nspname = 'custody' AND nspowner = (CURRENT_USER)::regrole
    ) OR pg_catalog.to_regclass('custody.legacy_sqlx_migrations') IS NULL THEN
        RAISE check_violation USING MESSAGE = 'unrecognized custody schema';
    END IF;

    REVOKE ALL ON SCHEMA custody FROM PUBLIC, sinete_console, sinete_edge, sinete_vault;
    GRANT USAGE ON SCHEMA custody TO sinete_console, sinete_edge, sinete_vault;

    IF pg_catalog.to_regclass('custody.legacy_sqlx_migrations') IS NOT NULL THEN
        RETURN;
    END IF;

    CREATE TABLE custody.console_organizations (
        id uuid PRIMARY KEY,
        name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
        origin text NOT NULL UNIQUE
    );

    -- All bootstrap writers lock this row before issuing or claiming a grant.
    CREATE TABLE custody.console_installation (
        singleton boolean PRIMARY KEY DEFAULT TRUE CHECK (singleton),
        organization_id uuid REFERENCES custody.console_organizations (id)
    );

    INSERT INTO custody.console_installation DEFAULT VALUES;

    CREATE TABLE custody.console_users (
        id uuid PRIMARY KEY,
        organization_id uuid NOT NULL REFERENCES custody.console_organizations (id),
        username text NOT NULL CHECK (username ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
        display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 120),
        is_admin boolean NOT NULL,
        disabled_at timestamptz,
        UNIQUE (organization_id, username),
        UNIQUE (organization_id, id)
    );

    CREATE TABLE custody.console_passkeys (
        credential_id bytea PRIMARY KEY CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
        user_id uuid NOT NULL REFERENCES custody.console_users (id),
        credential jsonb NOT NULL
    );

    CREATE TABLE custody.console_enrollment_grants (
        id uuid PRIMARY KEY,
        proof_hash bytea NOT NULL UNIQUE CHECK (octet_length(proof_hash) = 32),
        origin text NOT NULL,
        provisioned_user_id uuid NOT NULL UNIQUE,
        username text NOT NULL CHECK (username ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
        display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 120),
        is_admin boolean NOT NULL,
        organization_name text CHECK (char_length(organization_name) BETWEEN 1 AND 120),
        organization_id uuid REFERENCES custody.console_organizations (id),
        invited_by uuid,
        expires_at timestamptz NOT NULL,
        consumed_at timestamptz,
        revoked_at timestamptz,
        FOREIGN KEY (organization_id, invited_by) REFERENCES custody.console_users (organization_id, id),
        CHECK (
            (organization_name IS NOT NULL AND organization_id IS NULL AND invited_by IS NULL AND is_admin)
            OR (organization_name IS NULL AND organization_id IS NOT NULL AND invited_by IS NOT NULL)
        ),
        CHECK (consumed_at IS NULL OR revoked_at IS NULL)
    );

    CREATE UNIQUE INDEX console_one_open_bootstrap_grant ON custody.console_enrollment_grants ((true))
        WHERE organization_id IS NULL AND consumed_at IS NULL AND revoked_at IS NULL;

    CREATE INDEX console_enrollment_grants_by_organization ON custody.console_enrollment_grants (organization_id, username);

    CREATE TABLE custody.console_webauthn_ceremonies (
        proof_hash bytea PRIMARY KEY CHECK (octet_length(proof_hash) = 32),
        origin text NOT NULL,
        grant_id uuid REFERENCES custody.console_enrollment_grants (id) ON DELETE CASCADE,
        state jsonb NOT NULL,
        expires_at timestamptz NOT NULL
    );

    CREATE INDEX console_webauthn_ceremonies_by_expiry ON custody.console_webauthn_ceremonies (expires_at);

    CREATE TABLE custody.console_sessions (
        proof_hash bytea PRIMARY KEY CHECK (octet_length(proof_hash) = 32),
        id uuid NOT NULL UNIQUE,
        user_id uuid NOT NULL REFERENCES custody.console_users (id),
        expires_at timestamptz NOT NULL
    );

    CREATE INDEX console_sessions_by_user ON custody.console_sessions (user_id);
    CREATE INDEX console_sessions_by_expiry ON custody.console_sessions (expires_at);

    -- The application role owns no tables. UPDATE on one column of each locked
    -- table permits the SELECT FOR UPDATE used by authentication transactions.
    GRANT SELECT, INSERT ON custody.console_organizations TO sinete_console;
    GRANT SELECT, UPDATE (organization_id) ON custody.console_installation TO sinete_console;
    GRANT SELECT, INSERT, UPDATE (disabled_at) ON custody.console_users TO sinete_console;
    GRANT SELECT, INSERT, UPDATE (credential) ON custody.console_passkeys TO sinete_console;
    GRANT SELECT, INSERT, UPDATE (consumed_at, revoked_at)
        ON custody.console_enrollment_grants TO sinete_console;
    GRANT SELECT, INSERT, DELETE ON custody.console_webauthn_ceremonies TO sinete_console;
    GRANT SELECT, INSERT, DELETE, UPDATE (expires_at) ON custody.console_sessions TO sinete_console;

    CREATE TABLE custody.console_oidc_links (
        issuer text COLLATE "C" NOT NULL CHECK (octet_length(issuer) BETWEEN 1 AND 1024),
        subject text COLLATE "C" NOT NULL CHECK (octet_length(subject) BETWEEN 1 AND 255),
        user_id uuid NOT NULL REFERENCES custody.console_users (id),
        PRIMARY KEY (issuer, subject),
        UNIQUE (user_id, issuer)
    );

    CREATE TABLE custody.console_oidc_pending (
        state_hash bytea PRIMARY KEY CHECK (octet_length(state_hash) = 32),
        browser_hash bytea NOT NULL CHECK (octet_length(browser_hash) = 32),
        link_session_id uuid REFERENCES custody.console_sessions (id) ON DELETE CASCADE,
        pending bytea NOT NULL CHECK (octet_length(pending) BETWEEN 28 AND 4096),
        expires_at timestamptz NOT NULL
    );

    CREATE INDEX console_oidc_pending_by_expiry ON custody.console_oidc_pending (expires_at);
    CREATE INDEX console_oidc_pending_by_link_session ON custody.console_oidc_pending (link_session_id)
        WHERE link_session_id IS NOT NULL;

    -- NULL identifies existing and new passkey sessions.
    ALTER TABLE custody.console_sessions ADD COLUMN oidc_registration bytea
        CHECK (octet_length(oidc_registration) = 32);

    GRANT SELECT, INSERT ON custody.console_oidc_links TO sinete_console;
    GRANT SELECT, INSERT, DELETE ON custody.console_oidc_pending TO sinete_console;
    GRANT UPDATE (oidc_registration) ON custody.console_sessions TO sinete_console;

    -- A federated grant is a short lease on a particular session. The observed
    -- token timestamp on the link prevents an older callback restoring a role.
    ALTER TABLE custody.console_sessions ADD COLUMN oidc_admin_issued_at bigint
        CHECK (oidc_admin_issued_at IS NULL OR
               (oidc_admin_issued_at >= 0 AND oidc_registration IS NOT NULL));

    ALTER TABLE custody.console_oidc_links ADD COLUMN last_oidc_issued_at bigint
        CHECK (last_oidc_issued_at >= 0),
        ADD COLUMN last_oidc_admin boolean NOT NULL DEFAULT FALSE
        CHECK (NOT last_oidc_admin OR last_oidc_issued_at IS NOT NULL);

    GRANT UPDATE (oidc_admin_issued_at) ON custody.console_sessions TO sinete_console;
    GRANT UPDATE (last_oidc_issued_at, last_oidc_admin) ON custody.console_oidc_links TO sinete_console;

    CREATE TABLE custody.vault_a1_inventory (
        id uuid PRIMARY KEY,
        organization_id uuid NOT NULL REFERENCES custody.console_organizations (id),
        label text NOT NULL CHECK (char_length(label) BETWEEN 1 AND 120),
        version_id uuid NOT NULL UNIQUE,
        certificate_der bytea NOT NULL CHECK (octet_length(certificate_der) BETWEEN 1 AND 65536),
        envelope bytea NOT NULL CHECK (octet_length(envelope) BETWEEN 1 AND 1048576),
        fingerprint text NOT NULL CHECK (fingerprint ~ '^[a-f0-9]{64}$'),
        created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
    );

    CREATE INDEX vault_a1_inventory_by_org ON custody.vault_a1_inventory (organization_id, id);

    CREATE TABLE custody.vault_a1_grants (
        proof_hash bytea PRIMARY KEY CHECK (octet_length(proof_hash) = 32),
        organization_id uuid NOT NULL,
        actor_user_id uuid NOT NULL,
        actor_session_id uuid NOT NULL REFERENCES custody.console_sessions (id) ON DELETE CASCADE,
        actor_issuer text CHECK (octet_length(actor_issuer) BETWEEN 1 AND 1024),
        operation text NOT NULL,
        certificate_id uuid,
        version_id uuid,
        label text CHECK (char_length(label) BETWEEN 1 AND 120),
        granted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        expires_at timestamptz NOT NULL,
        FOREIGN KEY (organization_id, actor_user_id) REFERENCES custody.console_users (organization_id, id),
        CHECK (expires_at <= granted_at + interval '2 minutes'),
        CHECK (
            (operation = 'create' AND certificate_id IS NULL AND version_id IS NULL AND label IS NOT NULL)
            OR (operation = 'update' AND certificate_id IS NOT NULL AND version_id IS NOT NULL AND label IS NOT NULL)
            OR (operation = 'delete' AND certificate_id IS NOT NULL AND version_id IS NOT NULL AND label IS NULL)
        )
    );

    CREATE INDEX vault_a1_grants_by_expiry ON custody.vault_a1_grants (expires_at);
    CREATE INDEX vault_a1_grants_by_session ON custody.vault_a1_grants (actor_session_id);

    -- A3 inventory records describe external devices or providers. This table has
    -- no field for a private key, certificate password, or device PIN.
    CREATE TABLE custody.console_a3_inventory (
        id uuid PRIMARY KEY,
        organization_id uuid NOT NULL REFERENCES custody.console_organizations (id),
        label text NOT NULL CHECK (char_length(label) BETWEEN 1 AND 120),
        reference text NOT NULL CHECK (char_length(reference) BETWEEN 1 AND 256),
        created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
    );

    CREATE INDEX console_a3_inventory_by_org ON custody.console_a3_inventory (organization_id, id);

    REVOKE ALL ON custody.vault_a1_inventory, custody.vault_a1_grants, custody.console_a3_inventory
        FROM PUBLIC, sinete_vault, sinete_edge, sinete_console;
    GRANT SELECT, INSERT, UPDATE, DELETE ON custody.vault_a1_inventory TO sinete_vault;
    GRANT SELECT (id, organization_id, label, version_id, fingerprint, created_at, updated_at)
        ON custody.vault_a1_inventory TO sinete_console;
    GRANT SELECT, DELETE ON custody.vault_a1_grants TO sinete_vault;
    GRANT INSERT (proof_hash, organization_id, actor_user_id, actor_session_id, actor_issuer, operation,
                  certificate_id, version_id, label, expires_at)
        ON custody.vault_a1_grants TO sinete_console;
    GRANT SELECT, INSERT, UPDATE, DELETE ON custody.console_a3_inventory TO sinete_console;

    ALTER TABLE custody.console_sessions ADD COLUMN oidc_auditor_issued_at bigint
        CHECK (oidc_auditor_issued_at IS NULL OR
               (oidc_auditor_issued_at >= 0 AND oidc_registration IS NOT NULL
                AND oidc_admin_issued_at IS NULL));

    ALTER TABLE custody.console_oidc_links ADD COLUMN last_oidc_auditor boolean NOT NULL DEFAULT FALSE
        CHECK (NOT last_oidc_auditor OR (last_oidc_issued_at IS NOT NULL AND NOT last_oidc_admin));

    GRANT UPDATE (oidc_auditor_issued_at) ON custody.console_sessions TO sinete_console;
    GRANT UPDATE (last_oidc_auditor) ON custody.console_oidc_links TO sinete_console;

    -- Promote the existing organization lookup index so it can also support the
    -- composite foreign key. The certificate ID is already globally unique.
    DROP INDEX custody.vault_a1_inventory_by_org;
    CREATE UNIQUE INDEX vault_a1_inventory_by_org
        ON custody.vault_a1_inventory (organization_id, id);

    -- These records express proposed portal access only. The version stays
    -- immutable when the underlying inventory record is replaced.
    CREATE TABLE custody.console_a1_usage_drafts (
        id uuid PRIMARY KEY,
        organization_id uuid NOT NULL,
        certificate_id uuid NOT NULL,
        version_id uuid NOT NULL,
        user_id uuid NOT NULL,
        application_id text NOT NULL CHECK (application_id <> ''),
        FOREIGN KEY (organization_id, certificate_id)
            REFERENCES custody.vault_a1_inventory (organization_id, id) ON DELETE CASCADE,
        FOREIGN KEY (organization_id, user_id)
            REFERENCES custody.console_users (organization_id, id) ON DELETE CASCADE,
        UNIQUE (organization_id, certificate_id, version_id, user_id, application_id)
    );

    CREATE INDEX console_a1_usage_drafts_by_user
        ON custody.console_a1_usage_drafts (organization_id, user_id);

    REVOKE ALL ON custody.console_a1_usage_drafts FROM PUBLIC, sinete_vault, sinete_edge, sinete_console;
    GRANT SELECT, INSERT, DELETE ON custody.console_a1_usage_drafts TO sinete_console;

    ALTER TABLE custody.console_sessions
        ADD COLUMN oidc_privileged_until timestamptz;

    -- Existing privileged sessions already carry a shortened base expiration.
    -- Keep their current deadline while separating the deadlines for new sessions.
    UPDATE custody.console_sessions
    SET oidc_privileged_until = expires_at
    WHERE oidc_admin_issued_at IS NOT NULL OR oidc_auditor_issued_at IS NOT NULL;

    -- An old binary may still insert sessions during a coordinated update. A NULL
    -- deadline confers no OIDC privileges in the updated console or vault.
    ALTER TABLE custody.console_sessions
        ADD CONSTRAINT console_sessions_oidc_lease_check CHECK (
            oidc_privileged_until IS NULL OR (
                oidc_registration IS NOT NULL
                AND (oidc_admin_issued_at IS NOT NULL OR oidc_auditor_issued_at IS NOT NULL)
                AND oidc_privileged_until <= expires_at
            )
        );
    GRANT UPDATE (oidc_privileged_until) ON custody.console_sessions TO sinete_console;

    ALTER TABLE custody.console_oidc_pending
        ADD COLUMN reauth_session_id uuid REFERENCES custody.console_sessions (id) ON DELETE CASCADE,
        ADD CONSTRAINT console_oidc_pending_session_kind_check
            CHECK (link_session_id IS NULL OR reauth_session_id IS NULL);

    CREATE INDEX console_oidc_pending_by_reauth_session
        ON custody.console_oidc_pending (reauth_session_id) WHERE reauth_session_id IS NOT NULL;
END;
$initialize_custody$;

REVOKE ALL ON ALL TABLES IN SCHEMA custody FROM PUBLIC;

-- Recheck the operator's current OIDC lease at the custody boundary. Local
-- passkey sessions from older versions never authorize browser key custody.
CREATE OR REPLACE FUNCTION custody.vault_a1_authorize(
    p_organization_id uuid, p_actor_user_id uuid, p_actor_session_id uuid, p_actor_issuer text
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    registration bytea;
    admin_issued_at bigint;
    privileged_until timestamptz;
BEGIN
    PERFORM 1
    FROM custody.console_users AS u
    WHERE u.organization_id = p_organization_id AND u.id = p_actor_user_id
      AND u.disabled_at IS NULL
    FOR SHARE OF u NOWAIT;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    SELECT s.oidc_registration, s.oidc_admin_issued_at, s.oidc_privileged_until
    INTO registration, admin_issued_at, privileged_until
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
    IF registration IS NULL OR admin_issued_at IS NULL OR privileged_until IS NULL THEN
        RETURN FALSE;
    END IF;

    PERFORM 1 FROM custody.console_oidc_links AS l
    WHERE l.user_id = p_actor_user_id AND l.issuer = p_actor_issuer
      AND l.last_oidc_admin AND l.last_oidc_issued_at = admin_issued_at
    FOR SHARE OF l NOWAIT;
    RETURN FOUND AND privileged_until > pg_catalog.clock_timestamp();
END;
$$;

REVOKE ALL ON FUNCTION custody.vault_a1_authorize(uuid, uuid, uuid, text)
    FROM PUBLIC, sinete_vault, sinete_edge, sinete_console;
GRANT EXECUTE ON FUNCTION custody.vault_a1_authorize(uuid, uuid, uuid, text) TO sinete_vault;
