CREATE TABLE console_organizations (
    id uuid PRIMARY KEY,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    origin text NOT NULL UNIQUE
);

-- All bootstrap writers lock this row before issuing or claiming a grant.
CREATE TABLE console_installation (
    singleton boolean PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    organization_id uuid REFERENCES console_organizations (id)
);

INSERT INTO console_installation DEFAULT VALUES;

CREATE TABLE console_users (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES console_organizations (id),
    username text NOT NULL CHECK (username ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
    display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 120),
    is_admin boolean NOT NULL,
    disabled_at timestamptz,
    UNIQUE (organization_id, username),
    UNIQUE (organization_id, id)
);

CREATE TABLE console_passkeys (
    credential_id bytea PRIMARY KEY CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
    user_id uuid NOT NULL REFERENCES console_users (id),
    credential jsonb NOT NULL
);

CREATE TABLE console_enrollment_grants (
    id uuid PRIMARY KEY,
    proof_hash bytea NOT NULL UNIQUE CHECK (octet_length(proof_hash) = 32),
    origin text NOT NULL,
    provisioned_user_id uuid NOT NULL UNIQUE,
    username text NOT NULL CHECK (username ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
    display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 120),
    is_admin boolean NOT NULL,
    organization_name text CHECK (char_length(organization_name) BETWEEN 1 AND 120),
    organization_id uuid REFERENCES console_organizations (id),
    invited_by uuid,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    revoked_at timestamptz,
    FOREIGN KEY (organization_id, invited_by) REFERENCES console_users (organization_id, id),
    CHECK (
        (organization_name IS NOT NULL AND organization_id IS NULL AND invited_by IS NULL AND is_admin)
        OR (organization_name IS NULL AND organization_id IS NOT NULL AND invited_by IS NOT NULL)
    ),
    CHECK (consumed_at IS NULL OR revoked_at IS NULL)
);

CREATE UNIQUE INDEX console_one_open_bootstrap_grant ON console_enrollment_grants ((true))
    WHERE organization_id IS NULL AND consumed_at IS NULL AND revoked_at IS NULL;

CREATE INDEX console_enrollment_grants_by_organization ON console_enrollment_grants (organization_id, username);

CREATE TABLE console_webauthn_ceremonies (
    proof_hash bytea PRIMARY KEY CHECK (octet_length(proof_hash) = 32),
    origin text NOT NULL,
    grant_id uuid REFERENCES console_enrollment_grants (id) ON DELETE CASCADE,
    state jsonb NOT NULL,
    expires_at timestamptz NOT NULL
);

CREATE INDEX console_webauthn_ceremonies_by_expiry ON console_webauthn_ceremonies (expires_at);

CREATE TABLE console_sessions (
    proof_hash bytea PRIMARY KEY CHECK (octet_length(proof_hash) = 32),
    id uuid NOT NULL UNIQUE,
    user_id uuid NOT NULL REFERENCES console_users (id),
    expires_at timestamptz NOT NULL
);

CREATE INDEX console_sessions_by_user ON console_sessions (user_id);
CREATE INDEX console_sessions_by_expiry ON console_sessions (expires_at);

-- The application role owns no tables. UPDATE on one column of each locked
-- table permits the SELECT FOR UPDATE used by authentication transactions.
GRANT SELECT, INSERT ON console_organizations TO sinete_console;
GRANT SELECT, UPDATE (organization_id) ON console_installation TO sinete_console;
GRANT SELECT, INSERT, UPDATE (disabled_at) ON console_users TO sinete_console;
GRANT SELECT, INSERT, UPDATE (credential) ON console_passkeys TO sinete_console;
GRANT SELECT, INSERT, UPDATE (consumed_at, revoked_at)
    ON console_enrollment_grants TO sinete_console;
GRANT SELECT, INSERT, DELETE ON console_webauthn_ceremonies TO sinete_console;
GRANT SELECT, INSERT, DELETE, UPDATE (expires_at) ON console_sessions TO sinete_console;
