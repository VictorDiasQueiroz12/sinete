-- Console identities: organizations, users, groups, SSO links and second
-- factors (TOTP secrets and WebAuthn passkeys). ADR 0006.
--
-- What this protects, and from whom:
--
-- - Password hashes are Argon2id PHC strings (never a password).
-- - TOTP secrets are stored only as a sinete_core::crypto envelope (JSON),
--   sealed with the console's KEK and bound to the user id, so a dump of
--   this table yields no usable secret without the KEK.
-- - Passkeys store public keys only. The vault reads them (and never
--   writes them) to verify the quorum signatures on changes.
-- - SSO users are linked by (issuer, subject), never by e-mail, and can never
--   hold a password.
-- - No process role may delete users or organizations; disabling a user is
--   an UPDATE of `enabled`, so the history keeps resolving names.

CREATE TABLE console_organizations (
    id         text        PRIMARY KEY CHECK (id ~ '^[a-z0-9][a-z0-9_.-]{0,62}$'),
    name       text        NOT NULL CHECK (name <> '' AND length(name) <= 200),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE console_users (
    id                   text        PRIMARY KEY
                                     CHECK (id ~ '^user:[a-z0-9][a-z0-9_.-]{0,126}$'),
    org_id               text        NOT NULL REFERENCES console_organizations (id),
    email                text        NOT NULL
                                     CHECK (email <> '' AND length(email) <= 254
                                            AND email = lower(btrim(email))),
    display_name         text        NOT NULL CHECK (length(display_name) BETWEEN 1 AND 200),
    origin               text        NOT NULL CHECK (origin IN ('local', 'sso')),
    password_hash        text        CHECK (password_hash IS NULL OR password_hash LIKE '$argon2id$%'),
    enabled              boolean     NOT NULL DEFAULT true,
    -- WebAuthn user handle: random, opaque, never the e-mail or the id.
    webauthn_user_handle bytea       NOT NULL UNIQUE
                                     CHECK (octet_length(webauthn_user_handle) BETWEEN 16 AND 64),
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now(),
    -- SSO users authenticate at their identity provider only.
    CHECK (origin = 'local' OR password_hash IS NULL)
);

CREATE UNIQUE INDEX console_users_email ON console_users (email);

CREATE TABLE console_sso_identities (
    issuer     text        NOT NULL CHECK (issuer ~ '^https://' AND length(issuer) <= 512),
    subject    text        NOT NULL CHECK (subject <> '' AND length(subject) <= 255),
    user_id    text        NOT NULL UNIQUE REFERENCES console_users (id),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (issuer, subject)
);

CREATE TABLE console_groups (
    id         text        PRIMARY KEY CHECK (id ~ '^[a-z0-9][a-z0-9_.-]{0,62}$'),
    org_id     text        NOT NULL REFERENCES console_organizations (id),
    name       text        NOT NULL CHECK (name <> '' AND length(name) <= 200),
    -- Members may approve changes (with their passkey).
    admin      boolean     NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE console_group_members (
    group_id   text        NOT NULL REFERENCES console_groups (id),
    user_id    text        NOT NULL REFERENCES console_users (id),
    -- 'sso' memberships are replaced on every SSO login from the ID token's
    -- claims; 'local' ones are managed in the console and never touched by
    -- SSO, so an identity provider cannot remove a local grant or add one.
    source     text        NOT NULL CHECK (source IN ('local', 'sso')),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (group_id, user_id, source)
);

CREATE INDEX console_group_members_user ON console_group_members (user_id);

CREATE TABLE console_totp (
    user_id         text        PRIMARY KEY REFERENCES console_users (id),
    -- serde_json of sinete_core::crypto::Envelope, sealed for "totp:<user id>".
    secret_envelope bytea       NOT NULL,
    confirmed       boolean     NOT NULL DEFAULT false,
    -- Highest RFC 6238 time step accepted; a code is accepted only for a
    -- later step, so each code works once.
    last_step       bigint      NOT NULL DEFAULT 0 CHECK (last_step >= 0),
    created_at      timestamptz NOT NULL DEFAULT now(),
    confirmed_at    timestamptz,
    CHECK (confirmed = (confirmed_at IS NOT NULL))
);

CREATE TABLE console_webauthn_credentials (
    credential_id   bytea       PRIMARY KEY
                                CHECK (octet_length(credential_id) BETWEEN 16 AND 1023),
    user_id         text        NOT NULL REFERENCES console_users (id),
    -- COSE_Key as registered (ES256 only).
    public_key_cose bytea       NOT NULL CHECK (octet_length(public_key_cose) BETWEEN 64 AND 512),
    -- The same key as an uncompressed SEC1 P-256 point.
    public_key_sec1 bytea       NOT NULL CHECK (octet_length(public_key_sec1) = 65),
    sign_count      bigint      NOT NULL DEFAULT 0 CHECK (sign_count BETWEEN 0 AND 4294967295),
    aaguid          bytea       NOT NULL CHECK (octet_length(aaguid) = 16),
    label           text        NOT NULL CHECK (length(label) BETWEEN 1 AND 100),
    created_at      timestamptz NOT NULL DEFAULT now(),
    last_used_at    timestamptz
);

CREATE INDEX console_webauthn_credentials_user ON console_webauthn_credentials (user_id);

REVOKE ALL ON TABLE console_organizations, console_users, console_sso_identities,
    console_groups, console_group_members, console_totp, console_webauthn_credentials
    FROM PUBLIC;

GRANT SELECT, INSERT ON TABLE console_organizations TO sinete_console;
GRANT UPDATE (name) ON TABLE console_organizations TO sinete_console;

GRANT SELECT, INSERT ON TABLE console_users TO sinete_console;
GRANT UPDATE (display_name, password_hash, enabled, updated_at) ON TABLE console_users
    TO sinete_console;

GRANT SELECT, INSERT ON TABLE console_sso_identities TO sinete_console;

GRANT SELECT, INSERT ON TABLE console_groups TO sinete_console;
GRANT UPDATE (name, admin) ON TABLE console_groups TO sinete_console;
GRANT SELECT, INSERT, DELETE ON TABLE console_group_members TO sinete_console;

GRANT SELECT, INSERT, DELETE ON TABLE console_totp TO sinete_console;
GRANT UPDATE (secret_envelope, confirmed, confirmed_at, last_step) ON TABLE console_totp
    TO sinete_console;

GRANT SELECT, INSERT, DELETE ON TABLE console_webauthn_credentials TO sinete_console;
GRANT UPDATE (sign_count, last_used_at, label) ON TABLE console_webauthn_credentials
    TO sinete_console;

-- The vault verifies quorum assertions against administrators' passkeys.
GRANT SELECT (id, enabled) ON TABLE console_users TO sinete_vault;
GRANT SELECT (id, admin) ON TABLE console_groups TO sinete_vault;
GRANT SELECT ON TABLE console_group_members TO sinete_vault;
GRANT SELECT (credential_id, user_id, public_key_cose, public_key_sec1, sign_count)
    ON TABLE console_webauthn_credentials TO sinete_vault;
