CREATE TABLE console_oidc_links (
    issuer text COLLATE "C" NOT NULL CHECK (octet_length(issuer) BETWEEN 1 AND 1024),
    subject text COLLATE "C" NOT NULL CHECK (octet_length(subject) BETWEEN 1 AND 255),
    user_id uuid NOT NULL REFERENCES console_users (id),
    PRIMARY KEY (issuer, subject),
    UNIQUE (user_id, issuer)
);

CREATE TABLE console_oidc_pending (
    state_hash bytea PRIMARY KEY CHECK (octet_length(state_hash) = 32),
    browser_hash bytea NOT NULL CHECK (octet_length(browser_hash) = 32),
    link_session_id uuid REFERENCES console_sessions (id) ON DELETE CASCADE,
    pending bytea NOT NULL CHECK (octet_length(pending) BETWEEN 28 AND 4096),
    expires_at timestamptz NOT NULL
);

CREATE INDEX console_oidc_pending_by_expiry ON console_oidc_pending (expires_at);
CREATE INDEX console_oidc_pending_by_link_session ON console_oidc_pending (link_session_id)
    WHERE link_session_id IS NOT NULL;

-- NULL identifies existing and new passkey sessions.
ALTER TABLE console_sessions ADD COLUMN oidc_registration bytea
    CHECK (octet_length(oidc_registration) = 32);

GRANT SELECT, INSERT ON console_oidc_links TO sinete_console;
GRANT SELECT, INSERT, DELETE ON console_oidc_pending TO sinete_console;
GRANT UPDATE (oidc_registration) ON console_sessions TO sinete_console;
