-- Console sessions, OIDC pre-authentication state and login rate limiting.
--
-- - Sessions are keyed by the SHA-256 of the cookie id: a leaked table
--   cannot be replayed as cookies. The CSRF token is stored as is; it is
--   useless without the cookie it is bound to.
-- - A session is anonymous, waiting for a second factor, or authenticated;
--   the CHECK constraints keep the columns consistent with that state.
-- - A WebAuthn challenge lives in the session row and is consumed (set to
--   NULL) by the request that verifies it.
-- - OIDC state, nonce and PKCE verifier are kept server side, keyed by the
--   SHA-256 of a separate short-lived pre-auth cookie, and deleted on use.
-- - Rate-limit keys (normalized e-mails) are stored only as SHA-256.

CREATE TABLE console_sessions (
    key                bytea       PRIMARY KEY CHECK (octet_length(key) = 32),
    csrf               text        NOT NULL CHECK (csrf ~ '^[0-9a-f]{64}$'),
    state              text        NOT NULL
                                   CHECK (state IN ('anonymous', 'pending_second_factor', 'authenticated')),
    user_id            text        REFERENCES console_users (id),
    first_factor       text        CHECK (first_factor IN ('password', 'sso')),
    pending_started_at timestamptz,
    failed_attempts    integer     NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
    -- How the session was authenticated (for the audit trail and step-up).
    method             text        CHECK (method IS NULL OR length(method) <= 64),
    challenge          bytea       CHECK (challenge IS NULL OR octet_length(challenge) = 32),
    challenge_purpose  text        CHECK (challenge_purpose IN ('login', 'second_factor', 'register')),
    challenge_at       timestamptz,
    created_at         timestamptz NOT NULL,
    last_seen_at       timestamptz NOT NULL,
    CHECK ((state = 'anonymous') = (user_id IS NULL)),
    CHECK ((state = 'pending_second_factor') = (pending_started_at IS NOT NULL)),
    CHECK ((state = 'pending_second_factor') = (first_factor IS NOT NULL)),
    CHECK ((challenge IS NULL) = (challenge_purpose IS NULL)),
    CHECK ((challenge IS NULL) = (challenge_at IS NULL))
);

CREATE INDEX console_sessions_user ON console_sessions (user_id);
CREATE INDEX console_sessions_last_seen ON console_sessions (last_seen_at);

CREATE TABLE console_oidc_preauth (
    key           bytea       PRIMARY KEY CHECK (octet_length(key) = 32),
    provider      text        NOT NULL CHECK (provider ~ '^[a-z0-9][a-z0-9_.-]{0,62}$'),
    state         bytea       NOT NULL CHECK (octet_length(state) = 32),
    nonce         bytea       NOT NULL CHECK (octet_length(nonce) = 32),
    code_verifier text        NOT NULL CHECK (code_verifier ~ '^[A-Za-z0-9_-]{43,128}$'),
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX console_oidc_preauth_created ON console_oidc_preauth (created_at);

CREATE TABLE console_login_failures (
    key_hash     bytea       PRIMARY KEY CHECK (octet_length(key_hash) = 32),
    failures     integer     NOT NULL CHECK (failures >= 0),
    window_start timestamptz NOT NULL
);

REVOKE ALL ON TABLE console_sessions, console_oidc_preauth, console_login_failures FROM PUBLIC;

GRANT SELECT, INSERT, DELETE ON TABLE console_sessions TO sinete_console;
GRANT UPDATE (state, user_id, first_factor, pending_started_at, failed_attempts, method,
              challenge, challenge_purpose, challenge_at, last_seen_at)
    ON TABLE console_sessions TO sinete_console;

GRANT SELECT, INSERT, DELETE ON TABLE console_oidc_preauth TO sinete_console;

GRANT SELECT, INSERT, DELETE ON TABLE console_login_failures TO sinete_console;
GRANT UPDATE (failures, window_start) ON TABLE console_login_failures TO sinete_console;
