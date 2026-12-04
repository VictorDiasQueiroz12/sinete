-- Each WebAuthn registration belongs to the exact elevated browser session
-- and its mapped Workspace identity. Rotation, logout or expiry invalidates it.
CREATE TABLE custody.approval_registrations (
    session_id uuid PRIMARY KEY REFERENCES custody.console_sessions (id) ON DELETE CASCADE,
    primary_user_id text NOT NULL REFERENCES public.console_users (id),
    challenge bytea NOT NULL CHECK (pg_catalog.octet_length(challenge) = 32),
    created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    expires_at timestamptz NOT NULL CHECK (expires_at <= created_at + interval '2 minutes')
);

REVOKE ALL ON custody.approval_registrations FROM PUBLIC, sinete_console, sinete_edge, sinete_vault;
GRANT SELECT, INSERT, DELETE ON custody.approval_registrations TO sinete_console;
