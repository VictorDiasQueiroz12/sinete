-- Pairing starts without a browser session. The Console binds it to the
-- actual federated session only after the user confirms the displayed device.
CREATE TABLE custody.agent_pairings (
    id uuid PRIMARY KEY,
    device_id text COLLATE "C" NOT NULL CHECK (device_id ~ '^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$'),
    challenge bytea NOT NULL UNIQUE CHECK (pg_catalog.octet_length(challenge) = 32),
    user_code_hash bytea NOT NULL UNIQUE CHECK (pg_catalog.octet_length(user_code_hash) = 32),
    created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    expires_at timestamptz NOT NULL CHECK (expires_at <= created_at + interval '5 minutes'),
    session_id uuid REFERENCES custody.console_sessions (id) ON DELETE CASCADE,
    issuer text COLLATE "C",
    subject text COLLATE "C",
    registration bytea CHECK (pg_catalog.octet_length(registration) = 32),
    FOREIGN KEY (issuer, subject) REFERENCES custody.console_oidc_links (issuer, subject) MATCH FULL,
    CHECK ((session_id IS NULL AND issuer IS NULL AND registration IS NULL)
        OR (session_id IS NOT NULL AND issuer IS NOT NULL AND registration IS NOT NULL))
);

CREATE INDEX agent_pairings_expires ON custody.agent_pairings (expires_at);
CREATE INDEX agent_pairings_session ON custody.agent_pairings (session_id)
    WHERE session_id IS NOT NULL;

CREATE TABLE custody.agent_sessions (
    proof_hash bytea PRIMARY KEY CHECK (pg_catalog.octet_length(proof_hash) = 32),
    device_id text COLLATE "C" NOT NULL CHECK (device_id ~ '^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$'),
    session_id uuid NOT NULL REFERENCES custody.console_sessions (id) ON DELETE CASCADE,
    issuer text COLLATE "C" NOT NULL,
    subject text COLLATE "C" NOT NULL,
    registration bytea NOT NULL CHECK (pg_catalog.octet_length(registration) = 32),
    created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    expires_at timestamptz NOT NULL CHECK (expires_at <= created_at + interval '8 hours'),
    revoked_at timestamptz,
    FOREIGN KEY (issuer, subject) REFERENCES custody.console_oidc_links (issuer, subject)
);

CREATE INDEX agent_sessions_session ON custody.agent_sessions (session_id);

REVOKE ALL ON custody.agent_pairings, custody.agent_sessions
    FROM PUBLIC, sinete_console, sinete_edge, sinete_vault;
GRANT SELECT, INSERT, DELETE ON custody.agent_pairings TO sinete_console;
GRANT UPDATE (session_id, issuer, subject, registration) ON custody.agent_pairings TO sinete_console;
GRANT SELECT, INSERT ON custody.agent_sessions TO sinete_console;
GRANT UPDATE (session_id, revoked_at) ON custody.agent_sessions TO sinete_console;

-- The bearer token carries no editable claims. The Vault derives all actors
-- from the token hash and the device independently authenticated by the Edge.
CREATE FUNCTION custody.agent_session(p_hash bytea, p_device text)
RETURNS TABLE (
    session_id uuid,
    user_id uuid,
    organization_id uuid,
    use_confirmed_until timestamptz
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    active_registration bytea;
BEGIN
    IF pg_catalog.octet_length(p_hash) IS DISTINCT FROM 32
        OR p_device IS NULL OR NOT (p_device COLLATE "C" ~ '^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$')
    THEN
        RETURN;
    END IF;

    SELECT policy.registration INTO active_registration
    FROM custody.sso_policy AS policy
    WHERE policy.singleton AND policy.revision > 0
    FOR SHARE OF policy NOWAIT;
    IF NOT FOUND THEN
        RETURN;
    END IF;

    RETURN QUERY
    SELECT s.id, u.id, u.organization_id,
           CASE WHEN s.oidc_use_confirmed_until IS NOT NULL
                THEN LEAST(s.oidc_use_confirmed_until, a.expires_at) END
    FROM custody.agent_sessions AS a
    JOIN custody.console_sessions AS s ON s.id = a.session_id
    JOIN custody.console_users AS u ON u.id = s.user_id
    JOIN custody.console_installation AS i ON i.organization_id = u.organization_id AND i.singleton
    JOIN custody.console_oidc_links AS l ON l.issuer = a.issuer AND l.subject = a.subject
        AND l.user_id = u.id
    WHERE a.proof_hash = p_hash AND a.device_id = p_device AND a.revoked_at IS NULL
      AND a.registration = active_registration AND s.oidc_registration = active_registration
      AND a.expires_at > pg_catalog.clock_timestamp() AND s.expires_at > pg_catalog.clock_timestamp()
      AND u.disabled_at IS NULL AND l.last_oidc_admitted
    FOR SHARE OF a, s, u, l NOWAIT;
END;
$$;

REVOKE ALL ON FUNCTION custody.agent_session(bytea, text)
    FROM PUBLIC, sinete_console, sinete_edge, sinete_vault;
GRANT EXECUTE ON FUNCTION custody.agent_session(bytea, text) TO sinete_vault;
