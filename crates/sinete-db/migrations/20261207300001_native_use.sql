-- Plan 0006, slice V, expand only: what the Vault needs to sign for the
-- operating system's own certificate store (the native path).
--
-- Everything here is additive. Nothing of the previous release reads or writes
-- these objects, and nothing existing changes meaning:
--
-- - `custody.devices` keeps the device's public key, not only its hash, so
--   the Vault can check the proof a request carries (section 4.4, option P).
-- - `custody.native_use_settings`: native use is a per-organization setting,
--   off until an administrator turns it on (decision H12). No row is off.
-- - `custody.native_use_grants`: who may use which certificate natively, a
--   person or the whole organization (`user_id IS NULL`), with a confirmation
--   level and no portal (decisions H4 and G10). Like a portal rule it names the
--   certificate, not a version, so it follows a renewal (G12).
-- - `custody.native_proof_nonces` and `custody.native_use_counters`: replay
--   protection and the signing budget (decision H6).
--
-- The portal rules (`custody.a1_usage_grants`) are left exactly as they are.
-- The native path never reads them, so each one is inert for native use: no
-- rule is widened by this migration. The Console offers the explicit
-- conversion (`converted_from_application` records where a grant came from).

-- The device's public key. Nullable because a device recorded by the previous
-- release has none; the backfill below finds it for the pairings that still
-- exist, and a device left without one answers `401` on the native routes until
-- it pairs again. The check pins the key to the hash the device id came from.
ALTER TABLE custody.devices
    ADD COLUMN public_key bytea
        CHECK (pg_catalog.octet_length(public_key) = 91
               AND pg_catalog.sha256(public_key) = public_key_sha256);

UPDATE custody.devices AS d
SET public_key = p.public_key
FROM (
    SELECT DISTINCT ON (pairing.device_id) pairing.device_id, pairing.public_key
    FROM custody.agent_pairings AS pairing
    WHERE pairing.public_key IS NOT NULL
    ORDER BY pairing.device_id, pairing.expires_at DESC
) AS p
WHERE p.device_id = d.device_id AND pg_catalog.sha256(p.public_key) = d.public_key_sha256;

-- The Vault may fill the key of a device that has none, and only with the key
-- the check above ties to the recorded hash.
GRANT UPDATE (public_key) ON custody.devices TO sinete_vault;

-- Native use, per organization. An organization with no row has it off.
CREATE TABLE custody.native_use_settings (
    organization_id uuid PRIMARY KEY REFERENCES custody.console_organizations (id),
    enabled boolean NOT NULL,
    revision bigint NOT NULL CHECK (revision >= 1),
    updated_by uuid NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    FOREIGN KEY (organization_id, updated_by)
        REFERENCES custody.console_users (organization_id, id)
);

-- Who may use a certificate natively. `user_id IS NULL` is the whole
-- organization: everyone admitted to it, on a released computer.
CREATE TABLE custody.native_use_grants (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid NOT NULL,
    user_id uuid,
    certificate_id uuid NOT NULL,
    confirmation text NOT NULL CHECK (confirmation IN ('provider_session', 'verified_mfa')),
    active boolean NOT NULL,
    revision bigint NOT NULL CHECK (revision >= 1),
    -- The portal application whose rule the Console converted into this grant;
    -- provenance only, never read by the signing path.
    converted_from_application text COLLATE "C" CHECK (
        converted_from_application IS NULL
        OR (pg_catalog.octet_length(converted_from_application) BETWEEN 1 AND 96
            AND converted_from_application ~ '^[a-z0-9_-]+(/[a-z0-9_-]+)*$')
    ),
    FOREIGN KEY (organization_id, user_id)
        REFERENCES custody.console_users (organization_id, id),
    -- A grant goes with its certificate, as a portal rule does (G12).
    FOREIGN KEY (organization_id, certificate_id)
        REFERENCES custody.vault_a1_inventory (organization_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX native_use_grants_by_person
    ON custody.native_use_grants (organization_id, user_id, certificate_id)
    WHERE user_id IS NOT NULL;
CREATE UNIQUE INDEX native_use_grants_for_the_organization
    ON custody.native_use_grants (organization_id, certificate_id)
    WHERE user_id IS NULL;

-- Nonces of the proofs the Vault accepted: a proof is good once.
CREATE TABLE custody.native_proof_nonces (
    organization_id uuid NOT NULL,
    device_id text COLLATE "C" NOT NULL,
    nonce bytea NOT NULL CHECK (pg_catalog.octet_length(nonce) BETWEEN 16 AND 64),
    seen_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    PRIMARY KEY (organization_id, device_id, nonce),
    FOREIGN KEY (organization_id, device_id)
        REFERENCES custody.devices (organization_id, device_id) ON DELETE CASCADE
);
CREATE INDEX native_proof_nonces_by_time ON custody.native_proof_nonces (seen_at);

-- Signatures used so far in a minute and in a day (both UTC), per person and
-- device.
CREATE TABLE custody.native_use_counters (
    organization_id uuid NOT NULL,
    user_id uuid NOT NULL,
    device_id text COLLATE "C" NOT NULL,
    span text COLLATE "C" NOT NULL CHECK (span IN ('minute', 'day')),
    window_start timestamptz NOT NULL,
    used integer NOT NULL CHECK (used >= 0),
    PRIMARY KEY (organization_id, user_id, device_id, span, window_start)
);
CREATE INDEX native_use_counters_by_time ON custody.native_use_counters (window_start);

REVOKE ALL ON custody.native_use_settings, custody.native_use_grants,
    custody.native_proof_nonces, custody.native_use_counters
    FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;
-- The Console reads the rules and the setting to show them; it writes them
-- only through the functions below, which check the administrator.
GRANT SELECT ON custody.native_use_settings, custody.native_use_grants
    TO sinete_console, sinete_vault;

-- The key of a device whose session token hash is `p_hash`, for the proof
-- check. The session must be live and the device not revoked; whether the
-- device is released is decided afterwards by `custody.agent_session`. Returns
-- nothing for any other reason, and never says why.
CREATE FUNCTION custody.native_device_key(p_hash bytea, p_device text)
RETURNS TABLE (organization_id uuid, public_key bytea)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT d.organization_id, d.public_key
    FROM custody.agent_sessions AS a
    JOIN custody.console_sessions AS s ON s.id = a.session_id
    JOIN custody.console_users AS u ON u.id = s.user_id
    JOIN custody.devices AS d ON d.organization_id = u.organization_id AND d.device_id = a.device_id
    WHERE pg_catalog.octet_length(p_hash) = 32
      AND a.proof_hash = p_hash AND a.device_id = p_device AND a.revoked_at IS NULL
      AND a.expires_at > pg_catalog.clock_timestamp() AND s.expires_at > pg_catalog.clock_timestamp()
      AND u.disabled_at IS NULL AND d.revoked_at IS NULL AND d.public_key IS NOT NULL;
$$;

REVOKE ALL ON FUNCTION custody.native_device_key(bytea, text)
    FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;
GRANT EXECUTE ON FUNCTION custody.native_device_key(bytea, text) TO sinete_vault;

-- Records a proof's nonce. True the first time, false for a nonce this device
-- already used inside `p_keep`. The device's older nonces go with it, so a
-- device never holds more than it used in that time.
CREATE FUNCTION custody.native_proof_accept(
    p_org uuid, p_device text, p_nonce bytea, p_keep interval
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    inserted bigint;
BEGIN
    DELETE FROM custody.native_proof_nonces AS n
    WHERE n.organization_id = p_org AND n.device_id = p_device
      AND n.seen_at < pg_catalog.clock_timestamp() - p_keep;
    INSERT INTO custody.native_proof_nonces (organization_id, device_id, nonce)
    VALUES (p_org, p_device, p_nonce)
    ON CONFLICT DO NOTHING;
    GET DIAGNOSTICS inserted = ROW_COUNT;
    RETURN inserted = 1;
END;
$$;

REVOKE ALL ON FUNCTION custody.native_proof_accept(uuid, text, bytea, interval)
    FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;
GRANT EXECUTE ON FUNCTION custody.native_proof_accept(uuid, text, bytea, interval) TO sinete_vault;

-- Spends one signature of the person's budget on this device. False, and
-- nothing spent, when the minute or the day is used up. The two counters are
-- locked in a fixed order, so concurrent signatures of one person and device
-- queue instead of overspending. Counters long past are removed.
CREATE FUNCTION custody.native_use_spend(
    p_org uuid, p_user uuid, p_device text, p_per_minute integer, p_per_day integer
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    now_epoch bigint := pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.clock_timestamp()));
    minute_start timestamptz := pg_catalog.to_timestamp((now_epoch / 60) * 60);
    day_start timestamptz := pg_catalog.to_timestamp((now_epoch / 86400) * 86400);
    minute_used integer;
    day_used integer;
BEGIN
    IF p_per_minute < 1 OR p_per_day < 1 THEN
        RETURN FALSE;
    END IF;
    INSERT INTO custody.native_use_counters
        (organization_id, user_id, device_id, span, window_start, used)
    VALUES (p_org, p_user, p_device, 'minute', minute_start, 0),
           (p_org, p_user, p_device, 'day', day_start, 0)
    ON CONFLICT DO NOTHING;
    SELECT c.used INTO minute_used FROM custody.native_use_counters AS c
    WHERE c.organization_id = p_org AND c.user_id = p_user AND c.device_id = p_device
      AND c.span = 'minute' AND c.window_start = minute_start
    FOR UPDATE;
    SELECT c.used INTO day_used FROM custody.native_use_counters AS c
    WHERE c.organization_id = p_org AND c.user_id = p_user AND c.device_id = p_device
      AND c.span = 'day' AND c.window_start = day_start
    FOR UPDATE;
    IF minute_used >= p_per_minute OR day_used >= p_per_day THEN
        RETURN FALSE;
    END IF;
    UPDATE custody.native_use_counters AS c SET used = used + 1
    WHERE c.organization_id = p_org AND c.user_id = p_user AND c.device_id = p_device
      AND ((c.span = 'minute' AND c.window_start = minute_start)
           OR (c.span = 'day' AND c.window_start = day_start));
    DELETE FROM custody.native_use_counters AS c
    WHERE c.organization_id = p_org AND c.user_id = p_user AND c.device_id = p_device
      AND ((c.span = 'minute' AND c.window_start < minute_start - interval '1 hour')
           OR (c.span = 'day' AND c.window_start < day_start - interval '2 days'));
    RETURN TRUE;
END;
$$;

REVOKE ALL ON FUNCTION custody.native_use_spend(uuid, uuid, text, integer, integer)
    FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;
GRANT EXECUTE ON FUNCTION custody.native_use_spend(uuid, uuid, text, integer, integer)
    TO sinete_vault;

-- The Vault's prune loop removes what no live request can need any more: the
-- nonces of devices that went quiet and the counters of people who stopped.
CREATE FUNCTION custody.prune_native_use() RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    DELETE FROM custody.native_proof_nonces
    WHERE seen_at < pg_catalog.clock_timestamp() - interval '1 hour';
    DELETE FROM custody.native_use_counters
    WHERE window_start < pg_catalog.clock_timestamp() - interval '3 days';
$$;

REVOKE ALL ON FUNCTION custody.prune_native_use()
    FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;
GRANT EXECUTE ON FUNCTION custody.prune_native_use() TO sinete_vault;

-- A signing transaction holds the organization's setting and the person's and
-- the organization's grants until its ledger event commits. A simultaneous
-- change waits at these rows. `lock_native_use_setting` is NULL for an
-- organization that never set it, which is off.
CREATE FUNCTION custody.lock_native_use_setting(p_org uuid) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT s.enabled FROM custody.native_use_settings AS s
    WHERE s.organization_id = p_org
    FOR SHARE OF s NOWAIT;
$$;

REVOKE ALL ON FUNCTION custody.lock_native_use_setting(uuid)
    FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;
GRANT EXECUTE ON FUNCTION custody.lock_native_use_setting(uuid) TO sinete_vault;

CREATE FUNCTION custody.lock_native_use_rule(p_org uuid, p_user uuid, p_certificate uuid)
RETURNS TABLE (revision bigint, confirmation text)
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT g.revision, g.confirmation
    FROM custody.native_use_grants AS g
    WHERE g.organization_id = p_org AND g.certificate_id = p_certificate
      AND (g.user_id = p_user OR g.user_id IS NULL) AND g.active
    FOR SHARE OF g NOWAIT;
$$;

REVOKE ALL ON FUNCTION custody.lock_native_use_rule(uuid, uuid, uuid)
    FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;
GRANT EXECUTE ON FUNCTION custody.lock_native_use_rule(uuid, uuid, uuid) TO sinete_vault;

-- An administrator turns native use on or off for the organization. The same
-- administrator check as the portal rules (a live privileged lease), and the
-- caller commits the result with its ledger event in one transaction. NULL
-- when the caller is not an administrator or `p_base_revision` is stale
-- (0 for an organization with no setting yet).
CREATE FUNCTION custody.set_native_use(
    p_org uuid, p_actor uuid, p_session uuid, p_issuer text,
    p_enabled boolean, p_base_revision bigint
) RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    revised bigint;
BEGIN
    IF custody.primary_admin_org(p_actor, p_org, p_session, p_issuer) IS NULL
        OR p_base_revision < 0 OR p_enabled IS NULL
    THEN
        RETURN NULL;
    END IF;
    IF p_base_revision = 0 THEN
        INSERT INTO custody.native_use_settings (organization_id, enabled, revision, updated_by)
        VALUES (p_org, p_enabled, 1, p_actor)
        ON CONFLICT DO NOTHING
        RETURNING revision INTO revised;
    ELSE
        UPDATE custody.native_use_settings AS s
        SET enabled = p_enabled, revision = s.revision + 1, updated_by = p_actor,
            updated_at = pg_catalog.clock_timestamp()
        WHERE s.organization_id = p_org AND s.revision = p_base_revision
        RETURNING s.revision INTO revised;
    END IF;
    RETURN revised;
END;
$$;

REVOKE ALL ON FUNCTION custody.set_native_use(uuid, uuid, uuid, text, boolean, bigint)
    FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;
GRANT EXECUTE ON FUNCTION custody.set_native_use(uuid, uuid, uuid, text, boolean, bigint)
    TO sinete_console;

-- An administrator publishes or withdraws a native use grant, at once, with no
-- second approver (G11). `p_user IS NULL` is the organization's grant.
-- `p_converted_from` names the portal application whose rule the Console is
-- converting, or NULL. NULL back when the caller is not an administrator, the
-- person or certificate is gone, or `p_base_revision` is stale (0 for a new
-- grant).
CREATE FUNCTION custody.publish_native_use_rule(
    p_org uuid, p_actor uuid, p_session uuid, p_issuer text,
    p_user uuid, p_certificate uuid, p_confirmation text, p_active boolean,
    p_base_revision bigint, p_converted_from text
) RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    revised bigint;
BEGIN
    IF custody.primary_admin_org(p_actor, p_org, p_session, p_issuer) IS NULL
        OR p_base_revision < 0
        OR p_confirmation NOT IN ('provider_session', 'verified_mfa')
        OR p_active IS NULL
        OR (p_converted_from IS NOT NULL
            AND (p_converted_from COLLATE "C" !~ '^[a-z0-9_-]+(/[a-z0-9_-]+)*$'
                 OR pg_catalog.octet_length(p_converted_from) > 96))
    THEN
        RETURN NULL;
    END IF;

    IF p_active THEN
        IF p_user IS NOT NULL THEN
            PERFORM 1 FROM custody.console_users AS u
            WHERE u.organization_id = p_org AND u.id = p_user AND u.disabled_at IS NULL
            FOR SHARE OF u;
            IF NOT FOUND THEN RETURN NULL; END IF;
        END IF;
        PERFORM 1 FROM custody.vault_a1_inventory AS c
        WHERE c.organization_id = p_org AND c.id = p_certificate
        FOR SHARE OF c;
        IF NOT FOUND THEN RETURN NULL; END IF;
    END IF;

    IF p_base_revision = 0 THEN
        IF NOT p_active THEN RETURN NULL; END IF;
        INSERT INTO custody.native_use_grants
            (organization_id, user_id, certificate_id, confirmation, active, revision,
             converted_from_application)
        VALUES (p_org, p_user, p_certificate, p_confirmation, TRUE, 1, p_converted_from)
        ON CONFLICT DO NOTHING
        RETURNING revision INTO revised;
    ELSE
        UPDATE custody.native_use_grants AS g
        SET confirmation = p_confirmation, active = p_active, revision = g.revision + 1
        WHERE g.organization_id = p_org AND g.user_id IS NOT DISTINCT FROM p_user
          AND g.certificate_id = p_certificate
          AND g.revision = p_base_revision AND (p_active OR g.active)
        RETURNING g.revision INTO revised;
    END IF;
    RETURN revised;
END;
$$;

REVOKE ALL ON FUNCTION custody.publish_native_use_rule(
    uuid, uuid, uuid, text, uuid, uuid, text, boolean, bigint, text
) FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;
GRANT EXECUTE ON FUNCTION custody.publish_native_use_rule(
    uuid, uuid, uuid, text, uuid, uuid, text, boolean, bigint, text
) TO sinete_console;
