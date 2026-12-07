-- A person's certificate allowance spans devices and certificate renewals.
-- Keep the device counters too, including any allowance already spent there.
CREATE TABLE custody.native_certificate_counters (
    organization_id uuid NOT NULL,
    user_id uuid NOT NULL,
    certificate_id uuid NOT NULL,
    span text COLLATE "C" NOT NULL CHECK (span IN ('minute', 'day')),
    window_start timestamptz NOT NULL,
    used integer NOT NULL CHECK (used >= 0),
    PRIMARY KEY (organization_id, user_id, certificate_id, span, window_start)
);
CREATE INDEX native_certificate_counters_by_time ON custody.native_certificate_counters (window_start);
REVOKE ALL ON custody.native_certificate_counters
    FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;

-- Zero means one signature was charged to both allowances. Otherwise the
-- result is the number of seconds until all exhausted windows reset.
CREATE FUNCTION custody.native_use_spend(
    p_org uuid, p_user uuid, p_device text, p_certificate uuid,
    p_per_minute integer, p_per_day integer
) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    now_epoch bigint := pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.clock_timestamp()));
    minute_start timestamptz := pg_catalog.to_timestamp((now_epoch / 60) * 60);
    day_start timestamptz := pg_catalog.to_timestamp((now_epoch / 86400) * 86400);
    minute_used integer;
    day_used integer;
    certificate_minute_used integer;
    certificate_day_used integer;
BEGIN
    -- Every caller takes device minute/day first, then certificate minute/day.
    INSERT INTO custody.native_use_counters
        (organization_id, user_id, device_id, span, window_start, used)
    VALUES (p_org, p_user, p_device, 'minute', minute_start, 0),
           (p_org, p_user, p_device, 'day', day_start, 0)
    ON CONFLICT DO NOTHING;
    SELECT c.used INTO minute_used FROM custody.native_use_counters AS c
    WHERE (c.organization_id, c.user_id, c.device_id, c.span, c.window_start)
        = (p_org, p_user, p_device, 'minute', minute_start)
    FOR UPDATE;
    SELECT c.used INTO day_used FROM custody.native_use_counters AS c
    WHERE (c.organization_id, c.user_id, c.device_id, c.span, c.window_start)
        = (p_org, p_user, p_device, 'day', day_start)
    FOR UPDATE;

    INSERT INTO custody.native_certificate_counters
        (organization_id, user_id, certificate_id, span, window_start, used)
    VALUES (p_org, p_user, p_certificate, 'minute', minute_start, 0),
           (p_org, p_user, p_certificate, 'day', day_start, 0)
    ON CONFLICT DO NOTHING;
    SELECT c.used INTO certificate_minute_used FROM custody.native_certificate_counters AS c
    WHERE (c.organization_id, c.user_id, c.certificate_id, c.span, c.window_start)
        = (p_org, p_user, p_certificate, 'minute', minute_start)
    FOR UPDATE;
    SELECT c.used INTO certificate_day_used FROM custody.native_certificate_counters AS c
    WHERE (c.organization_id, c.user_id, c.certificate_id, c.span, c.window_start)
        = (p_org, p_user, p_certificate, 'day', day_start)
    FOR UPDATE;

    IF day_used >= p_per_day OR certificate_day_used >= p_per_day THEN
        RETURN (86400 - now_epoch % 86400)::integer;
    END IF;
    IF minute_used >= p_per_minute OR certificate_minute_used >= p_per_minute THEN
        RETURN (60 - now_epoch % 60)::integer;
    END IF;

    UPDATE custody.native_use_counters AS c SET used = used + 1
    WHERE (c.organization_id, c.user_id, c.device_id) = (p_org, p_user, p_device)
      AND (c.span, c.window_start) IN (('minute', minute_start), ('day', day_start));
    UPDATE custody.native_certificate_counters AS c SET used = used + 1
    WHERE (c.organization_id, c.user_id, c.certificate_id) = (p_org, p_user, p_certificate)
      AND (c.span, c.window_start) IN (('minute', minute_start), ('day', day_start));
    RETURN 0;
END;
$$;

REVOKE ALL ON FUNCTION custody.native_use_spend(uuid, uuid, text, uuid, integer, integer)
    FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;
GRANT EXECUTE ON FUNCTION custody.native_use_spend(uuid, uuid, text, uuid, integer, integer)
    TO sinete_vault;

CREATE OR REPLACE FUNCTION custody.prune_native_use() RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    DELETE FROM custody.native_proof_nonces
    WHERE seen_at < pg_catalog.clock_timestamp() - interval '1 hour';
    DELETE FROM custody.native_use_counters
    WHERE window_start < pg_catalog.clock_timestamp() - interval '3 days';
    DELETE FROM custody.native_certificate_counters
    WHERE window_start < pg_catalog.clock_timestamp() - interval '3 days';
$$;
