-- Native HTTP budgets shared by both routes and all Vault replicas.
CREATE TABLE custody.native_http_counters (
    dimension text COLLATE "C" NOT NULL CHECK (dimension IN ('address', 'device')),
    client_key text COLLATE "C" NOT NULL CHECK (pg_catalog.octet_length(client_key) <= 45),
    window_start timestamptz NOT NULL,
    used integer NOT NULL CHECK (used BETWEEN 1 AND 120),
    PRIMARY KEY (dimension, client_key, window_start)
);
CREATE INDEX native_http_counters_by_time ON custody.native_http_counters (window_start);

REVOKE ALL ON custody.native_http_counters FROM PUBLIC, sinete_console, sinete_vault, sinete_edge;

CREATE FUNCTION custody.native_http_spend(p_dimension text, p_key text) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    WITH charged AS (
        INSERT INTO custody.native_http_counters AS c
            (dimension, client_key, window_start, used)
        VALUES (p_dimension, p_key, pg_catalog.date_trunc('minute', pg_catalog.clock_timestamp()), 1)
        ON CONFLICT (dimension, client_key, window_start)
        DO UPDATE SET used = c.used + 1 WHERE c.used < 120
        RETURNING 1
    )
    SELECT EXISTS (SELECT 1 FROM charged);
$$;

REVOKE ALL ON FUNCTION custody.native_http_spend(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION custody.native_http_spend(text, text) TO sinete_vault;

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
    DELETE FROM custody.native_http_counters
    WHERE window_start < pg_catalog.clock_timestamp() - interval '1 hour';
$$;
