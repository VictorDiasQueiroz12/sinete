-- The original browser custody ledger uses the same v1 domain, serialization
-- and hash as the primary audit chain. Import proved bytes without rehashing
-- or renumbering them. All subsequent writers share the primary head.

-- Both the normal writers and the custody wrappers use this trigger. Resolve
-- the chain explicitly regardless of the database client's search path.
CREATE OR REPLACE FUNCTION public.ledger_head_advance() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF NEW.chain IS DISTINCT FROM OLD.chain THEN
        RAISE EXCEPTION 'ledger head % cannot be renamed', OLD.chain
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF NEW.seq <= OLD.seq THEN
        RAISE EXCEPTION 'ledger head % can only move forward (% to %)', OLD.chain, OLD.seq, NEW.seq
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM public.ledger_entries AS e
        WHERE e.chain = NEW.chain
          AND e.seq = NEW.seq
          AND e.hash = NEW.hash
    ) THEN
        RAISE EXCEPTION 'ledger head % must point at a stored entry', OLD.chain
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION custody.ledger_payload_kind(p_event_id uuid, p_payload bytea)
RETURNS text
LANGUAGE plpgsql STRICT IMMUTABLE
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    kind_length bigint;
    kind text;
BEGIN
    IF octet_length(p_payload) < 40
        OR substring(p_payload FROM 1 FOR 16) <> uuid_send(p_event_id)
    THEN
        RAISE check_violation USING MESSAGE = 'invalid ledger event id or payload';
    END IF;

    kind_length := ('x' || encode(substring(p_payload FROM 17 FOR 8), 'hex'))::bit(64)::bigint;
    IF kind_length NOT BETWEEN 1 AND 128 OR octet_length(p_payload) < 40 + kind_length THEN
        RAISE check_violation USING MESSAGE = 'invalid ledger event kind length';
    END IF;
    kind := convert_from(substring(p_payload FROM 25 FOR kind_length::integer), 'UTF8');
    IF kind !~ '^sinete\.[a-z][a-z0-9_.]*$' THEN
        RAISE check_violation USING MESSAGE = 'invalid ledger event kind';
    END IF;
    RETURN kind;
END;
$$;

REVOKE ALL ON FUNCTION custody.ledger_payload_kind(uuid, bytea) FROM PUBLIC;

DO $import_legacy_ledger$
DECLARE
    expected_seq bigint;
    expected_hash bytea;
    genesis constant bytea := decode(repeat('00', 32), 'hex');
BEGIN
    IF pg_catalog.to_regclass('custody.legacy_sqlx_migrations') IS NULL THEN
        RETURN;
    END IF;

    PERFORM 1 FROM public.ledger_head WHERE chain = 'main' AND seq = 0 AND hash = genesis FOR UPDATE;
    IF NOT FOUND OR EXISTS (SELECT 1 FROM public.ledger_entries WHERE chain = 'main') THEN
        RAISE check_violation USING MESSAGE = 'cannot join independently active ledger chains';
    END IF;

    SELECT seq, hash INTO STRICT expected_seq, expected_hash
    FROM custody.legacy_ledger_head WHERE singleton;

    IF expected_seq <> (SELECT count(*) FROM custody.legacy_ledger_entries) OR EXISTS (
        SELECT 1 FROM (
            SELECT seq, prev, hash, payload, event_id,
                   row_number() OVER (ORDER BY seq) AS expected_position,
                   lag(hash, 1, genesis) OVER (ORDER BY seq) AS expected_previous
            FROM custody.legacy_ledger_entries
        ) AS legacy
        WHERE seq <> expected_position
           OR prev <> expected_previous
           OR uuid_extract_version(event_id) IS DISTINCT FROM 7
           OR substring(payload FROM 1 FOR 16) <> uuid_send(event_id)
           OR hash <> sha256(convert_to('sinete.ledger.v1', 'UTF8') || int8send(seq)
                             || prev || int8send(octet_length(payload)::bigint) || payload)
    ) OR expected_hash IS DISTINCT FROM COALESCE((
        SELECT hash FROM custody.legacy_ledger_entries WHERE seq = expected_seq
    ), genesis) THEN
        RAISE check_violation USING MESSAGE = 'legacy ledger does not verify';
    END IF;

    INSERT INTO public.ledger_entries (chain, seq, event_id, kind, prev_hash, hash, payload, recorded_at)
    SELECT 'main', seq, event_id, custody.ledger_payload_kind(event_id, payload), prev, hash, payload,
           uuid_extract_timestamp(event_id)
    FROM custody.legacy_ledger_entries ORDER BY seq;

    INSERT INTO public.export_outbox (chain, seq)
    SELECT 'main', seq FROM custody.legacy_ledger_entries;

    IF expected_seq > 0 THEN
        UPDATE public.ledger_head
        SET seq = expected_seq, hash = expected_hash, updated_at = clock_timestamp()
        WHERE chain = 'main';
    END IF;

    IF EXISTS (
        SELECT 1 FROM custody.legacy_ledger_entries AS legacy
        LEFT JOIN public.ledger_entries AS current
            ON current.chain = 'main' AND current.seq = legacy.seq
        WHERE (legacy.event_id, legacy.prev, legacy.hash, legacy.payload) IS DISTINCT FROM
              (current.event_id, current.prev_hash, current.hash, current.payload)
    ) THEN
        RAISE check_violation USING MESSAGE = 'legacy ledger import changed canonical bytes';
    END IF;

    REVOKE ALL ON custody.legacy_ledger_head, custody.legacy_ledger_entries, custody.legacy_sqlx_migrations
        FROM PUBLIC, sinete_vault, sinete_edge, sinete_console;
END;
$import_legacy_ledger$;

CREATE FUNCTION custody.ledger_lock_head()
RETURNS TABLE (seq bigint, hash bytea)
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT head.seq, head.hash FROM public.ledger_head AS head
    WHERE head.chain = 'main' FOR UPDATE;
$$;

CREATE FUNCTION custody.ledger_append(
    p_seq bigint, p_event_id uuid, p_prev bytea, p_hash bytea, p_payload bytea
)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF p_seq IS NULL OR p_seq <= 0 OR uuid_extract_version(p_event_id) IS DISTINCT FROM 7
       OR p_prev IS NULL OR octet_length(p_prev) <> 32 OR p_hash IS NULL OR p_payload IS NULL
       OR p_hash <> sha256(convert_to('sinete.ledger.v1', 'UTF8') || int8send(p_seq) || p_prev
                          || int8send(octet_length(p_payload)::bigint) || p_payload)
    THEN
        RAISE check_violation USING MESSAGE = 'invalid ledger entry';
    END IF;

    -- The head trigger requires the referenced entry to exist. Verify the
    -- previous head while holding its lock before inserting the new row.
    PERFORM 1 FROM public.ledger_head
    WHERE chain = 'main' AND seq = p_seq - 1 AND hash = p_prev FOR UPDATE;

    IF NOT FOUND THEN
        RAISE check_violation USING MESSAGE = 'ledger entry does not follow the current head';
    END IF;

    INSERT INTO public.ledger_entries (chain, seq, event_id, kind, prev_hash, hash, payload)
    VALUES ('main', p_seq, p_event_id, custody.ledger_payload_kind(p_event_id, p_payload),
            p_prev, p_hash, p_payload);

    UPDATE public.ledger_head SET seq = p_seq, hash = p_hash, updated_at = clock_timestamp()
    WHERE chain = 'main';

    INSERT INTO public.export_outbox (chain, seq) VALUES ('main', p_seq);
END;
$$;

REVOKE ALL ON FUNCTION custody.ledger_lock_head(), custody.ledger_append(bigint, uuid, bytea, bytea, bytea)
    FROM PUBLIC, sinete_vault, sinete_edge, sinete_console;
GRANT EXECUTE ON FUNCTION custody.ledger_lock_head(), custody.ledger_append(bigint, uuid, bytea, bytea, bytea)
    TO sinete_vault, sinete_edge, sinete_console;
