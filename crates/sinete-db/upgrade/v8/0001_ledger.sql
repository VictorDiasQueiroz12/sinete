-- These cluster-wide roles carry privileges only. Deployment provisions the
-- login for each process and grants it membership in the corresponding role.
-- Run the migration as a separate schema owner with CREATEROLE if needed.
DO $$
DECLARE
    process_role name;
BEGIN
    FOREACH process_role IN ARRAY ARRAY['sinete_vault', 'sinete_edge', 'sinete_console']
    LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = process_role) THEN
            BEGIN
                EXECUTE pg_catalog.format('CREATE ROLE %I NOLOGIN', process_role);
            EXCEPTION WHEN duplicate_object OR unique_violation THEN
                -- A migration in another database may have created the role.
                NULL;
            END;
        END IF;
    END LOOP;
END;
$$;

CREATE TABLE public.ledger_head (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    seq bigint NOT NULL CHECK (seq >= 0),
    hash bytea NOT NULL CHECK (octet_length(hash) = 32),
    CHECK (seq <> 0 OR hash = decode(repeat('00', 32), 'hex'))
);

INSERT INTO public.ledger_head (seq, hash)
VALUES (0, decode(repeat('00', 32), 'hex'));

CREATE TABLE public.ledger_entries (
    seq bigint PRIMARY KEY CHECK (seq > 0),
    event_id uuid NOT NULL CONSTRAINT ledger_entries_event_id_key UNIQUE,
    prev bytea NOT NULL CHECK (octet_length(prev) = 32),
    hash bytea NOT NULL CHECK (octet_length(hash) = 32),
    payload bytea NOT NULL,
    CHECK (octet_length(payload) >= 40 AND substring(payload FROM 1 FOR 16) = uuid_send(event_id)),
    CHECK (get_byte(uuid_send(event_id), 6) >> 4 = 7 AND get_byte(uuid_send(event_id), 8) >> 6 = 2)
);

-- Row locking requires UPDATE rights, so the owner acquires the lock on
-- behalf of a writer and keeps it until the writer's transaction ends.
CREATE FUNCTION public.ledger_lock_head()
RETURNS TABLE (seq bigint, hash bytea)
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT head.seq, head.hash FROM public.ledger_head AS head
    WHERE head.singleton FOR UPDATE;
$$;

CREATE FUNCTION public.ledger_append(
    p_seq bigint, p_event_id uuid, p_prev bytea, p_hash bytea, p_payload bytea
)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF p_seq IS NULL OR p_seq <= 0 THEN
        RAISE check_violation USING MESSAGE = 'invalid ledger sequence';
    END IF;

    IF p_event_id IS NULL OR p_payload IS NULL OR octet_length(p_payload) < 40
        OR substring(p_payload FROM 1 FOR 16) <> uuid_send(p_event_id)
        OR get_byte(uuid_send(p_event_id), 6) >> 4 <> 7
        OR get_byte(uuid_send(p_event_id), 8) >> 6 <> 2
    THEN
        RAISE check_violation USING MESSAGE = 'invalid ledger event id or payload';
    END IF;

    -- Match sinete_core::ledger's byte encoding at the write boundary.
    IF p_hash IS DISTINCT FROM sha256(
        convert_to('sinete.ledger.v1', 'UTF8') || int8send(p_seq) || p_prev
        || int8send(octet_length(p_payload)::bigint) || p_payload
    ) THEN
        RAISE check_violation USING MESSAGE = 'invalid ledger entry hash';
    END IF;

    UPDATE public.ledger_head
    SET seq = p_seq, hash = p_hash
    WHERE singleton AND seq = p_seq - 1 AND hash = p_prev;

    IF NOT FOUND THEN
        RAISE check_violation USING MESSAGE = 'ledger entry does not follow the current head';
    END IF;

    INSERT INTO public.ledger_entries (seq, event_id, prev, hash, payload)
    VALUES (p_seq, p_event_id, p_prev, p_hash, p_payload)
    ON CONFLICT ON CONSTRAINT ledger_entries_event_id_key DO NOTHING;

    IF NOT FOUND THEN
        RAISE unique_violation USING MESSAGE = 'duplicate ledger event id',
            CONSTRAINT = 'ledger_entries_event_id_key';
    END IF;
END;
$$;

REVOKE ALL ON public.ledger_head, public.ledger_entries
    FROM PUBLIC, sinete_vault, sinete_edge, sinete_console;
REVOKE ALL ON FUNCTION public.ledger_lock_head(), public.ledger_append(bigint, uuid, bytea, bytea, bytea)
    FROM PUBLIC, sinete_vault, sinete_edge, sinete_console;

GRANT USAGE ON SCHEMA public TO sinete_vault, sinete_edge, sinete_console;
GRANT EXECUTE ON FUNCTION public.ledger_lock_head(), public.ledger_append(bigint, uuid, bytea, bytea, bytea)
    TO sinete_vault, sinete_edge, sinete_console;
GRANT SELECT ON public.ledger_head, public.ledger_entries TO sinete_console;
