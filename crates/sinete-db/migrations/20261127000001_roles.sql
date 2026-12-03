-- Per-process roles.
--
-- Each Sinete process connects with its own role and gets only the
-- privileges it needs (granted next to each table in later migrations):
--
--   sinete_vault    holds keys; appends ledger entries.
--   sinete_edge     faces PCs and portals; appends ledger entries and stages
--                   encrypted session content.
--   sinete_console  admin UI and tasks; appends ledger entries, reads the
--                   ledger, exports events and uploads staged content.
--
-- None of them owns any table. Migrations run as a separate owner role
-- (the one in the migration DATABASE_URL), which is never used by a running
-- process: the owner can disable or drop triggers on its own tables.
--
-- The roles are created NOLOGIN. Deployments either create login roles that
-- are members of these (GRANT sinete_vault TO vault_login) or, for a single
-- container, ALTER ROLE ... LOGIN PASSWORD. Creating roles needs CREATEROLE;
-- an operator may instead create them beforehand, and this migration then
-- only checks that they carry no dangerous attributes.
--
-- Roles are cluster-wide while migrations run per database (tests create a
-- database per test, concurrently), so creation tolerates a role that already
-- exists or is being created by another session.

DO $$
DECLARE
    r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['sinete_vault', 'sinete_edge', 'sinete_console'] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = r) THEN
            BEGIN
                EXECUTE format(
                    'CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',
                    r
                );
            EXCEPTION
                WHEN duplicate_object OR unique_violation THEN
                    NULL;
            END;
        END IF;

        IF EXISTS (
            SELECT 1
            FROM pg_catalog.pg_roles
            WHERE rolname = r
              AND (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
        ) THEN
            RAISE EXCEPTION 'role % must not be superuser, createdb, createrole, replication or bypassrls', r;
        END IF;
    END LOOP;
END
$$;

-- The application roles may use the schema but not create objects in it
-- (PostgreSQL 15+ already denies CREATE on public to PUBLIC).
DO $$
BEGIN
    EXECUTE format(
        'GRANT USAGE ON SCHEMA %I TO sinete_vault, sinete_edge, sinete_console',
        current_schema()
    );
END
$$;
