-- Executed inside the same transaction as the main migrator, after the
-- migration owner checks all legacy migration checksums.
CREATE SCHEMA custody;

-- Move tables in place. PostgreSQL retains table OIDs, indexes, foreign keys
-- and grants. Hold the acquired locks until the unified migration commits.
ALTER TABLE public.ledger_head RENAME TO legacy_ledger_head;
ALTER TABLE public.legacy_ledger_head SET SCHEMA custody;
ALTER TABLE public.ledger_entries RENAME TO legacy_ledger_entries;
ALTER TABLE public.legacy_ledger_entries SET SCHEMA custody;
ALTER TABLE public.console_organizations SET SCHEMA custody;
ALTER TABLE public.console_installation SET SCHEMA custody;
ALTER TABLE public.console_users SET SCHEMA custody;
ALTER TABLE public.console_passkeys SET SCHEMA custody;
ALTER TABLE public.console_enrollment_grants SET SCHEMA custody;
ALTER TABLE public.console_webauthn_ceremonies SET SCHEMA custody;
ALTER TABLE public.console_sessions SET SCHEMA custody;
ALTER TABLE public.console_oidc_links SET SCHEMA custody;
ALTER TABLE public.console_oidc_pending SET SCHEMA custody;
ALTER TABLE public.vault_a1_inventory SET SCHEMA custody;
ALTER TABLE public.vault_a1_grants SET SCHEMA custody;
ALTER TABLE public.console_a3_inventory SET SCHEMA custody;
ALTER TABLE public.console_a1_usage_drafts SET SCHEMA custody;
ALTER TABLE public._sqlx_migrations RENAME TO legacy_sqlx_migrations;
ALTER TABLE public.legacy_sqlx_migrations SET SCHEMA custody;

-- Their definitions contain old public-schema references. Only the unified
-- guards and ledger writers in the new migration will be callable.
DROP FUNCTION public.ledger_lock_head();
DROP FUNCTION public.ledger_append(bigint, uuid, bytea, bytea, bytea);
DROP FUNCTION public.vault_a1_authorize(uuid, uuid, uuid, text);
