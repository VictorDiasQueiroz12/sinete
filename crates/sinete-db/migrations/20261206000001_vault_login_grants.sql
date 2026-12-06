-- Expand step of plan 0003 (L1): let the Vault own browser login.
--
-- The Vault gets the same writes on the login tables as the console has today
-- (the console keeps every grant; nothing here revokes anything), plus the
-- policy reads it needs to bind a login to the active SSO registration. No key
-- material is reachable through these grants. A release that still runs the
-- previous console keeps working against this schema.
--
-- UPDATE on a column of each locked table also permits the SELECT ... FOR
-- UPDATE the login transactions use.

-- The Vault reads the active policy (D9). Migration 20261128010004 revoked it.
GRANT SELECT ON custody.sso_policy TO sinete_vault;

-- A login write transaction holds the policy lock from its first statement.
GRANT EXECUTE ON FUNCTION custody.sso_policy_lock(bytea) TO sinete_vault;

GRANT SELECT, INSERT ON custody.console_organizations TO sinete_vault;
GRANT SELECT, UPDATE (organization_id) ON custody.console_installation TO sinete_vault;
GRANT SELECT, INSERT, UPDATE (disabled_at) ON custody.console_users TO sinete_vault;

GRANT SELECT, INSERT ON custody.console_oidc_links TO sinete_vault;
GRANT UPDATE (
    last_oidc_issued_at, last_oidc_admin, last_oidc_auditor, last_oidc_admitted
) ON custody.console_oidc_links TO sinete_vault;

GRANT SELECT, INSERT, DELETE ON custody.console_sessions TO sinete_vault;
GRANT UPDATE (
    expires_at, oidc_registration, oidc_admin_issued_at, oidc_auditor_issued_at,
    oidc_privileged_until, oidc_use_confirmed_until
) ON custody.console_sessions TO sinete_vault;

GRANT SELECT, INSERT, DELETE ON custody.console_oidc_pending TO sinete_vault;

GRANT SELECT, INSERT, DELETE ON custody.agent_pairings TO sinete_vault;
GRANT UPDATE (session_id, issuer, subject, registration)
    ON custody.agent_pairings TO sinete_vault;
GRANT SELECT, INSERT ON custody.agent_sessions TO sinete_vault;
GRANT UPDATE (session_id, revoked_at) ON custody.agent_sessions TO sinete_vault;

GRANT SELECT, INSERT, DELETE ON custody.approval_registrations TO sinete_vault;

-- Passkey registry: the Vault already reads credentials (20261128000020). It
-- now also registers and removes them. The counter columns (`sign_count`,
-- `last_used_at`) are not granted here: tests/vault_stores.rs pins that the
-- Vault cannot update them, and the slice that moves approval verification
-- into the Vault (plan 0003, L8) grants them together with that test change.
GRANT INSERT, DELETE ON public.console_webauthn_credentials TO sinete_vault;
