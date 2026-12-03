-- A federated grant is a short lease on a particular session. The observed
-- token timestamp on the link prevents an older callback restoring a role.
ALTER TABLE console_sessions ADD COLUMN oidc_admin_issued_at bigint
    CHECK (oidc_admin_issued_at IS NULL OR
           (oidc_admin_issued_at >= 0 AND oidc_registration IS NOT NULL));

ALTER TABLE console_oidc_links ADD COLUMN last_oidc_issued_at bigint
    CHECK (last_oidc_issued_at >= 0),
    ADD COLUMN last_oidc_admin boolean NOT NULL DEFAULT FALSE
    CHECK (NOT last_oidc_admin OR last_oidc_issued_at IS NOT NULL);

GRANT UPDATE (oidc_admin_issued_at) ON console_sessions TO sinete_console;
GRANT UPDATE (last_oidc_issued_at, last_oidc_admin) ON console_oidc_links TO sinete_console;
