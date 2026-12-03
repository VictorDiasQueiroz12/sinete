ALTER TABLE console_sessions ADD COLUMN oidc_auditor_issued_at bigint
    CHECK (oidc_auditor_issued_at IS NULL OR
           (oidc_auditor_issued_at >= 0 AND oidc_registration IS NOT NULL
            AND oidc_admin_issued_at IS NULL));

ALTER TABLE console_oidc_links ADD COLUMN last_oidc_auditor boolean NOT NULL DEFAULT FALSE
    CHECK (NOT last_oidc_auditor OR (last_oidc_issued_at IS NOT NULL AND NOT last_oidc_admin));

GRANT UPDATE (oidc_auditor_issued_at) ON console_sessions TO sinete_console;
GRANT UPDATE (last_oidc_auditor) ON console_oidc_links TO sinete_console;
