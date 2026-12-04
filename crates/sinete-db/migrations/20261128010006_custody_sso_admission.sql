-- Existing links predate explicit admission. Start them in the admitted state;
-- each subsequent verified observation can update the state and its timestamp.
ALTER TABLE custody.console_oidc_links
    ADD COLUMN last_oidc_admitted boolean NOT NULL DEFAULT TRUE,
    ADD CONSTRAINT console_oidc_admission_observation_check CHECK (
        last_oidc_admitted OR (
            last_oidc_issued_at IS NOT NULL AND NOT last_oidc_admin AND NOT last_oidc_auditor
        )
    );

GRANT UPDATE (last_oidc_admitted) ON custody.console_oidc_links TO sinete_console;
