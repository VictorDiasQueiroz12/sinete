-- Preserve alpha.2 drafts and record whether an eventual rule requires MFA.
ALTER TABLE custody.console_a1_usage_drafts
    ADD COLUMN confirmation text NOT NULL DEFAULT 'provider_session'
    CHECK (confirmation IN ('provider_session', 'verified_mfa'));

GRANT UPDATE (confirmation) ON custody.console_a1_usage_drafts TO sinete_console;

-- A signed, fresh proof can confirm certificate use for any admitted person.
-- It conveys no role and never outlives the corresponding session.
ALTER TABLE custody.console_sessions
    ADD COLUMN oidc_use_confirmed_until timestamptz,
    ADD CONSTRAINT console_sessions_oidc_usage_lease_check CHECK (
        oidc_use_confirmed_until IS NULL OR (
            oidc_registration IS NOT NULL AND oidc_use_confirmed_until <= expires_at
        )
    );

GRANT UPDATE (oidc_use_confirmed_until) ON custody.console_sessions TO sinete_console;
