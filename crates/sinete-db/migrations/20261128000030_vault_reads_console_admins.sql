-- The vault verifies ApplySignedChange approvals against the console's
-- passkeys (20261128020_console_identity.sql). An approval counts only for
-- an enabled user of the vault's organization who is a member of an admin
-- group of that organization, so the vault also reads the organization
-- columns. Still read-only: the vault never writes console identities.

GRANT SELECT (org_id) ON TABLE console_users TO sinete_vault;
GRANT SELECT (org_id) ON TABLE console_groups TO sinete_vault;
