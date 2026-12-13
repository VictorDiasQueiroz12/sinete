-- The schema owner can bind the first verified SSO login to one identity.
-- Existing installations retain their policy and organization unchanged.
ALTER TABLE custody.console_installation
    ADD COLUMN bootstrap_issuer text,
    ADD COLUMN bootstrap_subject text,
    ADD CONSTRAINT bootstrap_identity_pair CHECK (
        (bootstrap_issuer IS NULL) = (bootstrap_subject IS NULL)
    );

-- Expose only the singleton's mapping to the Vault, not the mapping table.
CREATE FUNCTION custody.installed_primary_organization()
RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT m.primary_id
    FROM custody.console_installation AS i
    JOIN custody.primary_organizations AS m ON m.custody_id = i.organization_id
    WHERE i.singleton
$$;

REVOKE ALL ON FUNCTION custody.installed_primary_organization() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION custody.installed_primary_organization() TO sinete_vault;
