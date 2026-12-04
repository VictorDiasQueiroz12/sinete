-- Existing A1s continue to supply their leaf. New imports may also supply
-- the linked intermediate CA certificates from the uploaded bundle.
ALTER TABLE custody.vault_a1_inventory
    ADD COLUMN certificate_intermediates bytea[] NOT NULL DEFAULT '{}'
    CHECK (pg_catalog.cardinality(certificate_intermediates) <= 8);
