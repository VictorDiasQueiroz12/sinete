-- A single append-only witness binds the custody installation to possession
-- of its provisioned wrapping key. Normal Vault credentials cannot remove
-- or rewrite it, even after every A1 is deleted.
CREATE TABLE custody.vault_kek_witness (
    singleton boolean PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    kek_id uuid NOT NULL,
    witness bytea NOT NULL CHECK (pg_catalog.octet_length(witness) = 28),
    recorded_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp()
);

REVOKE ALL ON custody.vault_kek_witness FROM PUBLIC, sinete_console, sinete_edge, sinete_vault;
GRANT SELECT (singleton, kek_id, witness) ON custody.vault_kek_witness TO sinete_vault;
GRANT INSERT (kek_id, witness) ON custody.vault_kek_witness TO sinete_vault;
