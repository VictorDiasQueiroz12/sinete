-- Plan 0005, slice S1, expand step 1 of 2: a pairing carries the agent's own
-- public key, and a device becomes a record that an administrator releases.
--
-- Everything here is additive. The columns of `custody.agent_pairings` are
-- nullable, so a release that does not know them keeps inserting pairings
-- without them. A pairing started before this migration has no key and cannot
-- be redeemed: the Vault answers it as unknown and the agent starts again.
--
-- `custody.devices` is written and read by the Vault only. The console role
-- has no grant on it: the Computadores page reads it through the Vault.

ALTER TABLE custody.agent_pairings
    ADD COLUMN public_key bytea
        CHECK (pg_catalog.octet_length(public_key) = 91),
    ADD COLUMN device_name text COLLATE "C"
        CHECK (pg_catalog.octet_length(device_name) BETWEEN 1 AND 256),
    ADD COLUMN os text COLLATE "C"
        CHECK (pg_catalog.octet_length(os) BETWEEN 1 AND 256),
    ADD COLUMN remote_addr text COLLATE "C"
        CHECK (pg_catalog.octet_length(remote_addr) BETWEEN 1 AND 45);

CREATE TABLE custody.devices (
    organization_id uuid NOT NULL REFERENCES custody.console_organizations (id),
    device_id text COLLATE "C" NOT NULL
        CHECK (device_id ~ '^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$'),
    -- SHA-256 of the DER SubjectPublicKeyInfo. The Vault derives `device_id`
    -- from its first 16 bytes, so one key is always one device.
    public_key_sha256 bytea NOT NULL
        CHECK (pg_catalog.octet_length(public_key_sha256) = 32),
    -- Display only, chosen by the agent and untrusted.
    name text COLLATE "C" NOT NULL
        CHECK (pg_catalog.octet_length(name) BETWEEN 1 AND 256),
    os text COLLATE "C" NOT NULL
        CHECK (pg_catalog.octet_length(os) BETWEEN 1 AND 256),
    -- The address the gateway saw when the code was typed.
    remote_addr text COLLATE "C"
        CHECK (pg_catalog.octet_length(remote_addr) BETWEEN 1 AND 45),
    first_paired_by uuid NOT NULL,
    first_paired_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    -- The last confirmation of a code for this device while it was unreleased.
    paired_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    released_at timestamptz,
    released_by uuid,
    revoked_at timestamptz,
    revoked_by uuid,
    PRIMARY KEY (organization_id, device_id),
    UNIQUE (organization_id, public_key_sha256),
    FOREIGN KEY (organization_id, first_paired_by)
        REFERENCES custody.console_users (organization_id, id),
    FOREIGN KEY (organization_id, released_by)
        REFERENCES custody.console_users (organization_id, id),
    FOREIGN KEY (organization_id, revoked_by)
        REFERENCES custody.console_users (organization_id, id),
    CHECK ((released_at IS NULL) = (released_by IS NULL)),
    CHECK ((revoked_at IS NULL) = (revoked_by IS NULL))
);

-- The "waiting for release" list.
CREATE INDEX devices_unreleased ON custody.devices (organization_id, paired_at)
    WHERE released_at IS NULL AND revoked_at IS NULL;

REVOKE ALL ON custody.devices FROM PUBLIC, sinete_console, sinete_edge, sinete_vault;
GRANT SELECT, INSERT ON custody.devices TO sinete_vault;
-- The Vault never changes a device's key or who first paired it.
GRANT UPDATE (name, os, remote_addr, paired_at, released_at, released_by, revoked_at, revoked_by)
    ON custody.devices TO sinete_vault;
