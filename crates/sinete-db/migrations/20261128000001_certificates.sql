-- Certificates and their sealed private keys (sinete_core::crypto).
--
-- Each row holds a certificate chain (public) and its private key as an
-- envelope: AES-256-GCM ciphertext under a per-certificate DEK, the DEK
-- wrapped by a KEK that never touches the database (sealed file, HSM or
-- KMS). The certificate id is bound into both AADs, so moving envelope
-- columns between rows makes them fail to decrypt.
--
-- Who may do what:
--
--   sinete_vault    imports (INSERT), reads everything, revokes, and
--                   rewraps envelopes after a KEK rotation (UPDATE of the
--                   DEK and KEK columns only).
--   sinete_console  reads metadata only. It cannot read any envelope_*
--                   column, so a console compromise yields no ciphertext
--                   to attack offline.
--   sinete_edge     nothing.
--
-- Nobody may delete certificates. The guard trigger (which also binds the
-- owner role) keeps the identity, the chain and the encrypted key material
-- immutable and makes revocation one-way.

CREATE TABLE certificates (
    id                  uuid        PRIMARY KEY,
    org                 text        NOT NULL
                                    CHECK (org ~ '^[a-z0-9][a-z0-9_.-]{0,62}$'),
    holder_name         text        NOT NULL,
    holder_document     text        NOT NULL
                                    CHECK (holder_document ~ '^([0-9]{11}|[0-9]{14})?$'),
    common_name         text        NOT NULL,
    serial              text        NOT NULL CHECK (serial ~ '^[0-9a-f]{1,128}$'),
    not_after           timestamptz NOT NULL,
    key_algorithm       text        NOT NULL CHECK (key_algorithm IN ('rsa', 'ecdsa-p256')),
    public_key          bytea       NOT NULL CHECK (octet_length(public_key) > 0),
    leaf_sha256         bytea       NOT NULL CHECK (octet_length(leaf_sha256) = 32),
    chain_der           bytea[]     NOT NULL CHECK (cardinality(chain_der) >= 1),
    groups              text[]      NOT NULL DEFAULT '{}',
    envelope_format     smallint    NOT NULL CHECK (envelope_format >= 1),
    envelope_nonce      bytea       NOT NULL CHECK (octet_length(envelope_nonce) = 12),
    envelope_ciphertext bytea       NOT NULL CHECK (octet_length(envelope_ciphertext) > 16),
    envelope_dek        bytea       NOT NULL CHECK (octet_length(envelope_dek) > 0),
    kek_id              text        NOT NULL CHECK (kek_id <> ''),
    kek_version         bigint      NOT NULL CHECK (kek_version BETWEEN 0 AND 4294967295),
    status              text        NOT NULL DEFAULT 'active'
                                    CHECK (status IN ('active', 'revoked')),
    revoked_at          timestamptz,
    revocation_reason   text,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    -- The same certificate is imported once per organization.
    UNIQUE (org, leaf_sha256),
    CHECK ((status = 'revoked') = (revoked_at IS NOT NULL))
);

CREATE INDEX certificates_active_by_org ON certificates (org) WHERE status = 'active';
CREATE INDEX certificates_by_kek ON certificates (kek_id, kek_version);

CREATE FUNCTION certificates_guard() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP <> 'UPDATE' THEN
        RAISE EXCEPTION '% on certificates rejected: certificates are never deleted', TG_OP
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id
        OR NEW.org IS DISTINCT FROM OLD.org
        OR NEW.serial IS DISTINCT FROM OLD.serial
        OR NEW.not_after IS DISTINCT FROM OLD.not_after
        OR NEW.key_algorithm IS DISTINCT FROM OLD.key_algorithm
        OR NEW.public_key IS DISTINCT FROM OLD.public_key
        OR NEW.leaf_sha256 IS DISTINCT FROM OLD.leaf_sha256
        OR NEW.chain_der IS DISTINCT FROM OLD.chain_der
        OR NEW.envelope_format IS DISTINCT FROM OLD.envelope_format
        OR NEW.envelope_nonce IS DISTINCT FROM OLD.envelope_nonce
        OR NEW.envelope_ciphertext IS DISTINCT FROM OLD.envelope_ciphertext
        OR NEW.created_at IS DISTINCT FROM OLD.created_at
    THEN
        RAISE EXCEPTION 'certificate % identity and key material are immutable', OLD.id
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF OLD.status = 'revoked' AND (
        NEW.status IS DISTINCT FROM OLD.status
        OR NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
        OR NEW.revocation_reason IS DISTINCT FROM OLD.revocation_reason
    ) THEN
        RAISE EXCEPTION 'certificate % is revoked; revocation cannot be undone', OLD.id
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER certificates_guard_update
    BEFORE UPDATE ON certificates
    FOR EACH ROW
    EXECUTE FUNCTION certificates_guard();

CREATE TRIGGER certificates_guard_delete
    BEFORE DELETE OR TRUNCATE ON certificates
    FOR EACH STATEMENT
    EXECUTE FUNCTION certificates_guard();

REVOKE ALL ON TABLE certificates FROM PUBLIC;
REVOKE ALL ON FUNCTION certificates_guard() FROM PUBLIC;

GRANT SELECT ON TABLE certificates TO sinete_vault;
GRANT INSERT (
    id, org, holder_name, holder_document, common_name, serial, not_after,
    key_algorithm, public_key, leaf_sha256, chain_der, groups,
    envelope_format, envelope_nonce, envelope_ciphertext, envelope_dek,
    kek_id, kek_version
) ON TABLE certificates TO sinete_vault;
GRANT UPDATE (
    status, revoked_at, revocation_reason, envelope_dek, kek_id, kek_version, updated_at
) ON TABLE certificates TO sinete_vault;

-- Metadata only: no envelope_* column.
GRANT SELECT (
    id, org, holder_name, holder_document, common_name, serial, not_after,
    key_algorithm, public_key, leaf_sha256, chain_der, groups, kek_id, kek_version,
    status, revoked_at, revocation_reason, created_at, updated_at
) ON TABLE certificates TO sinete_console;
