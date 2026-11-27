-- Encrypted session content waiting for upload to S3 (Object Lock).
--
-- The edge encrypts content before it reaches the database and records its
-- hash in the audit event, so a staged blob is useless without the key and
-- any substitution is detectable. Console tasks claim due rows with
-- SELECT ... FOR UPDATE SKIP LOCKED, upload them, and delete them once the
-- object is stored; failures bump attempts and push next_attempt_at back.

CREATE TABLE content_staging (
    id                uuid        PRIMARY KEY,
    object_key        text        NOT NULL UNIQUE CHECK (object_key <> ''),
    ciphertext        bytea       NOT NULL,
    ciphertext_sha256 bytea       NOT NULL CHECK (octet_length(ciphertext_sha256) = 32),
    created_at        timestamptz NOT NULL DEFAULT now(),
    attempts          integer     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX content_staging_due ON content_staging (next_attempt_at);

REVOKE ALL ON TABLE content_staging FROM PUBLIC;

-- The edge only adds content; it can neither read nor remove it.
GRANT INSERT (id, object_key, ciphertext, ciphertext_sha256) ON TABLE content_staging
    TO sinete_edge;

-- The console uploads, retries and removes.
GRANT SELECT, DELETE ON TABLE content_staging TO sinete_console;
GRANT UPDATE (attempts, next_attempt_at) ON TABLE content_staging TO sinete_console;
