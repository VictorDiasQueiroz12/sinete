# Local A1 vault

`sinete_keys::a1` is an in-process component. The vault is the only process
that may construct it. Optional `[vault.custody]` settings enable the HTTPS
listener for staging local A1 credentials. Staged credentials are unavailable
for signing. An active credential requires separate trust validation and the
independent approval policy.

## Staging listener

Configure `listen`, `database_url_file`, `kek_path`, `kek_id`, `cert_path`,
`key_path`, `console_origin` and `public_origin` inside `[vault.custody]`.
Use a Vault runtime account that belongs to `sinete_vault`. With two public
origins, the Console and Vault require distinct HTTPS hostnames. With the
[single-origin gateway](../../deploy/custody-gateway/), set both origins to
the same canonical HTTPS URL and set `gateway_client_ca` to the dedicated
client CA. The listener authenticates the gateway for upload and the Console
for private deletion. Optional `health_listen` exposes only liveness and
database readiness on a separate, private HTTP port. The database connection
verifies TLS by default. Set `database_ca_cert` for a private CA or use
`disable_database_tls_for_local_dev = true` for the local Compose database.
The lab container can set `SINETE_VAULT_CUSTODY_DB_DISABLE_TLS_FOR_LOCAL_DEV=true`
to reuse existing vault configuration files. Apply the database migrations
before starting the listener.

`sinete vault` starts the custody listener directly. With custody alone,
omitting `[vault.custody].listen` uses `[vault].listen` for HTTPS and its
`/livez` and `/readyz` routes. Configuring the gRPC database, mTLS identity
and sealed KEK starts the separate gRPC and health listeners. In that setup,
set `[vault.custody].listen` to an address distinct from both listeners.
The combined profile verifies paired agent sessions, active usage grants
and the selected portal before the custody signer can use an A1. The custody
intake's readiness probe authenticates the installed KEK witness and checks
the schema and ledger privileges. In the combined profile it also checks
agent session and usage grant privileges and exercises their denial paths
with synthetic inputs.

The browser submits uploads directly to the vault. `POST /a1` consumes a
short-lived, single-use grant issued by the console. Import and replacement
receive an `application/octet-stream` request with a two-byte big-endian
password length, the UTF-8 password and the PKCS#12 bytes. Removal receives an
empty body. All three operations write an event to the main ledger in the
same transaction as the inventory change. A replacement encrypts a new version
under its own context. The listener returns HTTP status only.

## Operator KEK

Provision a cryptographically random 32-byte KEK and a stable UUID for that
key. Mount the exact 32 raw bytes as a read-only secret file accessible only
to the vault runtime identity. Configure the mount path and UUID through
trusted operator configuration. `LocalA1Vault::from_mounted_kek` reads a
regular file of exactly 32 bytes once and fails closed on errors. The process
owns the resulting key handle. Disable core dumps and restrict access to
process memory and the mount. The database may retain the KEK UUID as a
selector for operator-provisioned keys. The operator owns the mapping from IDs
to mounts. Keep KEK bytes out of tables, application config, logs, backups of
the database, and environment values.

The same KEK file also yields the key that seals the pending state of sign-ins
in flight (`LocalA1Vault::login_pending_key`, HKDF-SHA256 over the KEK with the
label `sinete login pending v1` and the KEK UUID). Nothing stores that key, so
Vault replicas holding the same KEK and UUID share it, and replacing the KEK or
its UUID makes sign-ins that are in flight fail and start again.

## Requests to the identity provider

The login code's requests to the identity provider (not routed yet) accept only
`https` to a host name, resolve the name once per request, connect only to
public addresses, follow no redirect and log one line per request with the host
and the outcome. The lab, whose provider runs on a local host, can set
`allow_private_addresses = true` in `[vault.custody]` to let loopback and
private addresses through; link-local (the cloud metadata address) and the
other refused ranges stay refused. The setting is read only from `sinete.toml`,
never from the OIDC policy file, the database or tenant data. Set the
platform's metadata hop limit on the nodes as well: the address rule is the
in-process control, the hop limit is a node setting this repository cannot
enforce.

Before upgrading an existing installation to the KEK witness migration,
stop every old custody Vault instance that can write to its inventory.
Apply the migration and start the new Vault with the existing key file and
UUID. On its first start the Vault authenticates every wrapped DEK using
that KEK without opening any PKCS#8 private keys. It registers an
AES-256-GCM-SIV witness and records the enrollment in the main ledger in
the same transaction. Subsequent starts verify the witness. The Vault
refuses to start with mismatched bytes or a different UUID, even when
its inventory is empty. Preserve the witness with database backups and
retain the matching KEK separately.

Provisioning, custody and backup of the KEK are operator responsibilities.
The local component holds one KEK at a time. Rotation and recovery require
integration work. A new KEK needs a new UUID, access to both generations
while old rows are rewrapped or reimported, and retirement of the old KEK
only after all retained rows and backups can be recovered. Production custody
should use the architecture's KMS or HSM boundary.

## Import and storage

1. In the vault, authenticate the importing actor and authorize the operation
   for an existing organization. Allocate an immutable certificate instance
   UUID and pass both IDs as `CertificateContext`. Assign a new instance ID
   when replacing a certificate or its key.
2. Pass an owned zeroizing PKCS#12 buffer and a `SecretString` through the
   local import call. Keep request bodies, passwords, identifiers and key
   material out of telemetry. Apply ingress size and concurrency limits
   before admitting input to the process.
3. The importer requires a password-protected PKCS#12 v3 bundle with a MAC,
   exactly one valid 2048–8192-bit RSA PKCS#8 key and one structurally valid,
   currently usable end-entity certificate with the corresponding public key.
   It rejects CA certificates and incompatible key usage when present.
   It accepts PBES2 with AES-128-CBC, AES-192-CBC or AES-256-CBC, and
   historical PKCS#12 PBE with RC2-40 or three-key Triple DES. The compatibility
   path verifies the MAC before
   decrypting any bags, and it caps archive size, password and salt length,
   KDF work, and bag count. RC2-40 decryption uses the same AWS-LC library
   through the isolated `sinete-rc2-ffi` wrapper. The legacy algorithms apply
   to incoming files only. The stored envelope always uses AES-256-GCM-SIV.
   Before activating a credential, the integration must validate ICP-Brasil
   eligibility, chain trust, revocation and purpose-specific certificate
   constraints. Supply any needed issuer chain through that integration.
4. Store the returned leaf DER and opaque envelope under the two immutable
   IDs. Record the staging change and its audit event in one transaction.
   Keep the original DER exactly as returned. Discard the PKCS#12 and password.

Envelope v1 consists of the bytes `SineteA1`, the version byte `01`, the
16-byte KEK UUID, and two sealed parts. Each part contains a 12-byte random
nonce, ciphertext and a 16-byte tag. AWS-LC AES-256-GCM-SIV seals the 32-byte
random DEK with the KEK and seals the PKCS#8 key with that DEK. Both layers
authenticate the purpose byte (1 for DEK, 2 for PKCS#8), the envelope header,
the organization and certificate UUIDs in byte order, and SHA-256 of the
exact leaf DER. Stored nonce, ciphertext, and tag bytes must be preserved.

## Signing integration

- Keep `sign_authorized` behind an authenticated vault-internal operation.
  For remote callers, retain verified mTLS and validate the caller and
  request context inside the vault. Keep the public transport scoped to the
  specific protocol operation.
- Resolve the certificate and its owning organization from trusted state.
  Bind policy to those IDs, the actual leaf fingerprint, the selected
  scheme, the digest and the authenticated operation context. The caller must
  compute or verify the digest for that operation, use the current policy
  and certificate state, and fail closed on any failed check. Avoid races
  with revocation or policy updates when reading state and committing.
- The local authorization callback evaluates one exact request before the
  key is opened. The vault revalidates the authenticated certificate against
  the decrypted key. The two supported schemes are RSA PKCS#1 v1.5 SHA-256
  and RSA-PSS SHA-256. The local call returns only the signature to its
  trusted caller.
- Persist the applicable authorization and audit event under the ledger
  transaction and release the signature only after the commit succeeds.
  Persisted policy evaluation, certificate state, auditing and transport
  wiring remain integration requirements.
