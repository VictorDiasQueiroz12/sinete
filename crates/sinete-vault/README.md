# Local A1 vault

`sinete_keys::a1` is an in-process component. The vault is the only process
that may construct it. Optional `[vault.custody]` settings enable the HTTPS
listener for staging local A1 credentials. Staged credentials are unavailable
for signing. An active credential requires separate trust validation and the
independent approval policy.

## Staging listener

Configure `listen`, `database_url_file`, `kek_path`, `kek_id`, `cert_path`,
`key_path` and `gateway_client_ca` inside `[vault.custody]`, and set the
top-level `public_origin`. Use a Vault runtime account that belongs to
`sinete_vault`. The listener serves the one public origin behind the
[single-origin gateway](../../deploy/custody-gateway/): `public_origin` is a
canonical HTTPS origin and `gateway_client_ca` is the dedicated client CA,
which the listener requires on every connection. The WebAuthn relying party id
is the host of `public_origin`. The listener authenticates the gateway for upload
and the Console for private deletion. Optional `health_listen` exposes only
liveness and database readiness on a separate, private HTTP port. The database
connection verifies TLS by default. Set `database_ca_cert` for a private CA or
set `[unsafe] database_tls_disabled = true` for the local Compose database.
Apply the database migrations before starting the listener.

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

## Login endpoints

With an OIDC policy file the custody listener also carries the console's login
(plan 0003, slice L3). The gateway sends the login, passkey, user-disable and pairing routes here
(see `deploy/custody-gateway/README.md`).

The Vault takes its OIDC inputs from the top-level `[login]` table and from
nothing else (no environment variable carries a path):

- `policy_file`, the policy file;
- `ca_file`, the CA bundle that is the only trust for the identity provider's
  TLS certificate; without it the system roots apply.

The identity provider's requests may reach private addresses only with
`[unsafe] private_idp_addresses = true`.

The policy file has one format and no `version` key. At start the Vault checks
that it parses and is valid, and that the client-secret file it names (for a
confidential client) and the CA bundle can be read; a mistake stops the Vault. The
Vault builds the OIDC client in the background, retrying every 30 seconds until
the provider's discovery works and the policy's fingerprint is the active
revision (`activate-policy` writes it). It keeps that registration for its
lifetime: after another activation, restart it.

Routes, by the certificate SAN of the peer (`sinete-custody-gateway` or
`sinete-custody-console`; any other peer, or none, is refused with `403`):

| Peer | Route | Served when |
|---|---|---|
| gateway | `POST /auth/oidc/login`, `GET /auth/oidc/callback`, `POST /auth/oidc/reauth`, `POST /auth/logout` | a policy file is configured (`503` until the client is built, `404` otherwise) |
| console | `POST /internal/login/session`, `GET /internal/login/ready` | always (`503` while login is unavailable) |

The browser routes keep the console's guards: an exact single `Origin` equal to
`public_origin` and a `Sec-Fetch-Site` of `same-origin` (a request without the
header passes, as the console's does) on every `POST`, a 32 KiB body limit, a
budget of 120 sign-in starts per minute per process, `no-store`, a content
policy with `frame-ancestors 'none'`, and `__Host-` cookies. The session cookie
is `__Host-sinete-session` (`Strict`, 8 hours); the cookie that binds a sign-in
to its browser is `__Host-sinete-oidc` (`Lax`, 5 minutes). The pending state of
a sign-in is sealed with a key derived from the KEK; its associated data binds
the state, the hash of the binding cookie and the flow, so a row whose unsealed
columns were rewritten does not open.

The two internal routes are the transitional contract in
`docs/protocol/internal-session.md`: the console sends the SHA-256 of its
session cookie, never the cookie, and the Vault answers from its own database
transaction. `ready` answers `200` only when this Vault carries the login
routes and the policy file it built them from is still the active revision.
`GET /internal/login/policy` (`docs/protocol/internal-policy.md`) answers the
display facts of that policy for the console's `/admin/sso` page, and `503`
under the same condition as `ready`.

Pressure on the database pool is bounded per process. Sign-in starters (login
and reauth) share one budget of 120 requests per minute, the callback has its
own, so a flood of one cannot deny the other; with two Vault replicas a client
can get twice those budgets. Every browser route (login, callback, reauth,
logout) also takes a permit before it opens a transaction. There are as many
permits as half the pool (at least one); a route without a free permit answers
`503` with `Retry-After: 1` at once, never queues, and so leaves connections to
`/internal/login/session`. Logout does not need the OIDC client: it ends the
session, writes its ledger entry and clears the cookie even when login is not
built.

Readiness. `/readyz` of the Vault does not depend on login, so an identity
provider outage does not take certificate operations down. Login readiness is
`GET /internal/login/ready`. The Vault binds the registration of the active
revision when it builds the client and keeps it: after an activation, including
a rollback to a previous fingerprint (which issues a new registration), restart
the Vault before it serves login again. Until then its login routes and the
session endpoint answer `503`.

`database_max_connections` (default 10, at most 100) sizes the custody
database pool. It was 3 when the pool served only uploads and removals; every
console page will cost one session lookup on it, so measure on a deployed pair
before relying on 10.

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
label `sinete login pending` and the KEK UUID). Nothing stores that key, so
Vault replicas holding the same KEK and UUID share it, and replacing the KEK or
its UUID makes sign-ins that are in flight fail and start again.

## Requests to the identity provider

The login code's requests to the identity provider accept only
`https` to a host name, resolve the name once per request, connect only to
public addresses, follow no redirect and log one line per request with the host
and the outcome. The lab, whose provider runs on a local host, can set
`private_idp_addresses = true` in the top-level `[unsafe]` table to let loopback
and private addresses through; link-local (the cloud metadata address) and the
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

## Upgrading

The Vault's keys and variables that were removed or renamed, and what replaces
each. The same table, with the console, edge and chart entries, is in the
[repository README](../../README.md#upgrading).

| Was | Now |
|---|---|
| `vault.custody.console_origin`, `vault.custody.public_origin` | top-level `public_origin` |
| `vault.approvals.rp_id`, `vault.approvals.origins` | removed; the relying party id is the host of `public_origin` |
| `vault.custody.oidc_config_file`, `vault.custody.oidc_ca_file` | `[login] policy_file`, `ca_file` |
| env `SINETE_VAULT_OIDC_CONFIG`, `SINETE_VAULT_OIDC_CA_FILE` | removed; use `[login]` |
| `vault.custody.allow_private_addresses` | `[unsafe] private_idp_addresses` |
| `vault.database.disable_tls_for_local_dev`, `vault.custody.disable_database_tls_for_local_dev`, env `SINETE_VAULT_CUSTODY_DB_DISABLE_TLS_FOR_LOCAL_DEV` | `[unsafe] database_tls_disabled` |
| `vault.custody.gateway_client_ca` (optional) | required |
| OIDC policy file `version = 1` | removed; the registration fingerprint is unchanged |
| OIDC `[provider]` file | removed; use the one policy format |
| `console.sso_only`, `console.session_source` | removed (earlier release) |
| env `SINETE_CONSOLE_OIDC_CONFIG`, `SINETE_CONSOLE_OIDC_CA_FILE` | `[login]` (earlier release) |
| `/internal/login/v1/session`, `/internal/login/v1/ready`, `/internal/login/v1/approval`, `/internal/login/v1/devices` | `/internal/login/session`, `/internal/login/ready`, `/internal/login/approval`, `/internal/login/devices`. Internal between the Console and the Vault, which are released together. A hand-written `session_url` of the Console must now end in `/internal/login/session` |
| gRPC package `sinete.v1` (`/sinete.v1.Vault/Sign` and the other service paths) | package `sinete` (`/sinete.Vault/Sign`). Internal between the Edge, the Console and the Vault, which are released together |
| TLS ALPN `sinete-edge/1` | `sinete-edge`. Update the agent and the server together: an agent that offers the old name is not routed to the Edge |
| agent token prefix `sat1.` | `sat.`. The Vault stores the SHA-256 of the whole token, prefix included, so every token issued before the upgrade stops validating and its agent pairs again (a session lasts 8 hours at most) |
| sign-ins in flight at the upgrade | start again: the sealing label and the associated data of a pending login lost their `v1`, so a login begun before the restart cannot be resumed |
| any key, variable or value in this table that is still in your files | fails as an unknown key or value, with no hint of what replaced it |
| a `public_origin` that is not a lowercase DNS name with a dot (an IP address, `localhost`, a single label, uppercase letters) | refused at start; `*.localhost` names still pass |
| `vault.approvals.required` or `console.usage_approval_quorum` above 10, or the two different when one file holds both (the Vault's default, 2, counts when its table does not set it) | refused at start |
| `vault.database.max_connections` or `vault.custody.database_max_connections` of 0 or above 100 | refused at start |
| `application_ids` (console or Vault) that names an application the pack does not have, or repeats one | refused at start |
| an installation whose active policy revision is 0 | has no sign-in until `activate-policy` runs; there is no configuration that works at revision 0 |
