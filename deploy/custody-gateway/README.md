# Same-origin A1 custody

The browser reaches Console and uploads A1 through one HTTPS hostname. NGINX
forwards `GET /a1/upload`, its `.css` and `.js` files, and `POST /a1` to
Vault, and the four login routes described below. Console uses a separate
private mTLS connection for deletion and for reading sessions. The gateway
verifies both server certificates, forwards no cookies to Vault on `/a1`, and
streams request bodies with proxy access and request error logs disabled.

## Login routes

The Vault answers `POST /auth/oidc/login`, `GET /auth/oidc/callback`,
`POST /auth/oidc/reauth` and `POST /auth/logout`. The gateway selects them by
exact method and raw request URI (a query string only on the callback; no
trailing slash, no `%2F`) and sends them to the Vault with the gateway client
certificate and a fixed header set: `Host`, `Content-Type`, `Origin`, `Cookie`,
`Sec-Fetch-Site` and `Accept`. It forwards no `Authorization`, `Forwarded` or
`X-Forwarded-*`, and unlike `/a1` it lets the Vault's `Set-Cookie` through.
Bodies are limited to 32 KiB, forms and JSON only. Nothing is routed under
`/vault/`; that prefix is reserved.

The same browser location and header set also serve `POST /admin/users/{id}/disable`
(`id` as hexadecimal digits and hyphens, as the Console's map matched it),
`POST /account/passkeys/start`, `POST /account/passkeys` and `POST /devices`.
Forms are url-encoded, the passkey routes are JSON. The pages (`GET /devices`,
`/account`, `/admin/users`) stay with the Console.

The agent's `POST /agent/pair/start` and `POST /agent/pair/token` have their own
location. The Vault refuses these when the request carries `Origin`, `Cookie` or
a cross-site `Sec-Fetch-Site`. The gateway never forwards `Cookie` and answers
`403` itself to a request that has one, forwards `Host`, `Content-Type`,
`Origin`, `Sec-Fetch-Site` and `Accept` (so the Vault can refuse a browser-
originated call), hides `Set-Cookie`, accepts JSON only and bodies up to 1 KiB.
Agents in the field keep the same URLs and need no change.

All of these routes go to the Vault unconditionally; the Console has no handler
for them. The gateway has no route for the paths nothing serves any more: `POST /auth/oidc/link`, `POST /auth/login/{start,finish}`,
`POST /auth/enroll/{start,finish}`, `/admin/invites*` and `/claim`; they get
`404` and reach no upstream.

A rollback is a rollback to the previous release: its binaries and its
configuration files. The database grants are untouched until the contract
release, so the previous binaries still work. See "Upgrading from the previous
release" below.

- The identity provider's redirect URI is unchanged: the callback is still
  `https://<public host>/auth/oidc/callback`.
- The Vault needs the OIDC file (Compose mounts `console/oidc.toml` into it;
  the Console does not mount or read it), named by `policy_file` in the
  top-level `[login]` table, and, for a private provider CA, `ca_file` of the
  same table pointing at a file under `vault/`. Without `[login]` it answers `404`/`503` on these routes.
- Start the Vault and the Console from this release together with the gateway
  configuration; the Console's `/readyz` asks the Vault's
  `/internal/login/ready`.
- Sign-ins in flight at an upgrade or a rollback must start again.
- `[console.custody_gateway] session_url` is required.
- There is one origin: the `__Host-` session cookie belongs to one host, and
  the one `public_origin` of the configuration files is also what
  `PUBLIC_HOST` and `PUBLIC_AUTHORITY` of the gateway are derived from.
- A further browser route goes in as one line in the `$vault_login_route` map
  (plus its media rule), removed from `$console_route`.

## Local SSO lab

The lab in [`deploy/local-sso`](../local-sso/README.md) runs in this layout:
Keycloak, the Console and the Vault behind this gateway at one origin,
`https://console.localhost:7443`. The Vault answers the login routes and has
`[unsafe] private_idp_addresses = true`, because the lab's identity provider is
on a loopback address. The lab itself is not run by CI. CI does run the gateway template
end to end in the job `smoke` (see `docs/ci.md`), and the chart and the Compose profile render.

Requires Bash, Python 3.9+, OpenSSL with `req -addext`, Docker Compose 2.24.4+
and a Sinete image built from a revision that serves the Vault login routes.
From the repository root:

```sh
bash deploy/local-sso/lab.sh prepare
docker build --target runtime -t sinete:local-sso .
bash deploy/local-sso/lab.sh compose up -d
```

`lab.sh prepare` also creates the gateway's certificates and the Vault's
gateway-mode configuration in `custody-gateway/` of the lab state directory
(it rewrites the Vault configuration on every run).

The lab's OIDC file uses the one policy format with `login` and `privileged`
set to `provider_session` and no accepted ACR: Keycloak's level 1 is a password
login, so the lab does not exercise verified MFA. Use an issuer with a verified
MFA class to exercise that flow. The Vault serves no sign-in until the policy
is activated: run `lab.sh compose run --rm policy` once after the first start.

In a lab browser, trust the public CA at
`$SINETE_LOCAL_SSO_STATE/custody-gateway/public-ca.crt` and the Keycloak CA
at `$SINETE_LOCAL_SSO_STATE/ca.pem`, or use `lab.sh browser` on macOS, which
pins the gateway's and Keycloak's leaf certificates. Open
[Sinete](https://console.localhost:7443/login) and sign in with the lab
accounts. Keycloak remains at its separate loopback issuer,
`https://localhost:7444`. Use synthetic A1 material to test the upload popup,
inventory and deletion. The optional `lab.sh sync-releases` command still
populates desktop downloads.

Run the public boundary smoke test against the running lab:

```sh
bash deploy/custody-gateway/smoke.sh https://console.localhost:7443 \
  "$(bash deploy/local-sso/lab.sh path)/custody-gateway/public-ca.crt"
```

## Compose on a VPS

Use Docker Compose 2.24.4 or later. Provision PostgreSQL 18 with verified TLS
and one OIDC provider reachable by the browser and Console.

Use an external directory with these files. Provide PEM certificate chains
with the leaf first. Keep the gateway, Vault and Console private keys under
separate service directories, readable only by the relevant container UID
and host administrators. The pinned NGINX image runs as UID 101 and the
Sinete runtime image runs as UID 65532.

| Directory | Required files |
|---|---|
| `gateway/` | `public.crt`, `public.key` for the public hostname, `console-ca.crt`, `vault-ca.crt`, `vault-client.crt`, `vault-client.key` |
| `console/` | `oidc.toml`, `server.crt`, `server.key`, `vault-ca.crt`, `client.crt`, `client.key`, `postgres-ca.crt`, Console runtime `db-url`, and the directory `releases/` |
| `vault/` | `server.crt`, `server.key`, `client-ca.crt`, `postgres-ca.crt`, Vault runtime `db-url`, protected 32-byte `wrapping.key` |
| `migration/` | Schema owner `db-url` and `postgres-ca.crt`, mounted for migration and manual policy activation |

The Console serves its release catalog from `console/releases/`, which Compose
mounts read-only at `/run/sinete/releases` and names as `release_cache_dir` in
its `[console]` table. The directory may be empty, but it must exist: the
Console refuses to start without it.

Console and Vault server certificates need `serverAuth` and SAN DNS
`console` and `vault`, respectively. Match each CA file to the corresponding
issuer. Use a dedicated client CA trusted by Vault and two distinct client
keys. The gateway client needs EKU `clientAuth` and SAN DNS
`sinete-custody-gateway`. The Console client needs EKU `clientAuth` and SAN
DNS `sinete-custody-console`. If your IdP uses a private CA, mount its CA in
`vault/` and point the Vault at it (`ca_file` of the `[login]` table); the
Console does not reach the provider.

Set `SINETE_CUSTODY_HOST` to the public DNS hostname. Compose uses it for
the gateway and generates the Console and Vault TOML files with the same
HTTPS origin. Set `SINETE_CUSTODY_KEK_ID` to the stable UUID of the Vault
wrapping key and retain both across upgrades. Set `SINETE_CUSTODY_STATE`
to the absolute provisioned directory and `SINETE_CUSTODY_IMAGE` to the
pinned Sinete image.
Set `SINETE_CUSTODY_BIND` to the selected host address
to allow clients in. Compose defaults to loopback. Set `SINETE_GATEWAY_CONFIG_DIR` to this
directory's absolute path. Permit TCP 443 to the gateway and permit access
from the host's Docker egress to the private PostgreSQL endpoint and the IdP.
The gateway only joins the ingress and internal custody networks. Console
and Vault publish no host ports.

Provision the PostgreSQL process roles and distinct runtime logins before
using them. See [PostgreSQL role setup](#postgresql-role-setup).

## PostgreSQL role setup

Run migrations against PostgreSQL 18 with the same image version the
deployments will use (`sinete database migrate`). The migration identity owns
the database and the Sinete schema objects. Runtime database accounts inherit
their own process roles and never own schema objects.

With an external PostgreSQL, provision the three `NOLOGIN` process roles
`sinete_console`, `sinete_edge` and `sinete_vault` first, without privileged
role attributes, or run the migration as an owner with `CREATEROLE`. Create a
distinct login for each runtime process, make it a member of its process role
and grant it `CONNECT` to the database. For a custody v8 upgrade, stop the old
writers and follow the backup sequence in the
[Compose lab README](../local-sso/README.md#upgrade-a-v8-custody-installation).

Mount the owner's connection URL only in the operator's migration job or
container. The runtime deployments mount their own database secrets. The
[Kubernetes chart README](../helm/sinete-custody/README.md#install-or-upgrade)
shows the schema release that runs the migration.

The Vault mounts the sealed key file from an operator-managed secret. Rotating
the key encryption key means producing the next sealed key file offline, with
the previous key versions and matching recovery material. Pause certificate
writes until every Vault replica can use the new versions, restart and unseal
replicas one at a time, then rewrap stored envelopes and verify they can be
opened before retiring old key material. Keep every key version that retained
backups need.

## Configure OIDC

Copy the [TOML sample](oidc.toml) to `console/oidc.toml` in
the external state directory and replace all example values. The file has one
format and no `version` key; a key that is not in the sample is refused.
Compose passes the file to the Vault (`policy_file` of the `[login]` table);
the Console does not read it. Register one client
for Authorization Code with PKCE S256 and the exact callback
`https://sinete.example.com/auth/oidc/callback` (use your public origin).
The default is a public client. For a confidential client, use
`[oidc.authentication]` with `method = "client_secret_basic"` and point
`client_secret_file` to a protected file in `vault/` (mounted at `/run/sinete/`). The Vault
obtains the authorization, token and JWKS endpoints from
`<issuer>/.well-known/openid-configuration`. Use the exact HTTPS issuer
published by the provider. All three endpoints must share the issuer's
origin, including its port. The issuer can use a different origin from
the public Console. Configure the provider to sign ID tokens with RS256.

- `[oidc]` sets `issuer`, `client_id` and `organization`. On upgrade,
  `organization` must match the stored name exactly. Keep the public Console
  origin, issuer and subject identifiers stable so existing accounts stay linked.
- `[admission]` names a top-level ID token `claim` containing an array of
  strings. At least one value must match `any_of` to enter the Console.
- `[roles]` names a top-level ID token `claim` containing an array of
  strings. Set `admin` and `auditor` to the arrays of accepted values for
  each role. Omit `auditor` if you have no auditor mapping. Include
  privileged users in the admission mapping as well. If you reuse one
  claim for both mappings, use distinct admission and role values.
- `[assurance].login` accepts `"provider_session"` for ordinary
  access or `"verified_mfa"` to require accepted MFA evidence at sign-in.
- With `privileged = "verified_mfa"`, the first administrator and protected
  roles require the signed `acr` and recent `auth_time`. Configure
  `accepted_acr` with the classes the IdP reserves for verified MFA and
  `max_age_seconds` from 1 through 300. Reauthentication must return the
  same issuer and subject as the signed-in session.
- `privileged = "provider_session"` explicitly
  trusts the admitted provider session and signed role for bootstrap and
  administrative actions. Use `accepted_acr = []` when the provider
  has no verified MFA capability. Such a profile cannot satisfy a
  certificate-use rule requiring verified MFA. Signed approval quorum
  still governs publication of rules.

## Install or upgrade

At the first Vault startup after migration 10011, all existing A1 envelopes
are checked against the mounted wrapping key and its UUID. Stop every older
Vault writer before this startup. The new Vault refuses a mismatched key.
Keep the key backup together with the database recovery procedure.

Run the schema migration with the same image as the services and a
schema-owner login. For upgrades, take a protected database backup, retain
the original wrapping key and UUID, and rehearse the migration on an
isolated restore. Drain in-flight uploads and stop old writers before
migration and policy activation.

```sh
docker compose -f deploy/custody-gateway/compose.yaml config --quiet
docker compose -f deploy/custody-gateway/compose.yaml run --rm migrate
```

Explicitly activate the policy against the migrated database
before starting Console and Vault. The policy file is the Vault's: run the
three commands in the `vault` service, which has its configuration, the policy
file (and the identity provider's CA, if any) mounted and the egress network
that reaches the provider; the `console` service has none of them. The
one-off container uses the same public origin and OIDC settings as the
runtime and mounts the migration credentials for the policy write. Supply your
operator label for the ledger and the current database policy revision. The
first activation expects revision `0`.

Before the first activation there is no active policy, so `check-policy`
without database access only validates the file and the provider; give it the
Vault's own database login to also compare the file with the active revision
(it fails after activation if another file is mounted).

The policy commands read the top-level `public_origin`, `[login]` and
`[unsafe]` of the Vault's configuration, which is the file that names the policy
file, so they run in the `vault` service. They need no `[console]` table.

```sh
docker compose -f deploy/custody-gateway/compose.yaml run --rm --no-deps vault \
  --config /etc/sinete/vault.toml check-policy
docker compose -f deploy/custody-gateway/compose.yaml run --rm --no-deps vault \
  policy-status --database-url-file /run/sinete/db-url \
  --database-ca-file /run/sinete/postgres-ca.crt

# Replace 0 with the revision reported by policy-status on an existing policy.
docker compose -f deploy/custody-gateway/compose.yaml run --rm --no-deps \
  --volume "$SINETE_CUSTODY_STATE/migration:/run/sinete-operator:ro" vault \
  --config /etc/sinete/vault.toml activate-policy \
  --database-url-file /run/sinete-operator/db-url \
  --database-ca-file /run/sinete-operator/postgres-ca.crt \
  --operator alice-ops --expected-revision 0

# After activation, and before every restart with a changed file: is the
# mounted file the active revision? Exits non-zero when it is not.
docker compose -f deploy/custody-gateway/compose.yaml run --rm --no-deps vault \
  --config /etc/sinete/vault.toml check-policy \
  --database-url-file /run/sinete/db-url \
  --database-ca-file /run/sinete/postgres-ca.crt
```

Verify the installation and start the runtime.

```sh
docker compose -f deploy/custody-gateway/compose.yaml run --rm --no-deps console \
  --config /etc/sinete/console.toml doctor
docker compose -f deploy/custody-gateway/compose.yaml up -d
```

`sinete --config … activate-policy` writes the active policy to Postgres.
`check-policy` validates the candidate file and the provider's discovery; with
`--database-url-file` it also compares the file with the active revision and
reports it, exiting non-zero when the mounted file is not the active one.
`policy-status` reads the active revision. `doctor` has a narrower scope: it
checks that the Console's configuration builds a console, connects to the
database as the Console and verifies the ledger. It does not read the policy
file or the identity provider and does not compare anything with the active
revision; `check-policy` with the database does. These checks are read-only.

An administrator who has confirmed their session sees the active policy at
`/admin/sso`: the Console asks the Vault, so the page shows the provider, the
admission rule, the role mapping, the assurance settings and the revision the
Vault serves, and answers `503` when the Vault serves no login (no policy
file, or a file that is not the active revision).

### Rollback and registration

The schema migration starts policy tracking at revision zero, and the Vault
serves no sign-in until the policy file is activated. The registration
fingerprint is computed from the policy content, not from the file's text: a
file activated before the `version` key was removed gives the same fingerprint
once the key is deleted, so the active registration needs no new activation.

Every activation advances the active revision and revokes Custody sessions,
their dependent A1 grants and pending logins. The ledger records the change
in the same transaction. To roll back an OIDC policy, restore a known-good
file and repeat activation with the current revision from `policy-status`.
Run `docker compose -f deploy/custody-gateway/compose.yaml up -d --force-recreate console`
and sign in again. An ordinary deployment rollback leaves the schema
and active database revision in place.

If restoring a database snapshot, activate the intended policy at a fresh
revision and restart the Console before reopening the gateway. This
invalidates sessions and in-flight authorizations captured in the snapshot.

When switching an existing installation to the gateway, keep the exact
public Console origin and the current OIDC registration. Organization and
session records are bound to that origin. Retire the separate public Vault
route when you cut over. Changing the Console hostname or port needs a
separate data migration; updating DNS and the OIDC callback alone will
leave existing accounts unable to enter the organization.

Kubernetes can use the same [NGINX template](default.conf.template).
Render the template with the official image entrypoint and container DNS.
Set `NGINX_ENTRYPOINT_LOCAL_RESOLVERS=1` and preserve the configured
`NGINX_ENVSUBST_FILTER` so only deployment variables are replaced.

## Enable certificate use from the agent

Start with `compose.yaml`, migrate the database, activate the policy, and
complete the first administrator login. Then add `agent.compose.yaml` to
the same Compose project. The agent uses the existing public hostname
and TCP 443 with TLS ALPN `sinete-edge`. NGINX forwards that connection
to Edge for device mTLS. Port 7404 stays on the Compose network, and Vault
gRPC stays private at `vault:7411`.

Set `SINETE_CUSTODY_PRIMARY_ORG` to the primary ID for the initialized
Custody organization. [Organization query](../helm/sinete-custody/README.md#enable-certificate-use-from-the-agent)

Place the reviewed `applications.toml` at the root of `SINETE_CUSTODY_STATE`.
Console, Edge and Vault use the same file and approved application IDs from
`SINETE_CUSTODY_AGENT_APP_IDS`, a TOML array such as `["br/ecac"]`. The Vault's
intake and gRPC pools use the existing `vault/db-url` and `vault/postgres-ca.crt`.
Restrict the Edge container's outbound TCP
access to the approved portal destinations, PostgreSQL and the internal
Vault using the VPS network firewall. Keep the hostnames and addresses
aligned with the reviewed pack. Draft applications stay disabled.

Provision these files under the same state directory. Give the Edge
database login only the `sinete_edge` role and database `CONNECT`.

| Directory | Additional files |
|---|---|
| `edge/` | `postgres-ca.crt` and `db-url` for PostgreSQL, `audit.key` with 32 raw bytes for encrypted audit content. |
| `edge/grpc/`, `console/grpc/`, `vault/grpc/` | Distinct `tls.crt` and `tls.key` for the Edge, Console and Vault identities, plus their internal `ca.crt`. Use the identities issued by Sinete's internal PKI. |
| `edge/listener/` | `tls.crt` and `tls.key` for the public Edge DNS name with serverAuth EKU. |
| `edge/devices/` | `ca.crt` for managed device certificates with clientAuth EKU and URI SAN `urn:sinete:device:<id>`. |
| `edge/proxy/` | `ca.crt`, `ca.key` for a dedicated portal proxy CA trusted by the managed client browsers. |

Set `SINETE_CUSTODY_APPROVAL_QUORUM` to the number of other administrators
required for publication. It defaults to two. Users pair their device at
`/devices` through the corporate login.

Approval passkeys and who counts:

1. An operator enrolls each eligible administrator with
   `sinete quorum-member --issuer <issuer> --subject <subject> --operator <name>`
   (exact OIDC issuer and subject). This changes the membership only.
2. The administrator registers an approval passkey at `/account`. It is stored
   but does not count toward a quorum, and `/account` shows its fingerprint.
3. The operator runs the same command again with `--passkey <credential id>`
   (repeatable; the lowercase hex id printed by the previous run, next to the
   key's SHA-256, creation time and AAGUID) or `--all-passkeys`. The command
   prints every passkey of the account and which ones this run marked; the
   ledger event records their ids and key hashes. Check the fingerprint with
   the administrator before marking.
4. Later passkeys of a current member count when the existing quorum approves
   them at `/approvals` (the administrator asks from `/account`). With one
   required approval and a single administrator the quorum cannot enrol that
   person's second passkey; step 3 is the way.

`sinete quorum-member ... --revoke` removes the membership and clears the mark
on all of the person's passkeys. Administrators review or apply signed
proposals at `/approvals`.

The protection holds only once every Vault replica runs this release: an older
Vault replica's quorum query ignores the mark, so a rolling upgrade, or a
rollback of the Vault, reopens the old behaviour (a passkey registered through
a session counts at once) for as long as such a replica serves.

```sh
docker compose -f deploy/custody-gateway/compose.yaml \
  -f deploy/custody-gateway/agent.compose.yaml config --quiet
docker compose -f deploy/custody-gateway/compose.yaml \
  -f deploy/custody-gateway/agent.compose.yaml up -d
```

Use an approved portal and a synthetic A1 for the first test. Verify pairing,
an allowed TLS client-authentication operation, refusal after withdrawal, and
a rule that requires fresh confirmation. Recreate the consuming containers
after rotating certificates or updating the application pack, with trust
updated at both ends. Keep the Vault wrapping key and Edge audit key stable
when replacing containers.

## Upgrading

Every key, variable and file removed or renamed, from this release and from
the one before it. A key that remains in a configuration file stops the
process at start as an unknown field; the table says what replaced it.

| Was | Now |
|---|---|
| `[console] origin`, `[vault.custody] console_origin`, `[vault.custody] public_origin` | top-level `public_origin` (Compose writes it from `SINETE_CUSTODY_HOST`) |
| `[console] vault_origin` and the two-hostname mode | removed; the Vault is served on `public_origin` |
| `[vault.approvals] rp_id`, `[vault.approvals] origins` | removed; the relying party id is the host of `public_origin` |
| `[vault.custody] oidc_config_file`, `[vault.custody] oidc_ca_file` | `[login] policy_file`, `[login] ca_file` (top level) |
| env `SINETE_VAULT_OIDC_CONFIG`, `SINETE_VAULT_OIDC_CA_FILE` | removed; use `[login]` |
| `[vault.custody] allow_private_addresses` | `[unsafe] private_idp_addresses` (top level) |
| `[database] disable_tls_for_local_dev`, `[vault.database] disable_tls_for_local_dev`, `[vault.custody] disable_database_tls_for_local_dev` | `[unsafe] database_tls_disabled` |
| env `SINETE_VAULT_CUSTODY_DB_DISABLE_TLS_FOR_LOCAL_DEV` | `[unsafe] database_tls_disabled` |
| `[console] allow_insecure_loopback` | removed; the console serves only HTTPS |
| env `SINETE_RELEASE_CACHE_DIR` | `[console] release_cache_dir` (an absolute path to an existing directory; Compose sets none) |
| env `SINETE_DATABASE_URL_FILE` | removed; pass `--database-url-file` |
| `[vault.custody] gateway_client_ca` (optional) | required: the custody listener always requires mTLS |
| `[console_services] kek_file` | removed; the console has no audit key |
| OIDC policy file `version = 1` | removed; delete the line, the fingerprint is unchanged |
| OIDC `[provider]` file (static endpoints, inline `client_secret`) | removed; use `[oidc]`, `[admission]`, `[roles]` and `[assurance]` and `client_secret_file` |
| sample `oidc-v1.toml` | `oidc.toml` |
| `SINETE_LOG_FORMAT` other than `text` or `json` | refused at start |
| `--config` or `SINETE_CONFIG` naming a missing file | refused at start (it used to mean defaults) |
| gateway variable `LOGIN_UPSTREAM` | removed; the gateway always sends the login, passkey, user-disable and pairing routes to the Vault (remove it from your gateway environment) |
| Compose variable `SINETE_CUSTODY_LOGIN_UPSTREAM` | removed |
| `console.sso_only` in `sinete.toml` | removed |
| `console.session_source` in `sinete.toml` | removed |
| `SINETE_CONSOLE_OIDC_CONFIG`, `SINETE_CONSOLE_OIDC_CA_FILE` | `[login]` of the Vault's configuration; the Console service no longer sets them |
| `[console.custody_gateway] session_url` | now required |
| `/internal/login/v1/session`, `/internal/login/v1/ready`, `/internal/login/v1/approval`, `/internal/login/v1/devices` | `/internal/login/session`, `/internal/login/ready`, `/internal/login/approval`, `/internal/login/devices`. Internal between the Console and the Vault, which are released together. a hand-written `session_url` (Compose writes it) must now end in `/internal/login/session` |
| gRPC package `sinete.v1` (`/sinete.v1.Vault/Sign` and the other service paths) | package `sinete` (`/sinete.Vault/Sign`). Internal between the Edge, the Console and the Vault, which are released together |
| TLS ALPN `sinete-edge/1` | `sinete-edge`. Update the agent and the server together: an agent that offers the old name is not routed to the Edge |
| agent token prefix `sat1.` | `sat.`. The Vault stores the SHA-256 of the whole token, prefix included, so every token issued before the upgrade stops validating and its agent pairs again (a session lasts 8 hours at most) |
| sign-ins in flight at the upgrade | start again: the sealing label and the associated data of a pending login lost their `v1`, so a login begun before the restart cannot be resumed |
| any key, variable or value in this table that is still in your files | fails as an unknown key or value, with no hint of what replaced it |
| a `public_origin` that is not a lowercase DNS name with a dot (an IP address, `localhost`, a single label, uppercase letters) | refused at start; `*.localhost` names still pass |
| `vault.approvals.required` or `console.usage_approval_quorum` above 10, or the two different when one file holds both (the Vault's default, 2, counts when its table does not set it) | refused at start |
| `vault.database.max_connections` or `vault.custody.database_max_connections` of 0 or above 100 | refused at start |
| `application_ids` (console or Vault) that names an application the pack does not have, or repeats one | refused at start |
| `console.release_cache_dir` that is relative or names a directory that does not exist | refused at start (Compose now sets `/run/sinete/releases`: create `console/releases/` in the state directory) |
| an installation whose active policy revision is 0 | has no sign-in until `activate-policy` runs; there is no configuration that works at revision 0 |
| gateway stream routing on ALPN `sinete-edge/1` (`agent-routing.conf.template`) | exact match on `sinete-edge`; the template is shipped with the release |

The Console no longer mounts the OIDC policy file or CA and has no need to reach
the identity provider; only the Vault does. Rolling back means the previous
release's binaries and its configuration files. The Compose files and the local
lab in this directory and in `deploy/local-sso` are not run by CI; the chart and
the Compose profile are rendered, and the gateway template is exercised by
`test-startup.py` and, with the Vault, the Console, the Edge and the real agent
behind it, by the end-to-end smoke test (`crates/sinete-agent/tests/portal-smoke.mjs`,
CI job `smoke`).
