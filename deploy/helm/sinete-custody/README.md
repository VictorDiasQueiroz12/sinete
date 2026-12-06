# Sinete Custody on Kubernetes

The chart runs the single-origin Custody profile. Use a Sinete image built
from the same revision as the chart: the chart and the image are released
together, and a value or a configuration key an old image does not know is
refused.
The chart reuses the NGINX configuration
from [the Compose gateway](../../custody-gateway/).
The [Workspace chart](../sinete/) is a separate installation profile.

| From | To | Transport |
|---|---|---|
| Browser | Gateway LoadBalancer | HTTPS on TCP 443 |
| Gateway | Console ClusterIP | HTTPS with CA and hostname verification |
| Gateway | Vault ClusterIP | mTLS for the upload form, its assets and import, and for the login routes |
| Console | Vault ClusterIP | mTLS for the private `POST /a1/delete` |
| Console, Vault, migration and policy Jobs | PostgreSQL 18 | TLS with CA and hostname verification |
| Vault and policy Job | OIDC provider | Verified HTTPS |

The gateway runs the shared route allowlist and strips browser cookies
on the Vault proxy path for the upload. The four login routes
(`POST /auth/oidc/login`, `GET /auth/oidc/callback`, `POST /auth/oidc/reauth`,
`POST /auth/logout`), user disable, passkey registration, device approval and the
agent pairing calls go to the Vault with their own header set: `Cookie`,
`Sec-Fetch-Site` and `Accept` are forwarded and the Vault's `Set-Cookie` reaches
the browser. The Vault verifies distinct gateway and Console
client identities. Health endpoints are private. The chart creates no
Ingress or Secrets. It uses per-workload NetworkPolicies, non-root pods
and projected secret files. The Vault alone receives the wrapping key.
The Console holds no login state, so `console.replicas` is a value; it
defaults to 1 and a single replica is updated by recreating the Pod, which
briefly interrupts the pages. The Vault runs two replicas by default: its login
state is shared through the database and a key derived from the wrapping key.

## Prepare the cluster and database

Use Kubernetes 1.29+ with a CNI enforcing ingress and egress
NetworkPolicies. Provision a **TCP** LoadBalancer forwarding 443 to the
gateway without terminating TLS, HTTP rewriting or PROXY protocol.
Use a controller that supports a LoadBalancer Service without node ports,
or set `gateway.allocateLoadBalancerNodePorts: true` and keep the node
ports reachable only by the LoadBalancer. Point public DNS at the
LoadBalancer during rollout. On
clouds where the balancer changes client source IPs, set
`gateway.sourceCidrs` to the addresses visible to the CNI. Verify
LoadBalancer health checking with `gateway.externalTrafficPolicy` and the
controller in use. Restrict other namespace workloads' ability to use the
Sinete pod labels. Allow DNS via the cluster DNS pod selector or
`networkPolicy.dns.cidrs` for NodeLocal DNSCache. If the PostgreSQL or
OIDC namespace has an ingress policy, add corresponding ingress
permissions there.

Provision an existing in-cluster or external PostgreSQL 18 database with
TLS and a hostname covered by its certificate. Configure
`postgres.cidrs` for external endpoints, or `postgres.namespace` and
`postgres.podSelector` for in-cluster PostgreSQL. Give the migration login
ownership of the database and Sinete schema objects. Have the database
operator provision the `sinete_console`, `sinete_edge` and
`sinete_vault` NOLOGIN roles in advance, without privileged role
attributes. Grant the Console and Vault runtime logins membership in
`sinete_console` and `sinete_vault` respectively and grant each login
`CONNECT` to the database. The runtime logins need only their respective
process privilege grants and should never own schema objects.

## Prepare certificates and Secrets

Create the Secrets in the consuming release namespace through your secret
manager. Use separate Secrets for each entry. These are the exact key
names the chart projects.

| `secrets` value | Contents |
|---|---|
| `gatewayPublicTls` | `tls.crt` public chain, `tls.key` public listener key. The leaf DNS SAN is `publicHost`. |
| `gatewayConsoleCa` | `ca.crt` CA bundle for the Console server. |
| `gatewayVaultClient` | `ca.crt` CA bundle for the Vault server, `tls.crt` client chain, `tls.key` client key. The leaf has exact DNS SAN `sinete-custody-gateway` and clientAuth EKU. |
| `consoleTls` | `tls.crt`, `tls.key` for the Console HTTPS server, with serverAuth EKU. |
| `consoleVaultClient` | `ca.crt` CA bundle for the Vault server, `tls.crt` client chain and `tls.key` client key. The leaf has exact DNS SAN `sinete-custody-console` and clientAuth EKU. |
| `consoleDatabase` | `url` with the Console runtime database URL. |
| `oidcPolicy` | `oidc.toml` with the Custody OIDC configuration. |
| `oidcClientSecret` | Optional `client-secret` for a confidential OIDC client. |
| `oidcCa` | Optional `ca.crt` for a private OIDC CA. |
| `vaultTls` | `tls.crt`, `tls.key` for the Vault HTTPS server, with serverAuth EKU. |
| `vaultClientCa` | `ca.crt` for the dedicated CA issuing both client leaves. Keep the CA key outside the cluster. |
| `vaultDatabase` | `url` with the Vault runtime database URL. |
| `vaultKek` | `key` with exactly 32 raw random bytes, with its stable UUID in `vault.kekId`. Back up the key and UUID separately from the database. |
| `migrationDatabase` | `url` with the schema owner database URL. Mounted by the migration and policy Jobs. |
| `postgresCa` | Optional `ca.crt` for a private PostgreSQL CA. |

For the release and namespace used below, the Console and Vault server
leaves require the DNS SANs `sinete-custody-console.custody.svc.cluster.local`
and `sinete-custody-vault.custody.svc.cluster.local` respectively.
For other names or a custom cluster domain, render the chart and use the
exact `CONSOLE_TLS_NAME` and `VAULT_TLS_NAME` in the gateway Deployment.
Private keys are unencrypted PEM files, and certificate chains are PEM,
leaf first. Restart the consuming deployments after rotating their
TLS or OIDC files by changing the corresponding `secretRevision` values.
Coordinate CA changes across issuer and trust bundles. Keep the KEK and
UUID stable when replacing pods or restoring the database.

## Configure OIDC

Register a single client with `https://<publicHost>/auth/oidc/callback`
and Authorization Code with PKCE S256. Copy the [TOML
sample](files/oidc.toml), replace the example settings, and store it as
the `oidc.toml` key of `secrets.oidcPolicy`. The policy file has one format and
no `version` key: a key that is not in the sample is refused. The chart writes
the top-level `[login]` table of the Vault's and the policy Job's configuration
(`policy_file`, and `ca_file` when `secrets.oidcCa` is set); no environment
variable carries a path. The Vault Pod mounts the policy file, the client
secret and the CA. The Console mounts none of them and has no egress to the
provider. Set `networkPolicy.oidcEgress` so the Vault and the policy Job can
reach the provider's HTTPS discovery, token and JWKS endpoints. Discovered
endpoints must share the origin of the configured HTTPS issuer. For a private
CA use `secrets.oidcCa`.

By default the Vault refuses provider addresses that are loopback or private.
For an identity provider inside the cluster or on a private network, set
`unsafe.privateIdpAddresses: true`. The chart writes it as the `[unsafe]`
switch `private_idp_addresses` of the Vault and the policy Job, and the Vault
logs a warning at start while it is on. This is an installation operator
setting, never a tenant setting. It lets the Vault's provider requests reach
loopback and private ranges (10/8, 172.16/12, 192.168/16, CGNAT, IPv6
unique-local); link-local addresses (cloud metadata) and the other refused
ranges stay refused. With it on, `networkPolicy.oidcEgress` is what bounds
where the Vault can connect, so name the provider narrowly (the selector form
or a /32), not a wide CIDR. The Console config never gets this key.

For a confidential client, set `secrets.oidcClientSecret` and
configure `[oidc.authentication]` with `method = "client_secret_basic"`
and `client_secret_file = "/run/secrets/sinete/oidc/client-secret"`. The Vault
refuses to start when that file is missing or unreadable.

The sample uses the public client default and the `provider_session`
ordinary login mode. Configure the provider to include both admission and
role arrays in the signed ID token. The sample requires verified MFA
for bootstrap and protected roles. An operator can explicitly set
`privileged = "provider_session"` to trust the admitted provider session and
signed roles for these actions.
See the claim mappings and assurance options in the [Compose gateway
guide](../../custody-gateway/README.md#configure-oidc).

On upgrade, keep the exact existing organization name, public Console
origin, issuer, subject identifiers, and wrapping key and UUID. A policy
file activated before the `version` key was removed gives the same
registration fingerprint once the key is deleted from it, so the active
registration stays valid and needs no new activation.

## Serve client downloads

Set `console.releaseCacheClaim` to an existing PVC in the runtime
namespace. The Console mounts it read-only at `/var/lib/sinete/releases` and
the chart writes `release_cache_dir` with that path in the `[console]` table;
the Console refuses to start when the path is not an existing directory.
Provision the claim
and refresh its catalog and installer files outside the chart. The
[release sync tool](../../local-sso/release_sync.py) can populate the
cache from GitHub Releases. Use a storage access mode that allows the
publisher to update the cache alongside the reader, and make the
catalog and installer files readable by UID 65532. An unset claim leaves
the download page without a local catalog.

## One origin, one value

`publicHost` is the only place the origin is written. The chart renders
`public_origin = "https://<publicHost>"` at the top of the Console's, the
Vault's and the policy Job's configuration, and the gateway's `PUBLIC_HOST`
and `PUBLIC_AUTHORITY` environment variables are derived from the same string,
so they cannot differ. The WebAuthn relying party id is the host of that origin;
passkeys registered before this release keep working because it is the host
they were already registered for. `ci/test-render.sh` asserts the agreement.

## Values the chart refuses

`values.schema.json` refuses every value the chart does not list, at every
level, so a misspelled or removed value fails the render and names it. The
only maps that list no keys are those whose keys you choose: annotations and
label selectors.

## Install or upgrade

At the first Vault startup after migration 10011, all existing A1 envelopes
are checked against the mounted wrapping key and its UUID. Stop every older
Vault writer before this startup. The new Vault refuses a mismatched key.
Keep the key backup together with the database recovery procedure.

From the repository root, copy `ci/values.yaml` as a starting point
for `my-values.yaml`. Set the image reference to a single-origin build
(prefer a digest), `publicHost`, `vault.kekId`, Secret names and the
database and OIDC destinations. Replace the example values before use.
The release choices below produce the DNS SANs shown above. To distribute
a standalone chart, run `helm package deploy/helm/sinete-custody` and
use the resulting archive as the chart path in the commands. Helm
includes the shared NGINX files, the values schema and the TOML sample in the archive.

Run the migration stage first and proceed only if the Job succeeds.
The migration uses the same image and the `sinete database migrate`
CLI. Run one migration release at a time for the database. For upgrades,
take a protected backup, rehearse on an isolated restore, drain in-flight
uploads and stop old writers before migrating and activating the policy.

```sh
helm upgrade --install sinete-schema deploy/helm/sinete-custody \
  --namespace custody --create-namespace --reset-values \
  --values my-values.yaml --set stage=migration \
  --wait --wait-for-jobs --timeout 22m
```

Run the explicit policy stage after migration and wait
for it to succeed before installing the runtime. This stage runs
`sinete --config … activate-policy` with the same `public_origin`, `[login]` and
`[unsafe]` settings as the Vault. It uses a dedicated release and the schema-owner Secret.
The runtime stage never runs activation. `doctor` has a narrower scope: it
checks that the Console's configuration builds a console, connects to the
database as the Console and verifies the ledger, read-only. It does not read the
policy file or compare it with the active revision; `sinete check-policy` with
`--database-url-file` does, and exits non-zero when the mounted policy is not the
active revision.

Set `policy.operator` to your operator label for the ledger and
`policy.expectedRevision` to the current database revision (`0` for the
first activation). Record the new revision reported by the Job. Use
`sinete policy-status` with the Console database URL and CA files or query
`SELECT revision FROM custody.sso_policy WHERE singleton;` with the
Console reader or schema-owner role if the Console is offline.

```sh
helm upgrade --install sinete-policy deploy/helm/sinete-custody \
  --namespace custody --reset-values --values my-values.yaml \
  --set stage=policy --set-string policy.operator=alice-ops \
  --set-string policy.expectedRevision=0 --wait --wait-for-jobs --timeout 22m
```

```sh
helm upgrade --install sinete deploy/helm/sinete-custody \
  --namespace custody --reset-values --values my-values.yaml \
  --set stage=runtime \
  --wait --timeout 10m
```

For stricter separation, run the maintenance releases in an operations
namespace with the required Secrets and CA files. Set
`postgres.namespace` explicitly for a database in another namespace.

### Roll back an active policy

The active revision and schema live in PostgreSQL across Helm rollbacks.
To return to a known-good policy, restore the corresponding OIDC file,
run the policy stage again using the current revision, and roll Console by
changing `console.secretRevision`. This creates a higher revision even if
the file matches a formerly active policy. Users must sign in again.

## Verify the rendering and rollout

For local rendering use the fixture values in place of `my-values.yaml`.
For example:

```sh
helm lint --strict deploy/helm/sinete-custody \
  --values deploy/helm/sinete-custody/ci/values.yaml

helm template sinete-schema deploy/helm/sinete-custody \
  --namespace custody --values deploy/helm/sinete-custody/ci/values.yaml \
  --set stage=migration

helm template sinete-policy deploy/helm/sinete-custody \
  --namespace custody --values deploy/helm/sinete-custody/ci/values.yaml \
  --set stage=policy --set-string policy.operator=alice-ops \
  --set-string policy.expectedRevision=0
```

The Console always reads browser sessions from the Vault (`session_url` on
the Vault's custody listener, required, with the Console's existing client
certificate). Its `/readyz` also needs the Vault's
`GET /internal/login/ready`, so a new Console stays unready until the Vault
Pods carry the login endpoints. `vault.databaseMaxConnections`
(default 10, 1 to 100) sizes the Vault's custody database pool; measure it on
a deployed pair. `console.replicas` (default 1) sets the Console's Pod count.

The identity provider's redirect URI is unchanged
(`https://<publicHost>/auth/oidc/callback`).

The gateway routes `POST /admin/users/{id}/disable`,
`POST /account/passkeys/start`, `POST /account/passkeys` and `POST /devices` (the
pages stay with the Console) and the agent's `POST /agent/pair/start` and
`POST /agent/pair/token`. The agent keeps the same URLs, so agents in the field
need no change. The gateway never forwards `Cookie` on the pairing calls and answers
`403` to a request that carries one.

The kubelet probes the Console over HTTPS and the Vault over HTTP on a
dedicated pod port (7401). With the agent profile, the Vault startup probe
also gates readiness on the private gRPC listener (7411). The Vault health
listener is absent from the Services and the allowed NetworkPolicy ingress ports. The Gateway probe
checks its TCP listener. For rollout verification, query Vault
`GET /readyz` on the private mTLS Service using an authorized gateway or
Console client identity. Verify that Vault rejects an unauthenticated TLS
connection. Through the public hostname, verify that sign-in and the
upload form work and that `POST /a1/delete`, `GET /readyz` and unknown
routes return 404. With the configured provider, check ordinary sign-in,
denial of a user outside the admission mapping, and reauthentication for
an admitted administrator using fresh MFA. The administrator's read-only
`/admin/sso` page shows the policy the Vault serves (provider, admission rule,
role mapping, assurance, revision); it answers `503` while the Vault serves no
login, for instance when the mounted policy is not the active revision.

## Enable certificate use from the agent

Install the base profile and initialize the organization with an admitted
SSO administrator first. Activate the SSO policy for pairing. Use the
same installation origin and database when upgrading to the agent profile.

The agent connects on public TCP 443 with the `sinete-edge` TLS ALPN.
The gateway passes that connection to Edge unchanged. Edge verifies the
device's mTLS certificate and connects to Vault on the private gRPC service.
Console uses a separate gRPC client identity for verified approvals.
The original HTTPS entry and the same public hostname serve pairing and SSO.

Set `agent.enabled=true` in the runtime values. Set `agent.organization`
to the primary organization ID associated with the installed organization.
Read it with the database operator connection after the first login.

```sql
SELECT mapping.primary_id
FROM custody.console_installation AS install
JOIN custody.primary_organizations AS mapping
  ON mapping.custody_id = install.organization_id
WHERE install.singleton;
```

Provide an existing ConfigMap `agent.appPackConfigMap` with a reviewed
`pack.toml` and populate `agent.applications` with the exact application IDs
to expose. Console, Vault and Edge mount the pack and use the same list of IDs.
Draft entries stay disabled. Configure
`networkPolicy.portalEgress` with only the approved endpoints and TCP
ports. Use the same reviewed pack revision in all three processes and update
`agent.packRevision` to roll them after a pack change. DNS changes may
require an update to the egress CIDRs.

Give the Edge runtime login membership in `sinete_edge` and permission to
connect to the database. The Vault's intake and gRPC pools both use
`secrets.vaultDatabase` and the configured PostgreSQL CA. The additional
Secrets also apply to Compose as separate per-process mounts.

| Secret value | Keys and role |
|---|---|
| `vaultGrpcTls` | `ca.crt`, `tls.crt`, `tls.key` for the internal Vault gRPC identity. |
| `consoleGrpcIdentity` | `ca.crt`, `tls.crt`, `tls.key` for the Console gRPC client. |
| `edgeGrpcIdentity` | `ca.crt`, `tls.crt`, `tls.key` for the Edge gRPC client. |
| `edgeAuditKey` | `key` with a separate raw 32-byte key for Edge's encrypted audit content. |
| `edgeDatabase` | `url` with the Edge runtime database URL. |
| `edgeListenerTls` | `tls.crt`, `tls.key` for the public Edge hostname, with serverAuth EKU. |
| `edgeDeviceCa` | `ca.crt` for the managed device certificates with clientAuth EKU and URI SAN `urn:sinete:device:<id>`. |
| `edgeProxyCa` | `ca.crt`, `ca.key` for a dedicated CA that Edge uses on approved portal connections. Distribute trust to managed clients only. |

Use the role identities issued by Sinete's internal PKI for the gRPC
certificate set. `agent.approvalQuorum` sets the number of other administrators
needed to approve a proposal.

Approval passkeys and who counts:

1. An authorized operator enrolls each admitted SSO administrator with
   `sinete quorum-member --issuer <issuer> --subject <subject> --operator <name>`
   (the issuer and subject from the verified identity). This changes the
   membership only.
2. The administrator registers an approval passkey in `/account`. It is stored
   but does not count toward a quorum, and `/account` shows its fingerprint.
3. The operator runs the same command again with `--passkey <credential id>`
   (repeatable; the lowercase hex id printed by the previous run, next to the
   key's SHA-256, creation time and AAGUID) or `--all-passkeys`. The command
   prints every passkey of the account and which ones this run marked; the
   ledger event records their ids and key hashes. Check the fingerprint with
   the administrator before marking.
4. Later passkeys of a current member count when the existing quorum approves
   them in `/approvals` (the administrator asks from `/account`). With one
   required approval and a single administrator the quorum cannot enrol that
   person's second passkey; step 3 is the way.

`--revoke` removes the membership and clears the mark on all of the person's
passkeys. Administrators review or apply signed proposals in `/approvals`.

The protection holds only once every Vault replica runs this release: an older
Vault replica's quorum query ignores the mark, so a rolling upgrade, or a
rollback of the Vault, reopens the old behaviour (a passkey registered through
a session counts at once) for as long as such a replica serves.

The device must pair through SSO at `/devices` and use an active rule for
its user, certificate version and portal. An ordinary rule accepts a live
SSO session. When the published rule requires MFA, the user confirms their
own identity through SSO. Roll certificate and key consumers with their
`secretRevision` settings after coordinating trust changes. Preserve the
Vault wrapping key and the separate Edge audit key.

## Upgrading

Every value, key and variable removed or renamed, from this release and from
the one before it. A key that remains in a configuration file stops the
process at start as an unknown field; a value that remains in your values fails
the render and names the value. The table says what replaced each.

| Was | Now |
|---|---|
| chart value `vault.oidcAllowPrivateAddresses` | `unsafe.privateIdpAddresses` |
| `[vault.custody] allow_private_addresses` | `[unsafe] private_idp_addresses` (top level; the chart writes it) |
| `[database] disable_tls_for_local_dev`, `[vault.database] disable_tls_for_local_dev`, `[vault.custody] disable_database_tls_for_local_dev` | `[unsafe] database_tls_disabled` (the chart never sets it) |
| env `SINETE_VAULT_CUSTODY_DB_DISABLE_TLS_FOR_LOCAL_DEV` | `[unsafe] database_tls_disabled` |
| `[console] allow_insecure_loopback` | removed; the console serves only HTTPS |
| `[console] origin`, `[vault.custody] console_origin`, `[vault.custody] public_origin` | top-level `public_origin` (the chart writes it from `publicHost`) |
| `[console] vault_origin` and the two-hostname mode | removed; the Vault is served on `public_origin` |
| `[vault.approvals] rp_id`, `[vault.approvals] origins` | removed; the relying party id is the host of `public_origin` |
| `[vault.custody] oidc_config_file`, `[vault.custody] oidc_ca_file` | `[login] policy_file`, `[login] ca_file` |
| env `SINETE_VAULT_OIDC_CONFIG`, env `SINETE_VAULT_OIDC_CA_FILE` (policy Job) | `[login]` in the policy Job's configuration (the chart writes it) |
| env `SINETE_RELEASE_CACHE_DIR` | `[console] release_cache_dir` (the chart writes it with `console.releaseCacheClaim`) |
| `--database-url-file` fallback env `SINETE_DATABASE_URL_FILE` | removed; pass `--database-url-file` |
| `[console_services] kek_file` | removed; the console has no audit key |
| `[edge.proxy.apps] legacy_tls` | removed; no connector exists for TLS renegotiation |
| OIDC policy file `version = 1` | removed; delete the line, the fingerprint is unchanged |
| OIDC `[provider]` file (static endpoints, inline `client_secret`) | removed; use `[oidc]`, `[admission]`, `[roles]` and `[assurance]` and `client_secret_file` |
| sample `files/oidc-v1.toml` | `files/oidc.toml` |
| `console.sso_only` in `sinete.toml` | removed |
| `console.session_source` in `sinete.toml` | removed |
| chart value `console.sessionSource` | removed |
| chart value `gateway.loginUpstream` | removed; the gateway always sends the login routes to the Vault |
| gateway variable `LOGIN_UPSTREAM` | removed |
| `secrets.consoleOidc` | `secrets.oidcPolicy` (the Secret itself is unchanged) |
| `secrets.consoleOidcCa` | `secrets.oidcCa` |
| `secrets.consoleOidcClientSecret` | `secrets.oidcClientSecret` |
| env `SINETE_CONSOLE_OIDC_CONFIG`, `SINETE_CONSOLE_OIDC_CA_FILE` | `[login]` of the Vault's configuration |
| `SINETE_LOG_FORMAT` other than `text` or `json` | refused at start |
| `--config` or `SINETE_CONFIG` naming a missing file | refused at start (it used to mean defaults) |
| `/internal/login/v1/session`, `/internal/login/v1/ready`, `/internal/login/v1/approval`, `/internal/login/v1/devices` | `/internal/login/session`, `/internal/login/ready`, `/internal/login/approval`, `/internal/login/devices`. Internal between the Console and the Vault, which are released together. A `session_url` you write by hand (the chart writes it) must now end in `/internal/login/session` |
| gRPC package `sinete.v1` (`/sinete.v1.Vault/Sign` and the other service paths) | package `sinete` (`/sinete.Vault/Sign`). Internal between the Edge, the Console and the Vault, which are released together |
| TLS ALPN `sinete-edge/1` | `sinete-edge`. Update the agent and the server together: an agent that offers the old name is not routed to the Edge |
| agent token prefix `sat1.` | `sat.`. The Vault stores the SHA-256 of the whole token, prefix included, so every token issued before the upgrade stops validating and its agent pairs again (a session lasts 8 hours at most) |
| sign-ins in flight at the upgrade | start again: the sealing label and the associated data of a pending login lost their `v1`, so a login begun before the restart cannot be resumed |
| any key, variable or value in this table that is still in your files | fails as an unknown key or value, with no hint of what replaced it |
| a `public_origin` that is not a lowercase DNS name with a dot (an IP address, `localhost`, a single label, uppercase letters) | refused at start; `*.localhost` names still pass |
| `vault.approvals.required` or `console.usage_approval_quorum` above 10, or the two different when one file holds both (the Vault's default, 2, counts when its table does not set it) | refused at start |
| `vault.database.max_connections` or `vault.custody.database_max_connections` of 0 or above 100 | refused at start |
| `application_ids` (console or Vault) that names an application the pack does not have, or repeats one | refused at start |
| `console.release_cache_dir` that is relative or names a directory that does not exist | refused at start (the chart creates the volume with `console.releaseCacheClaim`) |
| an installation whose active policy revision is 0 | has no sign-in until `activate-policy` runs; there is no configuration that works at revision 0 |
| gateway stream routing on ALPN `sinete-edge/1` | exact match on `sinete-edge`; the chart ships the template |
| `publicHost` with a port, uppercase letters, an address or a single label | fails the render (now also by `values.schema.json`) |
| `replicas` of 0, resource quantities written as numbers, resource names other than `cpu` and `memory` | now accepted by `values.schema.json` |

Also:

- `[console.custody_gateway] session_url` is required: the Console reads every
  session from the Vault.
- `[vault.custody] gateway_client_ca` is required: the custody listener serves
  the one public origin behind the gateway and requires mTLS on every
  connection.
- The Console no longer mounts the OIDC policy file, client secret or CA and has
  no network path to the identity provider. Only the Vault (and the policy Job)
  reach it.
- `console.replicas` is new (default 1).
- Rollback means installing the previous release: its binaries and its
  configuration files and values. The database grants are untouched until the
  contract release, so the previous binaries still work. Sign-ins in flight at a
  rollback start again.
