# Sinete Custody on Kubernetes

The chart runs the single-origin Custody profile from a build of Sinete
that supports `[vault.custody].gateway_client_ca`,
`[vault.custody].health_listen` and `[console.custody_gateway]`. It reuses the NGINX configuration
from [the Compose gateway](../../custody-gateway/).
The [Workspace chart](../sinete/) is a separate installation profile.

| From | To | Transport |
|---|---|---|
| Browser | Gateway LoadBalancer | HTTPS on TCP 443 |
| Gateway | Console ClusterIP | HTTPS with CA and hostname verification |
| Gateway | Vault ClusterIP | mTLS for the upload form, its assets and import |
| Console | Vault ClusterIP | mTLS for the private `POST /a1/delete` |
| Console, Vault, migration Job | PostgreSQL 18 | TLS with CA and hostname verification |
| Console | OIDC provider token and JWKS endpoints | Verified HTTPS |

The gateway runs the shared route allowlist and strips browser cookies
on the Vault proxy path. The Vault verifies distinct gateway and Console
client identities. Health endpoints are private. The chart creates no
Ingress or Secrets. It uses per-workload NetworkPolicies, non-root pods
and projected secret files. The Vault alone receives the wrapping key.
There is one Console replica because the OIDC pending-login key lives
in-process. A Console rollout recreates the pod, briefly interrupts
access and invalidates in-flight logins.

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
| `consoleOidc` | `oidc.toml` with the Custody OIDC provider registration. |
| `consoleOidcCa` | Optional `ca.crt` for a private OIDC CA. |
| `vaultTls` | `tls.crt`, `tls.key` for the Vault HTTPS server, with serverAuth EKU. |
| `vaultClientCa` | `ca.crt` for the dedicated CA issuing both client leaves. Keep the CA key outside the cluster. |
| `vaultDatabase` | `url` with the Vault runtime database URL. |
| `vaultKek` | `key` with exactly 32 raw random bytes, with its stable UUID in `vault.kekId`. Back up the key and UUID separately from the database. |
| `migrationDatabase` | `url` with the schema owner database URL. Mounted by the migration Job only. |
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

Register `https://<publicHost>/auth/oidc/callback` in the identity
provider. Enable Authorization Code with PKCE S256 and require MFA. Set
`networkPolicy.oidcEgress` for the token and JWKS endpoints. The first
authorized administrator to sign in with fresh MFA bootstraps a new
installation. The signed ID token must carry the accepted `acr`,
`auth_time` for fresh authentication and the role claim with the
administrator role value.

For example, the file in the OIDC Secret for a registered public client
looks like this. Use your provider's actual values.

```toml
enabled = true

[provider]
issuer = "https://sso.example.test"
authorization_endpoint = "https://sso.example.test/oauth2/authorize"
token_endpoint = "https://sso.example.test/oauth2/token"
jwks_uri = "https://sso.example.test/oauth2/jwks"
client_id = "sinete-custody"
trusted_acr = "mfa"
require_response_issuer = true
organization = "Example Organization"
role_claim = "sinete_roles"
admin_role = "sinete-admin"
auditor_role = "sinete-auditor"

[provider.authentication]
method = "public"
```

For an OIDC confidential client set `method = "client_secret_basic"` and
set `client_secret` in the same Secret. Set `require_response_issuer`
according to whether the provider sends the RFC 9207 `iss` parameter.
An existing Custody installation binds login and passkeys to the stored
Console origin. Preserve its public Console hostname when moving to this
profile and use the same OIDC registration and wrapping key.

## Serve client downloads

Set `console.releaseCacheClaim` to an existing PVC in the runtime
namespace. The Console mounts it read-only and uses
`SINETE_RELEASE_CACHE_DIR=/var/lib/sinete/releases`. Provision the claim
and refresh its catalog and installer files outside the chart. The
[release sync tool](../../local-sso/release_sync.py) can populate the
cache from GitHub Releases. Use a storage access mode that allows the
publisher to update the cache alongside the reader, and make the
catalog and installer files readable by UID 65532. An unset claim leaves
the download page without a local catalog.

## Install or upgrade

From the repository root, copy `ci/values.yaml` as a starting point
for `my-values.yaml`. Set the image reference to a single-origin build
(prefer a digest), `publicHost`, `vault.kekId`, Secret names and the
database and OIDC destinations. Replace the example values before use.
The release choices below produce the DNS SANs shown above. To distribute
a standalone chart, run `helm package deploy/helm/sinete-custody` and
use the resulting archive as the chart path in both commands. Helm
includes both shared NGINX files in the archive.

Run the migration stage first and proceed only if the Job succeeds.
The migration uses the same image and the `sinete database migrate`
CLI. Run one migration release at a time for the database. Take a backup
before upgrading the schema, and use a maintenance window when old and
new binaries cannot share the upgraded schema.

```sh
helm upgrade --install sinete-schema deploy/helm/sinete-custody \
  --namespace custody --create-namespace --reset-values \
  --values my-values.yaml --set stage=migration \
  --wait --wait-for-jobs --timeout 22m

helm upgrade --install sinete deploy/helm/sinete-custody \
  --namespace custody --reset-values --values my-values.yaml \
  --set stage=runtime \
  --wait --timeout 10m
```

For stricter separation, run the migration release in an operations
namespace with its own Secret and PostgreSQL CA. Set
`postgres.namespace` explicitly for a database in another namespace.
Rolling back a Helm release does not undo PostgreSQL schema migrations.

## Verify the rendering and rollout

For local rendering use the fixture values in place of `my-values.yaml`.
For example:

```sh
helm lint --strict deploy/helm/sinete-custody \
  --values deploy/helm/sinete-custody/ci/values.yaml

helm template sinete-schema deploy/helm/sinete-custody \
  --namespace custody --values deploy/helm/sinete-custody/ci/values.yaml \
  --set stage=migration
```

The kubelet probes the Console over HTTPS and the Vault over HTTP on a
dedicated pod port (7401). The Vault health listener is absent from the
Services and the allowed NetworkPolicy ingress ports. The Gateway probe
checks its TCP listener. For rollout verification, query Vault
`GET /readyz` on the private mTLS Service using an authorized gateway or
Console client identity. Verify that Vault rejects an unauthenticated TLS
connection. Through the public hostname, verify that sign-in and the
upload form work and that `POST /a1/delete`, `GET /readyz` and unknown
routes return 404.
