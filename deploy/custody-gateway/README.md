# Same-origin A1 custody

The browser reaches Console and uploads A1 through one HTTPS hostname. NGINX
forwards only `GET /a1/upload`, its `.css` and `.js` files, and `POST /a1` to
Vault. Console uses a separate private mTLS connection for deletion. The gateway
verifies both server certificates, forwards no cookies to Vault, and streams
request bodies with proxy access and request error logs disabled.

## Local SSO lab

Requires Bash, Python 3.9+, OpenSSL with `req -addext`, Docker Compose 2.24.4+
and a Sinete image built from a revision that supports custody gateway mode.
From the repository root:

```sh
bash deploy/local-sso/lab.sh prepare
docker build --target runtime -t sinete:local-sso .
export SINETE_LOCAL_SSO_STATE="$(bash deploy/local-sso/lab.sh path)"
export SINETE_GATEWAY_CONFIG_DIR="$PWD/deploy/custody-gateway"
bash deploy/custody-gateway/prepare-lab.sh

docker compose -f deploy/local-sso/compose.yaml -f deploy/custody-gateway/lab.compose.yaml config --quiet
docker compose -f deploy/local-sso/compose.yaml -f deploy/custody-gateway/lab.compose.yaml up -d
```

If the original lab is running, stop it first with
`bash deploy/local-sso/lab.sh compose down`, keeping the volumes. The overlay
uses the same project, database, Keycloak realm, public Console origin and
Vault wrapping key. The base Compose migration runs before Console and Vault
start. If upgrading a v8 installation, follow the existing backup and
migration procedure first. [Local SSO lab and v8 upgrade](../local-sso/README.md#upgrade-a-v8-custody-installation)

In a lab browser, trust the public CA at
`$SINETE_LOCAL_SSO_STATE/custody-gateway/public-ca.crt` and the Keycloak CA
at `$SINETE_LOCAL_SSO_STATE/ca.pem`. Open [Sinete](https://console.localhost:7443/login)
and sign in with the lab accounts. Keycloak remains at its separate loopback
issuer, `https://localhost:7444`. The original lab's browser helper pins its
own leaf and does not pin this gateway's leaf. Use synthetic A1 material to
test the upload popup, inventory and deletion. The existing optional
`lab.sh sync-releases` command still populates desktop downloads.

Run the public boundary smoke test against the running lab:

```sh
bash deploy/custody-gateway/smoke.sh https://console.localhost:7443 \
  "$SINETE_LOCAL_SSO_STATE/custody-gateway/public-ca.crt"
```

## Compose on a VPS

Use Docker Compose 2.24.4 or later. Provision PostgreSQL 18 with verified TLS
and an OIDC provider reachable by the browser and Console. Register the exact callback
`https://sinete.example.com/auth/oidc/callback`, PKCE S256, and the Console
role claims. Use the existing lab provider file as a field reference and set
the issuer, endpoints, client, role mapping and authentication for your IdP.
[OIDC configuration example](../local-sso/oidc.toml)

Use an external directory with these files. Provide PEM certificate chains
with the leaf first. Keep the gateway, Vault and Console private keys under
separate service directories, readable only by the relevant container UID
and host administrators. The pinned NGINX image runs as UID 101 and the
Sinete runtime image runs as UID 65532.

| Directory | Required files |
|---|---|
| `gateway/` | `public.crt`, `public.key` for the public hostname, `console-ca.crt`, `vault-ca.crt`, `vault-client.crt`, `vault-client.key` |
| `console/` | `oidc.toml`, `server.crt`, `server.key`, `vault-ca.crt`, `client.crt`, `client.key`, `postgres-ca.crt`, Console runtime `db-url` |
| `vault/` | `server.crt`, `server.key`, `client-ca.crt`, `postgres-ca.crt`, Vault runtime `db-url`, protected 32-byte `wrapping.key` |
| `migration/` | Schema owner `db-url` and `postgres-ca.crt`, mounted only by the one-off migration service |

Console and Vault server certificates need `serverAuth` and SAN DNS
`console` and `vault`, respectively. Match each CA file to the corresponding
issuer. Use a dedicated client CA trusted by Vault and two distinct client
keys. The gateway client needs EKU `clientAuth` and SAN DNS
`sinete-custody-gateway`. The Console client needs EKU `clientAuth` and SAN
DNS `sinete-custody-console`. If your IdP uses a private CA, mount its CA in
`console/` and set `SINETE_CONSOLE_OIDC_CA_FILE` in the Console service.

Set `SINETE_CUSTODY_HOST` to the public DNS hostname. Compose uses it for
the gateway and generates the Console and Vault TOML files with the same
HTTPS origin. Set `SINETE_CUSTODY_KEK_ID` to the stable UUID of the Vault
wrapping key and retain both across upgrades. Set `SINETE_CUSTODY_STATE`
to the absolute provisioned directory and `SINETE_CUSTODY_IMAGE` to the
pinned Sinete image. Set `SINETE_CUSTODY_BIND` to the selected host address
to allow clients in. Compose defaults to loopback. Set `SINETE_GATEWAY_CONFIG_DIR` to this
directory's absolute path. Permit TCP 443 to the gateway and permit access
from the host's Docker egress to the private PostgreSQL endpoint and the IdP.
The gateway only joins the ingress and internal custody networks. Console
and Vault publish no host ports.

Provision the PostgreSQL process roles and distinct runtime logins before
using them. Run the migration with the same image as the services and a
schema-owner login. For an upgrade, stop the old writers, finish in-flight
uploads, and validate the migration on an isolated restore of a protected
backup first. Keep the original wrapping key and ID. [PostgreSQL role setup](../helm/sinete/README.md#migration-and-vault-kek-rotation)

```sh
docker compose -f deploy/custody-gateway/compose.yaml config --quiet
docker compose -f deploy/custody-gateway/compose.yaml run --rm migrate
docker compose -f deploy/custody-gateway/compose.yaml up -d
```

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
