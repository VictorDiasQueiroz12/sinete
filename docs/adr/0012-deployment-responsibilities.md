# 12. Deployment responsibilities: what the platform does and what the code does

Status: proposed

[ADR 0016](0016-native-first-vault-boundary.md) proposes product-owned
HTTPS termination, with platform TLS passthrough as the only supported
forwarding topology. The platform termination and same-Pod design below
are not prerequisites for replacing NGINX.

Note, 2026-12-06: the hidden `sinete init` stub that the text below calls
"today" was removed from the binary. `sinete init` here is a planned command
that does not exist yet.

Checked against: v0.1.0-alpha.5. Paths are relative to the repo root. Decisions
A2, A4, A5, A6 and A7 of the 2026-12-06 record apply, as amended by decisions
B1 to B3, B6, B8, B17, B18, B19 and B20 of the review of the same day
(reversible until implemented). Extends ADR 0008 and ADR 0009. The chart,
Compose and systemd layouts are in `docs/plans/0002-single-chart.md`. Every
`path:line` below was read in the alpha.5 checkout unless it is marked
"(from the code survey, not re-read)". Everything under Decision is design: none of it is
implemented or measured.

Decisions cited as P<n>, A<n>, B<n> and C<n> are in the [decision record](../plans/0000-decision-record.md).

## Context

An operator today needs a lot of material to install the custody profile on
Kubernetes. At v0.1.0-alpha.5:

- The chart reads 23 `secrets.*` entries (`deploy/helm/sinete-custody/values.yaml:67-91`):
  12 are required without the agent, 20 with it, and 3 are optional
  (`oidcCa`, `oidcClientSecret`, `postgresCa`).
  Twelve of them are internal TLS identities or CAs.
- The chart ships its own NGINX gateway with a `LoadBalancer` Service
  (`deploy/helm/sinete-custody/values.yaml:19-31`,
  `deploy/helm/sinete-custody/templates/runtime.yaml:235-241`). It creates no
  Ingress and no Secret (`deploy/helm/sinete-custody/README.md:20-22`).
- The gateway holds the route allow list in NGINX maps
  (`deploy/custody-gateway/default.conf.template:13-30`), clears forwarding
  headers (`deploy/custody-gateway/default.conf.template:131-136`) and passes
  the agent's TLS session to the edge untouched by looking at the ALPN
  (`deploy/custody-gateway/agent-routing.conf.template:1-22`).
- Gateway to Console and Gateway to Vault use TLS with their own CAs
  (`deploy/helm/sinete-custody/README.md:9-16`). ADR 0009 describes this
  (`docs/adr/0009-integrated-installation.md:42-48`).
- Console runs one replica with `Recreate`, because each Console process
  encrypts pending OIDC logins with a key it generates at start
  (`deploy/helm/sinete-custody/templates/runtime.yaml:70-73`,
  `crates/sinete-custody-console/src/oidc.rs:433-446`).
- Migration, policy activation and runtime are three Helm releases run in order
  (`deploy/helm/sinete-custody/values.yaml:1-3`,
  `deploy/helm/sinete-custody/README.md:155-196`).
- `sinete init` is hidden and always fails (`crates/sinete/src/main.rs:143-145`).
  Only `sinete database migrate` creates schema
  (`crates/sinete/src/admin.rs:107-114`).
- No process runs the periodic tasks. No crate depends on `sinete-tasks`
  (`Cargo.toml:15` lists it only as a workspace member; the dependency half
  of this claim is from the code survey, not re-read).
- The edge encrypts recorded content with a per-session key wrapped by an
  "audit" KEK provider, so the objects can be read "with nothing but the
  audit KEK" (`crates/sinete-edge/src/content.rs:4-7`). The chart mounts that
  key into the edge as `edgeAuditKey` (`values.yaml:86`,
  `deploy/helm/sinete-custody/templates/config.yaml:104`). It also mounts a
  CA private key there (`edgeProxyCa`, `values.yaml:89`,
  `templates/config.yaml:94`). The size of the audit key file was not
  checked.

The Kubernetes platform already offers things the chart re-implements: TLS
termination and renewal (Ingress or Gateway API with cert-manager), a rolling
update controller, disruption budgets, secret storage. The same holds for
Compose and a VPS, with different tools. The decision is to let the platform do
what it does well and to keep in the code only what the platform cannot know.

## Decision

1. One image, as in ADR 0008: the distroless, non-root runtime image
   (`Dockerfile:50-55`). No sidecar image from Ryro. A stock reverse proxy is
   the only other image, and only in Compose.
2. The responsibility split is the table below. A line marked "code" means
   the Sinete binary does it and the platform needs no configuration for it.
3. Public TLS belongs to the platform (A2). The code does not do ACME.
4. The Vault has two parts from one binary (A4). By default both run in one
   Pod, as two containers, and talk over a Unix domain socket. There are no
   internal certificates in the default mode. The exposed part holds no
   certificate private key, no KEK and no long-lived secret (B1). It does
   hold short-lived leaf keys for the inner TLS and session state. The two
   exceptions to "no long-lived secret" are the listener's own TLS key, when
   the optional TLS file is turned on (or the Vault terminates public TLS
   itself on a VPS), and the restricted database credential if the B17
   fallback is ever used. The
   tenant CA private key and the content decryption key live only in the
   key part (B2, B3, see "Keys and the database").
5. One chart, one Compose layout and one set of systemd units replace the
   custody chart, the workspace chart and the custody-gateway Compose
   (A5). The workspace chart and `sinete-console` are retired once the
   inventory in Open question 5 is done.
6. `sinete init` runs once per installation. `sinete migrate` runs once per
   version, before the new processes start (A6). Processes refuse to start on
   an incompatible schema. What each does is in "Roles, migrate and init"
   below. Neither exists in this form today: `sinete init` fails by design and
   only `sinete database migrate` exists, so both are work items in the plans.
7. The master key (KEK) comes from one provider per tenant (A7): a file or
   Secret, a cloud KMS, or the customer's own KMS key in SaaS. The chart
   mounts a file only when the provider is `file`.
8. The chart renders one replica of the Pod by default, with `Recreate`,
   until the login state is shared between processes. That sharing is part of
   the "login inside the Vault" step of the remodularization plan. More
   replicas are a documented value after that step (B20).
9. The security-relevant chart settings in "Release gates" are conditions of
   the first release, not options. Where they are not yet proven they are
   listed as unverified.

### The split

| Concern | Who | Reason |
|---|---|---|
| Public DNS name | Platform | The operator owns the zone. The code needs the name only as configuration (`publicHost`), to check the `Host` header and to build WebAuthn and DPoP checks. |
| Public TLS certificate: issuing, renewal | Platform (Ingress or Gateway API with cert-manager; a stock proxy in Compose; on a VPS, the operator's tool writes files) | Every platform already has a certificate story. ACME in the code adds a state machine, a secret and an outbound dependency to the process that holds keys. |
| Public TLS on a bare VPS: serving | Code (reads `cert` and `key` files) | No proxy exists. The Vault serves TLS itself. Reload without restart is needed; the Vault has a leaf reloader for gRPC (`crates/sinete-vault/src/server.rs:590-600`). Unverified: whether it covers the public listener. |
| TLS between proxy and the exposed part | Platform decides. Default: plain HTTP on the Pod network. Optional: the exposed part serves TLS from a Secret. | Plain HTTP keeps the Secret count low. A cluster that requires encryption in transit can turn on the optional file. |
| Routing by host and path to the exposed part | Platform (Ingress rule, Gateway `HTTPRoute`, proxy block, nothing on a VPS) | One rule: everything on the host goes to one Service. |
| Allow list of public routes and methods | Code | Today NGINX enforces it (`deploy/custody-gateway/default.conf.template:13-30`, `:100-105`, `:124`). A stock Ingress cannot carry those maps. The exposed part serves only the protocol's routes and returns 404 for the rest. |
| Which `Host` values are accepted | Code (tenant table, ADR 0014) | Today NGINX returns 421 for another host (`deploy/custody-gateway/default.conf.template:100`). The tenant lookup does that job: the exposed part asks the key part over the socket (cache of at most 60 seconds, no database access), and an unauthenticated request to a host that names no tenant gets the same generic 503 as a suspended or deleted tenant (ADR 0014). |
| Client IP and forwarding headers | Platform sets them; code trusts them only from a configured list of proxy addresses | Today the gateway clears them (`deploy/custody-gateway/default.conf.template:131-136`). With a stock proxy, the code needs `trustedProxies`. |
| Long-lived connections (WebSocket) | Platform raises the idle and read timeouts; code sends keep-alive pings | Only the platform knows its proxy limits. A tunnel is authenticated at the upgrade. The key part then re-checks the session and the device while it is open and closes it on revocation or session end. Access-token expiry alone does not close it (B15). |
| Body-size and rate limits | Code, per tenant | The platform cannot tell tenants apart. A coarse platform limit is optional. |
| Separation of the two parts | Code (peer-credential check, per-RPC allow list) and platform (separate containers, users, mounts) | The allow list is in code today and keys it on three peers: `Sign` is for the edge, `ApplySignedChange` for the console, `VaultAdmin` for the operator (`crates/sinete-vault/src/server.rs:259-273`). With one exposed peer that per-peer split is gone, so the allow list limits what the socket can ask for but never authorizes a person or a portal action (B6, see "What is lost"). Container isolation is what the platform gives. |
| Authorization of requests | Code, in the key part | The key part validates access tokens and DPoP proofs itself. The exposed part only forwards them. Admin changes are authorized only by WebAuthn assertions over canonical, tenant-bound change bytes that the key part verifies (B6). |
| Network isolation of the Pod | Platform (NetworkPolicy, security groups) | The code cannot enforce egress. The chart renders policies for Pod ingress and egress only. |
| Secret storage and rotation | Platform (Secret manager, External Secrets, systemd credentials) | Sinete reads files. It does not talk to a secret manager. |
| Master key (KEK) | Code (provider interface in `sinete-keys`); platform supplies the file or the cloud identity | A7. KMS needs workload identity from the platform. |
| Database server: provisioning, TLS, backups, HA | Platform | ADR 0003: Postgres and S3 only. The chart can create a CloudNativePG cluster as an option (`deploy/helm/sinete/values.yaml:98-140`). |
| Database access | Key part only | The exposed part has no database credential (B17). Ledger events and recorded content go to the key part over the socket. See "Keys and the database" for the fallback. |
| Database logins and passwords | Platform (Kubernetes); `sinete init` (Compose, VPS) | The platform owns logins and passwords (B18). Today the migration creates `sinete_vault`, `sinete_edge` and `sinete_console` as `NOLOGIN` (`crates/sinete-db/migrations/20261127000001_roles.sql:28-40`) and the operator creates logins and membership (`deploy/helm/sinete-custody/README.md:49-55`). |
| Schema creation and upgrade | Code (`sinete migrate`), started by the platform as a Job or one-shot service | Only the owner role may migrate (`crates/sinete-db/src/db.rs:215-220`). It also creates the roles (see "Roles, migrate and init"). |
| Tenant CA and content keys | Code, in the key part | One CA per tenant, wrapped by the tenant KEK (B2). The exposed part encrypts recorded bodies to a per-tenant public key (B3). No Secret holds either. |
| Operator API | Code, on a separate hostname | Not on tenant hostnames, separate identity realm, not part of the tenant protocol (B10). The chart routes it by its own host rule. ADR 0014 defines it. |
| Refusing an incompatible schema | Code | Not implemented; see Unverified. |
| Periodic tasks (checkpoint, export, upload, token purge) | Code, inside the Vault, under a Postgres advisory lock | No CronJob. `sinete-vault` depends on `sinete-tasks` because it runs them (B19). Session advisory locks exist (`crates/sinete-db/src/lock.rs:1`, `:56`). |
| Replica count, HA, rolling updates | Platform (Deployment, systemd) | The code must tolerate N replicas and a restart at any time. Today Console does not (see Context). The default is one replica with `Recreate` until the login state is shared (B20). |
| Health | Code exposes `/livez` and `/readyz`; platform probes | Same shape as today (`deploy/helm/sinete-custody/templates/runtime.yaml:147-174`). |
| Tenant configuration (SSO, admins, rules, packs) | Code, in the database, through the API | A8. No config file or Secret per tenant. |
| Installing and upgrading the tool | Platform (Helm, Compose, apt or a binary) | No operator, no CRD (A6). |

## What is lost

- **Shared network namespace in a Pod.** The exposed part and the key part are
  containers of one Pod. They share one network namespace, so a NetworkPolicy
  cannot separate them. The separation is by container: a different user id
  for each, separate filesystems, separate mounted Secrets, and a separate
  database role. A compromise of the exposed container that gets code
  execution can open the socket. The per-RPC allow list and the peer check
  limit what it can ask for, but they do not stop it from asking. Today the
  vault and the edge are separate Pods with separate policies
  (`deploy/helm/sinete-custody/templates/networkpolicy.yaml:11-22`,
  `:46-55`). Because the exposed part is one peer, a compromised exposed
  part can also misuse sessions that are live at that moment, within what
  those sessions may do. The key part's checks (tokens, DPoP, WebAuthn over
  canonical bytes, B6) stop it from creating authority it does not hold. They
  do not stop it from using authority that exists. This is a residual risk and
  the threat model carries it.
- **The ingress sees tokens.** With platform TLS termination, the ingress
  controller sees the DPoP-bound access token and the DPoP proof in clear text.
  DPoP stops a stolen token being used without the app's key. It does not
  stop the proxy replaying a proof it just saw within the proof's validity
  window. The Vault checks the proof against the public URL and method
  (`htu`, `htm`, RFC 9449), so the proxy must not rewrite the host, scheme or
  path. A proxy that does will make valid requests fail. The operator must
  also keep access logs free of `Authorization` and `DPoP` headers. Today the
  gateway clears `Forwarded`, `X-Forwarded-*`, `X-Real-IP` and `Authorization`
  on the way to the Console (`deploy/custody-gateway/default.conf.template:131-137`).
  On the Vault proxy path it hides `Set-Cookie`
  (`deploy/custody-gateway/default.conf.template:119`), and the chart README
  says the gateway "strips browser cookies on the Vault proxy path"
  (`deploy/helm/sinete-custody/README.md:18-19`). The Console receives its
  own session cookie. The edge receives the agent's TLS untouched
  (`deploy/custody-gateway/agent-routing.conf.template:1-22`). That
  passthrough goes away.
- **No client certificate at the edge.** The device mTLS check
  (`crates/sinete-edge/src/identity.rs:205-216`) is replaced by DPoP. The
  public listener accepts any client and relies on tokens. A device that a
  person has just approved gets no certificate access until a rule or an
  admin approval names it (B9); that is a tenant policy, on by default.
- **Long-lived WebSocket connections need ingress timeouts.** The portal tunnel
  holds a connection open for the length of a portal session. The gateway
  today sets `proxy_timeout 10m` on the stream
  (`deploy/custody-gateway/agent-routing.conf.template:20`). Stock proxies
  have their own idle timeouts. Unverified: the default for each controller.
  The operator must raise them above the tunnel's ping interval, and
  `terminationGracePeriodSeconds` must give open tunnels time to drain on a
  rollout. A rollout or scale-down still ends tunnels on the Pod that goes
  away; the agent must reconnect.
- **The hop from proxy to Pod is plain HTTP by default.** Traffic inside the
  cluster is not encrypted unless the operator turns on the optional TLS file
  or uses a mesh.
- **Scaling is coupled.** In the default mode the key part scales with the
  exposed part, one of each per Pod. Until the login state is shared there is
  one Pod (B20), so a restart ends every in-flight login and every tunnel.
- **Two internal mTLS identities per client are gone**, and with them the
  distinction between the gateway's import capability and the Console's
  deletion capability (`docs/adr/0009-integrated-installation.md:42-48`).
  The socket peer can no longer carry that distinction, because one exposed
  peer calls everything. The distinction moves to the request: PKCS#12
  import is encrypted by the client to an import public key of the key part,
  so the ingress and the exposed part see only ciphertext (B4), and each
  state-changing admin call carries proof that the key part verifies itself
  (B6).

## Optional split mode

Split mode is recommended, not the default, for SaaS and for any installation
that holds remote-signing or customer-KMS keys (B20). The reason is the shared
network namespace and the shared Pod described above. The owner has not made
it a requirement. The chart can run the key part as its own Deployment
(`mode: split`). The exposed
Pods reach it over mTLS. cert-manager issues both certificates; the operator
supplies an `Issuer` name and no Secret. The key part gets its own Service,
its own NetworkPolicy (ingress only from exposed Pods, egress only to the
database and the KMS), its own Pod security context and its own node
selection if the operator wants one. The allow list is the same. The peer
identity comes from the certificate SAN instead of the socket.

Costs: cert-manager becomes a requirement, a new network hop sits on every
login and signature, and the key part needs its own replica count and
disruption budget. Compose and systemd have no split mode in v1.

## Keys and the database

- **No CA key and no content key in the exposed part (B2, B3).** The edge
  of today mounts a CA private key and an audit key (see Context). In the new
  design each tenant has one CA whose private key is wrapped by the tenant KEK
  and kept by the key part. The exposed part generates leaf key pairs and asks
  the key part for short-lived leaf certificates, only for hosts of the
  tenant's active applications. The exposed part encrypts recorded bodies to
  a per-tenant public key; the private key stays in the key part. So the
  chart mounts neither `edgeProxyCa` nor `edgeAuditKey` into the exposed
  container, and the plan has no Secret for them.
- **One database credential (B17).** The exposed part has no database
  access. Ledger events and recorded content travel to the key part over the
  socket, and only the key part holds database credentials. The chart
  therefore needs one runtime database Secret, not one per part. Unverified:
  throughput of that path. It must be measured before the design is
  committed. If it is too slow the fallback is a restricted, insert-only role
  for the exposed part, with its own Secret and its own login. The plan keeps
  that Secret as optional for this reason.
- **Roles, migrate and init (B18).** The platform owns logins and passwords.
  `sinete migrate`, run with the owner credential, creates the schema and the
  `NOLOGIN` roles and grants them to the login names given in configuration.
  On Kubernetes the operator, or a database operator, creates the logins. In
  Compose and on a VPS `sinete init` also creates the logins. Today only
  `sinete database migrate` exists (`crates/sinete/src/admin.rs:107-114`) and
  `sinete init` fails by design (`crates/sinete/src/main.rs:143-145`); both
  are work. The new migration must also settle the role names: the code runs
  the custody console as `sinete_console` today
  (`crates/sinete-custody-console/src/http.rs:980`).
- **Setup (B8).** A setup token is mandatory for every tenant. It authorizes
  only the setup calls, is valid for 24 hours, and dies at `setup/complete` or
  at expiry, whichever comes first. On a self-hosted installation `sinete init`
  prints it once. On a Kubernetes install it reaches the init Job through an
  operator-provided Secret (`secrets.setupToken`, plan 0002); the Job does not
  print it. The residual risk is that the token sits in clear in that Secret
  until the Job runs, readable by anyone who can read Secrets in the namespace
  and by any GitOps repository that holds it (threat model T-setup-1). In
  SaaS the operator API issues it after a domain proof by DNS. Setup completes
  only through an SSO login whose verified claim matches the first
  administrator's e-mail address or domain, named at creation (ADR 0014). In the setup state a tenant
  accepts only the SSO configuration and the enrolment of the first quorum,
  and no certificate. The token is a release gate (see below). After setup,
  enrolling or replacing an admin passkey needs approval by the existing
  quorum, and SSO-only assurance cannot create a quorum member (B7).
- **The peer check across containers.** A Unix socket gives uid, gid and pid.
  PIDs are not comparable between containers unless the process namespace is
  shared, so the check uses the user id. That needs a different user id per
  container, while the chart sets 65532 for the whole Pod today
  (`deploy/helm/sinete-custody/templates/_helpers.tpl:19-27`). Today's Vault
  identity comes from a certificate SAN
  (`crates/sinete-core/src/pki.rs:80-91`,
  `crates/sinete-vault/src/server.rs:259-273`). The change is work, and a gate.
- **Modules (B19).** Key and crypto primitives and the `KekProvider` and
  `KeyProvider` traits stay in `sinete-core` (Apache-2.0). `sinete-keys`
  (AGPL-3.0-only) holds the server-side providers, and only it loads or uses
  certificate private keys on the server. `sinete-vault` depends on
  `sinete-tasks`. Test helpers such as `LocalKekProvider` stay usable by the
  exposed part's tests without a dependency on `sinete-keys`.

## Release gates

These settings are conditions of the first release of the same-Pod default.
Each one needs a render test or a runtime test. None is proven today, so each
is unverified.

1. A different `runAsUser` for each container, so the peer-credential check
   can tell them apart. Unverified: the chart sets one user for the whole Pod
   today (`deploy/helm/sinete-custody/templates/_helpers.tpl:19-27`).
2. Socket directory and file permissions: owned by the key part's user,
   group-readable only by the shared group, with the key part checking the
   peer uid. Unverified, including that `SO_PEERCRED` uid values stay correct
   on an `emptyDir` shared by two containers on every runtime.
3. No shared process namespace between the containers.
4. No service-account token in the exposed container. The Pod-level
   `automountServiceAccountToken: false` of today
   (`_helpers.tpl:19-20`) stays, and a projected token, if any, is mounted
   only into the key container. Unverified: that no other path to the token
   exists from the exposed container. In split mode the exposed Pods have no
   token at all, which is one more reason to recommend it for SaaS.
5. No mounted Secret in the exposed container that holds a certificate
   private key, a KEK or a database credential (B1, B2, B3, B17).
6. The setup token (B8): mandatory, valid for 24 hours, dies at
   `setup/complete` or at expiry, authorizes only the setup calls, and the
   setup endpoints are refused once the tenant is active.
7. Throughput of ledger and content events over the socket is measured, and
   the fallback of B17 is decided if it is too slow.

## Alternatives considered

- **Keep the NGINX gateway in the chart.** It works and its allow list is
  tested, but it forces a `LoadBalancer`, hides the real Ingress, and keeps the
  TLS passthrough that A2 removes.
- **mTLS inside the Pod by default.** It restores a certificate set for no
  gain: the containers share the network namespace, so mTLS does not isolate
  them. The socket permissions and the peer check are as strong.
- **An operator and CRDs.** Rejected by A6. A Job, a lock and a refusal to
  start are enough.
- **ACME in the Vault.** Rejected by A2.

## Consequences

- The runtime image and ADR 0008 stand. The Compose file in `deploy/`
  (`deploy/compose.yaml:1-44`) stays a development file.
- The Browser entry section of ADR 0009 (`docs/adr/0009-integrated-installation.md:33-48`)
  is superseded once this is implemented. Its key custody section stands.
- The code must serve the public route allow list, trust a configured set
  of proxies, send WebSocket pings, drain on shutdown, and expose the two
  readiness endpoints. None of this exists today.
- Operators need one fewer concept (no gateway) and far fewer Secrets: three
  are required (four on a first install), against 12 without the agent and 20
  with it today (see the plan).

## Open questions

Settled by the review and moved into the body: the keys of the exposed part
(B1 to B3, "Keys and the database"), the database credential and roles
(B17, B18), the peer check by user id (B6, "Release gates"), the default of one
replica (B20), the setup token (B8), and which crate runs the periodic tasks
(B19). What remains needs the owner or a prototype.

1. **How the login state is shared.** The pending-login key lives in one
   process (`crates/sinete-custody-console/src/oidc.rs:433-446`). OIDC moves
   into the key part (A11). The default is one replica until this is solved.
   Options: a key derived from a stored secret, or a login stored in the
   database and sealed with the KEK. Owner decision.
2. **Tasks configuration.** Running the tasks in the Vault needs S3 settings,
   a TSA URL and a checkpoint signer, none of which the chart has. The doc
   comment at `crates/sinete-tasks/src/lib.rs:1` says the console runs them.
3. **What `sinete init` writes and prints.** The steps are in the plan. Open:
   where Compose and a VPS get the generated database passwords. (How the setup
   token reaches a Kubernetes install is settled in the Setup paragraph.)
4. **Database role names** after `sinete-console` and `sinete_console` go
   away, and whether the insert-only fallback of B17 is needed (it depends on
   the throughput measurement).
5. **What `sinete-console` has that custody lacks is not inventoried.** The
   decision to retire it (A5) needs the list. Until the list is accepted, the
   workspace chart stays in the repo. Unverified: the inventory comes from a
   code survey, not from the code.
6. **The route allow list moves into code.** Today the Console route allow
   list is a regular expression in NGINX
   (`deploy/custody-gateway/default.conf.template:19-30`). The exposed part
   must enforce an equivalent. Decide who owns the list and how it is tested.
7. **Trusted proxies.** The code needs a rule for when to believe
   `X-Forwarded-For` and `Forwarded`. Proposed default: none, so the source
   address is the proxy's. Decide how the chart sets it.
8. **The cluster hop is unencrypted by default.** Decide whether that is
   acceptable for the SaaS profile or the chart must default to TLS to the
   Pod.
9. **KEK providers.** Only a mounted file exists
   (`crates/sinete-vault/src/kek.rs`, `deploy/helm/sinete-custody/values.yaml:81`
   `vaultKek`). The KEK witness is a singleton table (migration
   `20261128010011`, from the code survey, not re-read), against one KEK per tenant (A7,
   A8). KMS providers are not implemented.
10. **Compose without a platform proxy.** A2 says "a stock proxy in
    Compose". Choose which one (Caddy has ACME built in, which the platform
    would then own; NGINX and Traefik need certificates provisioned). The plan
    uses Caddy as an example only.

## Unverified

- Default idle and read timeouts of ingress-nginx, Envoy Gateway, Traefik,
  HAProxy Ingress and the cloud load balancers.
- That a Unix socket on an `emptyDir` shared by two containers keeps
  `SO_PEERCRED` uid values correct on all container runtimes, including
  sandboxed ones.
- Every item under "Release gates".
- The throughput of ledger and content events over the socket (B17).
- That the exposed part's tests can use `LocalKekProvider` without depending on
  `sinete-keys` (B19).
- That the Vault's leaf reloader can be reused for the public listener.
- Whether every process, edge included, refuses to start on an incompatible
  schema. Only the vault custody readiness check and the console `readyz` were
  read (`crates/sinete-vault/src/custody/store.rs:255-285`,
  `crates/sinete-custody-console/src/http.rs:1178`).
- That cert-manager and Gateway API objects render with the field names used
  in the plan on every supported version.
- The DPoP and WebSocket behaviour described here is design. Nothing of it
  exists at v0.1.0-alpha.5.
