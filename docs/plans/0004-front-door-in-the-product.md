# Plan 0004: the product's front door replaces the gateway

Status: proposed, not started; revised after an independent review and the owner's direction on sequencing (decisions F1 to F21 of the [decision record](0000-decision-record.md), part F); re-read at `v0.1.0-alpha.8`

Checked against: main at the tag `v0.1.0-alpha.7` (87d9fa1), then re-read against main after `v0.1.0-alpha.8` (aab4935). Line numbers are those of 87d9fa1 unless the citation says "alpha.8"; the next section lists what changed between the two. Paths are relative to the repository root. The first draft was read at 85d7ea7 (alpha.6); between the two, only module files were split (the style cleanup), the version moved, and `crates/sinete/tests/style.rs` was added. Every `deploy/`, `docs/` and `.github/` line cited here is unchanged between the two commits; every Rust citation was re-opened at 87d9fa1.

Every deployment of the product puts an NGINX in front of it: the Compose file, the chart and the lab ship one. It ends TLS for the single public origin, fences routes, validates media types and bodies, forwards fixed header sets and calls the Console and the Vault over TLS. This step moves that work into the product, in Rust, tested in the product's CI, so that a platform's own gateway or load balancer only passes TLS bytes through to a Sinete process. It then deletes NGINX and its templates.

Provenance: citations written `path:line` were opened in the worktree at the commit above. Citations of the form `hyper-1.13.0/src/...`, `httparse-1.10.1/src/lib.rs`, `rustls-0.23.46/src/...` are to the source of the crates at exactly the versions in `Cargo.lock`, downloaded from `static.crates.io` and read for this revision; no claim about those libraries is made that was not read. Anything not opened is marked "Unverified:" and collected at the end. Nothing here was built, run or measured: no cargo, docker, helm or browser was used, and NGINX was not run (statements about NGINX that rest on its documented defaults say "not run").

Decisions cited as P<n>, A<n>, B<n>, C<n>, D<n>, E<n> and F<n> are in the decision record. The studies that prompted this step are `sinete-rewrite-notes/musa-gateway-and-config-study.md`, `musa-k8s-cilium-envoy-review.md` and `plan-0004-review.md` (outside this repository). Their facts about the Musa cluster are not re-verified here.

## What alpha.8 changed for this plan

Plan 0005 shipped first (G2) and left this plan to be revised (plan 0005, section 7). The locked versions of `hyper`, `httparse`, `rustls`, `tokio-rustls`, `hyper-util`, `http` and `tokio` are the same, so 2.7 stands. What differs, and where it is applied:

| Change in alpha.8, or found on re-reading | Applied in |
|---|---|
| The gateway serves `GET /.well-known/sinete` (the discovery document) from the Vault, with its own header set | G40, 4.6, 4.7 |
| The gateway serves `POST /agent/portals` as a machine route | 4.6 |
| `/devices` accepts the notices `revoked_own` and `released` too | 4.6 |
| The machine body limit at the gateway is 3 KiB for chunked bodies only (measured: a declared length passes up to 32 KiB); the Vault takes 2 KiB on pairing start and 1 KiB on the others | G15, 2.4, 4.6 |
| The Vault reads `X-Sinete-Client-Address`: it limits the anonymous pairing routes and the devices form by it, and stores it with a pairing | G41, 2.4, 4.7, 4.10 |
| The Edge has no audit key any more | 2.3, 3.4, 4.1 |
| Agents older than alpha.8 are refused by the server (G5), so the agent that must keep working is the alpha.8 one | H18, 4.12, S6 |
| `docs/upgrade.md` already has one part per release | S7 |
| The drain delay was counted twice (`preStop` and in the process), which used up the grace period | 4.10, 4.16, open question 15 |
| `hyper` refuses `Transfer-Encoding` on HTTP/1.0, which the validator accepted | 4.4 |
| The table's cookie rule could not say "drop without refusing", which upload already needs | 4.6 |
| The order of checks is not NGINX's: the raw head comes before `Host`, and the declared length last (measured) | G8, E-ORDER, 4.5, 4.6 |

At alpha.8 the NGINX gateway sends `127.0.0.1` as the client address for every client, because its `stream` hop opens a new connection to the HTTPS listener. Pull request #109 fixes that and sends the header on the login routes as well. It also adds a loopback listener on 8445, which takes the PROXY header off before the Edge, and raises `worker_connections` to 512 because a tunnel then takes four connections. The requirements below count #109 as merged. S1 builds on that fix: without it the agreement tests would hold the front door to the wrong value.

## What alpha.9 changed for this plan

`v0.1.0-alpha.9` shipped plan 0006 (the native certificate, part H) before this plan was revised again. This section lists what is known to differ; the rest of the plan has not been re-read against alpha.9.

| Change in alpha.9 | Effect on this plan |
|---|---|
| `POST /agent/portals` is gone; `POST /agent/native/certificates` and `POST /agent/native/sign` are new machine routes (JSON, 3 KiB at the Vault) | 4.6: the machine class lists the two native routes instead of the portal list. S1's table already does. |
| The agent opens no portal and no tunnel (H2); the Edge is kept dormant and off by default in the chart (H3) | 2.3, 4.3, 4.12 and H18 describe splicing ALPN `sinete-edge` to a tunnel the released agent no longer opens. Whether the front door still splices it while the Edge is dormant is open question 18. |
| Gate 2 names "one certificate use through the tunnel", which the alpha.9 agent no longer makes | F19 needs restating for native use; part of open question 18. |

## When this starts, and what it waits for

No code of this plan starts before two gates, both outside this repository, have passed (F19):

1. The Musa installation runs `v0.1.0-alpha.7` with the product's NGINX gateway.
2. The agent pilot there has passed end to end: pairing from a Mac, and one certificate use through the tunnel.

Why: the pilot is the first real use of the entry path and of the tunnel. What it finds (a header a real browser sends that the table does not know, a timeout a real network cuts, a behaviour of the agent through the platform's path) belongs in this plan before the security-relevant slices are written. So the plan is re-read against the pilot's findings before S3 (the first slice that writes the validator), and its text, tables and open questions change then. Until the gates pass this document is a plan and nothing else: no branch `feat/front-door` is opened, and no slice is started, including the two that only add tests (S1, S2). Nobody had run either gate when this was written.

State on 2026-12-07: gate 1 has passed and gate 2 is not shown to have passed. Plan 0005 (section 3 and open question 6) records an installation on alpha.7, says the code flow on the devices page worked and the ALPN `sinete-edge` handshake was proven end to end through an AWS NLB, a Cilium passthrough Gateway and NGINX, and also says that the owner has not tried pairing yet. The assignee of issue #90 decided to start S1 without waiting for gate 2. That departs from F19 and from the paragraph above, and needs the owner's confirmation (open question 17). The pilot's findings are still owed to this plan before S3.

## 1. Goal and rule

Goal: after this step a Sinete installation has no NGINX. The process that answers the public port is `sinete front`, its own subcommand, configuration scope and Deployment (F2). It ends TLS with the public certificate, validates each request head itself, applies the route fence from a typed table, forwards to the Console or the Vault over mutual TLS with its own client identity, and passes connections that offer the ALPN name `sinete-edge` to the tunnel untouched. The Vault, which holds the KEK, stays off the internet. A platform exposes the front door as a TCP load balancer or a passthrough `TLSRoute`.

Rule (F5, P9): one release, no selector. The work lands on an integration branch, `feat/front-door`, where NGINX and the front door coexist and the same generated case file runs against both. Each slice leaves the branch green (`just ci`). The chart, Compose file and lab use NGINX until the switch slice and the front door after it, never both at once and never behind a value. The last slice deletes NGINX. The branch merges to `main` as a whole, as `v2` did. No release ships an `entry` switch, a second implementation or a rollback value; the rollback is the previous release.

- Existing tests keep their assertions. `deploy/custody-gateway/test-startup.py` and `crates/sinete-agent/tests/portal-smoke.mjs` are the specification of the fence: every assertion in them is a requirement (section 2.2) and is carried to a Rust test or kept in the smoke script before NGINX is deleted. A test may change its target when the code under test moves (plan 0001, section 1).
- No version in a key, a path, an ALPN name, a token or a file, no negotiation and no alias (P8, P9). The inputs this step removes are named only in `docs/upgrade.md` and the READMEs' upgrade tables.
- Libraries (F18): the front door adds no third-party crate and builds on the stack the workspace already runs on (section 4.2).
- The agent is unchanged by this plan (F20). The tunnel behaves as today, and the heartbeat belongs to the protocol and agent step (4.12, 3.4).

## 2. Today, precisely

### 2.1 What the gateway is and how it is deployed

- The gateway is not the Sinete binary. It is `nginx:1.30.8-alpine` pinned by digest, run as UID 101, read-only, no capabilities, with `tmpfs` for `/etc/nginx/conf.d` and `/tmp` (`deploy/custody-gateway/gateway.compose.yaml:3-18`). Its configuration is `nginx.conf` plus two templates filled by the image's `envsubst` from eight variables (`gateway.compose.yaml:5-8`).
- `nginx.conf` has a `stream` block that includes `agent-routing.conf` and an `http` block that includes `default.conf`, with `worker_processes 1`, `worker_connections 256`, `access_log off` and the error log sent to `/dev/null` at `crit` (`nginx.conf:1-21`).
- Public port 443 maps to container port 8443 (`deploy/custody-gateway/compose.yaml:21-22`; chart Service `port: 443, targetPort: https`, `deploy/helm/sinete-custody/templates/runtime.yaml:245`). The `stream` server on 8443 reads the TLS ClientHello (`ssl_preread`) and hands everything that is not `sinete-edge` to the HTTPS server on loopback 8444 (`agent-routing.conf.template:5-22`, `default.conf.template:112-125`).
- The chart runs the gateway as a Deployment of two replicas, a `LoadBalancer` Service and a NetworkPolicy that admits `gateway.sourceCidrs` on 8443 and lets the pod reach the Console on 7403, the Vault on 7445 and, with the agent, the Edge on 7404 (`deploy/helm/sinete-custody/values.yaml:19-32`, `templates/runtime.yaml:93-126,232-245`, `templates/networkpolicy.yaml:23-30,74-80,98-113`). Its probes are TCP on the listener (`templates/runtime.yaml:151,161,170`). It reads three Secrets (`templates/runtime.yaml:3-7`, `values.yaml:85-91`). The chart has no `preStop`, no `terminationGracePeriodSeconds`, no PodDisruptionBudget and no anti-affinity (a search of `templates/*.yaml` found none).
- The gateway's configuration files are symlinks into `deploy/custody-gateway/` (`deploy/helm/sinete-custody/files/*`), rendered into a ConfigMap by `templates/config.yaml:134-141`, so the chart and Compose cannot differ; `ci/test-render.sh:19` compares them.
- Compose topology (`deploy/custody-gateway/README.md`, "Compose on a VPS", and `compose.yaml`): the gateway joins only the networks `ingress` and `custody`, publishes `${SINETE_CUSTODY_BIND:-127.0.0.1}:443:8443`, the Console and the Vault publish no ports, and the README tells the operator to keep the gateway's private keys readable only by UID 101: "the pinned NGINX image runs as UID 101 and the Sinete runtime image runs as UID 65532" (`README.md`, same section; `gateway.compose.yaml:4`). The runtime image runs as 65532 (`Dockerfile`, `USER 65532:65532`). The chart sets `fsGroup: 65532` (`templates/_helpers.tpl:33-41`).
- `deploy/local-sso/compose.yaml:184-202` runs the same image and files with `PUBLIC_HOST`, `PUBLIC_AUTHORITY` and the upstream names written by hand; `deploy/local-sso/test_gateway_origin.py` exists only to check that they agree with `public_origin`.
- The Edge is optional. Without `agent.enabled` the chart renders no Edge Deployment and sets the gateway's `EDGE_UPSTREAM` to `127.0.0.1:1` (`templates/runtime.yaml:51-54,122-126`; `ci/test-render.sh:33-34`).

### 2.2 What the gateway does: the requirements

Each line is a requirement the front door must meet or consciously change. Sources: the templates, and the assertions of `test-startup.py` (TS), `smoke.sh` (SM) and `portal-smoke.mjs` (PS). DCT is `default.conf.template`, ARC is `agent-routing.conf.template`. "Exception E-..." marks a deliberate difference, which the agreement tests carry as a named exception (section 4.5, F6).

Connection level:

| # | Requirement | Source |
|---|---|---|
| G1 | TLS ends here for one public name; TLS 1.2 and 1.3 only | DCT:113-114,122-125 |
| G2 | A client with another SNI, or none, gets no certificate and no HTTP (the default server rejects the handshake). SNI and `server_name` are matched case-insensitively (not run); the front door compares lower-cased names and refuses a trailing dot (exception E-SNI) | DCT:112-119 |
| G3 | A ClientHello whose ALPN list contains the whole token `sinete-edge` is not served HTTPS. With SNI equal to the public host its bytes go untouched to the Edge; with any other SNI they go to a closed port | ARC:5-13; TS:488-492 |
| G4 | `sinete-edge/1`, `sinete-edge2`, any other ALPN and no ALPN go to HTTPS. A client that offers only `h2` gets HTTP/1.1 from NGINX (`listen ... ssl` has no `http2`, so no ALPN match; not run); the front door fails that handshake (exception E-H2, section 4.3) | ARC:12; TS:532-535 |
| G5 | The Edge handshake is end to end: the client sees the Edge's own certificate, the Edge verifies the device certificate, and a connection without a device certificate or with a wrong name delivers no application bytes. The fixture closes after 512 bytes, which exercises half-close | TS:461-493; `tls-fixture.js:63-69` |
| G6 | ClientHello read limit 10 s, connect to the Edge 5 s, idle limit 10 minutes between bytes | ARC:18-20 |
| G7 | With no Edge deployed, `sinete-edge` goes nowhere | ARC:7; chart `EDGE_UPSTREAM` `127.0.0.1:1` |
| G30 | TLS server details: OpenSSL's default cipher list and curves, session tickets on (not run). rustls's defaults differ; the provider's list was not opened (Unverified). A recorded change, exception E-TLS | DCT:122-125 |

Request level:

| # | Requirement | Source |
|---|---|---|
| G8 | `Host` must equal the public authority (host, and port when not 443), else `421`. NGINX's `map` match is case-insensitive (not run); the front door lower-cases the host (exception E-HOST). A request with no `Host` is `400` on HTTP/1.1 and `421` on HTTP/1.0 (measured) | DCT:1-4,153; SM:41; PS:945 |
| G9 | The request target must be origin-form, else `400`; the method token must be upper case (`^[A-Z]+ /`) | DCT:8-11,154 |
| G10 | `GET` and `HEAD` with a body (a positive `Content-Length` or any `Transfer-Encoding`) get `400` | DCT:60-64,155 |
| G11 | A route is chosen by exact method and exact raw request URI, query included; never by prefix; no decoding, no normalization. No match gives `404` and nothing reaches an upstream | DCT:13-58; TS:165-181,274-297; SM:31-37 |
| G12 | The route sets of section 4.6: Vault upload, Vault login, Vault machine, Console pages, downloads and writes, with the exact variants listed there | DCT:13-58 |
| G13 | Not reachable from outside: `/vault/...`, `/livez`, `/readyz`, `/sinete.Vault/*`, `/a1/delete`, `/internal/*` | TS:294-296; SM:33,38-40 |
| G14 | Media type per route class, else `415`: upload exactly `application/octet-stream` (no parameters, case ignored, DCT:96); machine routes `application/json`; login and Console writes JSON or url-encoded form, or no body at all. For the JSON and form classes a parameter is allowed, but one that contains a colon gives `415` in NGINX (`[ ]*;[^:]*`, DCT:69,79,81,83,90): a quirk of the pattern, not a rule; the front door allows any parameter without a control character (exception E-MEDIA). A chunked `POST` without `Content-Type` is `415` (`POST::0*:$` requires no `Transfer-Encoding`, DCT:70); an empty `POST` with no `Content-Type` passes (TS:371) | DCT:66-97; TS:371 |
| G15 | Body limit per class, else `413`: machine 3 KiB (alpha.8; 1 KiB before), but NGINX applies that to chunked bodies only: a declared length is checked against the 32 KiB of location `/` before the internal redirect (measured: 10,000 bytes declared reach the Vault, chunked they are `413`); the front door applies 3 KiB to both (exception E-LENGTH), login and Console 32 KiB, upload 1,049,602 bytes. The Console's own limits are 32 KiB (`sinete-site/src/http.rs:129`, `approval_keys.rs:39`) and 16 KiB on the review routes (`review/routes.rs:25`) | DCT:161,182,204,231 |
| G16 | Request bodies stream, chunked included; nothing is buffered to disk | DCT:133-138; `deploy/custody-gateway/README.md:7-8` |
| G17 | Machine routes: any `Cookie` header gets `403`, decided before the media type, and none is forwarded | DCT:226-229; TS:447-452; PS:949-957 |
| G18 | Per-class header set sent upstream, nothing else (4.7). `Host` is rewritten to the authority; no header arrives twice; an absent optional header is not sent empty | DCT:167-173,209-216,237-243; TS:246-264,364-369 |
| G19 | Forged `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `Authorization` (except on upload), `X-Sinete-Auth-Result`, `User-Agent`, `Referer`, `Accept-Language` never reach the Vault | TS:220-224,357-359,435-437 |
| G20 | `Set-Cookie` from the Vault passes on login routes and is hidden on upload and machine routes | DCT:172,243; TS:361,387,439 |
| G21 | Responses stream, `X-Accel-*` is ignored, `Location` is not rewritten, no retry on another upstream | DCT:134-139,145 |
| G22 | Upstream TLS 1.2 or 1.3; the chain is verified against a given CA file and the name against a configured name; the SNI is sent (`proxy_ssl_server_name on`, DCT:141). The Vault gets the gateway client certificate on every location; the Console gets none. `proxy_ssl_verify_depth 3` has no equivalent in rustls and is dropped (exception E-DEPTH) | DCT:141-145,162-165,183-184,205-208,232-235 |
| G23 | Upstream addresses are re-resolved every 10 seconds (`resolver ... valid=10s`), so a Service IP change needs no reload. With several records NGINX `resolve` balances across them and asks for AAAA as well (not run) | DCT:99-110 |
| G24 | Slow clients: headers within 10 s, body reads at most 15 s apart. The http hop's TLS handshake is bounded by the same header timeout (not run) | DCT:130-131 |
| G25 | No request is logged: no access log, error log discarded below `crit`. Request URIs carry codes and state (`/auth/oidc/callback?code=...&state=...`) | `nginx.conf:3,14`; DCT:116-117,127-128; `deploy/custody-gateway/README.md:7-8` |
| G26 | `server_tokens off`; NGINX still sends `Server: nginx` and its own `Date`, and hides the upstream's `Date` and `Server` (not run) | DCT:129 |
| G27 | At most 256 connection slots in one worker (512 with #109, for the same number of tunnels) | `nginx.conf:1,6` |
| G28 | Starts only when its files are readable and valid (`nginx -t` with the real layout) | TS:40-59 |
| G29 | One public origin; a non-default port appears in the authority and not in the host or SNI | PS:80-86; `deploy/local-sso/test_gateway_origin.py` |
| G31 | Response side: hop-by-hop headers (`Connection`, `Keep-Alive`) are not relayed; 1xx and upgrade responses are not relayed; a `Date` is added (not run) | DCT:134-145 |
| G32 | `Expect: 100-continue` is answered by NGINX itself and not forwarded on the Vault locations (they forward only their set); on the Console location it is forwarded (deny-list) (not run) | DCT:167,176-195 |
| G33 | HTTP/1.0 and pipelined requests are accepted (not run) | none |
| G34 | Request line and header limits: `large_client_header_buffers` default 4 x 8 KiB, `414` for a request line over the buffer and `400` for a header over it (not run). The realistic long target is an OIDC callback | none |
| G35 | Keep-alive caps: `keepalive_requests` and `keepalive_time` defaults (not run) | none |
| G36 | Upload route headers: `Origin` and `Authorization` for `GET` and `POST` on `/a1*` | TS:254-257,385-386 |
| G37 | `smoke.sh` assertions, run by hand against a lab and not by CI: `OPTIONS /a1`, `HEAD /a1/upload`, `GET /a1/../login`, `GET //a1/upload`, `POST /sinete.Vault/Sign`, `415` for `POST /certificates/a1/grant` with `application/octet-stream`, `404` for `/livez` and `/readyz` | SM:25-41 |
| G38 | Compose topology and file model of 2.1 (networks, published port, no published Console or Vault ports, read-only root, non-root) | `compose.yaml`, `gateway.compose.yaml:4,13-18` |
| G39 | The Console's per-request check of the workspace header `X-Sinete-Workspace` works through the gateway (the Console location forwards every header, so it arrives). The Console's own scripts send it on every write (`sinete-site/src/console.js:255`, `inventory.js:65`); the Console compares it with the session's organization and user (`http.rs:367-379`, called from `session_source.rs:583`); an absent header passes | DCT:176-195 |
| G40 | `GET /.well-known/sinete`, exact and without a query, goes to the Vault with `Host` and `Accept` only: no cookie, no credentials. A cookie is dropped, not refused. `Set-Cookie` is hidden and the Vault's `Cache-Control` passes. Any other method, `HEAD` included, is `404` | alpha.8 `default.conf.template`, `$vault_discovery_route` and `@vault_discovery`; `test-startup.py`, `verify_discovery_to_vault` |
| G41 | The Vault gets the address of the TCP peer in `X-Sinete-Client-Address` on the login and machine routes. The client's own copy never arrives | alpha.8 `default.conf.template`, `@vault_machine`; pull request #109 (the correct address, and the login routes), `verify_client_address` |

Two things the gateway does that the README and the first draft of this plan did not say:

- The header allow-list exists only on the three Vault locations (`proxy_pass_request_headers off`, DCT:167,210,237). The Console location sets `Forwarded`, `X-Forwarded-*`, `X-Real-IP` and `Authorization` to empty and forwards every other header (DCT:176-195). For the Console it is a deny-list.
- The gateway presents no client certificate to the Console (`proxy_ssl_certificate` appears in `/a1`, `@vault_login` and `@vault_machine` only: DCT:162-165,205-208,232-235), the test fixture for the Console does not ask for one (`tls-fixture.js:14-18`), and the Console's listener is built with `with_no_client_auth()` (`crates/sinete-site/src/tls.rs:45`). The gateway verifies the Console; the Console trusts the network (the chart's NetworkPolicy admits only gateway pods to 7403: `templates/networkpolicy.yaml:34-45`).

Unverified, all not run: the NGINX defaults this configuration relies on: whether a request opens a new upstream connection (`proxy_http_version 1.1` without an `upstream keepalive`), `keepalive_timeout`, `send_timeout`, `proxy_read_timeout`, the header buffer limits, how `$http_origin` behaves with a repeated header.

### 2.3 What the Edge (`sinete edge`) does today

The edge is `sinete-portal`, started by `sinete edge` (`crates/sinete/src/main.rs:38-41`). Its crate doc calls it "the only process exposed to PCs and portals" (`crates/sinete-portal/src/lib.rs:1-2`).

- Without `[edge.proxy]` it runs only the health router and opens no database and no Vault channel (`crates/sinete/src/admin.rs:340-343`, `crates/sinete-portal/src/server.rs:51-70`, health `routes.rs:6-10`). With it, it requires `edge_services`, opens a pool as role `sinete_edge` and a gRPC channel to the Vault (`admin.rs:344-364`; the audit KEK it also read is gone in alpha.8).
- Its proxy listener is plain TCP into `accept_client` (`crates/sinete-portal/src/proxy/server.rs:158-181,187`). With mTLS it runs a rustls acceptor with a 30 s handshake limit (`server.rs:30,200-203`) and serves HTTP/1.1 only, answering `CONNECT` and refusing everything else with `405` (`server.rs:232-253`, `proxy/connect.rs:19-26`). The crate's `hyper` features are `http1` only (`crates/sinete-portal/Cargo.toml`).
- Its TLS configuration offers the ALPN names `sinete-edge` and `http/1.1`, asks for a device certificate and accepts a client without one (`allow_unauthenticated`); such a connection can read the block page but never opens a tunnel (`crates/sinete-portal/src/identity.rs:155-165,203-212`).
- Its secrets (chart, agent enabled): the database login, a gRPC identity, the listener certificate and key, the device CA and the **proxy CA private key** (`templates/runtime.yaml:32-39`, `templates/config.yaml:104-132`). `crates/sinete-portal/src/config.rs:171-172` calls the file key "development only: in production the CA key belongs in the vault or an HSM", yet the chart mounts it. So B1 (decision record line 45) and B17 (line 84) are targets, not facts about the edge today (`docs/adr/0012-deployment-responsibilities.md:58-61`).
- The tunnel keeps per-process state: `ChoiceStore`, a `Mutex<HashMap>` created in the proxy builder, keyed by device, session token and application ("a browser opens several tunnels to one portal", `crates/sinete-portal/src/proxy/builder.rs:111`, `proxy/chooser.rs:11-14,178-183`). The chart defaults the Edge to one replica (`values.yaml:79`) and does not say why; this is the reason I found.
- It records `source_ip` as the TCP peer's address (`proxy/connect.rs:71`); behind the gateway that is the gateway pod's.
- The tunnel is the outer TLS connection itself: after `CONNECT`, the agent's `TlsStream` carries the browser's inner TLS bytes (`crates/sinete-agent/src/portal/edge.rs:36-62` returns the `TlsStream<TcpStream>` after sending `CONNECT`), and the Edge runs the inner TLS over the upgraded stream (`proxy/tunnel.rs:124`). Nothing on this path sends bytes when the browser is silent. A search of `crates/sinete-agent/src/portal*` for keep-alive and ping found none.
- Connection limits: the portal and the Console have none; the Vault's gRPC accept loop has `MAX_CONNECTIONS = 1024` with a `Semaphore` (`crates/sinete-vault/src/server.rs:57,478`), and the custody listener has database permits (E8) and none on connections. (The first draft said there was no semaphore anywhere; that was wrong.)
- The server certificate is read once at start (`identity.rs:224-262`); there is no reload.

### 2.4 What the upstreams repeat themselves, and whom they trust

The Vault's custody listener (`crates/sinete-vault/src/custody/tls.rs`):

- Requires a client certificate from the configured CA on every connection (`tls.rs:76-87`, key `gateway_client_ca`, `custody/config.rs:44-47`), offers `h2` and `http/1.1` (`tls.rs:88`), and reads the certificate once at start (`custody/intake.rs:68-74`).
- Tells peers apart by one DNS name in the SAN: `sinete-custody-gateway` is `Peer::Gateway`, `sinete-custody-console` is `Peer::Console`; a certificate with both, or neither, is refused (`tls.rs:25-51`). `authorize_peer` allows a route only to its peer and answers `405` to `HEAD` (`custody/http.rs:130-148`).
- Route groups by peer (`custody/http.rs:77-128`): the gateway peer gets `/a1/upload*`, `POST /a1`, the login routes and the pairing routes; the Console peer gets `/a1/delete` and `/internal/login/*`; `/livez` and `/readyz` answer any recognized peer. The login and pairing routes are mounted only when `state.login.is_some()` (`http.rs:107-124`), which needs a policy file and a database.
- Repeats part of the fence itself. Browser routes: exact `Origin`, `Sec-Fetch-Site` not cross-site, declared length at most 32 KiB, rate budgets, a database permit (`login_http.rs:60,408-466`). Machine routes: no `Origin`, no `Cookie`, no cross-site fetch, exactly one `Content-Type` of `application/json`, 1 KiB (2 KiB on pairing start since alpha.8), 5 s body timeout, a permit (`login_pairing_http.rs:61,65,257-295`). Upload: 1 MiB bundle plus password, 15 s (`custody/http.rs:22-25`). It does not check `Host`, and reads no `Forwarded` or `X-Forwarded-*` header. Since alpha.8 it reads `X-Sinete-Client-Address`: each machine route has a budget of 120 requests per minute per address, the devices form has one for requests without a live session, and requests without a usable address share one budget (`custody/login_pairing_http.rs`, `Budgets` and `client_address`). It also stores the address with a pairing.
- Serves the discovery document, and answers `404` for it without `[vault.agent]` (`login_pairing_http.rs`, `discover`).

The Console (`crates/sinete-site`):

- Serves TLS with no client authentication, `h2` and `http/1.1` (`tls.rs:45,62`); the kubelet probes it over HTTPS on this same port (`templates/runtime.yaml:143-171`). It has no separate health listener; the Vault has one (`custody/config.rs:30-32`).
- Checks `Origin` (exact) and `Sec-Fetch-Site` on every `POST` and sets the page headers (`http.rs:189-282`, `auth.rs:118-175`).
- The request headers it reads, from the code and not only from a search: `Cookie` (`auth.rs:172`), `Origin` (`auth.rs:157`), `Sec-Fetch-Site` (`auth.rs:118-125`), `Accept` (`http.rs:280-300`), the body's `Content-Type` and `Content-Length` through the axum extractors and `DefaultBodyLimit`, and `X-Sinete-Workspace` (`http.rs:367-379`). The first draft missed the last one; dropping it would have disabled the stale-tab check without any failing test (F8).
- `GET /downloads/{platform}/{sha256}` streams a release asset of up to `MAX_ASSET_BYTES` = 256 MiB from disk in 64 KiB reads (`release_catalog.rs:17-18,284`).

### 2.5 Configuration today

- `sinete.toml` is one file; keys that several processes read are at the top level, `public_origin` among them; `[edge]` holds the health `listen`, `application_pack`, `[edge.vault]` and `[edge.proxy]` (`crates/sinete/src/settings.rs:1-16,74-103`; `crates/sinete-portal/src/config.rs:66-81`). Every table refuses unknown fields. `Config::finish` copies `public_origin` into the tables that need it (`settings.rs:134-145`) and `check_listeners` refuses two listeners on one address (`settings.rs:176-200`).
- Subcommands and scopes: `Cmd` in `crates/sinete/src/cli.rs:22-27`, `Scope` in `crates/sinete/src/scope.rs:20-25`; `sinete all` starts the children named in `run_all.rs:8-17`; a test fails when a command that starts a process does not call `before_start` with its scope (`scope.rs:5-9`, and the list at `main.rs:96`).
- The gateway is not configured by `sinete.toml`: `PUBLIC_HOST` and `PUBLIC_AUTHORITY` are derived from `public_origin` by the chart's helpers and by Compose (`templates/_helpers.tpl:14-24`, `deploy/custody-gateway/compose.yaml:10-14`), by hand in the lab.
- Servers read only `RUST_LOG`, `SINETE_CONFIG` and `SINETE_LOG_FORMAT` (`crates/sinete/tests/boundaries.rs:791,925-960`).
- Style guard: `crates/sinete/tests/style.rs` ratchets five rules over every workspace crate (no nested `use`, no items in non-leaf modules, no glob imports, no bare calls of imported free functions, lower-case hex literals). New code in this step must satisfy it without an allow-table entry.

### 2.6 What CI proves today

`ci.yml` job `test` runs `test-startup.py` (`:104-105`), which starts the real NGINX in Docker against a Node fixture and asserts the route fence, the header sets, the cookie handling, the ALPN split and device mTLS, and `test-render.sh` (`:106-115`). Job `smoke` runs `portal-smoke.mjs`: the real Vault, Console and Edge, a real NGINX from the repository's templates, the real agent and two software authenticators, through the one origin (`ci.yml:362-406`, `docs/ci.md:47,57-60`). The decision record's B24 ("not run by CI") is out of date (`docs/threat-model-v2.md:255`); the record gets a dated note in this pull request.

What the NGINX tests do not prove: hostile framing (no smuggling, slow-client or oversized-header test exists), timeouts, connection limits, certificate renewal, or behaviour on a real load balancer. The Console fixture ignores headers and echoes the request (`tls-fixture.js:14-18`).

### 2.7 What the libraries do, read at the locked versions

The front door and the upstreams share one HTTP stack: `hyper` 1.13.0 over `httparse` 1.10.1 (`Cargo.lock`), with `axum` 0.8.9 and `axum-server` 0.9.2 on the upstream side. What follows was read in the crates' source.

hyper server, request head (`hyper-1.13.0/src/proto/h1/role.rs`):

- The head is parsed by `httparse`; a method is accepted if it is a valid HTTP token (`:194`, `Method::from_bytes`), so `get` or `M-SEARCH` parse. The request target is limited to 65,534 bytes (`:34,190`). The default header count is 100 (`:31`), configurable with `max_headers`, and the head size is bounded by `max_buf_size`, default 8,192 + 4,096 x 100 bytes (`io.rs:23`), or by `max_header_size` if set (`server/conn/http1.rs:349-358`).
- Both `Content-Length` and `Transfer-Encoding: chunked`: not an error. A `Transfer-Encoding` after a `Content-Length` removes the `Content-Length` header (`role.rs:285-287`); a `Content-Length` after a `Transfer-Encoding` is skipped and never appended (`:297-299`); the request is served as chunked and `keep_alive` is set to false (`:359-361`). The service never sees a `Content-Length` in that case, so it cannot tell that both were sent.
- Repeated `Content-Length`: different values are an error (`:300-308`), equal values are merged and the later one is not appended (`:309-311`). A `Transfer-Encoding` whose final coding is not `chunked` is an error (`:354-357`).
- `Expect: 100-continue` is honoured only when the service starts reading the body and the body is not empty (`proto/h1/conn.rs:310-322`).
- A header read timer is armed whenever the connection waits for a request head (`conn.rs:217-235`), including the idle wait on a kept connection, and fires at `h1_header_read_timeout`, 30 s by default (`server/conn/http1.rs:253`); once armed it is not reset by arriving bytes (`conn.rs:224-231`). The builder needs a `Timer` for it to take effect, and an explicit `header_read_timeout` panics without one (`http1.rs:364`).
- The chunked body decoder rejects a chunk-size overflow (`decode.rs:268-276,359-364`), a bare line feed in a chunk extension (`:444-447`), a chunk-size line not ended by LF (`:467-480`), and more than 16 KiB of extension bytes (`:20,449-452`). It finds these while the body streams, after the head was handed to the service.
- A `Connection: close` request, HTTP/1.0 without keep-alive and a request with both framings set `keep_alive` false; hyper then answers with `Connection: close` (`role.rs:322-361`).
- The `Parts` of a finished connection can be taken with `without_shutdown` (`server/conn/http1.rs:183`). Unverified: that it returns after a complete response when keep-alive is off.

httparse (`httparse-1.10.1/src/lib.rs`):

- For requests the parser does not allow obsolete line folding or spaces before the colon (`:507-508`; the `allow_*` switches are for responses).
- A bare line feed is accepted: it ends the request head (`:1090,1113`) and the value of a header line (`:1208-1210`), and blank lines before the request line are skipped, a bare LF among them (`skip_empty_lines`, `:558-570`). So `GET / HTTP/1.1\nHost: x\n\n` is a complete head.
- Header values accept tab, space, 0x21 to 0x7e and 0x80 to 0xff; other control characters are an error (`:90-92`). Header names must be token characters (`:1105`). A `CR` not followed by `LF` is an error (`:1088`, `:1185`).
- The method must be a token, and lower-case letters are tokens (`is_method_token`, `:58-62,887-901`).

rustls server (`rustls-0.23.46/src`):

- `Acceptor` takes bytes with `read_tls` and yields `Accepted` once a whole ClientHello is parsed (`server/server_conn.rs:827,854,875`); `Accepted::client_hello()` exposes `server_name()` and `alpn()` (`:157,187,1023-1031`), and `into_connection(config)` continues with a chosen `ServerConfig` (`:1060`). `tokio-rustls`'s lazy acceptor consumes the bytes it reads (the review confirmed this), so to pass a connection on untouched the front door keeps its own copy of the bytes it fed the acceptor.
- ALPN: if the client offers ALPN, the server picks the first of its protocols that the client offers; if none matches and the server has protocols configured, the handshake fails with a fatal `no_application_protocol` alert (`server/hs.rs:98-121`). A client that offers no ALPN is served with none.
- A peer may send at most 32 `key_update` messages without receiving application data in between, then the connection fails with `TooManyKeyUpdateRequests` (`common_state.rs:1029-1055`, counter reset by `received_app_data`). This matters for the tunnel keep-alive (4.12).
- Each direction of a connection buffers at most `DEFAULT_BUFFER_LIMIT` = 64 KiB of TLS or plaintext data (`common_state.rs:1136`, used at `:88` and `conn.rs:846`).

## 3. Target for this step

### 3.1 Properties, stated so each can be tested

After the merge of the integration branch. Each names a test; section 7.3 maps every requirement of 2.2 and every property to its test.

- H1. The route table is data with one source of truth in `sinete-core`. A test in the Vault and one in the Console fail when that process serves a route the table sends it with a different method or shape, and when it serves a public route the table lacks (both directions, F6). Tests: `vault_serves_every_route_the_table_sends_it`, `vault_serves_no_gateway_route_missing_from_the_table`, `console_serves_every_route_the_table_sends_it`, `console_serves_no_public_route_missing_from_the_table`, `the_table_names_no_route_twice`.
- H2. Agreement with NGINX until it is deleted, in both directions, with every deviation a named exception with its reason (F6). Tests: `route_cases_agree_with_nginx` (Python, replays the case file), `nginx_maps_accept_only_routes_in_the_table` (reads the `map` regexes and probes them), `exceptions_are_current_and_have_reasons`.
- H3. What an upstream receives is exactly the route's header set, with `Host` from configuration, no repeated header, no empty optional header, and a target byte-identical to the one matched. The Console's set includes `X-Sinete-Workspace`, and a test in `sinete-site` fails when the front door's Console set lacks a request header the Console reads (F8). Tests: `upstream_sees_only_the_route_headers`, `upstream_target_is_the_matched_target`, `forged_forwarding_headers_never_arrive`, `the_vault_gets_the_peer_address`, `discovery_sends_only_host_and_accept`, `the_console_allow_list_covers_every_header_the_console_reads`, `a_stale_workspace_header_is_403_through_the_front_door`.
- H4. The front door validates each request head as raw bytes before `hyper` sees it, and re-serializes every request towards the upstream from the validated parts (F3, section 4.4). A byte-level matrix states the expected outcome of each input. A framing error found while a body streams closes the upstream connection and aborts the upstream request without a terminating chunk. Tests: `raw_head_matrix`, `seeded_mutations_never_pass_an_ambiguous_head`, `an_accepted_head_parses_the_same_in_hyper`, `a_bad_body_closes_the_upstream_connection`, `the_upstream_request_is_reframed`, and the fuzz targets of 4.10.
- H5. HTTP/1.1 only, on both sides. A client that offers only `h2` fails the handshake; `Upgrade` is never forwarded and a `101` from an upstream is never relayed. Tests: `h2_only_client_is_refused`, `upgrade_is_dropped_both_ways`.
- H6. TLS 1.2 and 1.3 only; one name, compared case-insensitively; another or no SNI gets no certificate. Tests: `tls_1_1_refused`, `unknown_sni_gets_no_certificate`, `no_sni_gets_no_certificate`, `sni_case_is_ignored`.
- H7. `sinete-edge` handling is G3 to G7, tested with a fixture that requires a device certificate. Tests: `sinete_edge_is_passed_untouched`, `sinete_edge_with_another_sni_goes_nowhere`, `sinete_edge_without_a_tunnel_is_closed`, `similar_alpn_goes_to_https`, `no_application_bytes_without_a_device_certificate`.
- H8. Slow clients and floods are bounded per route class (4.4), each bound a configuration value with a default and a test: handshake, ClientHello, head, body progress, write progress, upstream connect, upstream progress, class deadline, connections, requests in flight per class, head bytes and count. The download route has no total deadline (F9).
- H9. Every upstream connection is TLS with the CA and name configured for it, sends the SNI, and carries the front door's client certificate; the Console refuses a caller without it (F10). An upstream connection serves the requests of one client connection and is closed with it, never shared between client connections (F4). Tests: `upstream_presents_the_client_identity`, `upstream_receives_the_sni`, `wrong_upstream_ca_or_name_sends_no_request`, `the_console_refuses_a_caller_without_the_identity`, `an_upstream_connection_is_never_shared`.
- H10. The public certificate is reloaded without a restart; a bad file keeps the old one. Tests: `reload_swaps_the_certificate_for_new_connections`, `bad_files_keep_the_old_certificate`, `a_key_that_does_not_match_is_refused`, `reload_follows_a_directory_link_swap`.
- H11. No request URI, query, header or body is ever logged. Test: `refusals_log_no_request_data`, run with a capturing subscriber at TRACE for every target.
- H12. The front scope has no database login, no KEK, no CA key and no audit key (F2). The `sinete-front` crate depends on `sinete-core` and the HTTP and TLS stack only; the `front` scope refuses `[database]`, `[edge]`, `[edge_services]`, `[vault]` and `[console]` tables; the Deployment mounts none of those Secrets. Tests: `sinete_front_depends_only_on_core_and_the_stack`, `the_front_scope_refuses_other_tables`, `the_front_deployment_mounts_only_its_own_secrets`. The shipped binary still contains the other processes' code; the property is about what the process configures, opens and reads.
- H13. A platform may only pass TLS through to it. The front door has one traffic listener and it is TLS; the chart renders no Ingress or `HTTPRoute`. Tests: `the_front_door_has_one_traffic_listener_and_it_is_tls`, render test.
- H14. Host, authority and SNI come from `public_origin`; no second place states them. Test: `host_authority_and_sni_come_from_public_origin`.
- H15. Availability (F11): at least two replicas by default, a PodDisruptionBudget and anti-affinity, a drain with a deadline and a grace period sized to it; the front crate denies `unwrap_used`, `expect_used`, `panic`, `indexing_slicing` and `arithmetic_side_effects`. Tests: `shutdown_keeps_accepting_for_the_drain_delay`, `shutdown_finishes_requests_in_flight`, `shutdown_cuts_after_the_deadline`, render tests `the_front_deployment_has_two_replicas_a_budget_and_anti_affinity` and `the_grace_period_covers_the_drain`, and `clippy -D warnings` with the denies.
- H16. A memory budget per connection times the caps, and a container limit derived from it (F12). Test: `held_connections_stay_within_the_memory_budget`.
- H17. Observability (F14): counters by outcome and reason, one connection-level log line, rate-limited refusal logs, a warning before the certificate expires, readiness that does not fail near expiry. Tests: `counters_count_outcomes_and_reasons`, `one_connection_line_without_path_or_header`, `refusal_logs_are_rate_limited`, `expiry_warning_is_logged_ahead`, `readiness_stays_ok_near_expiry`.
- H18. The agent is unchanged (F20): no source file of the agent crates changes in this plan (S2, S6 and S7 edit the smoke script under `crates/sinete-agent/tests/`), so the alpha.8 agent works against the front door, discovery, pairing, portal list and tunnel included. Older agents are refused by the alpha.8 server already (G5). Tests: the existing `crates/sinete-agent/tests/tunnel.rs` and the portal tests with unchanged assertions, `sinete_edge_is_passed_untouched`, and `smoke` (the real agent, the real Edge, the front door) with unchanged assertions. An idle tunnel is closed by the front door's splice idle limit (`agent_idle_timeout_s`, 10 minutes as NGINX's `proxy_timeout` today), and the agent opens a new tunnel for the next `CONNECT` (`agent_idle_limit`).
- H19. The front door adds no third-party crate beyond the list of 4.2 (F18). Tests: `the_front_crate_uses_only_the_listed_third_party_crates`, `cargo deny check`.
- H20. After the merge, no configuration, chart value, Compose file, code or workflow names the removed inputs, and an old key is refused as unknown. Tests: the chart's unknown-value test (`ci/test-render.sh:63-81`, extended), settings tests, the Vault's `gateway_client_ca` refusal, `no_nginx_in_code_deploy_chart_workflows`.
- H21. Overload answers per class (F15): `429` with `Retry-After` on machine routes; `503` with `Retry-After` on the other classes. Tests: `machine_routes_answer_429_on_overload`, `other_routes_answer_503_on_overload`.
- H22. The download route streams past the page deadline (F9). Test: `a_download_streams_past_the_page_deadline`.

### 3.2 How this relates to A2, B1 and B17

A2 says "Public TLS and its certificate belong to the platform (Ingress or Gateway with cert-manager; a stock proxy in Compose ...). The code does not do ACME" (decision record line 28; `docs/adr/0012-deployment-responsibilities.md` decision 3). Plan 0002 drops the NGINX gateway on the same ground (`docs/plans/0002-single-chart.md:22,362`). This step reverses the part of A2 that says the platform ends TLS and keeps the part that says the code does no ACME: a certificate manager (cert-manager, or the operator) issues the public certificate and writes it to a Secret or a file; the front door reads and reloads it. Why: the study's three facts hold for every shared proxy, not only Cilium's: ending TLS in a proxy shared with other workloads puts session cookies and the PKCS#12 file with its password in clear there; passthrough routing is by SNI and never by ALPN; header filters remove named headers and cannot keep a set. The threat model already records "tokens, codes and the setup token are visible to the ingress" as the cost of platform termination (`docs/threat-model-v2.md:211,783-788`). With TLS ending in the product that cost goes away, and a platform's gateway sees ciphertext only. These are decisions F1, F2, F5 and F10 of part F. The owner is asked to confirm F5, that platform-terminated TLS stops being a supported layout, and F10 as part of this step; the record says so at the top of part F.

Why the NGINX gateway goes (F1): a security boundary of the product should be code the product tests, in one language; a platform should need nothing but a TCP load balancer or a passthrough route; and the deployment loses a second program with its own configuration language. Considered and rejected in F1: generating NGINX's maps from the typed table (it keeps NGINX and its language in the boundary), and a Rust L4 splitter in front of NGINX (two front programs instead of one).

B1 and the exceptions of C5: the front scope holds the public certificate's private key and the client key it presents to the Console and the Vault. C5 allows the first only "when the Vault terminates public TLS itself on a VPS"; after this step it is a standing exception on every installation, and the record says so (F2). It holds no KEK, no CA key, no audit key and no database credential. These are the two secrets the NGINX pods hold today. The tunnel keeps everything B1 forbids it today (2.3); this step does not change that and does not try to: that is the step that moves the tunnel behind the socket.

B17: the front scope has no database access, so it is the first form of the exposed part in B17's sense (F2). The tunnel keeps its `sinete_edge` role and its ledger writes. Neither step depends on the other.

### 3.3 Not in this step, and which step owns it

- The Vault's split into an exposed part and a key part, the Unix socket and B6: the plain HTTPS and socket step. `sinete front` is the exposed part for browsers only.
- The protocol's own routes (`/.well-known/` beyond the discovery document of alpha.8, `/api/`, `/vault/`, WebSocket tunnel, DPoP), removal of ALPN `sinete-edge` and device mTLS (A3): the protocol and agent steps. The table has no row for them; adding one is one line and one test case. `/vault/` stays reserved and returns `404` (G13).
- Moving the tunnel behind the Vault and removing its database role and its CA key (B1, B17): the socket step. Sharing the tunnel's per-process state (`ChoiceStore`) so the tunnel can have replicas: its own step; the tunnel stays at one replica.
- Tenant resolution by host (C4), per-tenant limits: tenancy step. The front door has one origin.
- ACME. The certificate comes from a file.
- PROXY protocol. An NLB with proxy protocol enabled would put a PROXY header before the ClientHello and the front door's ClientHello read would refuse it. Not supported; the README says so.
- A TLS certificate shared between the public listener and the tunnel listener. They are two certificates for one name today and stay so.
- Renaming the client certificate name `sinete-custody-gateway` (4.8, open question 3).

### 3.4 The entry path across plans, in order (F21)

What the front of the product is at each step, and which plan owns it, so nothing is built twice. Steps after this plan are named by the decisions that define them; none has a plan yet except plan 0002 (the chart), reconciled below.

| Step | The front of the product | Adds | Deletes | What an operator changes | Owner |
|---|---|---|---|---|---|
| Today (alpha.8) | The NGINX gateway: TLS ends there, route fence in 12 `map` tables, `stream` split by ALPN to the Edge; the Console trusts the network | nothing | nothing | nothing | the shipped templates (`deploy/custody-gateway`) |
| Plan 0004 | `sinete front`: TLS ends there, typed route table, raw-head validator, mTLS to the Console and the Vault; the tunnel is spliced by ALPN `sinete-edge` with device mTLS, unchanged; the Console authenticates the front door | crate `sinete-front`, the route table in `sinete-core`, the `front` Deployment, the Console's `client_ca` and health listener | NGINX, its templates and test, the gateway Deployment and Compose service, `test_gateway_origin.py` | reuse the three gateway Secrets, add the Console's client CA, Compose key ownership 65532, renamed values and directory, TLS must be passed through by the platform | this plan |
| Protocol and agent step (A3, A1, the protocol draft) | the tunnel moves to the origin's own routes (WebSocket on the protocol's paths, DPoP), ALPN `sinete-edge` and device mTLS go; the tunnel gets its heartbeat (ping every 20 s, close after 60 s, `docs/threat-model-v2.md:378`) | table rows for the protocol's routes (one line and one test case each) | the splice, `[front.tunnel]`, the ClientHello read for ALPN, the device CA and the tunnel's listener certificate and Secrets; agents of the old shape (clients must be current, P8) | replace the agents, retire the device CA | the protocol and agent plan (not written) |
| B1 and B17 (exposed part and key part of the Vault) | the front scope and the tunnel's recording become the exposed part, with no database; the key part holds the credentials and answers over the socket | the socket and the key part; the tunnel's ledger writes go through it | the tunnel's `sinete_edge` database role and its CA key (its audit key went in alpha.8) | the Pod gains the second container or split mode (A4), database roles change (B18) | the socket plan (not written) |
| Tenancy by host (C4, A8) | the front door resolves the tenant by `Host` and SNI through the key part (cached at most 60 s) instead of one `public_origin` | the resolver, per-tenant limits, a generic 503 for unknown hosts | the single-origin assumption of the certificate resolver and the `Host` check | host names and certificates per tenant | the tenancy plan (not written) |

"Platform ends TLS" is reconsidered at the A3 step, not before. This plan removes it as a supported layout for three reasons (3.2): cookies and the PKCS#12 password in a shared proxy, no routing by ALPN, and header filters that cannot keep a set. When the tunnel moves to the origin's own routes the second reason is gone; the first remains until the PKCS#12 and its password reach the server only as ciphertext (B4), and the third until the owner accepts what an HTTP gateway's filters can express. The decision then is the owner's, with the pilot's and the A3 step's findings.

Plan 0002 (the single chart) conflicts with this plan where it removes the gateway and leaves public TLS to the platform. This document does not edit it. Its own revision should amend these places, which were opened for this plan:

- the goal at `docs/plans/0002-single-chart.md:22`, "no gateway": it becomes "no NGINX; a `front` Deployment of the Sinete image (plan 0004) until the exposed part exists, which it then becomes";
- the Secret table at `:84-90,99`: `gatewayPublicTls` stays an operator-provided `kubernetes.io/tls` Secret, but a Sinete container (`front`) mounts it, so the sentence "no Sinete container mounts" public TLS is wrong until A3 and the platform may no longer end TLS;
- the values at `:287-309` and the templates at `:351-353`: `ingress.*`, `gatewayApi.*`, `ingress.yaml` and `httproute.yaml` give way to `front.service` (`LoadBalancer` or `ClusterIP`), `front.replicas`, `front.resources` and a documented `TLSRoute` passthrough example; `certificate.yaml` stays and issues the Secret the front reads (its `enabled` key no longer hangs under `ingress.tls`); `networkPolicy.ingressFrom` (`:309,472`) becomes the front's `sourceCidrs` or the front pods;
- `:362`, "Dropped: the NGINX gateway": NGINX is dropped, a front Deployment is kept;
- `:442` and `:687-689`: the cut-over step creates no Ingress or `HTTPRoute`; it points DNS or the load balancer at the `front` Service, and the certificate comes from a `Certificate` object, not from an Ingress;
- `:553-554`, the customisation table: the Ingress class and Gateway API rows are replaced by the Service type and the `TLSRoute` example.

When the B1 and B17 step is planned, the `front` Deployment and the exposed part merge, and the amendments above are revisited.

## 4. Design

### 4.1 Where the code runs

The front role is `sinete front` (F2): its own subcommand (`Cmd::Front` in `crates/sinete/src/cli.rs`, `Scope::Front` in `scope.rs`, one more entry in the list of start commands the scope test checks, `main.rs:96`), its own Deployment, its own top-level table `[front]` in `sinete.toml`, and no part of `sinete all` (`run_all.rs:17` is not changed: a single container runs the Vault, the Console and the Edge; the front door is a separate container, in Compose too, as the gateway is today). It replaces the gateway Deployment one for one: gateway, Console, Vault and the optional tunnel (`edge`). The tunnel keeps its role and its name.

Its code is a new crate, `sinete-front` (AGPL-3.0-only), with these workspace edges and no others: `sinete-front -> sinete-core` and `sinete -> sinete-front` (two lines in `ALLOWED_EDGES`, `crates/sinete/tests/boundaries.rs:38-64`, and the crate in the workspace `default-members`, `Cargo.toml:6-17`). Why a crate and not a module of `sinete-portal`: `sinete-portal` links `sinete-db`, `sqlx` and the CA code (`crates/sinete-portal/Cargo.toml`), so a source scan over one directory of it would prove little; a crate whose manifest cannot name a database, KEK or CA type makes H12 a compile-time fact (the review's finding 14). The first draft rejected a separate subcommand for needing "a crate and edges"; a subcommand needs neither, and the crate is chosen here for the property above, not out of necessity (open question 13). The front crate takes the route table from `sinete-core`, the one place the Vault, the Console and the front door can all read.

Why not inside the tunnel's process (the first draft's reasons stand, now a decision, F2): the tunnel is stateful and has one replica (`ChoiceStore`, 2.3), the gateway has two; the tunnel holds a database login and a CA key; `panic = "abort"` in the release profile (`Cargo.toml:144-148`) would let a panic in the public parser end the tunnels; and without the agent there is no tunnel at all. It becomes reasonable when the tunnel has no per-process state and no database.

How the front door passes `sinete-edge` on: it reads the ClientHello bytes into its own buffer, decides by ALPN and SNI through rustls's `Acceptor` (section 4.3), dials the configured tunnel address, writes the buffered bytes and then copies both ways without looking at them. That keeps G3 to G5: the device handshake ends in the tunnel, with its own certificate and its own device CA.

Alternatives, answered:

| Alternative | Verdict | Reasons from the code and the record |
|---|---|---|
| The Vault ends TLS itself (the study's end state) | No, not in this step | The custody listener requires a client certificate on every connection and is a private mTLS listener (`custody/tls.rs:76-87`); it would need a second, public listener. The Vault holds the KEK (`custody/config.rs:38`) and since plan 0003 the login code and a database pool; A4 and B1 want the part that faces the internet to hold none of that. It would also have to proxy the Console's pages (a new outbound client in the Vault, where `boundaries.rs:570-577` allows one HTTP client builder) and splice `sinete-edge`. The study's recommendation fits the future exposed/key split (A4); today it would put the KEK holder behind the public parser. The front scope is what A4 calls the exposed part, so the table moves with it later |
| A new fourth process only for the front door | This is the chosen shape, as its own subcommand and crate | See above. It adds no Deployment beyond today's (it replaces the gateway) |
| The front door inside the tunnel's process | No, for now | Reasons above |
| Keep NGINX as an optional mode, or ship NGINX one more release as the rollback | No | P9: no second path. One release and no selector (F5): NGINX exists only on the integration branch, as the subject of the agreement tests, until the last slice deletes it. The rollback is the previous release |
| Generate NGINX's maps from the typed table; or a Rust L4 splitter in front of NGINX | No (F1) | Keeps NGINX and its configuration language in the security boundary; the second means two front programs. The owner chose one product-owned boundary |
| The platform's HTTP gateway ends TLS (`HTTPRoute`, `BackendTLSPolicy`) | No, not supported | The study's three facts. Section 4.14 says what is and is not defended when someone does it anyway |
| The Console or the Vault enforces the whole fence behind a TCP splitter | No | The Console holds a database login, so it would be the exposed process |
| A mature proxy library for the HTTP framing (for example `pingora`) | No (F18) | A second HTTP stack next to hyper, which both upstreams run on; see 4.2 |

### 4.2 Libraries (F18)

The front door is built on the stack the workspace already runs on and adds no third-party crate to the product's dependency graph (F18: the owner's rule is to use the tokio stack and only solid libraries that fit together). The one change to the manifests is that `httparse` becomes a direct dependency: it is already in `Cargo.lock` at 1.10.1 (it is hyper's parser), it passes `cargo deny check` today for that reason (license `MIT OR Apache-2.0`, both in `deny.toml`'s allowed list), and it is declared once in the root `[workspace.dependencies]` (`httparse = "1.10.1"`, default features) and used as `httparse.workspace = true`. Versions below are those in `Cargo.lock`.

Used, and why:

| Crate | Locked | Why |
|---|---|---|
| `tokio` | 1.54.1 | the runtime, sockets, timers, tasks; the workspace's own |
| `hyper` | 1.13.0 | the HTTP/1 server connection (after validation) and the HTTP/1 client connection towards the upstreams, used directly, with no framework above it. Features `http1`, `server`, `client`, which the portal already enables (`crates/sinete-portal/Cargo.toml`) |
| `hyper-util` | 0.1.21 | `TokioIo` and `TokioTimer` only, as the portal uses them; not its legacy client or pool (no pooling, F4) |
| `http`, `http-body-util`, `bytes` | 1.5.0, 0.1.5, 1.12.2 | the types hyper uses; body wrappers for limits and progress timeouts |
| `rustls`, `tokio-rustls`, `aws-lc-rs` | 0.23.46, 0.26.6, 1.19.0 | the one TLS stack: server (public listener) and client (upstream mTLS); the ClientHello is read with rustls's own `Acceptor` (2.7); crypto through `aws-lc-rs` as AGENTS.md requires |
| `rustls-pki-types` | 1.16.0 | PEM loading, as `identity.rs` does |
| `httparse` | 1.10.1 | the raw-head validator (4.4); the parser hyper itself uses |
| `tracing` | 0.1.44 | logs; counters are hand-written atomics (4.11) |
| `serde`, `toml`, `thiserror`, `zeroize` | workspace | configuration with `deny_unknown_fields`, errors, key bytes cleared after use (as `custody/tls.rs` does) |
| `sinete-core` | workspace | the route table |
| `rcgen` and tokio test features | workspace (dev) | test certificates and sockets, as `custody/tests.rs` does |

What sharing `httparse` with hyper does and does not give. The validator and hyper parse a head with the same function at the same version and the same request configuration (strict: no folding, no space before the colon, `httparse-1.10.1/src/lib.rs:507-508`; hyper uses its default parser configuration, `server/conn/http1.rs:241`), so a head the validator accepts is parsed by hyper into the same method, target, version and header list, and the Console and the Vault (axum on hyper) read it the same way. It does not give: agreement about what hyper does after httparse (the `Content-Length` and `Transfer-Encoding` rules of `role.rs:283-361`, `http::Uri` parsing, `HeaderMap` handling), so the validator enforces those rules itself on the raw bytes; independence (a bug in httparse is shared by the validator and every upstream, so there is no second opinion on it, and a differential check against a second parser is what F18 excludes); or protection against a second parser in front of the front door (4.14).

Considered and left out:

| Crate | Why left out |
|---|---|
| `axum`, `tower`, `tower-http` | the front door has no routing framework to feed: the table is its router. `tower` is a dev-dependency of the portal only (`crates/sinete-portal/Cargo.toml`), so no layer exists to reuse; limits are written directly |
| `axum-server` | F18; it serves the Console and Vault listeners, not a connection the front door must inspect first |
| `reqwest` | F18; it is the client the Vault's fetch guard builds (`boundaries.rs:570-577`) and hides the connection control (one connection per client connection, own TLS config, no pooling) the front door needs |
| `hyper-util` legacy client and pool | connection reuse across clients is excluded (F4) |
| `h2` and hyper's `http2` | HTTP/2 is not spoken (H5) |
| `arc-swap` (1.9.5, in the lock file through another crate, not a workspace dependency) | `std::sync::RwLock<Arc<_>>` is enough for the certificate swap; it would be a new direct dependency |
| `socket2` (0.6.5, in the lock file) | would be needed to tune TCP keep-alive; no TCP keep-alive tuning is done in this step (4.12). I did not open tokio's socket API to see whether it exposes tuning (Unverified) |
| `notify` and other file watchers | a new crate; the certificate is polled (4.3.2) |
| `governor` and other rate-limit crates; `metrics` and `prometheus` crates | new crates; the counters and the refusal-log limiter are a few atomics and one token bucket (4.11) |
| `rustls-pemfile` | superseded by `rustls-pki-types`' PEM support, which the portal already uses |
| `openssl`, `native-tls`, `ring` | a second TLS implementation; `openssl` and `ring` are banned by `deny.toml` |
| `pin-project-lite` | the I/O wrappers require `Unpin` inner streams (a `TcpStream` or a `TlsStream` is) and use `Pin::new`, so no projection crate or `unsafe` is needed |
| A proxy library such as `pingora` | a second HTTP stack and a second TLS integration next to hyper and rustls |
| `libfuzzer-sys`, `arbitrary`, `cargo-fuzz` | coverage-guided fuzzing needs them. They live in a separate `fuzz/` directory outside the workspace (4.10), so they never enter the product's graph, `cargo deny` or the front crate; the in-workspace seeded-mutation test needs no crate. Whether this reading of F18 is acceptable is open question 11 |

The test `the_front_crate_uses_only_the_listed_third_party_crates` reads `cargo metadata` (as `boundaries.rs` does for workspace edges) and fails when `sinete-front` names a crate outside the first table.

### 4.3 Listener, TLS and ALPN

One public listener, `[front] listen`, TCP, default `127.0.0.1:8443`; the chart sets `0.0.0.0:8443` (a non-root container cannot bind 443, as today). An IPv6 or dual-stack address such as `[::]:8443` is a valid value; `check_listeners` treats an unspecified address as a clash with any address on the same port, `[::]` against `0.0.0.0` included (`same_listener`, alpha.8 `settings.rs:208-214`), and S5 adds a test for it. A single accept loop; a connection permit is taken before anything is read.

Per connection:

1. Take a permit (4.10). No permit: close at once, without reading.
2. Read the TLS records of the ClientHello into a buffer of at most 16,384 + 5 bytes, within `client_hello_timeout` (default 10 s, G6; the Cilium passthrough listener closes silent connections at 15 s, `musa-k8s-cilium-envoy-review.md`, so the front door's limit is shorter). Feed a rustls `Acceptor` from a copy (`read_tls`, `accept`, `server/server_conn.rs:854,875`); it parses the ClientHello with rustls's own parser and gives `server_name()` and `alpn()` (`:157,187`). A first byte that is not a TLS handshake record, an oversize record or a timeout closes the connection with no reply. A health probe that connects and closes sends no byte: an EOF before the first byte is counted as `probe` and is neither logged nor an error.
3. Decide, in this order:
   - the ALPN list contains the whole token `sinete-edge` (exact bytes, not a prefix): if the lower-cased SNI is the origin's host and `[front.tunnel]` is configured, splice (4.3.1); otherwise close with no reply (G3, G4, G7);
   - otherwise terminate TLS as HTTPS: the buffered bytes are replayed first by a small reader, then the socket (`into_connection`, `:1060`).
4. The HTTPS `ServerConfig` has no client authentication, ALPN `["http/1.1"]` only, TLS 1.2 and 1.3 from rustls's safe defaults with the `aws-lc-rs` provider (as `identity.rs:209` and `custody/tls.rs:68` already do), no session-ticket key shared across replicas (a resumption on another replica is a full handshake), and a certificate resolver that returns the certificate only when the lower-cased SNI equals the origin's host and otherwise returns none, which fails the handshake (G1, G2). A client that offers no ALPN is served as HTTP/1.1. A client that offers only `h2` fails with a fatal `no_application_protocol` alert, by rustls's rule (`server/hs.rs:98-121`): exception E-H2, a change from NGINX, which serves it HTTP/1.1; browsers always offer `http/1.1` as well. TLS parity beyond the version range (cipher list, curves, tickets) is exception E-TLS: rustls's defaults are in force and nothing is configured to match OpenSSL.

The first draft listed "the Edge's TLS no longer asks every client for a device certificate" as an improvement. Today browsers never reach the Edge listener, because NGINX's HTTPS server asks for no client certificate (DCT:121-125), so it is an improvement only over the rejected merged design.

#### 4.3.1 Splice

- The target is the configured `[front.tunnel] address`, fixed in configuration. The SNI never selects a destination.
- Dial limit 5 s, resolved with the 10-second cache of 4.7 (G6, G23). The buffered ClientHello is written first, then bytes are copied both ways with an idle limit between bytes (default 10 minutes, G6, as NGINX's `proxy_timeout` today). An idle tunnel is closed at that limit and the agent opens a new one; no heartbeat is added (4.12).
- Half-close: when one side ends, the front door shuts down the write side of the other and keeps draining it for at most `splice_linger` (default 5 s), then closes both. The first draft held the permit up to the idle limit after a FIN; this releases it within seconds.
- It has its own connection permits (4.10), so a flood of agent connections cannot take the HTTPS permits and the reverse.

#### 4.3.2 Certificate reload

- The certificate and key files are read at start; failing to read, parse or match them (rustls's `CertifiedKey` consistency check) stops the process before it listens (G28).
- A task re-reads both files every 30 s (`reload_interval`, a polling value), builds a new `CertifiedKey` and swaps it into the resolver (`RwLock<Arc<CertifiedKey>>`). A read that fails, a pair that does not match, or a certificate whose names do not include the origin's host keeps the old one and logs one line without file contents. New connections get the new certificate; open connections are not touched. Kubernetes updates a projected Secret by swapping a directory link, so a pair read through one directory is consistent; on a plain file layout a torn read fails the match and the next tick succeeds. Unverified: the swap latency of a projected Secret. The test rewrites files and swaps a directory link; it does not exercise cert-manager.
- This replaces the chart's reliance on a rollout when the public Secret changes (`secretRevision`, `templates/runtime.yaml:98`). The client certificate and the upstream CAs are read once at start and change with a rollout, as the Vault's and the Console's do (`custody/intake.rs:68-74`).

### 4.4 HTTP: the head validator, re-serialization and the bounds

The first draft rested on "hyper refuses ambiguous framing". It does not (2.7): hyper merges or drops a `Content-Length` next to `Transfer-Encoding`, accepts a bare line feed, accepts any token as a method, and finds a bad chunk only while the body streams. The front door therefore does not rely on the library to refuse anything (F3).

Per request, on a client connection:

1. Read the head itself, into a buffer of at most `max_head_bytes` (default 16,384) within `head_timeout` (default 10 s from accept). The read loop calls `httparse::Request::parse` after each read and stops at `Complete` or at the cap (`431` over the cap; `414` when the request line alone exceeds `max_target_bytes`, default 8,192).
2. Validate the raw bytes, in this order, each failure being `400` and a closed connection with no further read:
   - the first byte is an upper-case ASCII letter (no leading blank lines, which httparse skips, `lib.rs:558-570`) and the method is upper-case letters only (G9);
   - the version is `HTTP/1.1` or `HTTP/1.0`;
   - every `LF` in the head is preceded by `CR` and every `CR` is followed by `LF` (httparse accepts a bare `LF`, `:1090,1113,1208-1210`);
   - the target is origin-form: it starts with `/`, has no scheme or authority and no byte outside the characters httparse's URI map allows; `*`, absolute-form and `CONNECT` are refused (G9);
   - no obsolete folding and no space before the colon (httparse already refuses both; the validator keeps a test so a library change cannot reopen them);
   - the header count is at most `max_headers` (default 64);
   - singletons appear at most once: `Host`, `Content-Type`, `Content-Length`, `Origin`, `Sec-Fetch-Site`, `Accept`, `Authorization`, `Cookie`, `Transfer-Encoding`, `X-Sinete-Workspace`;
   - at most one `Content-Length`, digits only, no `Content-Length` together with `Transfer-Encoding`, and a `Transfer-Encoding` whose value is exactly `chunked` (case-insensitive) and nothing else (F3);
   - HTTP/1.1 has a `Host` header (G8; on HTTP/1.0 a missing `Host` is the `421` of step 3);
   - no `Transfer-Encoding` on HTTP/1.0: hyper refuses it (`role.rs:280-283`), so accepting it here would break the rule that hyper parses every accepted head;
   - `GET` and `HEAD` carry no body (G10);
   - no control characters in names or values other than horizontal tab (httparse already enforces this for values, `:90-92`; the validator keeps the test).
3. Check `Host`, match the route on the validated method and target, then check the machine-route `Cookie`, the media type and the declared length, in the order of 4.6.
4. Hand the validated head to hyper: the head bytes are replayed, followed by what the socket delivers, to a one-request hyper server connection (`keep_alive(false)`, a `TokioTimer`, `header_read_timeout` set above the validator's so the library's timer never preempts it). hyper parses the same bytes with the same parser and reaches the same result, and decodes the body (Content-Length or chunked, with the decoder checks of 2.7). A chunk-framing error, an overflow or a body that ends short makes the body stream fail: the front door closes the upstream connection and aborts the upstream request without a terminating chunk, and closes the client connection. It does not claim that nothing reached the upstream: the upstream received the head and part of the body.
5. Re-serialize: the upstream request is built from the validated parts (method, the matched target taken as the raw `path_and_query` bytes, the route's headers, a body stream with the declared length or chunked chosen by the front door), written by hyper's client connection. Client bytes are never forwarded as bytes.
6. One request per client connection: the response carries `Connection: close` (hyper does this when keep-alive is off, `role.rs:322-361`), then the connection closes. This is the price of validating every head before the library sees it: with keep-alive hyper would read the next head itself, and the only way to validate it first would be to track request boundaries, which means decoding the chunked framing a second time. The cost is a TLS handshake per request from browsers (a page and its assets use several connections); within a replica TLS 1.3 resumption removes the public-key part of it (rustls's `Ticketer`, `crypto/aws_lc_rs/ticketer.rs:24`; Unverified: wiring and effect). Pipelining is not possible and requests per connection is 1, so the cap F12 asks for is met by construction, and the idle keep-alive timer of the first draft does not exist. Open question 7 asks whether the owner prefers to pay for keep-alive with a second chunk decoder.

The raw-input matrix is part of the slice that adds the validator (S3). The plan lists the rows it must contain: bare LF at the request line, at a header line and at the head end; leading blank lines; CR not followed by LF; `Content-Length` twice with equal and with different values; `Content-Length` before and after `Transfer-Encoding`; `Transfer-Encoding: chunked, gzip`, `gzip, chunked`, `Chunked`, `xchunked`; `Transfer-Encoding: chunked` on HTTP/1.0; space before the colon; obsolete fold; a header name with a space, with a control character, empty; a value with NUL, CR, DEL; a request line with two spaces, with a tab; a target with a raw non-ASCII byte, a space, `#`; absolute-form, `*`, `CONNECT host:443`; `get / HTTP/1.1`; `HTTP/1.2`, `HTTP/2.0`; `Host` twice; a head of exactly the cap and one byte over; 65 headers; a request line over `max_target_bytes`; a chunk size of 17 hex digits, a chunk extension with a bare LF, a chunk-size line ended by LF alone, a body shorter than `Content-Length`, a body longer than the limit while chunked. Each row states the expected status or abort as measured, not as assumed.

Bounds, per class. NGINX values are from 2.2 (not run where marked); "library" says what hyper gives (2.7); the front door writes the rest. All defaults are proposals (open question 9).

| Bound | NGINX today | Library | Design (default) |
|---|---|---|---|
| TLS handshake | bounded by the http hop's header timeout (not run) | none | `handshake_timeout` 10 s |
| ClientHello (splice and HTTPS) | 10 s | n/a | `client_hello_timeout` 10 s |
| Request head | `client_header_timeout` 10 s | `header_read_timeout`, armed whenever a head is awaited, 30 s default (`conn.rs:217-235`) | the validator's own read, `head_timeout` 10 s; hyper's timer set longer |
| Request body | `client_body_timeout` 15 s between reads | none | a body wrapper fails the request when no frame arrives for `body_progress_timeout`, 15 s |
| Response write | `send_timeout` default 60 s (not run) | none | an I/O wrapper fails the connection after `write_progress_timeout` 60 s without progress |
| Total time of a request | none | none | `deadline` by class: pages and login 60 s, machine and discovery 15 s, upload 120 s, **downloads none** (F9) |
| Downloads (`/downloads/{platform}/{sha256}`, up to 256 MiB, 2.4) | none | none | no total deadline; the write and upstream progress timeouts apply. 256 MiB inside 60 s needs about 34 Mbit/s, which is what the first draft would have required |
| Head bytes and count | `large_client_header_buffers` 4 x 8 KiB (not run) | `max_buf_size` 417,792 B, 100 headers (`io.rs:23`, `role.rs:31`) | `max_head_bytes` 16,384, `max_headers` 64, `max_target_bytes` 8,192; `431`, `414` |
| Connections | 256 slots in one worker | none | `max_https_connections`, `max_agent_connections` (4.10) |
| Upstream connect | not set (default 60 s, not run) | none | `upstream_connect_timeout` 5 s |
| Upstream response | `proxy_read_timeout` default 60 s (not run) | none | `upstream_progress_timeout` 60 s between reads |
| Requests per connection, connection lifetime | `keepalive_requests`, `keepalive_time` defaults (not run) | n/a | 1 request per connection, so the lifetime is bounded by the class deadline |

Nothing bounds the rate of complete handshakes that close at once; NGINX did not either. A client can use CPU with them until the permits (or the platform's own limits) say no. Stated, not fixed, in this step.

Front-generated responses have no body, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Connection: close` and no `Server` header. The empty body is deliberate: browsers show a blank page for `404`, `421` and `413`, and nothing from an upstream is echoed. NGINX's pages say "nginx" even with `server_tokens off`; these say nothing.

### 4.5 Agreement with NGINX, both directions, and the exceptions (F6)

Until the last slice, NGINX and the front door coexist on the branch and are checked against each other:

- A case file, `deploy/custody-gateway/route-cases.json`, is generated from the table: every route, and every mutation of it (trailing slash, upper case, `%2F`, `%75`, `//`, `/../`, a repeated query, an extra query, another method, `HEAD`, lower-case and odd methods, another media type, a `Cookie`, `Host` case). A Rust test fails when the committed file is not what the table generates, and prints how to regenerate it. `test-startup.py` replays the file against NGINX; `crates/sinete-front/tests/` replays it against the front door.
- A second test, `nginx_maps_accept_only_routes_in_the_table`, reads the `map` regexes of `default.conf.template` and generates probes from them (a small reader of the template's own forms enumerates the regex alternatives; the corpus also includes `REMOVED_ROUTES` and `NEAR_MISSES` of `test-startup.py` and the `smoke.sh` list, G37). Every route NGINX accepts must be in the table, so a route added only to a regex fails.
- `deploy/custody-gateway/route-exceptions.json` lists every deliberate difference with its reason; the test fails on an unlisted difference and on a listed one that no longer differs. The exceptions known today: E-H2 (h2-only clients fail the handshake), E-SNI and E-HOST (lower-cased comparison, a trailing dot refused), E-MEDIA (the colon quirk is not copied), E-DEPTH (no verify depth), E-TLS (rustls defaults), E-FRAMING (the raw-head rules of 4.4 refuse forms NGINX may pass, such as a bare LF, a repeated singleton header, a lower-case method), E-HEADERS (the Console receives an allow-list), E-BODY (empty error bodies), E-COOKIE (an empty `Cookie` header on a machine route is refused, E12), E-RESOLVE (no balancing across records), E-ORDER (a request that fails two checks may get the status of the other one, 4.6), E-LENGTH (3 KiB on the machine routes for a declared length too, where NGINX lets 32 KiB through, G15).
- The Vault and the Console tests read the table in both directions (H1). The Vault test needs a Vault router with login configured (`custody/http.rs:107-124` mounts the login routes only with a policy and a database), so it runs where `DATABASE_URL` is set, which CI provides (`ci.yml:64-90`); where it is unset it skips only as the repository rule allows.
- A test in `boundaries.rs`, `upstreams_read_only_their_class_headers`, fails when the Vault or the Console reads a request header outside the set the table gives its class, so the front door's scrubbing is not the only guard: a later upstream that starts to read `X-Forwarded-For` would otherwise find none.

The route table is placed in `sinete-core`, the lowest crate, which therefore knows the Console's page paths. A11 says lower modules never know upper ones. It is data, in an Apache-2.0 crate every user already depends on, so it works; it is a layering exception, and open question 4 says so.

### 4.6 The route table

One table in `sinete-core`, module `routes`, plain data, no I/O, no `http` types.

```text
Route {
    id:         &'static str,          // appears in logs and tests, never a URI
    methods:    &'static [Method],     // exact; HEAD only where listed
    path:       &'static [Segment],    // Lit(..) | HexUuid | Uuid | Token{min,max} | Digest64 | Platform
    query:      Query,                 // None | Any | Notice(["approved","revoked","revoked_own","released","invalid"])
    media:      Media,                 // None | Octet | Json | Form | JsonOrForm, plus allow_empty_body
    body_max:   u32,                   // bytes; GET and HEAD never carry one
    class:      Class,                 // Upload | Login | Machine | Discovery | Page | Download
    upstream:   Upstream,              // Vault | Console
    cookie:     Cookie,                // Forward | Drop | Refuse403
    set_cookie: SetCookie,             // Pass | Hide
}
```

The matcher is a pure function of the method and the raw target. It never decodes, never normalizes, never trims a trailing slash and compares path bytes as sent (G11). `HexUuid` is `[0-9A-Fa-f-]+` (DCT:36,52,57); `Uuid` is the 8-4-4-4-12 form (DCT:53); `Token` is the 22 to 1400 base64url characters of passkey proposals (DCT:54); `Digest64` is 64 lower-case hex characters and `Platform` is `[a-z0-9_-]+` (DCT:51). A Console extractor decodes (`Path<(String, String)>` on `/downloads/{platform}/{sha256}`, `downloads.rs:25-29`), so the front's grammar for that route stays strictly narrower than the extractor's. Rows, corrected to what the templates say (F7):

| Class | Routes (method, raw path) | Query | Media, body, notes |
|---|---|---|---|
| Upload (Vault) | `GET /a1/upload`, `GET /a1/upload.css`, `GET /a1/upload.js`; `POST /a1` | none | `POST`: exactly `application/octet-stream`, 1,049,602 bytes; headers Upload; `Cookie` dropped; `Set-Cookie` hidden |
| Login (Vault) | `POST /auth/oidc/login`, `POST /auth/oidc/reauth`, `POST /auth/logout`; `GET /auth/oidc/callback`; `POST /admin/users/{HexUuid}/disable`; `POST /account/passkeys/start`, `POST /account/passkeys`; `POST /devices` | only the callback takes one (any) | JSON or form or no body (`/devices` and `disable`: form or none; `/account/passkeys`: JSON only; `/account/passkeys/start`: JSON or none); 32 KiB; headers Login; `Set-Cookie` passes |
| Machine (Vault) | `POST /agent/pair/start`, `POST /agent/pair/token`, `POST /agent/portals` | none | JSON only, 3 KiB; headers Machine; any `Cookie` gives `403`; `Set-Cookie` hidden |
| Discovery (Vault) | `GET /.well-known/sinete`, no `HEAD` | none | no body; headers Discovery; `Cookie` dropped; `Set-Cookie` hidden; the Vault's `Cache-Control` passes |
| Page (Console) | `GET` and `HEAD` of `/`, `/login`, `/account`, `/auth/session-status`, `/auth/reauth`, `/admin/users`, `/admin/sso`, `/history`, `/approvals`, `/downloads`, `/certificates`; the **six** static assets `/assets/console.js`, `console.css`, `inventory.js`, `inventory.css`, `custody-passkeys.js`, `usage.css` (DCT:50); `/devices` | any, except `/devices`: only `notice` with one of the five values | headers Page |
| Download (Console) | `GET` and `HEAD` of `/downloads/{Platform}/{Digest64}` | any | headers Page; **no total deadline** (F9) |
| Console writes | `GET`, `HEAD`, `POST` of `/certificates/{HexUuid}/usage` and `/admin/users/{HexUuid}/certificate-usage`, **with any query** (DCT:52); `POST /approvals/{Uuid}/approve`, `/apply`; `POST /account/passkey-proposals/{Token}`; `POST /certificates/a1/grant`, `/certificates/a3`; `POST /certificates/a3/{HexUuid}/update`, `/delete` | none, except the `usage` routes | JSON or form or no body; 32 KiB (16 KiB where the Console limits it so); headers Page |

The table is the source; the full lists are DCT:13-58 and the allowed lists of TS:146-181. Anything not in the table gets `404`, whatever the upstream would do (G11, G13). Order of checks: TLS and SNI; raw-head validation, which includes origin-form, the method and the `GET`/`HEAD` body rule (`400`, `414`, `431`); `Host` (`421`); route (`404`); machine `Cookie` (`403`); media (`415`); body length (`413`, also while streaming); the upstream. A request that fails one check gets the same status at both, except for the listed exceptions. A request that fails two can differ (exception E-ORDER), in two ways measured on the gateway. NGINX checks `Host` before the `GET`/`HEAD` body rule, so a `GET` with a body and a wrong `Host` is `421` there and `400` here: no header is trusted, `Host` included, before the head is valid. NGINX checks a declared length right after `Host`, so a body over the location's limit is `413` there even on an unknown route, with a refused `Cookie` or with a wrong media type; here those are `404`, `403` and `415`, because the limit belongs to the route. A lower-case or odd method is `400` (the validator), as at NGINX (DCT:8-11); hyper alone would pass it to the table as a `404`.

### 4.7 Headers and the upstream side

The front door builds each upstream request from scratch; it does not copy the client's. This is the allow-list the Vault locations have today (G18), now for the Console too.

| Header set | Sent upstream, nothing else |
|---|---|
| Upload | `Host` (the authority), `Content-Type`, `Origin`, `Authorization` |
| Login | `Host`, `Content-Type`, `Origin`, `Cookie`, `Sec-Fetch-Site`, `Accept`, `X-Sinete-Client-Address` (set by the front door) |
| Machine | `Host`, `Content-Type`, `Origin`, `Sec-Fetch-Site`, `Accept`, `X-Sinete-Client-Address` (set by the front door; no `Cookie`: such a request never gets here) |
| Discovery | `Host`, `Accept` |
| Page and Download (Console) | `Host`, `Content-Type`, `Origin`, `Cookie`, `Sec-Fetch-Site`, `Accept`, **`X-Sinete-Workspace`** |

Plus the framing headers the front door writes itself. `Authorization` reaches only the upload route (G19).

- `X-Sinete-Client-Address` is the address of the TCP peer as the front door accepted it, an IPv4-mapped IPv6 address written as IPv4 (a `[::]` listener sees those). It is never copied from the request (G41). Without it every client shares one budget in the Vault, and one client can block pairing for all.
- Singleton headers appearing twice are refused by the validator (4.4); an empty optional header is not sent; an empty `Cookie` on a machine route is refused (E-COOKIE).
- The Console's set is a change from today's deny-list (E-HEADERS): `User-Agent`, `Referer`, `Accept-Language`, `Accept-Encoding`, `If-*`, `Range` and `Cache-Control` no longer reach the Console. The Console reads none of them (2.4, read from the code). To keep that true, `the_console_allow_list_covers_every_header_the_console_reads` lists every request header `sinete-site` reads and fails when the table's Console set lacks one (F8); `a_stale_workspace_header_is_403_through_the_front_door` proves the check works end to end.
- Response headers: the upstream's pass except hop-by-hop headers, `X-Accel-*` and `Set-Cookie` where the route says `Hide`; the front sets `Date`, drops an upstream `Server`, adds none of its own to a proxied response, and never relays a `1xx` or an upgrade (G31). `Location` is not rewritten (G21).
- `Expect: 100-continue`: not in any set, so not forwarded (G32). hyper answers it only when the body is read, and only for a non-empty body (`conn.rs:310-322`); `expect_100_continue_is_answered_only_for_accepted_routes` pins it.

Upstream connections (F4):

- One `rustls::ClientConfig` per upstream: TLS 1.2 and 1.3, roots from the upstream's `ca_path` only, the name checked against `tls_name`, the SNI sent from it, ALPN `http/1.1`, the front door's client certificate and key from `[front.client]`. Session resumption stays on, per upstream.
- An upstream connection belongs to one client connection and one upstream, and is closed with the client connection. Because a client connection carries one request (4.4), in practice one request per upstream connection, as NGINX without an upstream keep-alive (not run). It costs a TLS handshake to a cluster-local service per request; the owner accepted that (F4). Nothing is pooled, so no response can reach another client and a framing error in one response cannot reach another request. The `hyper-util` pool is not used.
- Addresses are resolved at most every 10 seconds per name (`dns_cache`, G23) by the system resolver in the blocking pool (`ndots` search expansion in a cluster makes a lookup per request expensive, which the cache removes). With several records the front door tries them in the order returned, one connect attempt per request within the 5-second limit, no retry on another record after a request started (G21), and asks for both A and AAAA as `getaddrinfo` does (NGINX balanced across records, not run; exception E-RESOLVE).
- No retry to another upstream and none on the same one after a request has started: a failed request is `502`.

### 4.8 Identities, the peer table and the Console

- The Vault's peer table (`custody/tls.rs:25-51`) does not change in this step. The front door presents the certificate the gateway presents today, DNS SAN `sinete-custody-gateway`, and the Vault serves it the routes it serves the gateway peer. Renaming the SAN to say what the peer is needs every operator to reissue the client certificate in the Vault's window, and is not needed to remove NGINX; it is the owner's call (open question 3). Names in code and configuration that name the NGINX gateway are renamed in the last slice and listed in the upgrade table (`Peer::Gateway` to `Peer::FrontDoor`, `gateway_client_ca` to `client_ca`, the chart's `gateway` value table and Secret values); the certificate name stays until the owner decides.
- The Console authenticates its caller (F10). It is kept in this step as a security fix, not as tidiness: today any workload that can reach the Console's port is served (2.2, 2.4), and the NetworkPolicy is the only guard. `[console.tls] client_ca` (a PEM file) turns on client authentication on the Console's TLS listener; a connection whose certificate does not carry exactly the DNS name `sinete-custody-gateway`, by the Vault's own rule, gets `403` before any route runs. The kubelet probes the Console over HTTPS on this port with no certificate (`templates/runtime.yaml:143-171`), so the Console gains `[console] health_listen`, a plain-HTTP listener with `/livez` and `/readyz` only, as the Vault has (`custody/config.rs:30-32`), and the probes move to it. The chart must not publish that port outside the Pod network.
- What breaks at the upgrade, stated in `docs/upgrade.md`: Compose operators add a mounted CA file under `console/` (or mount `vault/client-ca.crt`); the Console's probes, and any other client of its HTTPS port that sends no certificate, stop working; and a chart upgrade rolls the Deployments independently, so for a short time a new Console may refuse an old gateway (or the reverse). The notes give the order (roll the front or gateway Deployment first, the Console second) and say to expect a brief `502` window; whether the chart's template order and `helm upgrade --wait` achieve that order is Unverified (not run). `portal-smoke.mjs` changes with it: it generates the Console's TOML itself (around `:569`) and starts NGINX from the repository templates, so it gains the client CA for the Console and the client certificate for NGINX's Console location (S2 lists it; the first draft said "unchanged", which was wrong).
- The front door needs no gRPC identity and no database. The Console keeps its own client certificate towards the Vault (`sinete-custody-console`); the Vault tells the two apart by SAN and the front door has one SAN only. The front door never calls `/internal/*`, `/a1/delete` or `/livez` of an upstream (the table has no row for them).

### 4.9 Overload and the statuses each class returns (F15)

The agent's pairing loop treats any status other than `202`, `200` and `429` as an expired pairing, and a failed send as a service error that ends the loop (`crates/sinete-agent/src/portal/pair.rs:220-234`); E12 changed the Vault to answer `429` for that reason. So:

| Condition | Upload, Login, Discovery, Page, Download | Machine |
|---|---|---|
| No connection permit | close, no reply | close, no reply (a reset: the agent returns a service error and the pairing ends) |
| No request permit for the class | `503`, `Retry-After: 1` | **`429`, `Retry-After: 1`** |
| Upstream connect or TLS failure, bad upstream framing | `502` | `502` (parity with NGINX; it aborts a pairing in progress) |
| Upstream silent past the progress or class deadline | `504` | `504` (parity) |
| The Vault's own `429` or `503` | passed on untouched | passed on untouched |

The two permit pools (connections, requests in flight per class) are separate on purpose: connection permits are taken before TLS and can only close; request permits are taken after the head is validated, so a status can be sent.

### 4.10 Availability, lints, fuzz targets and the resource model (F11, F12)

Availability:

- The front role runs at least two replicas by default and the chart adds a PodDisruptionBudget (`minAvailable: 1`) and a preferred anti-affinity by hostname. Today the chart has neither (2.1).
- Graceful shutdown: on the signal `/readyz` fails at once; the listener keeps accepting for `drain_delay` (default 15 s) because a TCP load balancer keeps sending new connections to a terminating pod until it deregisters it (the NLB's own timings were not read: Unverified); then it stops accepting, lets requests in flight finish within `drain_deadline` (default 30 s), and cuts the rest. The chart sets `terminationGracePeriodSeconds` = `drain_delay` + `drain_deadline` + 15 s and no `preStop`. Kubernetes sends the signal only after `preStop` ends and counts both in the grace period, so a `preStop` sleep would add the delay a second time: 15 + 15 + 30 s is the whole 60 s, and a larger `drain_delay` would be killed while draining. A sleep is also not available everywhere: the runtime image is distroless and has no `sleep` command, and the chart accepts Kubernetes 1.29 (`Chart.yaml`), which is older than the built-in sleep action. The delay in the process works in Compose too, with `stop_grace_period: 60s` on the service (4.16): Compose kills after 10 s by default. F11 names `preStop`, so this is open question 15. Every spliced tunnel (hours long) is cut at each rollout, as with NGINX; the agent reconnects, and this plan says so rather than hiding it.
- `panic = "abort"` (`Cargo.toml:148`) makes a panic end the process. NGINX's master respawns a worker; Kubernetes restarts the container with a growing back-off. The controls are the ones the owner chose (F11): two or more replicas and the budget, and in `sinete-front` the lints `unwrap_used`, `expect_used`, `panic`, `indexing_slicing` and `arithmetic_side_effects` denied, not warned (`#![deny(...)]` at the crate root; the workspace's own are `warn`, `Cargo.toml:126-137`, and CI turns warnings into errors with `-D warnings`, `justfile`), plus fuzz targets for the head validator and the route matcher. No in-pod supervisor is added: it would restart the listener after a panic but hide the panic, and `sinete all` does not start the front scope. The cost is stated: one crafted request that reaches a panic in the front's code, or in hyper, rustls or http, would keep every replica restarting. The controls make that unlikely; they do not make it impossible.
- Fuzz targets: two (`head_validator`, `route_matcher`) in a `fuzz/` directory outside the workspace, so `libfuzzer-sys` and `arbitrary` never enter the workspace graph, `Cargo.lock` or `cargo deny`; a CI job builds and runs them for a bounded time (default 60 s per target). The job needs a nightly toolchain, which the repository does not otherwise use: `rust-toolchain.toml` pins a stable release, so the job installs its own nightly. `just ci` does not run them. In the workspace, `seeded_mutations_never_pass_an_ambiguous_head` mutates the raw-head corpus with a seeded generator written in the test (no crate), for a bounded number of iterations, and asserts that no accepted head violates the validator's invariants and nothing panics.

Resource model (F12). The per-connection budget, from what the libraries buffer, unmeasured:

- a connection that is handshaking or idle: the ClientHello buffer 16 KiB plus rustls state, taken as 32 KiB;
- an HTTPS request in flight: the head buffer 16 KiB, rustls's two buffers of up to 64 KiB each (`common_state.rs:1136`), a body chunk of 16 KiB, and the upstream connection (rustls state and a 16 KiB head buffer), taken as 256 KiB;
- a splice: two sockets with a 16 KiB copy buffer each plus the 16 KiB ClientHello copy, taken as 64 KiB.

With the defaults (512 HTTPS connections of which up to 256 in flight, 512 splices): 256 x 256 KiB + 256 x 32 KiB + 512 x 64 KiB is about 104 MiB, plus a base of 32 MiB. The chart's container limit is 256 MiB with a 96 MiB request (the NGINX gateway's limit was 128 MiB, `values.yaml:30-32`). These numbers come from the buffer sizes read above, not from a measurement; `held_connections_stay_within_the_memory_budget` holds N idle TLS connections and N requests in flight and asserts the resident growth per connection stays under the budget on Linux, and it is what corrects the numbers before the merge. The Cilium passthrough path caps connections at 1,024 per backend Service (`musa-k8s-cilium-envoy-review.md`); `max_https_connections` and `max_agent_connections` default to a sum of exactly 1,024 for that reason, and the sum is what an operator sizes by devices (a browser opens several tunnels per portal, `chooser.rs:11-14`).

The client address, per topology: with a `LoadBalancer` Service and `externalTrafficPolicy: Local` (the chart's default, `values.yaml:19-32`) the pod sees the client's address, which is why `gateway.sourceCidrs` is enforced by NetworkPolicy (`networkpolicy.yaml:23-30`); behind a passthrough gateway that sends no PROXY protocol, as at Musa, the pod sees the gateway's address ("backends will see Cilium Envoy's IP address", the Cilium documentation as quoted in the Musa review). The front door records the address it sees in the connection log line (4.11), sends it to the Vault (4.7) and adds no per-address limit in this step: on the first topology one could be added later, on the second it would limit the proxy. The Vault's own budgets have that limit today: behind a passthrough gateway every client has the gateway's address, so all of them share 120 requests per minute on each pairing route. An agent that waits for approval asks every 2 s, so about four at once reach it. PROXY protocol from the platform would solve this and is not in this step (3.3); the README says so (open question 16). The tunnel's `source_ip` (2.3) is the splice's address either way: the front door passes no PROXY header.

### 4.11 Observability and health (F14)

- Counters, hand-written atomics (no metrics crate, 4.2), served as text on the health listener's `/metrics`: connections by outcome (`https`, `splice`, `refused_no_permit`, `probe`, `handshake_failed`, `clienthello_timeout`), requests by route id, class and status, refusals by reason (`host`, `origin_form`, `framing`, `route`, `media`, `body`, `cookie`), upstream failures by upstream, permit saturation, reloads by result, seconds to the certificate's `notAfter`. The health listener is plain HTTP on the Pod network and is not published.
- One connection-level line by default, at `info`: the peer address as seen, the SNI (lower-cased, truncated to 253 bytes, anything outside hostname characters replaced by a marker), the ALPN, the outcome. No path, no query, no header, no body (G25, H11). It exists because no hop records who connected today (the Musa review found none: the NLB writes no access log for a TCP listener).
- Refusal reasons are logged through a token bucket per reason (default 10 per second, then a count of suppressed lines each minute), so an attack cannot flood the log.
- Certificate: a `warn` line when less than 14 days remain, repeated every hour; an `error` line on a failed reload. Readiness does not fail near expiry. It does not fail on an expired certificate either (all replicas would leave the Service together, and clients already fail with a certificate error); it fails only before the first certificate has loaded and during shutdown. The metric gives the alert (open question 14).
- `refusals_log_no_request_data` runs at TRACE for every target, because operators can set `RUST_LOG` (`boundaries.rs:791`).
- Health: `[front] health_listen` (default `127.0.0.1:7402`; the chart sets `0.0.0.0:7402`), plain HTTP, `/livez`, `/readyz`, `/metrics`. The chart's probes use it instead of the TCP socket (`runtime.yaml:151,161,170`). A load balancer's own health check should use a TCP check on the traffic port or on the health port; the README says which. It does not call the upstreams: a Console that is down would otherwise take login and pairing out with it (open question 8).

### 4.12 The tunnel heartbeat is not in this plan (F20)

Facts recorded, so the owning step starts from them. From `musa-k8s-cilium-envoy-review.md` (not re-checked here): an AWS NLB resets a connection idle for 350 s (TCP keep-alive packets restart its timer); the Cilium passthrough listener closes a connection with no bytes in either direction for one hour (keep-alive probes are not bytes); it caps 1,024 connections per backend. Nothing on the tunnel path sends bytes when the browser is silent (2.3). From the source at the locked versions: TLS 1.3 `KeyUpdate` cannot be the heartbeat, because a rustls peer fails a connection after 32 received key updates without application data in between (`rustls-0.23.46/src/common_state.rs:1029-1055`, counter reset by `received_app_data`); and tuning TCP keep-alive would need a crate the front door does not use (4.2).

Which step owns it: the protocol and agent step (A3). Decision A3 replaces ALPN `sinete-edge` and device mTLS with a tunnel on the protocol's own routes, and the threat model already gives that tunnel a ping every 20 s and a close after 60 s without a pong (`docs/threat-model-v2.md:378`, protocol 8.4 and 8.8). A framing change on today's tunnel would force every agent to be replaced for a tunnel that step removes, and would be thrown out with it.

What this plan does meanwhile: nothing. The tunnel behaves as today. An idle tunnel is closed by the front door's splice idle limit (`agent_idle_timeout_s`, 10 minutes, as NGINX's `proxy_timeout` does today, G6), or earlier by a platform's own limit, and the agent opens a new one: each `CONNECT` from the browser makes `Edge::tunnel()` open its own TLS connection (`crates/sinete-agent/src/portal/edge.rs:36-62`). Unverified: how a browser reacts to a tunnel cut while it was idle (it should open a new `CONNECT`).

What in this plan depended on the heartbeat, checked: the splice idle limit (4.3.1, `agent_idle_timeout_s`) does not depend on it, because it is the limit NGINX has today and a live tunnel is only cut by it when idle; G6 is unchanged; the memory budget (4.10) and the 1,024-connection sizing do not depend on it; the only rows that did were the former H18, its slice and its matrix row, which are gone, and two sentences (4.3.1 and the "Idle tunnels" bullet of section 6), which now say the tunnel is closed at the limit.

The agent is then unchanged: no slice touches the source of `crates/sinete-agent*`, so the alpha.8 agent keeps working against the front door. Proven by H18: the existing tunnel and portal tests with unchanged assertions, and `smoke`, which runs the real agent and the real Edge with the front door in the path.

### 4.13 The Edge's database access and role

Unchanged for the tunnel: role `sinete_edge`, the login in `database.edge_url_file`, used by the recorder (`crates/sinete-portal/src/ledger.rs`, not re-read for this plan). The front scope opens no database and reads no `[database]`, `[edge]`, `[edge_services]`, `[vault]` or `[console]` table: the `front` scope refuses them (H12). The front Deployment mounts none of the tunnel's Secrets and has no Postgres egress.

### 4.14 When a proxy sits in front (F13)

The product cannot prevent an operator from putting an HTTP-terminating, re-encrypting proxy (an Ingress controller, an Envoy with `BackendTLSPolicy`) in front of the front door. It would work for browsers: the front door serves `http/1.1` with a valid certificate. The plan stops saying "refused by the design". What is and is not tested:

- Tested: the front door is strict on its own. The raw-head validator refuses bare LF, both framings, repeated `Content-Length`, folding, controls and the other rows of 4.4, so a second parser in front cannot desynchronize the two on those forms, and the front door re-serializes everything. This holds for forms the validator lists; a bug in httparse is shared with every upstream (4.2).
- Not supported and not tested: such a layout. The ALPN split breaks (the proxy ends TLS, so `sinete-edge` never arrives and the agent cannot connect), cookies and the PKCS#12 password are in clear in that proxy, and the front door sees the proxy's address. The chart renders no Ingress and no `HTTPRoute`; the README says that terminating layouts are unsupported and what breaks.
- PROXY protocol from a load balancer breaks the ClientHello read (3.3).

### 4.15 Configuration keys

One shape, in `sinete.toml`, a new top-level table `[front]` for the `front` scope. `public_origin` stays at the top level and is required when `[front]` is present; the host, the authority and the SNI are derived from it (H14); `Config::finish` copies it as it does for the Console (`settings.rs:145`).

```toml
public_origin = "https://sinete.example.com"

[front]
listen        = "0.0.0.0:8443"        # default 127.0.0.1:8443; [::]:8443 is valid
health_listen = "0.0.0.0:7402"        # plain HTTP: /livez /readyz /metrics
cert_path     = "/run/secrets/sinete/public/tls.crt"
key_path      = "/run/secrets/sinete/public/tls.key"

[front.console]
address  = "sinete-custody-console.ns.svc.cluster.local:7403"
tls_name = "sinete-custody-console.ns.svc.cluster.local"   # default: host of address
ca_path  = "/run/secrets/sinete/console/ca.crt"

[front.vault]
address  = "sinete-custody-vault.ns.svc.cluster.local:7445"
tls_name = "sinete-custody-vault.ns.svc.cluster.local"
ca_path  = "/run/secrets/sinete/vault/ca.crt"

[front.client]                         # presented to both upstreams
cert_path = "/run/secrets/sinete/vault/tls.crt"
key_path  = "/run/secrets/sinete/vault/tls.key"

[front.tunnel]                         # optional: the tunnel process
address = "sinete-custody-edge.ns.svc.cluster.local:7404"

[front.limits]                         # every key optional; defaults in 4.4 and 4.10
max_https_connections    = 512
max_agent_connections    = 512
handshake_timeout_s      = 10
client_hello_timeout_s   = 10
head_timeout_s           = 10
body_progress_timeout_s  = 15
write_progress_timeout_s = 60
agent_idle_timeout_s     = 600
max_head_bytes           = 16384
max_headers              = 64
max_target_bytes         = 8192
drain_delay_s            = 15
drain_deadline_s         = 30
reload_interval_s        = 30
```

- Every table refuses unknown fields. No key has a version, an alias or a fallback.
- Lowering the security of the front door has no key: no plain-HTTP traffic listener, no way to turn off the `Host` check or the validator, no client-certificate-optional mode on the Console, no wider header set. Nothing is added to `[unsafe]`.
- Console additions: `[console] health_listen` and `[console.tls] client_ca`. Vault: none.
- `check_listeners` includes `front.listen` and `front.health_listen` for `Scope::Front`; `sinete all` does not start the front scope.
- The environment is not read; the three variables stay the only ones (`boundaries.rs:925-960`).

### 4.16 Chart, Compose, lab and smoke

The component names keep their count: `gateway` becomes `front`; `console`, `vault` and the optional tunnel `edge` stay.

Chart, in the switch slice (S6): the `gateway` Deployment, Service, NetworkPolicy, ConfigMap and its `files/` symlinks are replaced by `front`. No selector. The front Deployment: command `["--config", "/etc/sinete/config/sinete.toml", "front"]` of the Sinete image (no second image); the ConfigMap holds the TOML of 4.15 rendered from `publicHost` and the service hosts (the helpers of `_helpers.tpl:14-31`); Secrets mounted: the public certificate, the Console's CA, the Vault's CA, the client certificate and key (the three Secrets the gateway reads today, so existing installations reuse them; only their projected paths change); probes on the health port; `replicas: 2`; a PodDisruptionBudget; preferred anti-affinity; `terminationGracePeriodSeconds` (4.10); resources 96Mi request and 256Mi limit (4.10); the gateway's `serviceAnnotations`, `loadBalancerClass`, `allocateLoadBalancerNodePorts`, `externalTrafficPolicy` and `sourceCidrs` carry over. NetworkPolicy: ingress `sourceCidrs` on 8443; egress DNS, the Console 7403, the Vault 7445, the tunnel 7404 only with `agent.enabled`, no Postgres. The tunnel's and the Console's ingress admit the front pods. The Console gets `health_listen`, the client CA mount and probes on the health port (S2). Render tests: the front Deployment mounts only its own Secrets, two replicas, the budget, the grace period covers the drain, the `LoadBalancer` and `ClusterIP` forms, no Ingress or `HTTPRoute` template, unknown values refused.

Compose (F16): the front service runs as the image's user, 65532, not 101. The key files under `gateway/` (`public.key`, `vault-client.key`) were readable only by UID 101 (README, "Compose on a VPS"), so the process would refuse to start. The upgrade notes tell the operator to change their ownership (or group) to 65532 and name the renamed directory (`gateway/` becomes `front/` in the state layout, `deploy/custody-gateway/` becomes `deploy/custody/`) and the removed variable `SINETE_GATEWAY_CONFIG_DIR` (the front service takes its TOML from a Compose `config`, as the Vault and the Console do, `compose.yaml:67-109`). The topology stays: networks `ingress` and `custody`, the published `${SINETE_CUSTODY_BIND:-127.0.0.1}:443:8443`, read-only root, no capabilities, `no-new-privileges`, and `stop_grace_period: 60s`, the chart's grace period. There is no `healthcheck`, as today: it runs inside the container, and the distroless image has no shell or HTTP client for it. An operator probes the health port from outside. `agent.compose.yaml` keeps the `edge` service; its `EDGE_UPSTREAM` environment goes and `[front.tunnel] address` points at `edge:7404`.

Lab (`deploy/local-sso`): the `gateway` service becomes a `front` service of the lab image; `PUBLIC_HOST` and `PUBLIC_AUTHORITY` disappear, so `test_gateway_origin.py` has nothing to check and is deleted. `lab.sh prepare_gateway` keeps creating the same certificates and the client identity (`lab.sh:106-126`).

Smoke (`portal-smoke.mjs`): until the switch slice it runs NGINX; in the switch slice it starts `sinete front` instead, with the same PKI (it already issues `gateway-client` with SAN `sinete-custody-gateway` and the `public` certificate, `:300-311`) and free ports as parameters (it asserts that 8443 and 8444, and 8445 with #109, are free because the NGINX template fixes them, `:81-86,905-906`; the front door has no inner port). It is never run against both in one CI run (the first draft's double 45-minute run is gone with the selector). Every assertion stays; the gateway-specific ones (`Host: evil.example.test` at `:945`, the cookie refusals, `/vault/`, near misses) are the same requests against the new target. In S2 the script already gains the Console's client CA and certificate. `startGateway` and the NGINX `docker run` go in the last slice. No assertion is removed to make it pass. Unverified: how many of its 1,217 lines depend on the NGINX container beyond `startGateway`, `gatewayLog` and the two port checks.

### 4.17 How a platform exposes it

Two ways, both pass TLS bytes without opening them:

1. A TCP load balancer on 443 to the `front` Service (`service.type: LoadBalancer`, the default, as today), or the VPS's own port forwarding or Compose `ports:`.
2. A passthrough `TLSRoute` (Gateway API listener with protocol `TLS`, mode `Passthrough`, routing by SNI to the `front` Service, `service.type: ClusterIP`). The chart does not render the route; the README gives an example. Passthrough routing is by SNI only, which suffices because the front door does the ALPN split itself.

For the Musa cluster the path becomes NLB, Cilium passthrough Gateway, `TLSRoute`, `front` Service. The Musa review found that path fit (bytes and ALPN untouched, nothing cutting a ten-minute idle connection) and listed what it does not give: the client address, more than one hour of silence (4.12), and more than 1,024 connections per backend. Musa's repository is not touched by this plan.

## 5. Slices

None starts before the two gates of the section "When this starts, and what it waits for" have passed (F19; S1 is the exception of open question 17), and the plan is re-read against the pilot's findings before S3. All slices go on the integration branch `feat/front-door`, in this order, each one a pull request into it that keeps `just ci` green and says what changes for an operator. At every commit the chart, the Compose files and the lab use exactly one of NGINX and the front door: NGINX until S6, the front door after. NGINX's files stay in the tree until S7 as the subject of the agreement tests. The branch merges to `main` as a whole, as `v2` did (F5). `ALLOWED_EDGES` gains two lines in S3 (`sinete -> sinete-front`, `sinete-front -> sinete-core`) and nothing else.

| Slice | Subject |
|---|---|
| S1 | The route table in `sinete-core` (rows of 4.6), the agreement tests in both directions, the case file, the exceptions file, the header-read guard in `boundaries.rs` |
| S2 | The Console authenticates its caller: `client_ca`, `health_listen`; NGINX presents the client certificate to the Console; smoke, fixtures, chart and Compose probes |
| S3 | `sinete-front` crate: the raw-head validator on `httparse`, the byte-level matrix, the seeded mutation test, fuzz targets outside the workspace, lints, crate edges and the crate-list test |
| S4 | The fence engine: matcher use, header sets, body limits and progress timeouts, upstream mTLS client with one connection per client connection, response rules, status table, counters, logging |
| S5 | The listener: TLS, ClientHello through rustls's acceptor, splice, reload, permits, drain, health and metrics; `sinete front` subcommand, `Scope::Front`, `[front]` settings |
| S6 | The switch: chart, Compose, lab and smoke use the front door; the NGINX gateway Deployment and Compose service go; upgrade notes |
| S7 | Delete NGINX, its templates, its tests and the agreement tests; renames; this release's part of `docs/upgrade.md`; threat model, architecture and ADR text updated |

Existing tests that must stay green with unchanged assertions in all slices: those named in plan 0003 section 5, `deploy/custody-gateway/test-startup.py` (until S7, with the Console fixture changed in S2), `portal-smoke.mjs` (edited in S2, retargeted in S6), `deploy/helm/sinete-custody/ci/test-render.sh`.

### S1. The route table and the agreement tests

- Scope: `sinete_core::routes` (the table and the pure matcher, no behaviour change anywhere); the Vault and Console tests of H1 in both directions; the case generator and `route-cases.json`; `route-exceptions.json`; `nginx_maps_accept_only_routes_in_the_table`; the `boundaries.rs` check that the Vault and the Console read only the headers the table gives their class; `test-startup.py` replays the case file against NGINX.
- Files: `crates/sinete-core/src/routes.rs`, `crates/sinete-core/tests/routes.rs`, `crates/sinete-vault/src/custody/routes_tests.rs`, tests in `crates/sinete-site/src/http.rs`, `deploy/custody-gateway/{route-cases.json,route-exceptions.json,test-startup.py}`, `crates/sinete/tests/boundaries.rs`.
- Acceptance: `vault_serves_every_route_the_table_sends_it`, `vault_serves_no_gateway_route_missing_from_the_table`, `console_serves_every_route_the_table_sends_it`, `console_serves_no_public_route_missing_from_the_table`, `the_table_names_no_route_twice`, `near_misses_match_nothing`, `raw_path_is_not_normalized`, `hex_uuid_matches_hex_and_hyphens_only`, `six_assets_are_in_the_table`, `usage_routes_take_any_query`, `devices_takes_only_the_five_notices`, `discovery_is_get_only_without_a_query`, `route_case_file_is_current`, `route_cases_agree_with_nginx`, `nginx_maps_accept_only_routes_in_the_table`, `exceptions_are_current_and_have_reasons`, `upstreams_read_only_their_class_headers`.
- Dependencies: the Vault test needs `DATABASE_URL`, which CI provides; pull request #109 (the client address the gateway sends).
- Risk: low. A case where the templates and the routers disagree today is found here; that is the point.

### S2. The Console authenticates its caller

- Scope: `[console] health_listen`; `[console.tls] client_ca`; the SAN check (exactly `sinete-custody-gateway`) before routing; the NGINX location `/` gets the three `proxy_ssl_certificate` lines of the Vault locations so the NGINX gateway keeps working; `tls-fixture.js` makes the Console fixture require the certificate; `portal-smoke.mjs` gives the Console its client CA and NGINX its client certificate for the Console location; chart: the Vault's client CA Secret is mounted into the Console and the Console's probes move to the health port; Compose and the lab likewise; `docs/upgrade.md` gets the operator steps (4.8).
- Files: `crates/sinete-site/src/{tls,config,server}.rs`, `default.conf.template` (location `/`), `tls-fixture.js`, `test-startup.py`, `crates/sinete-agent/tests/portal-smoke.mjs`, `deploy/custody-gateway/compose.yaml`, `deploy/helm/sinete-custody/templates/{runtime,config,networkpolicy}.yaml`, `values.schema.json`, `ci/*`, `deploy/local-sso/*`, `docs/upgrade.md`.
- Acceptance: all existing tests; new: `the_console_refuses_a_caller_without_the_identity` (no certificate, another CA, `sinete-custody-console`, both names), `the_console_serves_the_gateway_identity`, `the_console_health_listener_answers_only_liveness_and_readiness`, `test-startup.py` asserts NGINX presents `DNS:sinete-custody-gateway` to the Console fixture, and `smoke` green with the edited script.
- Rollback: the previous release; within the branch, revert.
- Risk: medium for operators at the release: a new mounted file, probes on a new port, and the rollout order of 4.8.

### S3. The `sinete-front` crate and the raw-head validator

- Scope: the crate with the `httparse` validator of 4.4 (one function over bytes returning a validated head or a refusal reason), the byte-level matrix as a table of raw inputs and expected outcomes, the seeded-mutation test, `fuzz/` outside the workspace, `#![deny]` of the five lints, `httparse` declared once in `[workspace.dependencies]`, the two `ALLOWED_EDGES` lines, `default-members`, the crate-list test.
- Files: `crates/sinete-front/{Cargo.toml,src/lib.rs,src/head.rs}`, `crates/sinete-front/tests/head_matrix.rs`, `fuzz/`, `Cargo.toml`, `Cargo.lock`, `crates/sinete/tests/boundaries.rs`, `.github/workflows/ci.yml` (the bounded fuzz job).
- Acceptance: `raw_head_matrix` (every row of 4.4's list, outcomes as measured), `seeded_mutations_never_pass_an_ambiguous_head`, `an_accepted_head_parses_the_same_in_hyper` (feeds accepted heads to a hyper server connection and compares method, target and headers), `sinete_front_depends_only_on_core_and_the_stack`, `the_front_crate_uses_only_the_listed_third_party_crates`, `cargo deny check`, the style guard.
- Rollback: revert; nothing uses it.
- Risk: low; pure functions. The slice states what hyper really does where the first draft guessed.

### S4. The fence engine

- Scope: `sinete-front` modules `fence`, `headers`, `body`, `upstream`, `response`, `status`, `metrics`, `log`, generic over connected streams so tests need no listener. One-request hyper server connection per validated head (4.4), upstream client with one connection per client connection, body wrappers for the limit and progress timeouts, the status table of 4.9, route classes with their deadlines (no deadline on downloads).
- Acceptance (`crates/sinete-front/tests/engine.rs`, fake upstreams over rustls with `rcgen`, the pattern of `custody/tests.rs`): `route_cases_agree_with_the_table`, `route_cases_follow_the_listed_exceptions`, `upstream_sees_only_the_route_headers`, `upstream_target_is_the_matched_target`, `forged_forwarding_headers_never_arrive`, `the_vault_gets_the_peer_address`, `discovery_sends_only_host_and_accept`, `the_console_allow_list_covers_every_header_the_console_reads`, `a_stale_workspace_header_is_403_through_the_front_door`, `machine_routes_refuse_any_cookie_before_the_media_type`, `an_empty_cookie_on_a_machine_route_is_refused`, `media_rules_per_class`, `a_chunked_post_without_content_type_is_415`, `body_limits_per_class`, `request_bodies_stream_before_the_client_finishes`, `a_bad_body_closes_the_upstream_connection`, `the_upstream_request_is_reframed`, `expect_100_continue_is_answered_only_for_accepted_routes`, `host_must_equal_the_authority_with_port`, `host_case_is_ignored`, `a_missing_host_is_400_on_http_1_1_and_421_on_http_1_0`, `non_origin_form_targets_are_400`, `lower_case_methods_are_400`, `get_with_a_body_is_400`, `http_1_0_is_served_and_closed`, `pipelined_bytes_after_a_head_are_not_served`, `a_connection_serves_one_request`, `head_size_and_count_limits`, `a_long_request_line_is_414`, `upgrade_is_dropped_both_ways`, `hop_by_hop_response_headers_are_dropped`, `set_cookie_is_hidden_where_the_route_says`, `responses_stream_and_x_accel_is_ignored`, `location_is_not_rewritten`, `no_retry_on_another_record`, `upstream_presents_the_client_identity`, `upstream_receives_the_sni`, `wrong_upstream_ca_or_name_sends_no_request`, `an_upstream_connection_is_never_shared`, `upstream_connect_timeout`, `upstream_progress_timeout`, `write_progress_is_bounded`, `class_deadline_by_class`, `a_download_streams_past_the_page_deadline`, `machine_routes_answer_429_on_overload`, `other_routes_answer_503_on_overload`, `upstream_failure_is_502_without_detail`, `no_server_header_and_a_date`, `address_changes_are_followed_within_the_cache_time`, `counters_count_outcomes_and_reasons`, `refusals_log_no_request_data`, `refusal_logs_are_rate_limited`.
- Rollback: revert; no process starts it.
- Risk: medium; it is the security-relevant code, reviewable alone because it needs no network.

### S5. The listener and the process

- Scope: the listener (accept loop, permits, ClientHello through the rustls acceptor, TLS with the replayed buffer, the certificate resolver and reload, the splice with linger, handshake, head, body-progress and write-progress wrappers, drain and shutdown), health and `/metrics`, the one connection log line, the expiry warning; in `sinete`: `Cmd::Front`, `Scope::Front`, `[front]` settings, `before_start` for the scope, the refusal of other tables in that scope, `check_listeners`.
- Files: `crates/sinete-front/src/{listener,tls,splice,reload,shutdown,health}.rs`, `crates/sinete/src/{cli,scope,main,settings,admin}.rs`, `crates/sinete-front/tests/listener.rs`.
- Acceptance: `tls_1_1_refused`, `unknown_sni_gets_no_certificate`, `no_sni_gets_no_certificate`, `sni_case_is_ignored`, `h2_only_client_is_refused`, `a_client_without_alpn_gets_http_1_1`, `sinete_edge_is_passed_untouched`, `sinete_edge_with_another_sni_goes_nowhere`, `sinete_edge_without_a_tunnel_is_closed`, `similar_alpn_goes_to_https`, `no_application_bytes_without_a_device_certificate`, `a_half_closed_splice_releases_its_permit`, `splice_connect_timeout`, `a_probe_that_sends_nothing_is_not_an_error`, `handshake_timeout`, `clienthello_timeout_and_size_cap`, `slow_head_is_cut`, `slow_body_is_cut_between_reads`, `slow_reader_is_cut`, `agent_idle_limit`, `connection_caps_refuse_new_connections_and_keep_old`, `https_flood_does_not_take_agent_permits`, `reload_swaps_the_certificate_for_new_connections`, `bad_files_keep_the_old_certificate`, `a_key_that_does_not_match_is_refused`, `reload_follows_a_directory_link_swap`, `startup_refuses_unreadable_or_mismatched_files`, `readiness_stays_ok_near_expiry`, `expiry_warning_is_logged_ahead`, `one_connection_line_without_path_or_header`, `shutdown_keeps_accepting_for_the_drain_delay`, `shutdown_finishes_requests_in_flight`, `shutdown_cuts_after_the_deadline`, `held_connections_stay_within_the_memory_budget`, `the_front_door_has_one_traffic_listener_and_it_is_tls`, `host_authority_and_sni_come_from_public_origin`, `the_front_scope_refuses_other_tables`, `public_origin_is_required_with_front`, settings tests for unknown keys and listener clashes (including `[::]` against `0.0.0.0`), `every_start_command_calls_before_start`.
- Rollback: revert; the chart does not start it yet.
- Risk: medium; resource bounds depend on the library behaviours pinned in S3 and S4.

### S6. The switch

- Scope: chart, Compose and lab replace the NGINX gateway with `front` as in 4.16; `portal-smoke.mjs` starts `sinete front`; `docs/upgrade.md` gets the operator steps (reuse the three Secrets, add the Console's client CA, change key ownership to 65532 in Compose, `helm upgrade`, DNS unchanged); `docs/ci.md` and the READMEs describe the front door and the two ways of exposing it. NGINX's files stay in the tree for the agreement tests only; no chart, Compose or lab file references them.
- Acceptance: the render tests of 4.16 (`the_front_deployment_mounts_only_its_own_secrets`, `the_front_deployment_has_two_replicas_a_budget_and_anti_affinity`, `the_grace_period_covers_the_drain`, no Ingress or `HTTPRoute`, unknown values refused); `smoke` green on the front door with every assertion; `test-startup.py` still green on NGINX as the agreement subject.
- Risk: the real change. Before the branch merges, the owner runs the whole thing against a real installation (a real certificate, a real load balancer or passthrough route with ALPN `sinete-edge` end to end, a real identity provider) with pass criteria written down: sign-in, pairing, an upload, a tunnel idle past the ten-minute limit (it is closed and the next `CONNECT` opens a new one), the alpha.8 agent against the front door, a certificate renewal, a rollout without refused connections. CI proves none of these (section 7).

### S7. Delete NGINX

- Scope: delete `default.conf.template`, `agent-routing.conf.template`, `nginx.conf`, `gateway.compose.yaml`, `tls-fixture.js`, `test-startup.py`, `route-cases.json`, `route-exceptions.json` and `nginx_maps_accept_only_routes_in_the_table` (the Rust tests keep generating the cases in memory), the chart's `files/` symlinks, the NGINX image reference, `local-sso/test_gateway_origin.py`, the `check_startup` and `check_routing` steps of the CI `test` job, `test-render.sh`'s gateway comparison, the NGINX start in the smoke script. Rename what names the gateway: `deploy/custody-gateway` to `deploy/custody`, the chart value table `gateway` to `front`, the Secret values to `frontPublicTls`, `frontConsoleCa`, `frontClient`, the Compose state directory `gateway/` to `front/`, `[vault.custody] gateway_client_ca` to `client_ca`, `Peer::Gateway` to `Peer::FrontDoor` (the certificate name stays, 4.8). An old key is refused as unknown (P9). `docs/upgrade.md`, which has one part per release since alpha.8, newest first, gains this release's part with its removed inputs (AGENTS.md keeps removed inputs named only there and in the READMEs' upgrade tables). The threat model (including the stale `default.conf.template:100` citation at `threat-model-v2.md:266`), `docs/architecture.md:21-29`, ADRs 0009 and 0012 and plans 0002 and 0003 are updated.
- Acceptance: remaining tests pass; `no_nginx_in_code_deploy_chart_workflows` (a search of `crates/`, `deploy/`, the chart and `.github/` for `nginx`, `PUBLIC_AUTHORITY`, `EDGE_UPSTREAM`, `agent-routing`, outside the upgrade tables; documents and plans are excluded because they name the history); the chart refuses the removed values (`ci/test-render.sh:63-81` extended with `gateway.replicas`, `gatewayPublicTls`); the Vault refuses `gateway_client_ca`.
- Rollback: the previous release, with the operator's previous values and files (the renames mean the previous release's values must be restored with it; the S7 notes say so).
- Risk: operator-visible renames, all refused loudly; no wire change.

## 6. Security analysis

References are to `docs/threat-model-v2.md`. That document describes the target in which the Vault is split into an exposed part and a key part; this step builds the browser-facing half of the exposed part and not the split (3.3).

Better:

- Tokens, codes, cookies and the PKCS#12 file with its password are no longer in clear in any proxy the product does not ship, on installations that pass TLS through (what gets worse, item 2, `:783-788`; compromised ingress, `:211`). No cooperation from a platform's gateway is needed.
- The fence is a typed table with generated tests of every near miss, checked against the routers the requests are meant for (H1) and against NGINX in both directions until it is deleted (H2), replacing twelve `map` tables that grew by lines (DCT:19-29 says so in a comment).
- The Console, which trusts the network today, authenticates its caller (F10, H9): a pod that can reach the Console no longer bypasses the fence.
- The header rule is an allow-list for the Console too (4.7).
- Repeated singleton headers are refused at the front, not left to the upstream.
- Certificate renewal no longer needs a rollout.
- No request is logged, as before, and now by a test (H11); and a connection line exists where none was recorded.

Worse, or new, with how each is tested:

- **A hand-written proxy replaces a widely used one.** The front door adds the logic around `hyper`, not the HTTP parsing: `hyper` over `httparse` parses both the front door's input and the upstreams' input, the front door validates the head itself on the raw bytes and re-serializes every request, and the workspace forbids `unsafe` in the front crate (`Cargo.toml:127`; `httparse` and `hyper` contain `unsafe`, which is outside the workspace lint). The code between the validator and the forward is small and in a crate with five lints denied; two fuzz targets cover the validator and the matcher. Residual: a bug in `hyper`, `httparse` or `rustls` is shared with the upstreams, has no independent check, and is now the product's to find.
- **Request smuggling.** It needs two parsers that disagree about where a request ends. The first draft's claim, that hyper refuses both framings, bare LF and repeated `Content-Length`, was wrong (2.7). What protects now: the raw validator refuses every ambiguous form before hyper parses (H4, `raw_head_matrix`), the front door re-serializes, and an upstream connection serves one client connection (F4). hyper's rules on both framings and its chunk decoder remain as a second line, not the first. Residual: a form the matrix does not list; the fuzz targets and the upstreams' own checks bound it. The invariant for a body error is not "nothing reaches the upstream" (the head already went) but "the upstream request is aborted without a terminating chunk and the connection is closed" (`a_bad_body_closes_the_upstream_connection`).
- **Header parsing differences between the front door and the upstreams.** Routes match on raw bytes and the same raw bytes are sent (`upstream_target_is_the_matched_target`); nothing is decoded before the match, and the table's grammar is narrower than the Console's extractors' (4.6). Two things the matrix pins: `http::Uri` rejects some octets NGINX forwards (a raw non-ASCII byte or `"` in a query), so such a callback gets `400` rather than a pass-through; and the Console's `Path` extractor decodes while the front door does not. The upstream receives only the header set, singletons once.
- **HTTP/2 downgrade.** Not offered on either side (H5): `h2` is not in the ALPN list, and the front asks the upstreams for `http/1.1`. The Console and the Vault still offer `h2` on their own listeners (`custody/tls.rs:88`, `sinete-site/src/tls.rs:62`).
- **Connection reuse across identities.** None (F4): an upstream connection belongs to one client connection and is closed with it. TLS session resumption to an upstream is keyed by the front door's own identity, not by an end user, so it is not a cross-user channel.
- **Resource exhaustion.** More bounds than NGINX had (4.4), and the two hyper does not give are written (body progress, write progress); the numbers are proposals, unmeasured, and a memory budget is tested (H16). Per-address limits: not in this step, and impossible on the passthrough topology (4.10). A slow-connection flood at the permit count denies service until it ends; NGINX had the same residual with fewer knobs. Complete handshakes that close at once cost CPU unbounded by this step. The ClientHello read is capped at 16 KiB and 10 s and parsed by rustls; a ClientHello split over many small records is bounded by the cap and the clock. Overload is `429` or `503` with `Retry-After` per class (4.9).
- **Availability.** `panic = "abort"` plus a crafted request that panics is the worst case; the controls are the denied lints, the fuzz targets, two replicas and a budget, and the cost is stated in 4.10. A TCP load balancer sends new connections to a terminating pod until it deregisters, so shutdown keeps accepting for `drain_delay`. Every spliced tunnel is cut at each rollout, as with NGINX.
- **The public private key and the client key move into a Sinete process.** The NGINX pods hold the same two. The scope has no database, KEK, CA or audit key (H12). C5's exception is permanent and recorded (3.2).
- **Source address in the ledger.** The tunnel records the peer address it sees (2.3); with the splice it is the front door's, as it is the gateway's today; the front door passes no PROXY header. Unchanged, and now said.
- **Idle tunnels.** No heartbeat is added (F20, 4.12). A silent tunnel is closed at the splice's 10-minute idle limit, as NGINX closes it today, by an NLB at 350 s unless something keeps its timer alive, and by Envoy at one hour; the agent opens a new tunnel. The heartbeat is the protocol and agent step's.
- **T-exposed-1, Host or SNI mismatch picks the wrong tenant (`:266`):** one tenant and one name; `Host` mismatch is `421`, SNI mismatch fails the handshake.
- **T-socket-1 and B6:** not reached; there is no socket. The front door grants no authority: the Vault authorizes by cookie or token and by the peer name, never by the front door's word (B6 holds, 2.4).
- **The checks that end up in one place only**, and the test that keeps each honest: `Host` equals the authority (the front only; neither upstream reads `Host`), header scrubbing (the front only; `upstreams_read_only_their_class_headers` keeps a later upstream from starting to read `X-Forwarded-For`), `Set-Cookie` hiding on upload and machine routes (the front only; `set_cookie_is_hidden_where_the_route_says`), and `X-Sinete-Workspace` (the Console only; forwarded now, F8). Everything else is repeated by the upstream: the Console's body limits and its `Origin` and fetch-site checks, the Vault's upload size and its machine-route `Cookie` refusal (2.4).

What this step does not attempt: to bring the tunnel into line with B1 or B17; to keep the front door's own secrets out of its memory (it terminates TLS); per-tenant isolation; any defence against a compromised front door beyond what a compromised NGINX pod allowed. A compromised front door reads every cookie and every upload in clear and calls the Vault routes as the gateway peer, which a compromised NGINX pod could also do; `docs/architecture.md:28-29` says the gateway is trusted during import.

## 7. What CI will prove, and what it will not

### 7.1 What CI proves, by group

| Property | Proven by | Status |
|---|---|---|
| H1, H2 (table against routers and against NGINX, in both directions, exceptions listed) | tests in `sinete-core`, `sinete-vault`, `sinete-site` and the Docker step of job `test` | New (S1); the NGINX part ends in S7 |
| H3, H4, H5, H8, H9, H11, H21, H22 (fence, headers, framing, bounds, upstream, status table) | `crates/sinete-front/tests/head_matrix.rs` and `engine.rs` with fake upstreams | New (S3, S4) |
| H6, H7, H10, H13, H14, H15, H16, H17 (TLS, ALPN, reload, listener, drain, memory, observability) | `crates/sinete-front/tests/listener.rs` on loopback sockets with `rcgen` certificates and short limits | New (S5) |
| H12, H19, H20 (scope and crate contents, library list, removed inputs) | `boundaries.rs` tests, settings tests, render tests | New (S3, S5, S6, S7) |
| H18 (the agent is unchanged) | the existing `tunnel.rs` and portal tests, `smoke` | Exists, unchanged |
| End to end, through the real agent, two authenticators, upload, Edge on ALPN | job `smoke` | Exists; edited in S2, retargeted in S6 |

### 7.2 What CI will not prove

- A real browser, a real identity provider, a real load balancer, `TLSRoute` passthrough on Cilium or any platform with ALPN `sinete-edge` end to end, a real renewal by cert-manager (the reload test rewrites files and swaps a directory link; H10's "without dropping a connection" is shown for open test connections only), a rollout behind a real NLB. The rehearsal before the merge is manual, with the pass criteria of S6.
- Behaviour under load: the limits are proposals, no benchmark exists and none is proposed in CI; the memory budget is a test of buffers, not a soak.
- Inputs nobody listed: two fuzz targets run for a bounded time in a CI job, and that is not exhaustive.
- That `hyper`, `httparse` and `rustls` keep their behaviour across upgrades: the named tests pin it at the locked versions, only for behaviours someone wrote a test for (the first draft's expectations were not the library's).
- The tunnel's behaviour across the splice beyond the fixture and `smoke`; the agent's own jobs (`pc (linux)`, `pc (windows)`) do not go through the front door.
- The cost of a TLS handshake per request (4.4, 4.7).

### 7.3 The requirement-to-test matrix

Every requirement of 2.2 and every property of 3.1. A requirement with no automated test says so and why.

| Requirement | Proven by |
|---|---|
| G1 TLS versions, one name | `tls_1_1_refused`, `unknown_sni_gets_no_certificate` |
| G2 other or no SNI | `unknown_sni_gets_no_certificate`, `no_sni_gets_no_certificate`, `sni_case_is_ignored`; exception E-SNI |
| G3 `sinete-edge` split | `sinete_edge_is_passed_untouched`, `sinete_edge_with_another_sni_goes_nowhere` |
| G4 other ALPN | `similar_alpn_goes_to_https`, `a_client_without_alpn_gets_http_1_1`, `h2_only_client_is_refused` (E-H2) |
| G5 Edge end to end | `sinete_edge_is_passed_untouched`, `no_application_bytes_without_a_device_certificate`, `a_half_closed_splice_releases_its_permit` |
| G6 ClientHello, connect, idle | `clienthello_timeout_and_size_cap`, `splice_connect_timeout`, `agent_idle_limit` |
| G7 no Edge | `sinete_edge_without_a_tunnel_is_closed` |
| G8 `Host` | `host_must_equal_the_authority_with_port`, `host_case_is_ignored`, `a_missing_host_is_400_on_http_1_1_and_421_on_http_1_0` |
| G9 origin-form, method | `non_origin_form_targets_are_400`, `lower_case_methods_are_400`, `raw_head_matrix` |
| G10 `GET` with body | `get_with_a_body_is_400` |
| G11 exact match | `near_misses_match_nothing`, `raw_path_is_not_normalized`, `route_cases_agree_with_the_table`, `route_cases_agree_with_nginx` |
| G12 route sets | `the_table_names_no_route_twice`, `six_assets_are_in_the_table`, `usage_routes_take_any_query`, the H1 tests |
| G13 not reachable | `route_cases_agree_with_the_table` (the case file contains `/vault/`, `/livez`, `/readyz`, `/sinete.Vault/Sign`, `/a1/delete`, `/internal/login/session`) |
| G14 media types | `media_rules_per_class`, `a_chunked_post_without_content_type_is_415`; the colon quirk is exception E-MEDIA |
| G15 body limits | `body_limits_per_class` |
| G16 streaming | `request_bodies_stream_before_the_client_finishes` |
| G17 machine `Cookie` | `machine_routes_refuse_any_cookie_before_the_media_type`, `an_empty_cookie_on_a_machine_route_is_refused` |
| G18 header sets | `upstream_sees_only_the_route_headers`, `the_console_allow_list_covers_every_header_the_console_reads` |
| G19 forged headers | `forged_forwarding_headers_never_arrive` |
| G20 `Set-Cookie` | `set_cookie_is_hidden_where_the_route_says` |
| G21 response streaming, `X-Accel-*`, `Location`, no retry | `responses_stream_and_x_accel_is_ignored`, `location_is_not_rewritten`, `no_retry_on_another_record` |
| G22 upstream TLS, SNI, identity | `upstream_presents_the_client_identity`, `upstream_receives_the_sni`, `wrong_upstream_ca_or_name_sends_no_request`; the depth knob: exception E-DEPTH, no test (no equivalent) |
| G23 address refresh | `address_changes_are_followed_within_the_cache_time` |
| G24 slow clients | `slow_head_is_cut`, `slow_body_is_cut_between_reads`, `handshake_timeout` |
| G25 no request logging | `refusals_log_no_request_data`, `one_connection_line_without_path_or_header` |
| G26 server header | `no_server_header_and_a_date` |
| G27 connection cap | `connection_caps_refuse_new_connections_and_keep_old`, `https_flood_does_not_take_agent_permits` |
| G28 start only with valid files | `startup_refuses_unreadable_or_mismatched_files` |
| G29 one origin | `host_authority_and_sni_come_from_public_origin` |
| G30 TLS server details | none: E-TLS is a recorded change (rustls defaults); no test compares cipher lists |
| G31 response hop-by-hop, 1xx, `Date` | `upgrade_is_dropped_both_ways`, `hop_by_hop_response_headers_are_dropped`, `no_server_header_and_a_date` |
| G32 `Expect` | `expect_100_continue_is_answered_only_for_accepted_routes` |
| G33 HTTP/1.0, pipelining | `http_1_0_is_served_and_closed`, `pipelined_bytes_after_a_head_are_not_served` |
| G34 head and request-line limits | `head_size_and_count_limits`, `a_long_request_line_is_414` |
| G35 keep-alive caps | one request per connection by construction: `a_connection_serves_one_request` |
| G36 upload headers | `upstream_sees_only_the_route_headers` (Upload set) |
| G37 `smoke.sh` assertions | the case file contains them; `smoke.sh` stays a by-hand check against a lab, not run by CI |
| G38 Compose topology | none automated: `test-render.sh` renders the Compose file model, not the UID or the networks; the UID change is in the upgrade notes |
| G39 `X-Sinete-Workspace` | `a_stale_workspace_header_is_403_through_the_front_door` |
| G40 discovery | `discovery_is_get_only_without_a_query`, `discovery_sends_only_host_and_accept`, `set_cookie_is_hidden_where_the_route_says` |
| G41 client address | `the_vault_gets_the_peer_address` |
| H1 | `vault_serves_every_route_the_table_sends_it`, `vault_serves_no_gateway_route_missing_from_the_table`, `console_serves_every_route_the_table_sends_it`, `console_serves_no_public_route_missing_from_the_table` |
| H2 | `route_cases_agree_with_nginx`, `nginx_maps_accept_only_routes_in_the_table`, `exceptions_are_current_and_have_reasons` |
| H3 | see G18, G19, G39 |
| H4 | `raw_head_matrix`, `seeded_mutations_never_pass_an_ambiguous_head`, `an_accepted_head_parses_the_same_in_hyper`, `a_bad_body_closes_the_upstream_connection`, `the_upstream_request_is_reframed`; the fuzz targets by a separate job |
| H5 | `h2_only_client_is_refused`, `upgrade_is_dropped_both_ways` |
| H6 | see G1, G2 |
| H7 | see G3 to G7 |
| H8 | one test per bound: see G6, G24, G27, G34 and `upstream_connect_timeout`, `upstream_progress_timeout`, `class_deadline_by_class`, `write_progress_is_bounded` |
| H9 | `upstream_presents_the_client_identity`, `the_console_refuses_a_caller_without_the_identity`, `an_upstream_connection_is_never_shared` |
| H10 | `reload_swaps_the_certificate_for_new_connections`, `bad_files_keep_the_old_certificate`, `a_key_that_does_not_match_is_refused`, `reload_follows_a_directory_link_swap`; a real renewal: none |
| H11 | `refusals_log_no_request_data` |
| H12 | `sinete_front_depends_only_on_core_and_the_stack`, `the_front_scope_refuses_other_tables`, `the_front_deployment_mounts_only_its_own_secrets` |
| H13 | `the_front_door_has_one_traffic_listener_and_it_is_tls`, the render test for no Ingress or `HTTPRoute` |
| H14 | `host_authority_and_sni_come_from_public_origin` |
| H15 | `shutdown_keeps_accepting_for_the_drain_delay`, `shutdown_finishes_requests_in_flight`, `shutdown_cuts_after_the_deadline`, the render tests for replicas, budget, anti-affinity and grace, `clippy -D warnings` for the denied lints; a rollout behind a real load balancer: none |
| H16 | `held_connections_stay_within_the_memory_budget`; a soak: none |
| H17 | `counters_count_outcomes_and_reasons`, `one_connection_line_without_path_or_header`, `refusal_logs_are_rate_limited`, `expiry_warning_is_logged_ahead`, `readiness_stays_ok_near_expiry` |
| H18 | the existing `crates/sinete-agent/tests/tunnel.rs` and portal tests unchanged, `sinete_edge_is_passed_untouched`, `agent_idle_limit`, and `smoke`; a real NLB or Envoy idle cut: none |
| H19 | `the_front_crate_uses_only_the_listed_third_party_crates`, `cargo deny check` |
| H20 | the chart's unknown-value test, settings tests, the Vault's `gateway_client_ca` refusal, `no_nginx_in_code_deploy_chart_workflows` |
| H21 | `machine_routes_answer_429_on_overload`, `other_routes_answer_503_on_overload` |
| H22 | `a_download_streams_past_the_page_deadline` |

Counts: 41 requirements (G1 to G41) and 22 properties (H1 to H22), 63 rows. Rows with no automated test: G30 (a recorded change), G37 (the by-hand script; its cases are in the case file), G38 (Compose UID and networks), and the parts of H10, H15, H16 and H18 that need a real renewal, load balancer, soak or NLB or Envoy. G22's depth knob has no equivalent to test. Every other row names at least one test.

## 8. Open questions

1. Confirm F5: one release, rollback is the previous release, NGINX deleted on the same branch. Needs the owner (listed at the top of part F).
2. Confirm that platform-terminated TLS stops being a supported layout for this plan (3.2, 4.14); it amends A2. Section 3.4 says it is reconsidered at the protocol and agent step (A3). Needs the owner.
3. The client certificate name `sinete-custody-gateway` stays (4.8). Rename it to say what the peer is, at the cost of every operator reissuing the certificate in the Vault's window? Needs the owner.
4. The route table in `sinete-core` is a layering exception to A11 (the lowest crate knows the Console's paths). Keep it there, or put it in a crate of its own with the edge lines that costs, or give the Vault and Console tests a dev-dependency on the front crate?
5. The Console's header set becomes an allow-list that includes `X-Sinete-Workspace` (F8). Confirm that dropping `User-Agent`, `Referer`, `Accept-Language`, `Accept-Encoding`, `If-*` and `Range` towards the Console is acceptable.
6. Repeated singleton headers, a bare line feed and both framings get `400` at the front, where NGINX may pass some of them (not run). All are in the exceptions file.
7. One request per client connection (4.4) costs a TLS handshake per request. The alternative is keep-alive with a second chunk decoder to find request boundaries. Which does the owner prefer?
8. Should `/readyz` include a recent successful connection to the Console and the Vault? The plan says no, so one upstream's outage does not remove the other's routes.
9. The defaults of 4.4 and 4.10 are proposals. Who measures them on a deployed pair, and before which point?
10. The pilot of F19 is the first real use of the entry path. Who rehearses the switch itself on a real installation before the branch merges, and with which authorization? The pass criteria are in S6; they include ALPN `sinete-edge` end to end through the platform path, which the Musa review did not test. Plan 0005 records that handshake as proven since, through NGINX; the front door has to prove it again.
11. Coverage-guided fuzzing needs `libfuzzer-sys` and a nightly toolchain, kept outside the workspace so the front crate adds no crate (F18). Is that reading acceptable, and does the bounded fuzz job join CI?
12. Keep TLS 1.2 on the public listener (parity, G1) or drop it? The agent's and the browsers' minimum versions were not checked.
13. The new crate `sinete-front` (4.1) instead of a module of `sinete-portal` turns H12 into a compile-time fact, at the price of two lines in `ALLOWED_EDGES`. Confirm.
14. Readiness never fails on an expired certificate (4.11); an alert on the metric is the control. Confirm.
15. The drain delay runs in the process and the chart has no `preStop` (4.10). F11 names `preStop`. Confirm the change.
16. Behind a passthrough gateway the Vault's pairing budgets are shared by all clients (4.10). Accept it for this step, or bring PROXY protocol from a configured source into it?
17. S1 starts before gate 2 is shown to have passed ("When this starts"). S1 adds a table and tests and changes no behaviour. Confirm, or hold it. Needs the owner.
18. Since alpha.9 the agent opens no tunnel and the Edge is dormant (H2, H3). Does the front door still splice ALPN `sinete-edge` to the Edge, or does that part wait for the decision on the Edge after one production release of native use? And what does gate 2 require now: pairing from a Mac and one native signature? Needs the owner.

## Unverified

- For the alpha.8 revision: the gateway template, `test-startup.py`, the Vault's pairing routes and the chart's Edge Secrets were re-read; the other Rust citations were not re-opened at aab4935, and `portal-smoke.mjs`, which changed a lot in alpha.8, was read only where it names the gateway's ports.
- NGINX's behaviour, since it was not run: the defaults named in 2.2, the case of the `Host` and SNI matches, a repeated `Origin`, whether upstream connections are reused, `Server` and `Date` handling, `Expect`, HTTP/1.0, the bounds on the http hop's handshake.
- That hyper's `without_shutdown` returns after a complete response with keep-alive off (2.7); the design in 4.4 does not depend on it, and a test pins what happens.
- That rustls's `Acceptor`, fed from a replay buffer, behaves as 2.7 and 4.3 say with a ClientHello split over several records, and that `tokio-rustls` accepts the replayed reader unchanged. The source was read; nothing was compiled or run.
- rustls's default cipher list against OpenSSL's (G30), and the wiring and effect of rustls's `Ticketer` for resumption.
- The swap latency of a projected Secret after cert-manager renews.
- That no client other than the front door reaches the Console's HTTPS port; `deploy/local-sso/entry.mjs` and the smoke script's use of the Console were not read in full.
- `crates/sinete-portal/src/ledger.rs`, `recorder.rs`, `signer.rs`, `grpc.rs`, `ca.rs`, `content.rs`, `proxy/tee.rs`, `proxy/block.rs` and `proxy/upstream.rs` beyond the lines quoted; `crates/sinete-portal/tests/*.rs`, the agent's relay code and `crates/sinete-agent/tests/tunnel.rs` were not opened, so that the existing tests cover an unchanged agent through the front door rests on `smoke` (which runs the real agent) and not on a reading of them; how a browser reacts to a tunnel cut while idle is not verified. The agent's pairing loop (`pair.rs:220-234`) was opened for that range only.
- `deploy/helm/sinete-custody/README.md` and `deploy/custody-gateway/README.md` were read in part; `templates/migration.yaml`, `ci/test-rendered-config.py` and `values.schema.json` were not opened. `deploy/local-sso/lab.sh` was read where it names the gateway (`:106-126`).
- The rules `sinete_vault::check_public_origin` applies (a lowercase DNS host; decision record E23 states them, the function was not opened).
- The Musa cluster facts (Cilium, Envoy, the NLB, `TLSRoute`, the 350 s, one hour and 1,024 figures, the NLB's deregistration timing) are the studies' and were not re-checked.
- That the CI image can install the nightly toolchain the fuzz job needs.
- Whether `cargo deny` accepts a direct `httparse` entry unchanged: it is already in the graph and its license is allowed, so it should; not run.
- How the chart upgrade orders the front, Console and Vault rollouts (4.8); not run.
