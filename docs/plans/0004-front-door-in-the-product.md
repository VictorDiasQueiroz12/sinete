# Plan 0004: the product's front door replaces the gateway

Status: proposed

Checked against: main at 85d7ea7 (release `v0.1.0-alpha.6`). Paths are relative to the repository root.

Every deployment of the product puts an NGINX in front of it: the Compose file, the chart and the lab ship one. It ends TLS for the single public origin, fences routes, validates media types and bodies, forwards fixed header sets and calls the Console and the Vault over TLS. This step moves that work into the product, written in Rust, tested in the product's CI, so that a platform's own gateway or load balancer only passes TLS bytes through to a Sinete process. It then deletes the NGINX templates.

Provenance: citations written `path:line` were read in the worktree at the commit above while writing this plan. Anything not opened is marked "Unverified:" inline and collected at the end. Nothing here was built, run or measured: no cargo, docker, helm or browser was used, and NGINX was not run. The module layout of `crates/sinete-portal/src` is being split into leaf modules on the branches `refactor/style-r3-portal-lib` and `refactor/style-r3-portal-proxy`; `origin/style-cleanup` at 96b23ab still has the files read here. Items are cited by name and file as they are at 85d7ea7, and the new code goes into a new directory (`crates/sinete-portal/src/front/`) so that the split does not collide with it.

Decisions cited as P<n>, A<n>, B<n>, C<n>, D<n> and E<n> are in the [decision record](0000-decision-record.md). The study that prompted this step is `sinete-rewrite-notes/musa-gateway-and-config-study.md` (outside this repository); its facts about the Musa cluster are not re-verified here.

## 1. Goal and rule

Goal: after this step a Sinete installation has no NGINX. The process that answers the public port is Sinete's own `sinete edge`, in a front role. It ends TLS with the public certificate, applies the route fence from a typed table, forwards to the Console or the Vault over mutual TLS with its own client identity, and hands connections that offer the ALPN name `sinete-edge` to the tunnel untouched. The Vault, which holds the KEK, stays off the internet. A platform exposes the front door as a TCP load balancer or a passthrough `TLSRoute`, and nothing else.

Rule: production keeps working at every release and each slice leaves a green `just ci`. The front door replaces a security boundary, so the unit that must be safe is the release, and the order is: add, switch, delete.

- Release R1 carries the front door and everything it needs, and the chart and Compose can run it, but the default is still NGINX. A selector value exists for this period only.
- Release R2 flips the default to the front door. NGINX is still shipped, so a rollback is a value.
- Release R3 deletes NGINX, its templates, its test and the selector. After R3 nothing in configuration, chart, Compose or code refers to a second way in (P9).
- Existing tests keep their assertions. `deploy/custody-gateway/test-startup.py` and the smoke test `crates/sinete-agent/tests/portal-smoke.mjs` are the specification of the fence: every assertion in them is a requirement the front door must meet (section 2.2), and each one is carried over before the NGINX test is deleted.
- No version in a key, a path, an ALPN name or a file, no negotiation and no alias (P8, P9). The names this step removes are listed in `docs/upgrade.md` and the READMEs' upgrade tables and nowhere else.

## 2. Today, precisely

### 2.1 What the gateway is and how it is deployed

- The gateway is not the Sinete binary. It is `nginx:1.30.8-alpine` pinned by digest, run as UID 101, read-only, no capabilities, with `tmpfs` for `/etc/nginx/conf.d` and `/tmp` (`deploy/custody-gateway/gateway.compose.yaml:3-18`). Its configuration is `nginx.conf` plus two templates filled by the image's `envsubst` from eight variables (`gateway.compose.yaml:5-8`).
- `nginx.conf` has a `stream` block that includes `agent-routing.conf` and an `http` block that includes `default.conf`, with `worker_processes 1`, `worker_connections 256`, `access_log off` and the error log sent to `/dev/null` at `crit` (`nginx.conf:1-21`).
- Public port 443 maps to container port 8443 (`deploy/custody-gateway/compose.yaml:21-22`; chart Service `port: 443, targetPort: https`, `deploy/helm/sinete-custody/templates/runtime.yaml:245`). The `stream` server on 8443 reads the TLS ClientHello (`ssl_preread`), and hands everything that is not `sinete-edge` to the HTTPS server on loopback 8444 (`agent-routing.conf.template:5-22`, `default.conf.template:112-125`).
- The chart runs the gateway as a Deployment of two replicas, a `LoadBalancer` Service and a NetworkPolicy that admits `gateway.sourceCidrs` on 8443 and lets the pod reach the Console on 7403, the Vault on 7445 and, with the agent, the Edge on 7404 (`deploy/helm/sinete-custody/values.yaml:19-32`, `templates/runtime.yaml:93-126,232-245`, `templates/networkpolicy.yaml:23-30,74-80,98-113`). Its probes are TCP on the listener (`templates/runtime.yaml:151,161,170`). The gateway reads three Secrets: the public certificate, the Console's CA and a bundle with the Vault's CA and the gateway's client certificate (`templates/runtime.yaml:3-7`, `values.yaml:85-91`).
- The gateway's configuration files are symlinks into `deploy/custody-gateway/` (`deploy/helm/sinete-custody/files/*`), and `templates/config.yaml:134-141` renders them into a ConfigMap, so the chart and Compose cannot differ. `ci/test-render.sh:19` renders the chart and compares the chart's copy with Compose's.
- `deploy/local-sso/compose.yaml:184-202` runs the same image and files with `PUBLIC_HOST`, `PUBLIC_AUTHORITY` and the upstream names written out by hand; `deploy/local-sso/test_gateway_origin.py` exists only to check that those values agree with `public_origin`.
- The Edge is optional. Without `agent.enabled` the chart renders no Edge Deployment and sets the gateway's `EDGE_UPSTREAM` to `127.0.0.1:1` (`templates/runtime.yaml:51-54,122-126`; `ci/test-render.sh:33-34`).

### 2.2 What the gateway does: the requirements

Each line is a requirement the Rust front door must meet or consciously change. Sources are the templates and the assertions of `test-startup.py` (TS), `smoke.sh` (SM) and `portal-smoke.mjs` (PS). `DCT` is `default.conf.template`, `ARC` is `agent-routing.conf.template`.

Connection level:

| # | Requirement | Source |
|---|---|---|
| G1 | TLS ends here for one public name; TLS 1.2 and 1.3 only | DCT:113-114,122-125 |
| G2 | A client with another SNI, or none, gets no certificate and no HTTP (the default server rejects the handshake) | DCT:112-119 |
| G3 | A ClientHello whose ALPN list contains the whole token `sinete-edge` is not served HTTPS. With SNI equal to the public host its bytes go untouched to the Edge; with any other SNI they go to a closed port | ARC:5-13; TS:488-492 |
| G4 | `sinete-edge/1`, `sinete-edge2`, any other ALPN and no ALPN go to HTTPS | ARC:12; TS:532-535 |
| G5 | The Edge handshake is end to end: the client sees the Edge's own certificate (not the public one), the Edge verifies the device certificate, and a connection without a device certificate or with a wrong name delivers no application bytes | TS:481-493 |
| G6 | ClientHello read limit 10 s, connect to the Edge 5 s, idle limit 10 minutes between bytes | ARC:18-20 |
| G7 | With no Edge deployed, `sinete-edge` goes nowhere | ARC:7; chart `EDGE_UPSTREAM` `127.0.0.1:1` |

Request level:

| # | Requirement | Source |
|---|---|---|
| G8 | `Host` must equal the public authority exactly (host, and port when not 443), else `421` | DCT:1-4,153; SM:41; PS:945 |
| G9 | The request target must be origin-form, else `400` | DCT:8-11,154 |
| G10 | `GET` and `HEAD` with a body (a positive `Content-Length` or any `Transfer-Encoding`) get `400` | DCT:60-64,155 |
| G11 | A route is chosen by exact method and exact raw request URI, query included; never by prefix; no decoding, no normalization. A request that matches nothing gets `404` and reaches no upstream | DCT:13-58; TS:165-181,274-297; SM:31-37 |
| G12 | The route sets (section 4.4): Vault upload (`GET /a1/upload`, `.css`, `.js`; `POST /a1`), Vault login (seven families), Vault machine (`POST /agent/pair/start`, `/token`), and the Console's pages and writes. `HEAD` only on Console `GET` pages; a query only on the callback and on Console `GET` pages; `/devices` takes only `?notice=approved|revoked|invalid` | DCT:13-58 |
| G13 | Not reachable from outside: `/vault/...` (reserved), `/livez`, `/readyz`, `/sinete.Vault/*`, `/a1/delete`, `/internal/*` | TS:294-296; SM:33,38-40 |
| G14 | Media type per route class, else `415`: upload `application/octet-stream` only; machine routes `application/json` only; login and Console writes JSON or url-encoded form, or no body at all; parameters allowed, case ignored | DCT:66-97 |
| G15 | Body limit per class, else `413`: machine 1 KiB, login and Console 32 KiB, upload 1,049,602 bytes | DCT:161,182,204,231 |
| G16 | Request bodies stream, chunked included; nothing is buffered to disk | DCT:133-138; `deploy/custody-gateway/README.md:7-8` |
| G17 | Machine routes: any `Cookie` header gets `403`, decided before the media type, and none is forwarded | DCT:226-229; TS:447-452; PS:949-957 |
| G18 | Per-class header set sent upstream, nothing else (table in 4.5). `Host` is rewritten to the authority; no header arrives twice; an absent optional header is not sent empty | DCT:167-173,209-216,237-243; TS:246-264,364-369 |
| G19 | Forged `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `Authorization` (except on upload), `X-Sinete-Auth-Result`, `User-Agent`, `Referer`, `Accept-Language` never reach the Vault | TS:220-224,357-359,435-437 |
| G20 | `Set-Cookie` from the Vault passes on login routes and is hidden on upload and machine routes | DCT:172,243; TS:361,387,439 |
| G21 | Responses are streamed, `X-Accel-*` ignored, `Location` not rewritten, no retry on another upstream | DCT:134-139,145 |
| G22 | Upstream TLS 1.2 or 1.3; the certificate chain is verified against a given CA file (depth 3) and the name against a configured name. The Vault gets the gateway's client certificate on every location; the Console gets none | DCT:141-145,162-165,183-184,205-208,232-235 |
| G23 | Upstream addresses are re-resolved every 10 seconds, so a Service IP change needs no reload | DCT:99-110 |
| G24 | Slow clients: headers within 10 s, body reads at most 15 s apart | DCT:130-131 |
| G25 | No request is logged: no access log, error log discarded below `crit`. Request URIs carry codes and state (`/auth/oidc/callback?code=...&state=...`, `/devices`) | `nginx.conf:3,14`; DCT:116-117,127-128; `deploy/custody-gateway/README.md:7-8` |
| G26 | `server_tokens off` | DCT:129 |
| G27 | At most 256 connection slots in one worker | `nginx.conf:1,6` |
| G28 | Starts only when its files are readable and valid (`nginx -t` with the real layout) | TS:40-59 |
| G29 | One public origin; a non-default port appears in the authority and not in the host or SNI | PS:80-86; `deploy/local-sso/test_gateway_origin.py` |

Two things the gateway does that the task description and the README do not say, found while reading the templates:

- The header allow-list is only on the three Vault locations (`proxy_pass_request_headers off`, DCT:167,210,237). The Console location sets `Forwarded`, `X-Forwarded-*`, `X-Real-IP` and `Authorization` to empty and forwards every other header the client sent (DCT:176-195). So for the Console it is a deny-list (G19 is true for the Vault only).
- The gateway presents no client certificate to the Console (`proxy_ssl_certificate` appears in `/a1`, `@vault_login` and `@vault_machine` only: DCT:162-165,205-208,232-235). The test fixture for the Console does not ask for one either (`deploy/custody-gateway/tls-fixture.js:14-18`). The Console's listener is built with `with_no_client_auth()` (`crates/sinete-site/src/tls.rs:40`). So "calls the Console over mutual TLS" is not true today: the gateway verifies the Console, and the Console trusts the network (the chart's NetworkPolicy admits only gateway pods to 7403: `templates/networkpolicy.yaml:34-45`).

Unverified: NGINX defaults that this configuration relies on and that I did not run: whether a request opens a new upstream connection each time (`proxy_http_version 1.1` without an `upstream keepalive`), `keepalive_timeout`, `send_timeout`, the header buffer limits (`large_client_header_buffers`), `proxy_read_timeout`, how `$http_origin` behaves with a repeated header, and whether the `Host` map is case-insensitive.

### 2.3 What the process that would host it does today

The edge is `sinete-portal`, started by `sinete edge` (`crates/sinete/src/main.rs:123-125`). Its crate doc calls it "the only process exposed to PCs and portals" (`crates/sinete-portal/src/lib.rs:1-2`).

- Without `[edge.proxy]` it runs only the health router and opens no database and no Vault channel (`crates/sinete/src/admin.rs:339-342`, `crates/sinete-portal/src/lib.rs:54-58,164-182`). With it, it requires `edge_services`, opens a pool as role `sinete_edge`, a gRPC channel to the Vault and the audit KEK (`admin.rs:343-363`).
- Its listener is plain TCP into `accept_client` (`crates/sinete-portal/src/proxy/mod.rs:418-444`). With mTLS it runs a rustls acceptor with a 30 s handshake limit (`proxy/mod.rs:101,448-465`), then serves HTTP/1.1 only, answering `CONNECT` and refusing everything else with `405` (`proxy/mod.rs:492-513,569-576`). The `hyper` features of the crate are `http1` only (`crates/sinete-portal/Cargo.toml`).
- Its TLS configuration already offers the ALPN names `sinete-edge` and `http/1.1`, asks for a device certificate and accepts a client without one (`allow_unauthenticated`); such a connection can read the block page but never opens a tunnel (`crates/sinete-portal/src/identity.rs:153-165,203-212`). `docs/threat-model-v2.md:69` and `:774-779` already say the edge accepts any TLS client.
- Its secrets (chart, agent enabled): the database login, a gRPC identity, the audit key, the listener certificate and key, the device CA and the **proxy CA private key** (`deploy/helm/sinete-custody/templates/runtime.yaml:32-39`, `templates/config.yaml:104-132`). `crates/sinete-portal/src/config.rs:171-173` calls the file key "development only: in production the CA key belongs in the vault or an HSM", yet the chart mounts it. So B1 ("the exposed part holds no certificate private key, no KEK and no long-lived secret", decision record line 45) and B17 ("the exposed part has no database access", line 84) are targets, not facts about the edge today (`docs/adr/0012-deployment-responsibilities.md:58-61` says the same about the key).
- The tunnel keeps per-process state: `ChoiceStore`, a `Mutex<HashMap>` created in the proxy builder, holds the certificate choices and their pending tokens, keyed by device, session token and application, "a browser opens several tunnels to one portal" (`crates/sinete-portal/src/proxy/mod.rs:255`, `proxy/chooser.rs:13-16,178-182`). The chart defaults the Edge to one replica (`values.yaml:79`) and does not say why; this is the reason I found.
- It records `source_ip` as the TCP peer's address (`proxy/mod.rs:621`). Behind the gateway that address is the gateway pod's.
- There is no connection limit and no semaphore anywhere in `sinete-portal`, `sinete-vault` or `sinete-site` (a search for `Semaphore`, `max_connections`, `keep_alive` found none apart from the Vault's database permits and its gRPC client keepalive).
- Its server certificate is read once at start (`identity.rs:224-260`); there is no reload.

### 2.4 What the upstreams repeat themselves, and whom they trust

The Vault's custody listener (`crates/sinete-vault/src/custody/tls.rs`):

- Requires a client certificate from the configured CA on every connection (`tls.rs:66-82`, key `gateway_client_ca`, `crates/sinete-vault/src/custody.rs:58-60`), offers `h2` and `http/1.1` (`tls.rs:83`), and reads the certificate once at start (`custody.rs:259-270`).
- Tells peers apart by one DNS name in the SAN: `sinete-custody-gateway` is `Peer::Gateway`, `sinete-custody-console` is `Peer::Console`; a certificate with both, or neither, is refused (`tls.rs:19-45`). `authorize_peer` allows a route only to its peer and answers `405` to `HEAD` (`custody/http.rs:130-148`).
- Route groups by peer (`custody/http.rs:77-128`): the gateway peer gets `/a1/upload*`, `POST /a1`, the login routes and the pairing routes; the Console peer gets `/a1/delete` and `/internal/login/*`; `/livez` and `/readyz` answer any recognized peer.
- Repeats part of the fence itself. Browser routes: exact `Origin`, `Sec-Fetch-Site` not cross-site, declared length at most 32 KiB, rate budgets, a database permit (`login_http.rs:65,412-466`). Machine routes: no `Origin`, no `Cookie`, no cross-site fetch, exactly one `Content-Type` of `application/json`, 1 KiB, 5 s body timeout, a permit (`login_pairing_http.rs:67,71,251-295`). Upload: 1 MiB bundle plus password, 15 s (`custody/http.rs:22-25`). It does not check `Host`, and it reads no `Forwarded` or `X-Forwarded-*` header and no client address (a search of `sinete-vault/src` and `sinete-site/src` found none).

The Console (`crates/sinete-site`):

- Serves TLS with no client authentication, `h2` and `http/1.1` (`tls.rs:40,57`), and probes by the kubelet use HTTPS on this same port (`templates/runtime.yaml:143-171`). It has no separate health listener (the Vault has: `health_listen`, `custody.rs:43-45`).
- Checks `Origin` (exact) and `Sec-Fetch-Site` on every `POST` and sets the page headers (`http.rs:197-290`, `auth.rs:121-175`). The headers it reads are `Cookie`, `Origin`, `Sec-Fetch-Site`, `Accept` and the body's `Content-Type`; a search for other request headers in `sinete-site/src` found none (not an audit of every extractor).

### 2.5 Configuration today

- `sinete.toml` is one file; keys that several processes read are at the top level, `public_origin` among them; `[edge]` holds the health `listen`, `application_pack`, `[edge.vault]`, `[edge.proxy]` (`crates/sinete/src/settings.rs:1-16,74-103`; `crates/sinete-portal/src/config.rs:66-81,134-163`). Every table refuses unknown fields. `Config::finish` copies `public_origin` into the tables that need it (`settings.rs:134-145`) and `check_listeners` refuses two listeners on one address (`settings.rs:176-200`).
- The gateway is not configured by `sinete.toml`. Its host and authority are `PUBLIC_HOST` and `PUBLIC_AUTHORITY`, derived from `public_origin` by the chart's helpers and by Compose (`templates/_helpers.tpl:14-24`, `deploy/custody-gateway/compose.yaml:10-14`), and by hand in the lab (`local-sso/compose.yaml:184-202`).
- Servers read only `RUST_LOG`, `SINETE_CONFIG` and `SINETE_LOG_FORMAT`, enforced by `crates/sinete/tests/boundaries.rs:925-960`.

### 2.6 What CI proves today

`ci.yml` job `test` runs `test-startup.py` (`:104-105`), which starts the real NGINX in Docker against a Node fixture and asserts the route fence, the header sets, the cookie handling, the ALPN split and device mTLS; and `test-render.sh` (`:106-115`). Job `smoke` runs `portal-smoke.mjs`: the real Vault, Console and Edge, a real NGINX from the repository's templates, the real agent, and two software authenticators, through the one origin (`ci.yml:362-406`, `docs/ci.md:47,57-60`). The decision record's B24 ("not run by CI") is out of date: the threat model marks it superseded (`docs/threat-model-v2.md:255`).

What the NGINX tests do not prove: the front door against hostile framing (no smuggling, slow-client or oversized-header test exists), timeouts, the connection limit, certificate renewal, or what happens on a real load balancer. The fixture for the Console ignores headers and echoes the request (`tls-fixture.js:14-18`).

## 3. Target for this step

### 3.1 Properties, stated so each can be tested

After R3 unless marked. Each names a test that fails today or fails if the slice is wrong.

- H1. The route table is data with one source of truth, in one crate that the front door, the Vault and the Console all depend on already (`sinete-core`). A test in each upstream's crate fails when that process serves a route the table sends to it with a different method or path shape, or when the table sends it a route it does not serve. Test: `vault_serves_every_route_the_table_sends_it`, `console_serves_every_route_the_table_sends_it`, `the_table_names_no_route_twice`.
- H2. The front door meets G8 to G21 on a generated case list: every route of the table, plus every mutation of it (trailing slash, upper case, `%2F`, `%75`, `//`, `/../`, an extra query, a repeated query, another method, `HEAD`, another media type). Each mutation gets `404` or the status the table names, and the fake upstream records no request for the `404` ones. The same case list is run against NGINX until R3 (differential test, section 5, S1). Test: `route_cases_agree_with_the_table`, `route_cases_agree_with_nginx` (Python, until S7).
- H3. What an upstream receives is exactly the route's header set, with `Host` set from configuration, no repeated header, no empty optional header, and a request target byte-identical to the one matched. Test: `upstream_sees_only_the_route_headers`, `upstream_target_is_the_matched_target`, `forged_forwarding_headers_never_arrive`.
- H4. The front door never forwards what the client's framing leaves ambiguous: a request with both `Content-Length` and `Transfer-Encoding`, repeated or differing `Content-Length`, an obsolete line fold, a bare line feed, a space before a colon, a header name or value with a control character, or a chunk size that overflows gets `400` and no byte reaches an upstream. The front door writes the upstream request's framing itself. Test: `smuggling_matrix`.
- H5. Only HTTP/1.1 is spoken, on both sides. A client that offers only `h2` is refused at the handshake. `Upgrade` is never forwarded and a `101` from an upstream is never relayed. Test: `h2_only_client_is_refused`, `upgrade_is_dropped_both_ways`.
- H6. TLS: 1.2 and 1.3 only; one name; a client with another or no SNI gets no certificate. Test: `tls_1_1_refused`, `unknown_sni_gets_no_certificate`, `no_sni_gets_no_certificate`.
- H7. `sinete-edge` handling is the NGINX behaviour (G3 to G7), tested with a fixture that requires a device certificate: the client sees the fixture's certificate, and an ALPN list with `sinete-edge/1` goes to HTTPS. Test: `sinete_edge_is_passed_untouched`, `sinete_edge_with_another_sni_goes_nowhere`, `similar_alpn_goes_to_https`.
- H8. Slow clients and floods are bounded, and a bound is a configuration value with a default: handshake, ClientHello (splice), headers, body progress, response write progress, keep-alive idle, a total deadline per route class, the number of connections, header bytes and header count. Test: one named test per bound (section 4.3).
- H9. Every upstream connection is TLS with the CA and name configured for it, and carries the front door's client certificate. The Console refuses a client without that certificate. A connection carries one request and is never reused (section 4.6). Test: `upstream_presents_the_client_identity`, `wrong_upstream_ca_or_name_sends_no_request`, `the_console_refuses_a_caller_without_the_identity`, `an_upstream_connection_serves_one_request`.
- H10. The public certificate is reloaded without a restart and without dropping a connection; a bad file keeps the old certificate. Test: `reload_swaps_the_certificate_for_new_connections`, `bad_files_keep_the_old_certificate`, `a_key_that_does_not_match_is_refused`.
- H11. No request URI, query, header or body is ever logged. Test: `refusals_log_no_request_data` with a capturing subscriber over the whole case list.
- H12. The front role of the process has no database credential, no KEK, no CA private key and no audit key: its Deployment mounts none, and a source scan fails if `crates/sinete-portal/src/front/` names a database, KEK, CA or recorder type. Test: `boundaries.rs` scan `the_front_door_names_no_database_kek_or_ca_type`, chart render test `the_front_deployment_mounts_only_its_own_secrets`.
- H13. A platform may only pass TLS through to it. The front door has no plain-HTTP listener for traffic, and the chart renders no Ingress or `HTTPRoute`. Test: `the_front_door_has_one_traffic_listener_and_it_is_tls`, render test.
- H14. One origin for host, authority and SNI, taken from `public_origin`; no second place states them. Test: `host_authority_and_sni_come_from_public_origin`, and `test_gateway_origin.py` is deleted because nothing remains to agree.
- H15. The route table, the case list and the NGINX templates cannot drift during R1 and R2: a stale generated case file fails the build. Test: `route_case_file_is_current`.
- H16. After R3 a configuration, chart value, Compose file or document that names the gateway's removed inputs is refused as unknown or absent. Test: the chart's unknown-value test (`ci/test-render.sh:63-81`) and the `deny_unknown_fields` tests of `settings.rs:337-343`, extended.

### 3.2 How this relates to A2, B1 and B17

A2 says "Public TLS and its certificate belong to the platform (Ingress or Gateway with cert-manager; a stock proxy in Compose ...). The code does not do ACME" (decision record line 28; `docs/adr/0012-deployment-responsibilities.md` decision 3). Plan 0002 drops the NGINX gateway on the same ground (`docs/plans/0002-single-chart.md:22,362`). This step reverses the part of A2 that says the platform ends TLS. It keeps the part that says the code does no ACME: a certificate manager (cert-manager, or the operator) still issues the public certificate and writes it to a Secret or a file; the front door reads and reloads it. Why: the study's three facts, which hold for every shared proxy, not only Cilium's: ending TLS in a proxy shared with other workloads puts session cookies and the PKCS#12 file with its password in clear there; passthrough routing is by SNI and never by ALPN; header filters remove named headers and cannot keep a set. The threat model already records "tokens, codes and the setup token are visible to the ingress" as a cost of platform termination (`docs/threat-model-v2.md:783-788`, "Compromised ingress" row, `:211`); with TLS ending in the product that cost goes away for the tokens and the upload, and a platform's gateway sees ciphertext only.

Proposed record entries, written into part F of the decision record by slice S1 once the owner confirms:

- F1. Public TLS ends in the product's front door. Platform gateways and load balancers pass TLS through. No plain-HTTP mode and no platform-terminated mode is supported (amends A2 and ADR 0012 decision 3).
- F2. The front door is a role of `sinete edge`, started by configuration (`[edge.front]`), run as its own Deployment of the same image, separate from the tunnel role. Reason in 4.1.
- F3. The route fence is one typed table shared by the front door and the tests of the Vault and the Console. The Vault and the Console keep repeating the checks they make today.
- F4. The Console authenticates the front door by client certificate, as the Vault does.

B1 and the exceptions in C5: the front role holds the public certificate's private key and the client key it presents to the Console and the Vault. C5 allows the first only as an exception "when the Vault terminates public TLS itself on a VPS"; after this step it is a standing exception on every installation, and the record must say so. It holds no KEK, no CA key, no audit key and no database credential. It is the same two secrets the NGINX pods hold today. The tunnel role keeps everything B1 forbids it today (2.3). This step does not try to fix that: that is the step that moves the tunnel behind the socket.

B17: the front role has no database access, so it does not widen B17's target. The tunnel role keeps its `sinete_edge` role and its ledger writes. The step neither depends on B17 nor blocks it: when the tunnel loses its database, nothing in the front role changes.

### 3.3 Not in this step, and which step owns it

- The Vault's split into an exposed part and a key part, the Unix socket and B6: the plain HTTPS and socket step. The front door is the exposed part for browsers only.
- The protocol's own routes (`/.well-known/`, `/api/`, `/vault/`, WebSocket tunnel, DPoP) and removal of ALPN `sinete-edge` and device mTLS (A3): the protocol and agent steps. The table has no row for them; adding one is one line in the table and one test case. `/vault/` stays reserved and returns `404` (G13).
- Moving the tunnel behind the Vault, removing its database role and its CA key (B1, B17): the socket step.
- Tenant resolution by host (C4), tenant-bound routing, per-tenant limits: tenancy step. The front door has one origin.
- ACME. The certificate comes from a file.
- Per-address limits and a client IP in logs or in the ledger. Behind a TLS passthrough the address the front door sees is the load balancer's or the platform proxy's, so a per-address limit would limit the proxy. No PROXY protocol support is added. The limits here are global.
- Sharing the tunnel's per-process state (`ChoiceStore`) so that the tunnel can have replicas: its own step. The tunnel Deployment stays at one replica.
- A TLS certificate shared between the public listener and the tunnel listener. They are two certificates for one name today and stay so.
- The rename of the front door's client certificate name (section 4.6, open question 3).

## 4. Design

### 4.1 Where the code runs

Direction as given: the process "already the only one exposed to PCs and portals" becomes the front door. The code says to take the code location and the binary from that, and not the running process.

What stays from the direction: the code lives in `sinete-portal` and runs as `sinete edge`. The crate already has `hyper` (server and client), `rustls`, `tokio-rustls`, `aws-lc-rs` and `webpki-roots` (`crates/sinete-portal/Cargo.toml`), the ALPN name, and a start path that needs no database when `[edge.proxy]` is absent (`admin.rs:339-342`). `crates/sinete/tests/boundaries.rs` allows `sinete-portal` the edges to `sinete-core`, `sinete-db`, `sinete-packs` and `sinete-proto` only (`:50-53`); the front door needs no new edge, because the route table goes in `sinete-core`, which `sinete-vault` and `sinete-site` also depend on (`:38-64`). A new crate for it would need `ALLOWED_EDGES` entries and gives nothing.

What changes: the front role runs in its own Deployment, and reaches the tunnel role by passing the connection through, as NGINX does today. Reasons, each from the code:

1. The tunnel role is stateful and has no replicas (`ChoiceStore`, 2.3; chart default 1). The gateway has two replicas today. Merged in one process the front door's availability would drop to one pod, and an Edge restart (a pack revision, an agent change) would take the whole site down, plus every open tunnel.
2. The tunnel role holds a database login, the audit key and a CA private key (2.3). Merged, the process that parses public HTTP shares memory with them. `panic = "abort"` in the release profile (`Cargo.toml:144-148`) also makes any panic in the public parser kill the tunnels.
3. Without the agent there is no tunnel role at all (2.1); a front role that is a mode of the tunnel process would still need to run alone, with no database. A separate role covers both cases with one shape.
4. A certificate renewal restarts nothing in the front role (4.2). In a merged process the same renewal path would sit next to the long-lived tunnels.

How the front role passes `sinete-edge` on: it reads the ClientHello bytes into a buffer, decides by ALPN and SNI, dials the configured tunnel address, writes the buffered bytes and then copies both ways without looking at them. That keeps G3 to G5: the device handshake ends in the tunnel role, with its own certificate and its own device CA, as today.

Alternatives, answered:

| Alternative | Verdict | Reasons from the code and the record |
|---|---|---|
| The Vault ends TLS itself (the study's recommended end state) | No, not in this step | The custody listener requires a client certificate on every connection and is built as a private mTLS listener (`custody/tls.rs:66-82`); it would need a second, public listener. The Vault holds the KEK (`kek_path`, `custody.rs:50-51`) and, since plan 0003, the login code and a database pool; A4 and B1 want the part that faces the internet to hold none of that, and the study itself argues for keeping the Vault off the internet. The Vault would also have to proxy the Console's pages (a new outbound client in the Vault: `boundaries.rs:570-577` allows one HTTP client builder, in `login/fetch.rs`) and splice `sinete-edge`. The study's recommendation fits the future split into exposed and key parts (A4); that split does not exist yet, so today it would put the KEK holder behind the public parser. Revisit when A4 is built: the front role is then what A4 calls the exposed part, and the table moves with it |
| A new fourth process only for the front door | Same effect as the verdict above, without a new subcommand | The gateway already is a Deployment today; the front role replaces it one for one (gateway, Console, Vault, optional Edge). A new subcommand and a new crate add `ALLOWED_EDGES` entries, a second binary entry and a second config top-level for code that `sinete-portal` already has the dependencies for |
| The front door inside the tunnel's process (the literal direction) | No, for now | Reasons 1 to 4 above. It becomes reasonable when the tunnel has no per-process state and no database (B17): then the splice can become an in-process call. That is a later simplification and does not change the table or the tests |
| Keep NGINX as an optional mode | No | P9: no second path. Two implementations of one security fence double the matrix and drift (eleven `map` tables against one typed table). The only period with two is R1 and R2, behind a value that S7 deletes, with the same case list run against both |
| The platform's own HTTP gateway ends TLS (`HTTPRoute`, `BackendTLSPolicy`) | No | The study's three facts (cookies and the PKCS#12 password in a shared proxy; no ALPN routing; no header allow-list). Not supported after R3 |

### 4.2 Listener, TLS and ALPN

One public listener, `[edge.front] listen`, TCP, default `127.0.0.1:8443`, the chart sets `0.0.0.0:8443` (a non-root container cannot bind 443, as today). A single `accept` loop with a connection permit taken before anything is read.

Per connection:

1. Take a permit from the front's connection semaphore (4.3). No permit: close at once, without reading.
2. Read the TLS records of the ClientHello into a buffer of at most 16 KiB plus the record header, within the ClientHello limit (default 10 s, G6). Feed a rustls `Acceptor` with a copy; it parses the ClientHello with rustls's own parser and yields the ALPN list and the SNI. A non-TLS first byte, a record larger than allowed or a timeout closes the connection with no reply. Unverified: that rustls's `Acceptor` is fed correctly from a replay buffer and returns `ClientHello::alpn()` before any handshake output; to be settled in S4 with a test before the design is final.
3. Decide, in this order:
   - the ALPN list contains the whole token `sinete-edge` (exact bytes, not a prefix): if the SNI is the origin's host and `[edge.front.agent]` is configured, splice (4.2.1); otherwise close with no reply. G3, G4, G7.
   - otherwise terminate TLS as HTTPS with the buffered bytes replayed first (a small reader that yields the buffer, then the socket).
4. For HTTPS, the `ServerConfig` has no client authentication, ALPN `["http/1.1"]` only, TLS 1.2 and 1.3 from rustls's safe defaults with the `aws-lc-rs` provider (as `identity.rs:208-212` and `custody/tls.rs:63-64` already do), no session-ticket key shared across replicas (a resumption on another replica is a full handshake), and a certificate resolver that returns the certificate only when the SNI equals the origin's host (lower case) and otherwise returns none, which fails the handshake (G1, G2). A client that offers no ALPN is served as HTTP/1.1; a client that offers only `h2` fails the handshake (H5).

Not requesting a client certificate on the HTTPS path matters: today's edge listener sends a certificate request to every client because one `ServerConfig` serves both (`identity.rs:203-212`), and a browser that holds a matching device certificate could be prompted. The split by ALPN removes that.

#### 4.2.1 Splice

- Target: the configured `[edge.front.agent] address`, fixed in configuration. The SNI never selects a destination, so there is no way to make the front door connect somewhere else.
- Dial limit 5 s, resolved at each connection (G6, G23). The buffered ClientHello is written first. Then bytes are copied both ways, with an idle limit between bytes (default 10 minutes, G6) and a half-close handled so that one side ending ends the other after the idle limit.
- It has its own connection limit, so a flood of agent connections cannot take the HTTPS permits and the other way round.
- Unverified: whether the agent sends keep-alive traffic inside the tunnel. A tunnel idle for more than the limit is cut today (G6) and stays cut; the limit is configuration.

#### 4.2.2 Certificate reload

- The cert and key files are read at start; a failure to read, parse, or match them (rustls's `CertifiedKey` consistency check) stops the process before it listens (G28).
- A task re-reads both files every 30 s (a polling interval value, no file-watch dependency), builds a new `CertifiedKey` and swaps it into the resolver (`RwLock<Arc<CertifiedKey>>`). A read that fails, a pair that does not match, or a certificate whose names do not include the origin's host keeps the old one and logs one line without file contents. New connections get the new certificate; open connections are not touched. Kubernetes updates a projected Secret by swapping a directory link, so a pair read from one directory is consistent; on a plain file layout a torn read fails the match check and the next tick succeeds. Unverified: the swap latency of a projected Secret.
- This replaces the chart's reliance on a rollout when the public Secret changes (`secretRevision`, `templates/runtime.yaml:98`). The client certificate and the upstream CAs are read once at start and change with a rollout, as the Vault's and the Console's do (`custody.rs:259-270`).
- `/readyz` of the health listener fails when the loaded certificate has expired (4.7).

### 4.3 HTTP stance, timeouts and limits

HTTP/1.1 only, on the front side and the upstream side (H5). HTTP/2 is not offered. Reasons: the routes are an admin UI and a few JSON calls, the Console and the Vault are `hyper` servers that speak HTTP/1.1, and offering HTTP/2 would add a downgrade step between two framings, which is the classic source of smuggling (section 6). HTTP/1.0 is accepted by `hyper`; pipelined requests are served one at a time.

What NGINX gave for free, and what `hyper` 1.x does and does not do, in this plan's reading (Unverified: all of the `hyper` behaviours are to be pinned by the named tests; I did not run them):

| Bound | NGINX today | `hyper` server | Design |
|---|---|---|---|
| TLS handshake | not set (the stream preread covers the ClientHello only) | none | `handshake_timeout`, default 10 s, around the acceptor |
| Request headers | `client_header_timeout 10s` | `header_read_timeout` with a timer (the Edge sets 30 s: `proxy/mod.rs:101,501-505`) | `header_timeout`, default 10 s; unverified whether it also bounds the idle wait for the next request on a kept connection |
| Request body | `client_body_timeout 15s` between two reads | none | a body wrapper that fails the request when no frame arrives for `body_progress_timeout`, default 15 s |
| Response write | `send_timeout` (default 60 s, Unverified) | none | an I/O wrapper that fails the connection when a write makes no progress for `write_progress_timeout`, default 60 s |
| Keep-alive idle | `keepalive_timeout` (default 75 s, Unverified) | none | `keepalive_timeout`, default 30 s, enforced by the I/O wrapper while no request is in flight |
| Header size and count | `large_client_header_buffers` (default, Unverified) | `max_buf_size`, `max_headers` | set explicitly: `max_header_bytes` default 16 KiB, `max_headers` 64; over the limit gives `431` or `400` and no upstream call |
| Total time of a request | none | none | a route class deadline: pages and login 60 s, machine 15 s, upload 120 s. The Vault has its own 15 s and 5 s bounds (2.4) |
| Connections | 256 slots in one worker | none | two semaphores: `max_https_connections` default 512 and `max_agent_connections` default 512 (the splice). Proposals, not measured |
| Upstream connect | not set (NGINX default 60 s) | none | `upstream_connect_timeout` 5 s |
| Upstream response | `proxy_read_timeout` default 60 s | none | `upstream_progress_timeout` 60 s between reads, inside the route deadline |

My reading of the NGINX connection count: each HTTPS request holds a slot for the client side of the stream listener, one for its connection to 127.0.0.1:8444, one for the accepted connection there, and one for the upstream, out of 256 (`nginx.conf:6`, ARC:15-21). That is about 64 concurrent requests; not measured.

On overload the front door answers `503` with `Retry-After: 1` when it has accepted the request and cannot take a permit for the upstream, and closes connections it has no permit for without a reply (as a full NGINX does). The Vault already answers `429` or `503` when its own permits run out (E8, E12); the front door passes those answers on untouched.

All defaults are proposals. The plan asks for them to be measured on a deployed pair before R2 (open question 9).

The front door's own error responses have no body, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff` and `Connection: close`: `400`, `403` (machine route with a `Cookie`), `404`, `413`, `415`, `421`, `431`, `502` (upstream connect, TLS or framing failure), `503` and `504`. They never carry upstream text. NGINX's pages announce "nginx" even with `server_tokens off`; these announce nothing.

### 4.4 The route table

One table in `sinete-core`, module `routes`, plain data, no I/O, no `http` types, so that it is Apache-2.0 and every crate may read it. `sinete-core` already holds domain types and is a dependency of the Vault, the Console and the portal crate (`boundaries.rs:38-64`); open question 4 asks whether it should be a crate of its own.

```text
Route {
    id:        &'static str,          // appears in logs and tests, never a URI
    methods:   &'static [Method],     // exact; HEAD only where listed
    path:      &'static [Segment],    // Lit("a1") | Lit("upload.css") | HexUuid | Uuid | Token{min,max} | Digest64
    query:     Query,                 // None | Any | Notice(["approved","revoked","invalid"])
    media:     Media,                 // None | Octet | Json | Form | JsonOrForm, plus allow_empty_body
    body_max:  u32,                   // bytes; GET and HEAD never carry one (G10)
    headers:   HeaderSet,             // Upload | Login | Machine | Page
    upstream:  Upstream,              // Vault | Console
    cookie:    Cookie,                // Forward | Refuse403 (machine) | NotApplicable
    set_cookie:SetCookie,             // Pass | Hide
}
```

The matcher is a pure function of the method, the raw request target and the raw header facts the route needs. It never decodes, never normalizes, never trims a trailing slash and compares the path bytes as sent (G11). `HexUuid` matches hexadecimal digits and hyphens as `[0-9A-Fa-f-]+` does today for `disable` (DCT:36); `Uuid` is the 8-4-4-4-12 form (DCT:53); `Token` is the 22 to 1400 base64url characters of passkey proposals (DCT:54). Rows, from the templates:

| Class | Routes (method, raw path) | Query | Media, body, headers |
|---|---|---|---|
| Upload to the Vault | `GET /a1/upload`, `GET /a1/upload.css`, `GET /a1/upload.js`; `POST /a1` | none | `POST`: `application/octet-stream`, 1,049,602 bytes; header set Upload; `Set-Cookie` hidden |
| Login to the Vault | `POST /auth/oidc/login`, `POST /auth/oidc/reauth`, `POST /auth/logout`; `GET /auth/oidc/callback`; `POST /admin/users/{HexUuid}/disable`; `POST /account/passkeys/start`, `POST /account/passkeys`; `POST /devices` | only the callback takes one (any) | JSON or form or no body (`/devices` and `disable` form or none; `/account/passkeys` JSON only; `/account/passkeys/start` JSON or none); 32 KiB; header set Login; `Set-Cookie` passes |
| Machine to the Vault | `POST /agent/pair/start`, `POST /agent/pair/token` | none | JSON only, 1 KiB; header set Machine; any `Cookie` gives `403`; `Set-Cookie` hidden |
| Console pages | `GET` and `HEAD` of `/`, `/login`, `/account`, `/auth/session-status`, `/auth/reauth`, `/admin/users`, `/admin/sso`, `/history`, `/approvals`, `/downloads`, `/certificates`; the five static assets; `/downloads/{id}/{64 hex}`; `/devices` | any, except `/devices`: only `notice` with the three values | header set Page |
| Console writes | `GET`, `HEAD`, `POST` of `/certificates/{Uuid}/usage` and `/admin/users/{HexUuid}/certificate-usage`; `POST /approvals/{Uuid}/approve`, `/apply`; `POST /account/passkey-proposals/{Token}`; `POST /certificates/a1/grant`, `/certificates/a3`; `POST /certificates/a3/{HexUuid}/update`, `/delete` | none | JSON or form or no body; 32 KiB; header set Page |

The row text above is a summary for the plan; the table is the source and the full path lists are the ones in DCT:13-58 and the allowed lists of TS:146-181. Anything not in the table gets `404`, whatever the upstream would do (G11, G13). The order of checks is the one NGINX has, so that status codes stay the same: connection and TLS, `Host` (`421`), origin-form (`400`), framing (`400`), the `GET`/`HEAD` body rule (`400`), route (`404`), machine `Cookie` (`403`), media (`415`), body (`413` while streaming), then the upstream.

One source, three users:

- The front door reads the table at run time.
- The Vault's and the Console's tests read it to check their own routers: every route sent to the Vault is served to the gateway peer by `custody/http.rs` and every Vault route for the gateway peer is in the table (the routers expose their path constants already: `login_http.rs`, `login_pairing_http.rs`, `login_passkeys_http.rs`, `login_admin_http.rs`); the same for the Console's `console_router` (`sinete-site/src/http.rs:117-139`). A route the Console serves that is not public (`/livez`, `/readyz`) is on an explicit, short, tested list.
- A generated case file, `deploy/custody-gateway/route-cases.json`, lists the table's routes and mutations with the expected outcome. A Rust test fails when the committed file is not what the table generates, and prints how to regenerate it. `test-startup.py` replays the file against NGINX and the Rust integration tests replay it against the front door, which is how the two stay equal until NGINX is deleted. The file is deleted with NGINX; the Rust tests keep generating the cases in memory.

### 4.5 Headers

The front door builds each upstream request from scratch; it does not copy the client's. This is the allow-list the Vault locations have today (G18), now also for the Console.

| Header set | Sent upstream, nothing else |
|---|---|
| Upload | `Host` (the authority), `Content-Type`, `Origin`, `Authorization` |
| Login | `Host`, `Content-Type`, `Origin`, `Cookie`, `Sec-Fetch-Site`, `Accept` |
| Machine | `Host`, `Content-Type`, `Origin`, `Sec-Fetch-Site`, `Accept` (no `Cookie`: a request that has one never gets here) |
| Page (Console) | `Host`, `Content-Type`, `Origin`, `Cookie`, `Sec-Fetch-Site`, `Accept` |

Plus the framing headers the front door writes itself (`Content-Length` or `Transfer-Encoding: chunked`, chosen from what it validated) and `Connection: close` (4.6). `Authorization` reaches only the upload route, as today (G19).

- A singleton header (`Host`, `Content-Type`, `Origin`, `Sec-Fetch-Site`, `Accept`, `Authorization`, `Cookie`) that appears twice gets `400`. The Vault already refuses repeated `Origin` and `Sec-Fetch-Site` (`login_http.rs:412-425`), and TS:264 asserts that no header arrives twice; refusing at the front is stricter than NGINX and cannot hide a second value from the upstream. Unverified: what NGINX does with a repeated `Origin` today.
- An empty optional header is not sent; a present empty `Cookie` on a machine route is refused (the Vault refuses it too: `login_pairing_http.rs:259-260`; E12 says NGINX could not tell an empty `Cookie` from none).
- Header names are compared case-insensitively and values are not trimmed beyond what `hyper` does. A name or value `hyper`'s parser accepts but the table's checks do not need (any header outside the set) is dropped, not inspected.
- The Console set drops `User-Agent`, `Referer`, `Accept-Language`, `Accept-Encoding`, `If-*`, `Range`, `Cache-Control` and the like, which NGINX forwarded to the Console. From the search in 2.4 the Console reads none of them. This is a behaviour change; the smoke test exercises every page, and open question 5 asks for confirmation.
- Response headers: the upstream's pass, except hop-by-hop headers, `X-Accel-*`, and `Set-Cookie` where the route says `Hide`. `Location` is not rewritten (G21). The front door adds no header to a proxied response; the Console and the Vault add their own security headers (`harden`, `page_headers`, `harden_response`).

### 4.6 Upstream mutual TLS, identities and the peer table

- One `rustls::ClientConfig` per upstream: TLS 1.2 and 1.3, roots from the upstream's `ca_path` only (not the system roots), the name checked against `tls_name`, ALPN `http/1.1`, the front door's client certificate and key from `[edge.front.client]`. Session resumption stays on (a resumed handshake is cheaper) but is per upstream.
- One request per connection, closed after the response: the same as NGINX without an upstream keep-alive (Unverified, 2.2). So an upstream connection never carries two clients' requests, and a framing error in one response cannot reach the next request. The price is one TLS handshake per request to a cluster-local service; the Vault and the Console already pay that for each of their own database and Vault calls. If measurement shows it matters, pooling comes later with its own tests: a connection is reused only after a complete response with known length, never after an error, an early reply, an unread body or `Connection: close`, and never across the two upstreams.
- The address is resolved at each connection (G23), so a Service IP change needs no restart. `address` is `host:port`; the name checked is `tls_name`, which defaults to the host part and which the lab sets to a name other than the address (as `local-sso/compose.yaml:184-202` does today).
- No retry to another upstream and none on the same one after a request has started (G21): a failed request is `502`.

Identities:

- The Vault's peer table (`custody/tls.rs:19-45`) does not change in this step. The front door presents the certificate the gateway presents today, with DNS SAN `sinete-custody-gateway`, and the Vault serves it the routes it serves the gateway peer. Because the NGINX gateway and the front door are never the Vault's peers at the same time except during a switch back and forth, no second name is accepted. Renaming the SAN to say what the peer is now needs a reissue of every operator's client certificate in the same window as the Vault; it is the owner's call (open question 3) and not needed to remove NGINX. Code names (`Peer::Gateway`, `gateway_client_ca`, the chart's `gateway*` Secrets) are renamed in S7 and listed in the upgrade table; the certificate name stays until the owner decides.
- The Console gains an authenticated caller. `[console.tls] client_ca` (a PEM file) turns on client authentication on the Console's TLS listener, and a connection whose certificate does not have the DNS name `sinete-custody-gateway` gets `403` before any route runs, with the same SAN rule as the Vault's (exactly one known name). Because the kubelet probes the Console over HTTPS on this port with no client certificate (`templates/runtime.yaml:143-171`), the Console gets `[console] health_listen`, a plain-HTTP listener with `/livez` and `/readyz` only, as the Vault has (`custody.rs:43-45`), and the chart's probes use it. The Console's NetworkPolicy stays: the certificate is added, not substituted. Unverified: that no other client reaches the Console's HTTPS port (the lab's `entry.mjs` and the `smoke` script were not read for this).
- The front door needs no gRPC identity and no database. The Console keeps its own client certificate towards the Vault (`sinete-custody-console`); the table cannot let one identity be mistaken for the other, because the Vault tells them apart by SAN and the front door has one SAN only.

The front door calls the Vault for the routes of its three Vault classes and the Console for its own; it never calls `/internal/*`, `/a1/delete` or `/livez` (the table has no row for them), so the Console-peer routes stay unreachable from the front door even though the Vault would answer them to the right identity only.

### 4.7 Health, readiness, shutdown

- `[edge] listen` is the health listener, plain HTTP, loopback by default, with `/livez` and `/readyz` (`crates/sinete-portal/src/lib.rs:54-58`). `/livez` is `200` while the process runs. `/readyz` becomes `503` until the certificate is loaded, while the loaded certificate is expired, and from the moment shutdown starts. It does not call the upstreams: a Console that is down would otherwise take the Vault's login and the agent's pairing out with it. Open question 8 asks whether it should.
- The chart's front probes use the health port (HTTP) instead of the TCP socket (`templates/runtime.yaml:151,161,170`), as the Edge's do.
- Shutdown: on the signal the process stops accepting, `/readyz` fails, keep-alive connections are closed after their current response, and requests in flight get the chart's grace period. Spliced connections are cut at the end of the grace period. The tunnel role keeps its own behaviour (`proxy/mod.rs:411-444` returns at shutdown and lets tunnels run).

### 4.8 The Edge's database access and role

Unchanged for the tunnel role: role `sinete_edge`, the login in `database.edge_url_file`, granted by the existing migrations, used by the recorder (`crates/sinete-portal/src/ledger.rs`, not re-read for this plan). The front role opens no database: `sinete edge` with `[edge.front]` and without `[edge.proxy]` goes down the path of `admin.rs:339-342` extended to start the front listener, and needs no `[database]` and no `[edge_services]`. The front Deployment mounts none of the tunnel's Secrets (H12). A process may have both tables (`sinete all` for a single container, section 4.9), and then it is the union.

### 4.9 Configuration keys

One shape, in `sinete.toml`, under the existing `[edge]` table. `public_origin` stays at the top level and is required when `[edge.front]` is present; the host, the authority and the SNI are derived from it (H14); `Config::finish` copies it as it does for the Console (`settings.rs:145`).

```toml
public_origin = "https://sinete.example.com"

[edge]
listen = "0.0.0.0:7402"                    # health, as today

[edge.front]
listen = "0.0.0.0:8443"                    # default 127.0.0.1:8443
cert_path = "/run/secrets/sinete/public/tls.crt"
key_path  = "/run/secrets/sinete/public/tls.key"

[edge.front.console]
address  = "sinete-custody-console.ns.svc.cluster.local:7403"
tls_name = "sinete-custody-console.ns.svc.cluster.local"   # default: host of address
ca_path  = "/run/secrets/sinete/console/ca.crt"

[edge.front.vault]
address  = "sinete-custody-vault.ns.svc.cluster.local:7445"
tls_name = "sinete-custody-vault.ns.svc.cluster.local"
ca_path  = "/run/secrets/sinete/vault/ca.crt"

[edge.front.client]                         # presented to both upstreams
cert_path = "/run/secrets/sinete/vault/tls.crt"
key_path  = "/run/secrets/sinete/vault/tls.key"

[edge.front.agent]                          # optional: the tunnel role
address = "sinete-custody-edge.ns.svc.cluster.local:7404"

[edge.front.limits]                         # every key optional, defaults in 4.3
max_https_connections = 512
max_agent_connections = 512
handshake_timeout_s = 10
header_timeout_s = 10
body_progress_timeout_s = 15
write_progress_timeout_s = 60
keepalive_timeout_s = 30
agent_idle_timeout_s = 600
max_header_bytes = 16384
max_headers = 64
```

- Every table refuses unknown fields (`#[serde(deny_unknown_fields)]`, as `config.rs` does). No key has a version, an alias or a fallback.
- Lowering the security of the front door has no key: there is no plain-HTTP listener, no way to turn off the `Host` check, no client-certificate-optional mode for the Console, no wider header set. Nothing is added to `[unsafe]`.
- `Console` additions: `[console] health_listen` and `[console.tls] client_ca`. Vault: none.
- `check_listeners` (`settings.rs:176-200`) includes `edge.front.listen`; `Config::listeners` of the portal config returns it (`config.rs:94-104`).
- `sinete all` starts the edge child as today; with both `[edge.front]` and `[edge.proxy]` in one file it is one process that serves both, `agent.address` pointing at the proxy's own `listen`. This is the only case where the two roles share a process, and it is the single-container shape, not the chart's.
- The environment is not read: the three variables stay the only ones (`boundaries.rs:925-960`).

### 4.10 Chart, Compose and lab

The component names stay the same count: `gateway` becomes `front`, `console`, `vault` and the optional `edge` (the tunnel) stay.

Chart, by slice (S5 adds beside, S6 flips the default, S7 deletes):

- S5 adds a Deployment `front` and a Service, with a value `entry` set to `nginx` (default) or `front` choosing which one renders. Both never render together. `entry` is the transitional selector; S7 removes it.
- The `front` Deployment: command `["--config", "/etc/sinete/config/sinete.toml", "edge"]` of the Sinete image; the ConfigMap holds the TOML of 4.9, rendered from `publicHost` and the service hosts by helpers like `serviceHost` (`_helpers.tpl:29-31`); Secrets mounted: the public certificate, the Console's CA, the Vault's CA, the client certificate and key. These are the three Secrets the gateway reads today (`runtime.yaml:3-7`), so existing installations reuse them unchanged: the front role reads the Vault CA and client bundle for both upstreams and the Console CA for the Console. Probes on the health port; two replicas by default; the gateway's values (`replicas`, `serviceAnnotations`, `loadBalancerClass`, `allocateLoadBalancerNodePorts`, `externalTrafficPolicy`, `sourceCidrs`, `resources`) apply to it.
- NetworkPolicy of `front`: ingress `gateway.sourceCidrs` on 8443; egress DNS, the Console 7403, the Vault 7445, the tunnel 7404 only with `agent.enabled`; no Postgres egress, which the other components have (`networkpolicy.yaml:81-97`). The tunnel's ingress admits the front pods (today: gateway pods, `networkpolicy.yaml:34-45`). The Console's policy admits the front pods.
- The Console's Deployment gets `health_listen`, the client CA mount and probes on the health port; the Vault's `clientCa` Secret is mounted into the Console so that one CA trusts both client names (S2).
- The tunnel Deployment is unchanged apart from its ingress source.
- `test-render.sh` gains: the front render (no database Secret, no audit key, no CA key: `the_front_deployment_mounts_only_its_own_secrets`), the selector, the unknown-value tests, and the same check that the TOML parses with `deny_unknown_fields` (a small Rust test binary or a `sinete` subcommand run in the test; Unverified how `test-rendered-config.py` checks the TOML today beyond what it printed in `test-render.sh`).

Compose (`deploy/custody-gateway/`, renamed `deploy/custody/` in S7): S5 adds `front.compose.yaml`, an overlay that replaces the `gateway` service with a `front` service from the Sinete image and a `configs:` entry holding the TOML, with `SINETE_CUSTODY_HOST` giving `public_origin` as the other generated files already do (`compose.yaml:67-109`). S6 makes it the default file set. S7 folds it into `compose.yaml` and deletes `gateway.compose.yaml`. `agent.compose.yaml` keeps the `edge` service; its `EDGE_UPSTREAM` environment goes (it was the gateway's), and `[edge.front.agent] address` points at `edge:7404`.

Lab (`deploy/local-sso`): the `gateway` service becomes a `front` service of the lab image with the lab's config (`PUBLIC_HOST` and `PUBLIC_AUTHORITY` disappear, so `test_gateway_origin.py` has nothing to check and is deleted in S7). `lab.sh prepare_gateway` keeps creating the same certificates and the client identity (`lab.sh:106-126`); the NGINX layout is not kept as an option.

Smoke (`portal-smoke.mjs`): S5 makes the gateway under test selectable by an argument: NGINX (as now) or `sinete edge` in the front role, with the same PKI (it already issues `gateway-client` with SAN `sinete-custody-gateway` and the `public` certificate: `:300-311`), and with the ports as parameters (the script asserts that 8443 and 8444 are free because "the gateway template fixes them", `:81-86,905-906`; the front door has no inner port and a free `listen`). In S5 CI runs both. In S6 CI runs the front door only. Every assertion stays; the gateway-specific ones (`fetchLocal` with `Host: evil.example.test`, the cookie refusals, `/vault/`, near misses) are the same requests against the new target. The `startGateway` function and the `docker run` of NGINX go in S7. No assertion is removed to make it pass. Unverified: how many of the script's 1,217 lines depend on the NGINX container beyond `startGateway`, `gatewayLog` and the two port checks.

### 4.11 How a platform exposes it

Exactly two ways, both of which pass TLS bytes without opening them:

1. A TCP load balancer on 443 to the `front` Service (the chart's `LoadBalancer` Service: `service.type: LoadBalancer`, the default, as today), or the VPS's own port forwarding or `ports:` of Compose.
2. A passthrough `TLSRoute` (Gateway API listener with protocol `TLS` and mode `Passthrough`, routing by SNI to the `front` Service, `service.type: ClusterIP`). The chart does not render the route; the README gives an example. Passthrough routing is by SNI only, which is enough here because the front door does the ALPN split itself.

Not supported, and said so in the README and refused by the design (no plain listener, no `HTTPRoute`, no Ingress template): a platform that ends TLS. A proxy that ends TLS would break ALPN `sinete-edge` and would see cookies and the PKCS#12 password in clear. SNI must be the origin's host; a client without SNI is refused in both layers.

For the Musa cluster the path becomes NLB, Cilium passthrough Gateway, `TLSRoute`, `front` Service, which the study describes as the path with NGINX replaced; Musa's repository is not touched by this plan.

## 5. Slices

Each slice is one pull request, keeps `just ci` green, and says what changes for an operator. Existing tests keep their assertions. `ALLOWED_EDGES` needs no new line in any slice: the front door adds no crate edge. Releases are named R1 to R3 here only; their version numbers are the release process's.

| Slice | Subject | Release |
|---|---|---|
| S1 | The route table in `sinete-core`, the router cross-checks, the generated case file, the differential test, decision record part F | R1 |
| S2 | The Console authenticates its caller (client CA, health listener); NGINX presents the client certificate to the Console | R1 |
| S3 | The front door engine in `sinete-portal`: matcher use, headers, bodies, upstream client, responses, errors, logging | R1 |
| S4 | The listener: TLS, reload, ALPN dispatch, splice, limits, health; process wiring and settings | R1 |
| S5 | Packaging beside NGINX: chart, Compose overlay, lab, smoke runs both | R1 |
| S6 | The default flips to the front door | R2 |
| S7 | Delete NGINX, the selector, the templates and their tests; rename; upgrade guide; record | R3 |

### S1. The route table, the cross-checks and the case file

- Scope: `sinete_core::routes`: the table of 4.4 as `const` data and the pure matcher, no behaviour change anywhere. Tests in `sinete-vault` and `sinete-site` that read the table (H1). The case generator and `deploy/custody-gateway/route-cases.json`. `test-startup.py` replays the file against NGINX in addition to its own checks. The decision record gets part F (F1 to F4 of 3.2), after the owner's confirmation.
- Files: `crates/sinete-core/src/routes.rs` (and `lib.rs`), `crates/sinete-core/tests/routes.rs`, `crates/sinete-vault/src/custody/routes_tests.rs`, `crates/sinete-site/src/http.rs` tests, `deploy/custody-gateway/route-cases.json`, `deploy/custody-gateway/test-startup.py`, `docs/plans/0000-decision-record.md`.
- Acceptance: `the_table_names_no_route_twice`, `near_misses_match_nothing` (every mutation of 4.4 against the matcher), `raw_path_is_not_normalized`, `hex_uuid_matches_hex_and_hyphens_only`, `vault_serves_every_route_the_table_sends_it`, `console_serves_every_route_the_table_sends_it`, `route_case_file_is_current`, and `route_cases_agree_with_nginx`. The last one is new coverage of the existing NGINX templates; if it finds a case where NGINX and the table differ, the table follows the templates (G11 to G14) and the difference is listed in the pull request.
- Rollback: revert; nothing depends on it yet.
- Risk: low. A case where the templates and the routers disagree today would be found here; that is the point.

### S2. The Console authenticates its caller

- Scope: `[console] health_listen`; `[console.tls] client_ca`; a SAN check (exactly `sinete-custody-gateway`) before routing; the chart mounts the Vault's client CA Secret into the Console and moves the Console's probes to the health port; Compose and the lab do the same; the NGINX location `/` gets the three `proxy_ssl_certificate` lines of the Vault locations, so the NGINX gateway keeps working with a Console that requires the certificate; `tls-fixture.js` makes the Console fixture require it; `docs/upgrade.md` lists the new keys.
- Files: `crates/sinete-site/src/tls.rs`, `lib.rs` (config), `deploy/custody-gateway/default.conf.template` (location `/`), `deploy/custody-gateway/tls-fixture.js`, `test-startup.py`, `compose.yaml`, `deploy/helm/sinete-custody/templates/{runtime,config,networkpolicy}.yaml`, `values.schema.json`, `ci/*`, `deploy/local-sso/*`, `docs/upgrade.md`.
- Acceptance: all existing tests unchanged. New: `the_console_refuses_a_caller_without_the_identity` (no certificate, a certificate from another CA, a certificate with `sinete-custody-console`, one with both names: all refused before a route), `the_console_serves_the_gateway_identity`, `console_health_listener_answers_only_liveness_and_readiness`, `test-startup.py` asserts the NGINX gateway presents `DNS:sinete-custody-gateway` to the Console fixture, `smoke` unchanged and green.
- Rollback: the previous release's binaries and files. The Console of this release refuses a gateway that presents no certificate, so the gateway template of the previous release must not run with it (documented, as plan 0003 did for its gateway switch).
- Risk: medium for operators: one new Secret mount and a coordinated replace of the Console and the gateway. No code path in the front door depends on it yet.

### S3. The front door engine

- Scope: `crates/sinete-portal/src/front/`: `routes.rs` (use of the table), `request.rs` (framing checks, header sets, body streaming with limits and progress timeouts), `upstream.rs` (client config per upstream, one request per connection, the resolution at each connection), `response.rs` (hop-by-hop, `Set-Cookie` rules), `error.rs`, `log.rs` (route ids and outcomes only). Everything is generic over a connected stream, so tests need no listener. Rules for the module: no `unwrap`, `expect`, `panic` or indexing (`clippy::indexing_slicing` denied for `front/`), `panic = "abort"` makes a panic a process kill (4.1).
- Acceptance (in `crates/sinete-portal/tests/front.rs`, fake upstreams over rustls with `rcgen`, the pattern of `custody/tests.rs:56-66`): `route_cases_agree_with_the_table`, `upstream_sees_only_the_route_headers`, `upstream_target_is_the_matched_target`, `forged_forwarding_headers_never_arrive`, `machine_routes_refuse_any_cookie_before_the_media_type`, `an_empty_cookie_on_a_machine_route_is_refused`, `media_rules_per_class`, `body_limits_per_class_and_chunked_streaming`, `expect_100_continue_is_answered_only_for_accepted_routes`, `host_must_equal_the_authority_with_port`, `non_origin_form_targets_are_400`, `get_with_a_body_is_400`, `repeated_singleton_headers_are_400`, `smuggling_matrix` (H4: both framings, repeated or differing `Content-Length`, obsolete fold, bare line feed, space before a colon, control characters, chunk-size overflow, chunk extension abuse), `upgrade_is_dropped_both_ways`, `set_cookie_is_hidden_where_the_route_says`, `upstream_presents_the_client_identity`, `wrong_upstream_ca_or_name_sends_no_request`, `an_upstream_connection_serves_one_request`, `upstream_failure_is_502_without_detail`, `refusals_log_no_request_data`, `header_count_and_size_limits`. Each hyper behaviour named in 4.3 is pinned by a test here whatever it turns out to be.
- Rollback: revert; no process starts it.
- Risk: medium; it is the security-relevant code. The slice is reviewable alone because it is tested without a network.

### S4. The listener and the process

- Scope: `front/listener.rs` (accept loop, connection permits, ClientHello read and decision, TLS with the replayed buffer, certificate resolver and reload task, splice, per-bound timeouts and wrappers, graceful shutdown), `front/health.rs` (readiness rules), `sinete-portal/src/config.rs` (`FrontConfig`, `deny_unknown_fields`), `sinete/src/settings.rs` and `admin.rs` (`[edge.front]` starts the front listener without a database; `public_origin` required; `check_listeners`), `boundaries.rs` scan.
- Files: `crates/sinete-portal/src/front/{listener,health}.rs`, `crates/sinete-portal/src/config.rs`, `lib.rs`, `crates/sinete/src/{settings,admin,main}.rs`, `crates/sinete/tests/boundaries.rs`, `crates/sinete-portal/tests/front_listener.rs`.
- Acceptance: `tls_1_1_refused`, `unknown_sni_gets_no_certificate`, `no_sni_gets_no_certificate`, `h2_only_client_is_refused`, `sinete_edge_is_passed_untouched` (the fixture requires a device certificate; the client's view of the certificate equals the fixture's, as `test-startup.py:481-493` asserts), `sinete_edge_with_another_sni_goes_nowhere`, `sinete_edge_without_a_tunnel_is_closed`, `similar_alpn_goes_to_https`, `no_application_bytes_without_a_device_certificate`, `handshake_timeout`, `clienthello_timeout_and_size_cap`, `slow_headers_are_cut`, `slow_body_is_cut_between_reads`, `slow_reader_is_cut`, `idle_keepalive_is_closed`, `agent_idle_limit`, `connection_caps_refuse_new_connections_and_keep_old`, `https_flood_does_not_take_agent_permits`, `reload_swaps_the_certificate_for_new_connections`, `bad_files_keep_the_old_certificate`, `a_key_that_does_not_match_is_refused`, `startup_refuses_unreadable_or_mismatched_files`, `readyz_fails_when_the_certificate_expired`, `shutdown_stops_accepting_and_finishes_requests`, `the_front_door_has_one_traffic_listener_and_it_is_tls`, `host_authority_and_sni_come_from_public_origin`, settings tests for unknown keys and the listener clash, and the boundaries scan `the_front_door_names_no_database_kek_or_ca_type` (words: `sinete_db`, `KekProvider`, `LocalA1Vault`, `DevCa`, `LeafIssuer`, `PostgresRecorder`, `GrpcRemoteSigner`, as `scan_login_source` does for the Vault's login code).
- Rollback: revert; the chart and Compose do not start it yet.
- Risk: medium; resource bounds depend on `hyper` behaviours pinned in S3 and S4.

### S5. Packaging beside NGINX

- Scope: chart `front` Deployment, Service and NetworkPolicy and the `entry` selector (default `nginx`); `front.compose.yaml`; lab service; smoke runs both targets; `docs/ci.md`; READMEs of the chart and the gateway describe the front door and the two ways of exposing it (4.11); `docs/upgrade.md` explains the opt-in.
- Files: `deploy/helm/sinete-custody/{values.yaml,values.schema.json,templates/*,ci/*,README.md}`, `deploy/custody-gateway/{front.compose.yaml,README.md}`, `deploy/local-sso/*`, `crates/sinete-agent/tests/portal-smoke.mjs`, `.github/workflows/ci.yml` (two smoke runs), `docs/ci.md`.
- Acceptance: all existing tests unchanged. New: render tests for `entry=front` (`the_front_deployment_mounts_only_its_own_secrets`, no Postgres egress, probes on the health port, no gateway Deployment, the `LoadBalancer` and `ClusterIP` forms), `entry=nginx` unchanged, an unknown `entry` value refused by the schema; the smoke test passes with `sinete edge` in place of NGINX, including the sign-in through two software authenticators, the pairing, the upload and the Edge on ALPN `sinete-edge`.
- Rollback: set `entry=nginx` (the default); or the previous release.
- Risk: low for installations that do nothing; the opt-in is the rehearsal. A rehearsal on a real installation (a real certificate, a real load balancer, a real identity provider) is a manual step the owner authorizes; CI proves none of it (section 7).

### S6. The default flips

- Scope: `entry` defaults to `front`; Compose's default file set is the front door; the lab uses it; the smoke job runs the front door only; `docs/upgrade.md` gets the operator steps: reuse the three gateway Secrets, add the Console's client CA, `helm upgrade`, check, DNS unchanged. NGINX is still shipped and still tested by `test-startup.py`.
- Files: chart `values.yaml`, `compose.yaml`, `.github/workflows/ci.yml`, docs.
- Acceptance: existing tests; `smoke` green on the front door; `test-startup.py` still green on NGINX; the render test for the default is the front door.
- Rollback: `entry=nginx`, or the previous release's chart. This is the last release in which the value exists.
- Risk: the real change. Before it ships the owner has run the opt-in against a real installation (open question 10).

### S7. Delete NGINX

- Scope: delete `default.conf.template`, `agent-routing.conf.template`, `nginx.conf`, `gateway.compose.yaml`, `tls-fixture.js`, `test-startup.py`, `route-cases.json` (the Rust tests keep generating the cases), the chart's `files/` symlinks, the NGINX image reference, the `entry` selector, `local-sso/test_gateway_origin.py`; remove the `check_startup` and `check_routing` steps from the CI `test` job, `test-render.sh`'s gateway comparison and the NGINX start in the smoke script. Rename what names the gateway: the directory `deploy/custody-gateway` to `deploy/custody`, the chart value table `gateway` to `front`, the Secret values `gatewayPublicTls`, `gatewayConsoleCa`, `gatewayVaultClient` to `frontPublicTls`, `frontConsoleCa`, `frontClient`, and `[vault.custody] gateway_client_ca` to `client_ca`. `Peer::Gateway` becomes `Peer::FrontDoor` in code; the certificate name stays (4.6). An old key is refused as unknown (P9); `docs/upgrade.md` and the READMEs' upgrade tables list each rename and are the only places that name them. The threat model, the architecture document, the ADRs and the plans that describe the gateway are updated.
- Acceptance: all remaining tests; `boundaries.rs` still passes; a search finds no `nginx`, `PUBLIC_AUTHORITY`, `EDGE_UPSTREAM` or `agent-routing` outside `docs/upgrade.md` and the upgrade tables (a test or a CI step: `no_nginx_outside_the_upgrade_tables`); the chart refuses the removed values (`ci/test-render.sh:63-81` extended: `gateway.replicas`, `entry`, `gatewayPublicTls`); the Vault refuses `gateway_client_ca`.
- Rollback: the previous release (R2), whose chart has the value. There is no switch in R3.
- Risk: operator-visible renames, all refused loudly. No behaviour change on the wire.

## 6. Security analysis

References are to `docs/threat-model-v2.md`. That document describes the target in which the Vault is split into an exposed part and a key part; this step builds the browser-facing half of the exposed part and not the split (3.3).

Better:

- Tokens, codes, cookies and the PKCS#12 file with its password are no longer in clear in any proxy the product does not ship, on installations that pass TLS through (what gets worse, item 2, `:783-788`; compromised ingress, `:211`). This is the property the study's owner asked for, and it needs no cooperation from a platform's gateway.
- The fence becomes a typed table with generated tests of every near miss, against a set of eleven `map` tables that grew by lines (DCT:19-29 says so in a comment). The table is checked against the routers the requests are meant for (H1).
- The Console, which trusts the network today, authenticates its caller (S2, H9). A pod that can reach the Console no longer bypasses the fence.
- The header rule is an allow-list for the Console too (4.5). Today a client's `Cookie`, `Origin` and any other header reach the Console.
- Repeated singleton headers are refused at the front instead of being left to the upstream.
- The agent's TLS stops asking every client for a device certificate: a browser with a matching certificate is not prompted (4.2).
- Certificate renewal no longer needs a rollout, which ends tunnels today.
- No request is logged, as before (H11), now by a test.

Worse, or new:

- **A hand-written proxy replaces a widely used one.** What the Rust code adds that NGINX did not need from us is the logic around `hyper`, not the HTTP parsing: `hyper` parses both the front door's input and the upstreams' input (the Console and the Vault are `axum` over `hyper`), the front door re-frames every request itself, and the product has no `unsafe` (workspace lint `forbid`, AGENTS.md). Controls: the route table is data; the code between parse and forward is a few hundred lines in a module with `indexing_slicing` denied; `panic = "abort"` is a hazard (a panic ends every connection) so `unwrap`, `expect` and `panic` are denied and a panic-injection test is not enough: the plan asks for a fuzz target (section 7). Residual: a parser or logic bug in `hyper` or in `front/` is now the product's bug to find.
- **Request smuggling.** Needs two parsers that disagree about where a request ends. Here both ends are `hyper`; the front door never copies the client's framing (4.5), refuses the ambiguous forms (H4) and sends `Connection: close` upstream, so a desynchronized upstream response cannot be attached to the next request (4.6). Tested by `smuggling_matrix` at the front and by a fake upstream that records the bytes it received. Residual: a `hyper` bug that accepts a form the matrix does not list; the fuzz target and the upstream's own checks (the Vault and the Console refuse what they do not expect) bound it.
- **Header parsing differences between the front door and the upstreams.** The routes are matched on raw bytes and the same raw bytes are sent (H3, `upstream_target_is_the_matched_target`); nothing is decoded or normalized before the match, so `/a1/%75pload` is a `404` at the front and would be one at the Vault. The upstream receives only the header set, with singletons once. A header the front door's parser sees one way and the upstream's another cannot exist if the header does not reach the upstream.
- **HTTP/2 downgrade.** Not offered, on either side (H5). `h2` is not in the ALPN list, so the classic `h2`-to-`http/1.1` rewrite does not exist. The Console and the Vault still offer `h2` on their own listeners (`tls.rs:83`, `site/tls.rs:57`); the front door asks for `http/1.1`.
- **Connection reuse across identities.** One request per upstream connection (4.6); the front door has one client identity per upstream and many end users, none of whom authenticates to the upstream. Pooling is deferred and has conditions.
- **Resource exhaustion.** The gateway had 256 slots, ten-second header and fifteen-second body timeouts and nothing else. The front door has more bounds (4.3), but two of them `hyper` does not give and the code writes (body progress, write progress), and the number of connections is a configuration value, not measured. Behind a passthrough every client has the proxy's address, so there is no per-address limit (3.3): a single client can still use all permits. Mitigation: two separate permit pools so the agent and the browser do not starve each other, a short handshake and header time, and the platform's own rate limiting in front. Residual: a slow-connection flood at the permit count denies service until it ends. NGINX had the same residual with fewer knobs. Tested by one test per bound.
- **ClientHello handling is new code.** A read of at most 16 KiB with a time limit, parsed by rustls, that never selects a destination (4.2.1). A ClientHello split over many small records is bounded by the size cap and the time limit.
- **The public private key and the client key move into a Sinete process.** NGINX pods hold the same two. The process is a Sinete pod with no database, KEK, CA or audit key (H12). C5's exception is now permanent and recorded (3.2).
- **Console and front door share a fate on one point:** the front door has two replicas and the tunnel one. The splice target is one Service; if the tunnel is down the agent's connections close and the browser side is unaffected.
- **Source address in the ledger.** The tunnel records the TCP peer's address (2.3). It is the front door's pod address today with NGINX and after this step. If a platform preserved client addresses, the front door would not pass them on (no PROXY protocol), so the ledger would show the front door either way. Unchanged, and now said.
- **Idle tunnels** are cut after the splice's idle limit, 10 minutes as with NGINX, instead of the tunnel role's own limits (Unverified, 4.2.1).
- **T-exposed-1, Host or SNI mismatch picks the wrong tenant (`:266`):** there is one tenant and one name; `Host` mismatch is `421` as today, SNI mismatch fails the handshake.
- **T-socket-1 and B6:** not reached; there is no socket. The front door grants no authority: the Vault authorizes by cookie or token and by the peer name, not by the front door's word (B6 holds; 2.4).

What this step does not attempt: to make the tunnel role comply with B1 or B17; to keep the front door's own secrets out of its memory (it terminates TLS); per-tenant isolation; any defence against a compromised front door beyond what NGINX's compromise allowed. A compromised front door reads every cookie and every upload in clear and can call the Vault routes as the gateway peer, which is also what a compromised NGINX pod could do; `docs/architecture.md:28-29` says the gateway is trusted during import.

## 7. What CI will prove, and what it will not

This section claims only what CI proves.

| Property | Proven by | Status |
|---|---|---|
| H1, H15 (table against the routers; the case file is current) | tests in `sinete-core`, `sinete-vault`, `sinete-site` | New (S1) |
| H2, H3, H4, H5 (fence, headers, framing, no `h2`, no upgrade) | `crates/sinete-portal/tests/front.rs` with fake upstreams, the case list, the smuggling matrix | New (S3) |
| H6, H7, H8, H10, H13 (TLS, ALPN, bounds, reload, one listener) | `crates/sinete-portal/tests/front_listener.rs`, real sockets on loopback, `rcgen` certificates, short configured limits | New (S4) |
| H9 (upstream identity, Console refuses callers) | the same plus a Console test | New (S2, S3) |
| H11 (no request data in logs) | a capturing `tracing` subscriber over the whole case list | New (S3) |
| H12 (no database, KEK or CA in the front role) | `boundaries.rs` scan; render test of the Deployment's Secrets | New (S4, S5) |
| H14, H16 (one origin; removed inputs refused) | settings tests; chart render tests | New / extended |
| Equality with today's fence until deletion | `route_cases_agree_with_nginx` in the Docker step of job `test` | New (S1), deleted with NGINX (S7) |
| End to end, through the real agent, two authenticators, upload, Edge on ALPN | job `smoke` against the front door | Exists, retargeted (S5, S6) |

What CI will not prove:

- A real browser, a real identity provider, a real load balancer, passthrough `TLSRoute` on Cilium or any platform, or a real renewal by cert-manager (reload is tested with files rewritten by the test). The rehearsal before S6 is manual.
- Behaviour under load. The limits are proposals; no benchmark exists and none is proposed in CI. Open question 9.
- Resistance to inputs nobody listed. The plan adds a fuzz target for the request parser path of `front/` (the framing checks and the matcher) and the ClientHello reader, run by hand or on a schedule; whether it joins CI is open question 11. CI today has no fuzzing.
- That `hyper` keeps its behaviour across upgrades: the named tests pin it at the version in `Cargo.lock`; they fail loudly when a bump changes it.
- The tunnel's behaviour across the splice beyond the fixture and `smoke`: with a real device CA and a real portal, the agent's own tests (`pc (linux)`, `pc (windows)`) do not go through the front door.
- Throughput of the extra TLS handshake per upstream request.

## 8. Open questions

1. Confirm the running shape (4.1): the front role as its own Deployment that passes `sinete-edge` on, rather than inside the tunnel's process. Needs the owner. It differs from the direction as written because of `ChoiceStore`, the tunnel's secrets and `panic = "abort"`.
2. Confirm that platform-terminated TLS stops being supported (3.2, 4.11): F1 amends A2 and plan 0002's "drop the gateway". Does any installation other than Musa's passthrough layout depend on an HTTPS-terminating Ingress? Needs the owner.
3. The client certificate name `sinete-custody-gateway` stays (4.6). Rename it to say what the peer is, at the cost of every operator reissuing the certificate in the Vault's window? Needs the owner.
4. The route table in `sinete-core` (Apache-2.0, already a dependency of all three users) or in a crate of its own (new `ALLOWED_EDGES` lines)? This plan assumes `sinete-core`; no license issue was found, since Apache-2.0 data may be used by AGPL crates.
5. The Console's header set becomes an allow-list (4.5). Confirm that dropping `User-Agent`, `Referer`, `Accept-Language`, `Accept-Encoding`, `If-*`, `Range` towards the Console is acceptable. From a search, not an audit, the Console reads none.
6. Repeated singleton headers get `400` at the front (stricter than NGINX, which is not run here). Confirm.
7. Keep the 10-minute idle limit on spliced agent connections? Does the agent send keep-alive inside the tunnel? Unverified; the agent's code was not read for this.
8. Should `/readyz` include a recent successful connection to the Console and the Vault? The plan says no, so that one upstream's outage does not remove the other's routes; the cost is that a pod with no route to either stays ready.
9. The default limits of 4.3 are proposals. Who measures them on a deployed pair, and before which release?
10. Who rehearses the opt-in (S5) on a real installation before the default flips (S6), and with which authorization? The study says Musa's v2 upgrade should not change the entry path in the same window.
11. Does a fuzz target run in CI (cost, time), on a schedule, or by hand?
12. Plan 0002's chart (one chart, no gateway, Ingress by the platform) conflicts with F1. Reconcile in that plan's revision: its `exposed` part would be reached through the front door's Service, not an Ingress.
13. Keep TLS 1.2 on the public listener (parity with NGINX, G1) or drop it? The agent's and the browsers' minimum versions were not checked.

## Unverified

- NGINX's behaviour, since it was not run: the defaults named in 2.2, the case of the `Host` map, a repeated `Origin`, whether upstream connections are reused.
- `hyper` 1.13 server and client behaviour that 4.3 and H4 rely on: its handling of both framing headers, repeated `Content-Length`, bare line feeds, header limits, `header_read_timeout` on an idle kept connection, the default `max_buf_size`. All are pinned by tests in S3 and S4; none was run.
- That rustls's `Acceptor` can be fed from a replay buffer and give the ALPN list and SNI before a handshake, and that the replayed bytes can be given back to `tokio-rustls` unchanged (4.2). Neither was compiled.
- The swap latency of a projected Secret after cert-manager renews (4.2.2).
- That no client other than the front door reaches the Console's HTTPS port (4.6). `deploy/local-sso/entry.mjs` and the smoke script's use of the Console were not read in full.
- `crates/sinete-portal/src/ledger.rs`, `recorder.rs`, `signer.rs`, `grpc.rs`, `ca.rs`, `content.rs`, `proxy/tee.rs`, `proxy/block.rs` and `proxy/upstream.rs` beyond the lines quoted; `crates/sinete-portal/tests/*.rs` and `crates/sinete-agent/src` were not opened.
- `deploy/helm/sinete-custody/README.md` and `deploy/custody-gateway/README.md` were read in part (the gateway's README in full as a text of the NGINX behaviour, the chart's only where cited); `templates/migration.yaml`, `ci/test-rendered-config.py` and `values.schema.json` were not opened.
- `deploy/local-sso/lab.sh` was read only where it names the gateway (`:106-126`).
- Whether `sinete all` running both `[edge.front]` and `[edge.proxy]` works as 4.9 says; the supervisor in `main.rs` was read only where it names the edge.
- The rules `sinete_vault::check_public_origin` applies (a lowercase DNS host; the decision record E23 states them, the function was not opened).
- The Musa cluster facts of the study (Cilium, Envoy, the NLB, `TLSRoute`) were taken from the study and not re-checked.
- Whether the agent verifies the Edge's certificate against the system roots or `edge_ca` in every installation; the agent's configuration shows `edge_ca` and `edge_server_name` (`crates/sinete-agent/src/portal/config.rs:32-33`) and nothing else was read.
