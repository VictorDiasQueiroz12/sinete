# Plan 0005: the agent's first run (release v0.1.0-alpha.8)

Status: proposed. Scope set by the owner on 2026-12-07: there are no real users, so nothing is kept for compatibility, and the priority is a working flow delivered fast.

Checked against: main at 87d9fa1 (tag `v0.1.0-alpha.7`). Citations `path:line` were opened at that commit. Nothing was built or run: no cargo, docker or browser. Anything not opened is marked "Unverified:". Decisions G1 to G9 are in part G of the [decision record](0000-decision-record.md) and await the owner's confirmation.

## 1. Goal and acceptance

A person who is not technical gets a computer ready for the portal with six steps and no file, terminal or password typed in a browser:

1. Download the agent and open it.
2. Type only the address of the company's Sinete.
3. The agent shows a code.
4. The person signs in to Sinete with SSO, types the code and confirms. The page shows the computer's name, operating system, address and time (B9). No link carries a pairing.
5. An administrator releases that computer on the "Computadores" page. One administrator is enough.
6. "Open portal" works.

These six steps are the whole acceptance. Everything else in this plan is the cheapest change that makes them true. Out of alpha.8: the WebSocket tunnel, DPoP, the OS keystore, the switcher for several Sinetes, signing and notarization, Linux, a general discovery standard (section 6).

## 2. What the person sees

Texts are Portuguese first (the app's default, `crates/sinete-agent-ui/src/strings.rs:21-33`), then Spanish and English in the same table. Only the English meaning is given here; the exact strings are written in slice S5.

| Moment | Screen and message | What the person can do |
|---|---|---|
| First open | "Welcome. Type the address of your company's Sinete." One field, one button "Continue". Today this screen is "Agent not configured: ask the administrator for the file agent.toml" (`strings.rs:237`) | Type, for example, `sinete.company.com` |
| Address checked | Quietly. The agent adds `https://`, asks the address for its settings and shows the code | Nothing |
| Several portals | "Which portal?" A list of the portals released for this person, each with its name. One button each. With exactly one portal the app opens it at once | Pick one |
| No portal yet | "Waiting for your administrator. Nothing is available for you on this computer yet." Checked again every 15 s. Same screen whether the computer is not released or no rule names the person (the person cannot act on the difference; the administrator sees it) | Ask an administrator |
| Wrong address, or not a Sinete | "This address does not answer as a Sinete. Check the spelling." | Edit the address |
| No network | "No connection. Check the internet and try again." | "Try again" |
| The code | "Your code: XXXXX-XXXXX. Open Sinete, sign in, choose Computadores, type this code and confirm." Buttons "Open Sinete" (opens the Computadores page) and "Copy code". Countdown, 5 minutes | Do step 4 |
| Code expired | "The code expired. Start again." | "Start again" |
| Confirmed, not released | "This computer is paired. Wait for an administrator to release it." Shows the computer's name. The app checks again every 15 s | Ask an administrator. "Open portal" is disabled |
| Released | "This computer is ready." Button "Open portal" | Press it |
| Open portal | The isolated browser opens on the portal. Nothing is typed | Work |
| Rule still missing | "Your company has not given you access to this portal yet." (today the Edge answers 403 and the agent says `Denied`, `crates/sinete-agent/src/portal/engine.rs:170`) | Ask an administrator |
| Session ended | "Your session ended. Pair this computer again." (today `ended_expired`, `ended_invalid`) | Press "Pair again": new code, steps 3 and 4. The release stays (section 4.3) |
| Computer revoked | "An administrator removed this computer." | Ask an administrator |
| Browser closed | "The browser was closed. You can open the portal again." (today `ended_browser`) | Press "Open portal" |
| Sinete changed its security settings | "This Sinete changed its security settings. Pair this computer again." | "Pair again" |
| Agent too old | Unchanged: the server answers `426 update_required` where it already does. Nothing new is built for old agents (G5) | Download the new agent |

For the administrator, "Computadores" lists a new section "Waiting for release": name, system, address, time, who confirmed the code, and a "Release" button. A released computer has "Revoke".

## 3. Today

Every input the agent needs, and where it comes from (`crates/sinete-agent/src/portal/config.rs:25-43`, `deploy/windows-preview/agent.sample.toml`):

| `agent.toml` key | Source today | Source after this plan |
|---|---|---|
| `console_origin` | typed into the file | typed in the app (step 2) |
| `console_ca` | optional file | removed: public TLS, system roots |
| `edge_address`, `edge_server_name` | file | discovery document |
| `edge_ca` | copied out of a cluster Secret | discovery document, pinned at pairing |
| `device_cert`, `device_key` | an operator makes a key with a LibreSSL flag, a CSR, a `CertificateRequest` signed by the device CA, and copies both files | the agent makes the key; the Vault signs the certificate when the pairing is redeemed |
| `portal_ca`, `browser_portal_ca` | copied out of a cluster Secret | discovery document, pinned at pairing |
| `portal_url` | file, exactly one portal | the Vault's list of portals this person may open on this computer (4.6) |
| `browser` | optional | removed from the file; found as today (`setup.rs`, `browser_candidates`) |

No file that a person writes and no settings screen with these fields. The person types one thing, the Sinete address. The app keeps its own state in its per-user data folder, one subfolder per address (the folder rules of `setup.rs:default_profile`, with `Sinete/<address>/`), written only by the app: `site.json` (the stored discovery document), `device-key.pem`, `device-cert.pem`. `Config`, `Config::load*` and the `agent.toml` format are deleted. The one remaining use of a private CA is a lab or a test: the `portal` command (never the app) takes hidden flags `--data-dir <dir>`, `--extra-ca <pem>` (trust anchors added for the Sinete's HTTPS, in place of `console_ca`) and `--sinete <address>`; they are not documented as a user feature. The app takes `--data-dir` in place of `--config` for the same harness reason (`setup.rs:parse_args`).

The device id is read from the certificate's single `urn:sinete:device:<id>` SAN (`config.rs:239-260`, `crates/sinete-portal/src/identity.rs:41-123`) and sent to `POST /agent/pair/start` (`pair.rs:143-146`, `crates/sinete-vault/src/login/pairing.rs:113-146`). The Edge accepts a connection without a device certificate only to show a block page (`identity.rs:212`, `ClientAuth::mtls`). The token is a bearer `sat.` value, valid 8 hours and tied to the approving browser session (`pairing.rs:262-275`, migration `20261128010008_custody_agent_pairing.sql`). The Vault checks it again on every signature (`identity.rs:12-16`; `custody.agent_session`, migration line 40 onward, called by `crates/sinete-vault/src/custody/agent.rs:395-425`).

The proxy password: the app generates 12 random bytes, keeps an HMAC of the Basic credential, shows the password on screen and expects the person to type it into Chrome's login prompt (`crates/sinete-agent/src/portal/browser.rs:86-95,321-348`; strings `portal_prompt`, `strings.rs:257`).

Release of a device does not exist. A usage rule names a user, a certificate version and a portal, and needs `required` approvers other than the proposer (`crates/sinete-vault/src/config.rs:222`, `crates/sinete-vault/src/service.rs:570-580`, migration `20261128010007_custody_a1_usage_grants.sql`). A rule cannot name a device. Today "paired but unusable" happens only because no rule exists.

What the first real use found (a production installation on alpha.7): per computer, five manual operator steps (key, CSR, signature, two CA files, an 8-key file) and a typed proxy password; per installation, an Edge Deployment with its own database login, audit key, device CA, portal CA and listener certificate. What worked first time and stays: the code flow on "Computadores", and "paired, no access until a rule exists". The ALPN `sinete-edge` handshake was proven end to end through an AWS NLB, a Cilium passthrough Gateway and NGINX. The owner has not tried pairing yet; this plan is re-read against what that finds.

## 4. The cut, and why

For each part: the decision record's target, the cheapest change that removes the manual step, rough size (engineer-days, one engineer), and the choice.

| Part | Target (record) | Cheapest | Choice and rework later |
|---|---|---|---|
| Device identity | DPoP (RFC 9449), key in the OS keystore, no device certificate (A3), ~15 d incl. a Windows FFI crate | The agent generates a P-256 key with `aws-lc-rs` and keeps it in a 0600 file in its per-address folder. The Vault builds and signs a device certificate when the pairing is redeemed. ~4 d | **Cheapest.** The mTLS handshake already binds the token to the key (a token without the key opens no tunnel, `identity.rs:212` and `handle_connect`, `proxy/connect.rs:34-36`). The A3 step replaces: certificate and device CA by DPoP, the file by Keychain/CNG. No stored data to migrate (no users) |
| Where the agent learns settings | Discovery modelled on RFC 8414 (A3) | One JSON document at `/.well-known/sinete`, six fields. ~1.5 d | **Cheapest.** A general standard is a rename later |
| Tunnel | WebSocket on the origin's routes (A2), ~12 d: both ends, gateway, chart, smoke, plan 0004 changes | Keep ALPN `sinete-edge` and device mTLS. 0 d | **Keep.** The cost is the WebSocket library (a new crate, not in `Cargo.lock`), a rewrite of `Edge::tunnel` (`edge.rs:36-72`) and of the Edge's listener, and the gateway templates. Only the WebSocket step removes ALPN. Plan 0004 keeps its splice (section 7) |
| Edge address, CAs | A pin stored at pairing (B2) | The same: from discovery, stored per address, changes need a new pairing | Same as target |
| Portal list | The tenant's catalogue | The Vault's existing application pack plus the person's published usage rules (4.6). ~1.5 d | Cheapest correct: no new data, no per-person file |
| Proxy password (G4) | CDP over a pipe | CDP over a pipe, built with the standard library | See 4.5 |
| Device release | A rule or an admin approval names the device (B9) | One administrator releases, one click, no quorum, recorded in the ledger. ~3 d | See 4.4 |
| Several Sinetes | Switcher (P3) | None. Storage is one folder per Sinete address, which is free | Switcher is the step after |

Total on the critical path, with parallel work (section 5): about two weeks of calendar time for one team of three, about 20 engineer-days.

### 4.1 The discovery document

`GET /.well-known/sinete`, no authentication, `Cache-Control: max-age=300`, `application/json`, served by the Vault from its configuration. Fields: `edge_address` (host:port), `edge_ca` (PEM, public), `portal_ca` (PEM, public), `portal_url`, `pairing_start` and `pairing_token` (paths on the same origin). The files are read at start; a bad file stops the Vault.

Trust: the agent fetches it over HTTPS verified with the system roots (the client already is `https_only` with `no_proxy` and no redirects, `pair.rs:271-286`). It refuses a document whose `edge_address` host differs from the typed host or whose paths leave the origin (B12). At a successful pairing it stores the document in the Sinete's folder. Later starts use the stored copy and never refetch; if the server's CAs change the connection fails and the person sees "Sinete changed its security settings". What an attacker who controls DNS or a captive portal can do: only what they can do with a certificate for the Sinete's name, which they cannot get; the pairing page needs the person's own SSO session, which the attacker also lacks. What the document cannot do: change a stored pin. This is trust on first use at pairing, as the threat model says (`docs/threat-model-v2.md`, row T-ingress-2).

The document is the same for every caller. It contains no secret. The gateway needs one more location for the exact path (G7).

### 4.2 The device key, the certificate and the pairing request

- The agent creates the key at the first pairing with `aws_lc_rs::signature::EcdsaKeyPair::generate_pkcs8` (the crate is already a dependency of the agent), writes the PKCS#8 file with mode 0600 in a directory created 0700 (on Windows, under `%APPDATA%`, which only the user's account reads), and never writes it anywhere else. The private key is never sent: the pairing request carries the SPKI public key, a name, an operating system string. A test sends a pairing to a recording fixture and asserts the body holds no PKCS#8 header bytes.
- The Vault, not the agent, assigns the device id: the first 16 bytes of SHA-256 of the SPKI, base32 lower case. The same key therefore is always the same device, so a release survives a new pairing (4.3). The id satisfies the existing pattern in migration `20261128010008` line 5.
- The agent's name (the computer's host name) and system are display only and untrusted; the page escapes them (as `pages.rs:239` does for the device id).
- At `POST /agent/pair/token`, when the pairing is approved, the Vault builds a device certificate for the agent's public key with `rcgen` (`CertificateParams::signed_by(&SubjectPublicKeyInfo, &Issuer)`; read in rcgen 0.14.7, `certificate.rs:140`; the locked version is 0.14.10, Unverified), one SAN `urn:sinete:device:<id>`, client-auth key usage, 24 hours, signed by the device CA. `rcgen` is already in the workspace and a dev-dependency of the Vault; it becomes a normal dependency. No new crate.
- The device CA key: the Vault mounts the Secret that cert-manager's `sinete-custody-devices` Issuer already uses (`deploy/helm/sinete-custody/values.yaml:107`). This is a file, as every key in this deployment is today. B2 says the CA key is wrapped by the tenant KEK; that is the A3 step's job, and then the device CA goes away.
- No proof of possession is needed: a certificate for someone else's public key is useless to its requester.

### 4.3 The pairing, the release and the revocation (server)

Migration (expand only, one file): `custody.agent_pairings` gains `public_key`, `device_name`, `os`, `remote_addr`; new table `custody.devices` (`device_id`, `organization_id`, `public_key_sha256`, `name`, `os`, `first_paired_by`, `released_at`, `released_by`, `revoked_at`, `revoked_by`); `custody.agent_session` is replaced by a version that also requires `released_at IS NOT NULL AND revoked_at IS NULL` for the device, and reports the reason when it does not hold. Old rows have no device record and so are not released: acceptable, there are no users. The Vault role gets only the grants these statements need.

- `remote_addr` is the address the gateway saw, taken from a header the gateway sets and clients cannot (the gateway already forwards a fixed set on the machine location, `deploy/custody-gateway/default.conf.template:41-44,220`). Unverified: that header. The page says "address as seen by the server".
- Release: `POST /devices` with `action=release` and a device id, by an administrator with the lease the Vault already checks for admin actions (`check_workspace_context` is not involved, E14). One administrator is enough. Reason: release does not let anyone use a certificate. A certificate still needs a published usage rule, which keeps its own quorum. The ledger records `console.device.released` with the administrator, the user who confirmed the code and the device. Revoke is the same route with `action=revoke` for administrators, and the person's own revoke stays (`pairing.rs:361-399`). It also sets `revoked_at` on the device and on its live agent sessions in one transaction with the event.
- Redeem and release are separate. The agent redeems at any time after approval and gets a token and a certificate; the token is useless until release because `agent_session` refuses it. This keeps the agent simple (it never waits on the release to hold a session). When the Edge asks, the Vault answers with a new marker `X-Sinete-Auth-Result: device-not-released` next to the existing `assurance-required` and `session-invalid` (`custody/agent.rs:41-42`, `crates/sinete-agent/src/portal/edge.rs:23-25`).
- B9 says the approval page "needs a fresh SSO login". Today it needs a live admitted SSO session only (E13). Decision G1 keeps one behaviour: the page requires a session younger than 10 minutes, else it sends the person through SSO again and back to the typed code. The prior session check is kept. Unverified: how the existing login flow returns to `/devices` (open question 3).
- The single-administrator limit that remains: a certificate rule needs a second administrator (`service.rs:570-580`). That blocked the first real use. It is not part of the six steps and is open question 1.

### 4.6 Which portals "open portal" offers

Today a profile names one `portal_url`. A person cannot know it, so the server answers. The Vault already holds the application pack (`PortalHosts`, built from `packs/br-icp/pack.toml` or the configured pack, `crates/sinete-vault/src/custody/agent.rs:151-168`; each application has an id, a name and exact hosts, `pack.toml` `[[application]]`) and, per application, the certificates a person's published usage rules allow (`list_certificates(tx, session, app_id)`, `agent.rs:185-190`).

New machine route `POST /agent/portals` (JSON of at most 1 KiB, no cookie, the same guards as the pairing calls, E12): `{device_id, token}` in, `{released: bool, portals: [{id, name, url}]}` out. `released` is false for a device that is not released (then `portals` is empty). Otherwise `portals` holds the pack applications for which the person has at least one allowed certificate through a published rule; `url` is `https://<first host>/` (the pack has no start path; a pack key `start_path` is added only if a portal needs one, Unverified). The route is read-only, takes the token the Vault already validates, and writes no ledger event. The tunnel target stays `host:443`, as `Portal::new` builds it today (`engine.rs:67-72`) and is the entry's own address. Each entry also carries `authorities`, required: the `host:443` of every listed host of the application (the first one included), in the pack's order, then of its pack `passthrough_hosts` (third-party resource hosts such as a captcha), each lowercase, bare, port 443, at most 32 and without repeats. `{id, name, url, authorities}` is the entry. The Vault (`crates/sinete-packs/src/vault_hosts.rs`) reads the list from the same pack file the Edge reads, so the two stay equal, and leaves a portal out if its list does not fit. The agent's list parser refuses the whole answer if one authority is malformed. The loopback proxy allows exactly the portal's own address plus the selected portal's `authorities`, and asks the Edge to tunnel to the authority the browser requested (`PortalInfo::authorities`, `Edge::permits`); anything else gets 403 from the agent proxy. The Edge still refuses a host that is not in the pack and the Vault never exposes `passthrough_hosts` for listing or signing, so the agent list narrows what the browser may ask for and decides nothing. The agent shows the screens of section 2: "Waiting for your administrator" for an empty answer, a picker for several, direct open for one. The list is fetched when the app starts, after each pairing and every 15 s while empty.

What the administrator releases is the computer (4.3). What names the portals is the rule the administrator already publishes, so no new per-portal setting exists. Cost: about 1.5 days in S1, one gateway line, and one agent call.

### 4.4 The page

The Computadores page (`crates/sinete-site/src/device_pair.rs`, the Vault's pages in `crates/sinete-vault/src/login/pages.rs`) gains: the confirmation page's four lines (name, system, address, time), the "Waiting for release" list, "Release" and "Revoke". The page is plain server-rendered markup, as the existing review page is. No JavaScript.

### 4.5 The proxy password (G4)

Options evaluated against the rules (no `unsafe` outside FFI crates, few dependencies, tokio stack):

| Option | Closes the prompt | Keeps other local processes out | Cost against the rules |
|---|---|---|---|
| A. Chrome DevTools over `--remote-debugging-pipe`; answer `Fetch.authRequired` with the credential | Yes | Yes: no extra port; the credential exists only in memory and the pipe | Pipe messages are NUL-separated JSON: no WebSocket. On Unix the browser reads fd 3 and writes fd 4 (`content_switches.cc` comment: "stdio pipes [in=3, out=4]"). `std::process::Command` cannot place an arbitrary fd, but a `/bin/sh -c 'exec "$@" 3<&0 4>&1 0</dev/null 1>/dev/null'` wrapper maps the child's piped stdin and stdout to 3 and 4: standard library only, no `unsafe`, no crate. The alternative is the `command-fds` crate (0.3.3, adds `nix` 0.30, which is not in `Cargo.lock`). On Windows Chrome takes two inheritable handle numbers in `--remote-debugging-io-pipes=<r>,<w>` (verified in Chromium `content_switches.cc` on `main`); whether `std::io::pipe` handles are inherited by `Command` there is Unverified, so Windows starts with a spike |
| B. `--remote-debugging-port` (WebSocket on loopback) | Yes | No: `/json/version` on the port returns the control URL to any local process and user | Needs a WebSocket client in the product; the test kit has one for tests only (`crates/sinete-agent-testkit/src/devtools.rs`) |
| C. Extension with `webRequestAuthProvider` | Yes | Partly | Packaging, and `--load-extension` was removed from branded Chrome builds (Unverified: version) |
| D. Check that the connecting process descends from the browser | Yes | Yes | Per-OS socket-owner lookup: new crate or `unsafe`, PID reuse |
| E. Credential in the proxy address | No: Chrome ignores it (Unverified) | | |

Choice: A. The password stays (a random 12-byte value, HMAC-compared, `browser.rs:321-348`): it is what keeps other local processes and users off the proxy. It is no longer shown or typed. It never appears on the command line (any local user can read a command line), in the event stream, the UI or a log. The CI tests that start real Chrome already answer this challenge from a test (`devtools.rs:164-295`); the production code reuses that logic over the pipe. Cost: the Fetch domain pauses every request until it is continued, on every target (`Target.setAutoAttach` with flattened sessions); throughput impact is Unverified and is measured in the slice.

## 5. Slices

Integration branch `feat/agent-onboarding`, merged to `main` as a whole as `v2` was. Each slice is one pull request, leaves `just ci` green and keeps every existing test's assertions except those listed. Sizes are engineer-days.

| Slice | Subject | Size | Starts |
|---|---|---|---|
| S1 | Server: migration, discovery, portal list, key-based pairing, certificate issue, release and revoke (Vault, database, gateway template, chart values) | 7 | at once |
| S2 | Agent engine: no `agent.toml`, first-run flow, discovery client, key file, per-address store, new error and event cases | 5 | at once, against the test kit's fixture Console |
| S3 | Browser control channel: CDP over a pipe, password never shown (macOS and Linux) | 3 | at once (touches `portal/browser.rs` and `event.rs`) |
| S4 | The page: Computadores shows the four lines, the release list, release, revoke | 2 | after S1's migration is on the branch |
| S5 | App first-run screens, strings in three languages, real mode by default, launcher | 3 | after S2's event names are fixed (day 2) |
| S6 | End to end: `portal-smoke.mjs` and the lab use the new flow, `docs/upgrade.md`, README of the agent, threat model rows | 2 | after S1 to S3 |
| W | Windows real mode (spike first) | 3 | at once as a spike; the work after S3 |
| S7 | Certificate usage rules (owner decisions G10 to G12, 2026-12-07): a rule can name the whole organization, an administrator publishes it alone, and it follows the certificate across renewals (Vault rule check, migration, Console `/certificates/{id}/usage`) | 3 | at once; changes only the rule check that `/agent/portals` calls |
| S10 | Edge: connector for portals that ask for the client certificate in a TLS 1.2 renegotiation (São Paulo NFS-e), FFI crate over AWS-LC's libssl, pack field `renegotiates` (G14) | 4 | at once (touches `proxy/upstream`, a new `proxy/renegotiate.rs`, the pack, CI) |

Files, by slice:

- S1: `crates/sinete-db/migrations/2026120xxxxxxx_agent_onboarding.sql`; `crates/sinete-vault/src/login/pairing.rs`, a new `login/device_ca.rs` and `login/discovery.rs`, the route table (`crates/sinete-vault/src/custody/login_pairing_http.rs`), `crates/sinete-vault/src/custody/agent.rs` (the marker, the portal list), `login/portals.rs`, `crates/sinete-portal/src/identity.rs` and `grpc.rs` (carry the marker to the CONNECT answer); `deploy/custody-gateway/default.conf.template`; `deploy/helm/sinete-custody` and `deploy/custody-gateway/compose.yaml` (Vault mounts the device CA and the two public CA files); `docs/protocol/protocol.md` and `internal-devices.md`.
- S2: `crates/sinete-agent/src/portal/{config,pair,engine,event,error}.rs`, a new `portal/site.rs` (discovery, per-address store, key), `crates/sinete-agent-testkit/src/{console,pki,lab}.rs`. `Config`'s file format and `Config::load*` are deleted.
- S3: `crates/sinete-agent/src/portal/browser.rs`, a new `portal/cdp.rs`, `event.rs` (`ProxyCredentials` removed), `crates/sinete-agent-testkit/src/devtools.rs` (reused).
- S4: `crates/sinete-vault/src/login/pages.rs`, `crates/sinete-site/src/device_pair.rs`, `docs/protocol/internal-devices.md`.
- S5: `crates/sinete-agent-ui/src/{app,screens,setup,strings}.rs`, `deploy/macos-preview/launch.sh` (real is the default), `deploy/windows-preview/launch.cmd`.
- S6: `crates/sinete-agent/tests/portal-smoke.mjs` (it starts `sinete-agent portal --sinete <address> --data-dir <tmp> --extra-ca <lab CA>` in place of `--config`; the test kit's `Lab` builds those arguments in place of writing an `agent.toml`, `crates/sinete-agent-testkit/src/lab.rs`, `tests/common/mod.rs:36`) (run by CI, job at `.github/workflows/ci.yml:364-403`; B24 says it is not run by hand), `deploy/local-sso`, `docs/upgrade.md`.

- S10: `crates/sinete-reneg-ffi` (new, the only `unsafe` of the Edge, each block with a `// SAFETY:` comment); `crates/sinete-portal/src/proxy/{renegotiate,builder,request,tunnel,mod}.rs` (the connector, routing by application, a refused signature after the connection opened); `crates/sinete-packs/src/{config,apps,packs}.rs` and `packs/br-icp/pack.toml` (`renegotiates`, entry `br/sp-nfse`, draft); `crates/sinete-portal/tests/renegotiation.rs` and its fixture (Apache httpd, started by the test); `crates/sinete/tests/boundaries.rs` (the edge `sinete-portal -> sinete-reneg-ffi`); `Dockerfile`, `.github/workflows/{ci,package,release,image}.yml` (libclang), `Cargo.lock` (bindgen and three small crates, all build-time).

Existing tests that must change, and why: tests that build an `agent.toml` and a device certificate (`crates/sinete-agent/tests/{cli,tunnel,portal_handler,browser_mode,service}.rs`, `portal-smoke.mjs`) change their setup to the new flow; tests that assert the proxy credentials event or a typed password (`crates/sinete-agent/tests/browser_mode.rs`, `real_browser.rs`) assert the opposite. `crates/sinete-vault` tests of `agent_session` gain a released device in their fixtures. Each pull request body names the tests it edited.

Acceptance, per slice (test names are proposed; the pull request maps each):

- S1: `portals_lists_only_applications_with_a_published_rule`; `portals_of_an_unreleased_device_is_empty_and_says_so`; `portals_refuses_a_bad_token_or_another_users_device`; `discovery_is_public_static_and_cached`; `discovery_refuses_to_start_on_a_bad_ca_file`; `pairing_start_stores_key_name_and_system`; `device_id_is_derived_from_the_key_by_the_vault`; `no_certificate_before_approval`; `issued_certificate_has_one_device_san_client_auth_and_24_hours`; `certificate_chain_verifies_with_the_device_ca_the_edge_loads`; `paired_but_unreleased_device_is_refused_with_the_marker` (database test through `custody.agent_session` and a gRPC test through the Edge verifier); `one_administrator_can_release`; `a_non_administrator_cannot_release`; `release_and_revoke_write_the_ledger_in_the_same_transaction`; `revoked_device_is_refused_on_the_next_connect_and_the_next_sign`; `release_survives_a_new_pairing_with_the_same_key`; `gateway_serves_the_discovery_path` (in `test-startup.py`). Rollback: the previous release's binaries; the migration only adds.
- S2: `first_run_needs_only_the_address`; `the_portal_command_runs_from_flags_and_a_data_dir_with_no_file`; `extra_ca_is_not_read_by_the_app`; `one_portal_opens_directly_several_ask`; `discovery_over_http_is_refused`; `discovery_naming_another_host_is_refused`; `pairing_request_carries_no_private_key`; `key_file_is_0600_in_a_0700_directory` (Unix); `second_run_uses_the_stored_settings_without_refetching`; `changed_edge_ca_asks_to_pair_again`; `agent_debug_and_logs_hold_no_key_token_or_password` (extends the log scan in `crates/sinete-agent-testkit/src/logs.rs`); `device_not_released_is_its_own_event`.
- S3: `proxy_credential_is_not_in_arguments_events_or_ui_text`; `proxy_without_credentials_gets_407`; `real_chrome_reaches_the_portal_without_a_typed_password` (the `real_browser` job, on macOS and Linux); `closing_the_browser_removes_the_profile` (existing assertion kept).
- S4: `confirmation_page_shows_name_system_address_and_time_escaped`; `release_list_shows_only_unreleased_devices`; `no_pairing_in_any_link` (extends E13's test).
- S5: `first_run_screen_has_one_field`; every message in section 2 has a string in the three languages (`strings` completeness test); `launcher_starts_real_mode_by_default`.
- S10: `renegotiating_portal_is_reached_with_one_vault_signature` (the page of the protected location answers 200 after the second handshake; exactly one signature in the signer fixture; the Edge process holds no key); `renegotiating_portal_without_a_rule_gets_the_sinete_page` (no signature); `a_portal_that_renegotiates_twice_is_cut`; `a_portal_that_offers_only_tls13_is_refused`; `a_portal_that_never_asks_gets_no_signature`; `an_untrusted_portal_certificate_is_refused`; `renegotiation_is_used_only_for_marked_applications` (pack test `renegotiation_is_a_pack_field_and_only_the_sao_paulo_entry_has_it`, and routing); the boundaries test with the new edge.
- S6: `portal-smoke.mjs` runs steps 1 to 6 with the real agent and Vault and no pre-made file; the upgrade test of E27 still passes on the new migration.

Slices that need the independent security review: S1 (certificate issue, device CA key use, release authorization, the `agent_session` change), S3 (the control channel and the credential's handling) and S10 (C code through FFI and `unsafe` on the signing path of the Edge). S2 only for the key file.

Parallelism: S1, S2, S3 and the Windows spike touch different files and start at once. S4 and S5 start when their dependency is on the branch. S6 is last. Merge conflicts are expected in `docs/protocol/protocol.md` (S1, S4) and `crates/sinete-agent-testkit` (S2, S3).

### Windows

macOS Apple Silicon is the first target. The Windows launcher on `main` starts only `--demo` (`deploy/windows-preview/launch.cmd`); `launch-real.cmd` exists but needs a profile at `%APPDATA%\Sinete\agent.toml`. Real mode there needs: the profile folder replaced by the per-address folder under `%APPDATA%\Sinete`; the browser pipe through `--remote-debugging-io-pipes` (the spike); `taskkill` of the browser's tree (exists, `browser.rs:174-199`); the launcher to start real mode. It fits in alpha.8 only if the spike passes in the existing Windows CI job by day 3; otherwise alpha.8's Windows build stays a demo and real mode is the step right after. No `unsafe` is planned: if the spike needs it, that becomes the decision, not a default.

## 6. Security notes

Properties the cut still holds, each with its test in section 5:

- The key is generated on the device and never leaves it (sent as a public key only; file 0600; not in `Debug`, logs or events). It is a file, not a keystore: a process of the same user can read it. Previously the same was true of the operator's `device-key.pem`. The keystore is the A3 step.
- A token is useless without the key: the Edge needs the device certificate in the handshake and the Vault checks the token against the device id (`handle_connect`, `proxy/connect.rs:34-48,79`).
- A paired, unreleased device uses no certificate (`custody.agent_session` refuses it; the Edge answers with the marker).
- Revoking ends access: new tunnels at once, and every signature of an open tunnel because the Vault re-checks on each one (`identity.rs:12-16`).
- The proxy is not usable by other local processes or users (the credential in 4.5).
- Nothing secret in logs or `Debug`: token, key, proxy credential and the pairing's verifier keep the redaction they have (`pair.rs:59-66,80-87`).
- Discovery is trusted only over public TLS and pins what the agent needs (4.1).

Residual risks stated plainly: the device certificate's CA key is a file in the Vault's Pod; the key file is readable by the user's own processes; the session still ends with the approving browser session and lasts at most 8 hours, so a person re-types a code about once a day (open question 2); an installation behind a TLS-ending proxy is not supported for the tunnel, as before.

What CI proves: the server and agent behaviour on loopback fixtures, a real Chrome on macOS, Linux and Windows through the proxy, the gateway's NGINX in `test-startup.py`. What it does not prove: a real identity provider, a real load balancer, a notarized app opening for a downloaded user, Windows pipes before the spike, Chrome's behaviour with the Fetch domain on every real portal.

## 7. What plan 0004 loses or keeps (not edited here)

Plan 0004 (the front door) is revised after this step. Because the tunnel stays on ALPN, little of it becomes moot:

- Unchanged: sections 2.2 to 2.6, 4.3.1 (splice), 4.3 (ALPN), 3.4's row for plan 0004, F20 and F21 as the record states them. Its slice S5 still splices `sinete-edge`.
- Changes: the route table (4.6) gains one row for `GET /.well-known/sinete` (a static, public, cacheable `GET` served by the Vault) and the pairing rows change fields (`public_key`, `device_name`, `os`; the 1 KiB body cap of E12 and 4.4 rises: Unverified how far, a SPKI is about 91 bytes, base64 about 124). Its "the agent is unchanged" claim (4.12, H18) becomes "the agent is the alpha.8 agent"; the tests it names (`tunnel.rs` and `smoke`) change their setup as in S2 and S6. Its `docs/upgrade.md` notes follow this plan's.
- Moot only when the WebSocket step comes: the splice, `[front.tunnel]`, the ClientHello read, and the idle-limit text of 4.12.

## 8. Deferred, and what replaces what

| Deferred | Replaced later by | What this plan leaves to replace |
|---|---|---|
| WebSocket tunnel, heartbeat | A2 | the Edge listener, its certificate, the ALPN block in the gateway, `Edge::tunnel` |
| DPoP, keystore | A3 | device certificate, device CA mount, key file |
| Switcher for several Sinetes | P3 | nothing: storage is per address already |
| Signing and notarization | owner item | the macOS bundle opens with a Gatekeeper warning (see 9) |
| Linux agent | later | no Linux package is built today (`package.yml`) |
| Portal catalogue per tenant | A10 | the Vault's single `portal_url` |

Operator-visible removals for `docs/upgrade.md`, in short: per-computer `agent.toml`, CA files, device keys and `CertificateRequest`s are no longer made; the Vault gains the `[vault.agent]` settings (Edge address, the two public CA files, the portal URL, the device CA certificate and key); the gateway gains one location. The Edge, its listener certificate, its device CA and its gateway ALPN block stay.

## 9. Open questions for the owner

1. Decided by the owner on 2026-12-07 (G11, slice S7): an administrator publishes a rule alone, with no second approver. The text below is the question as asked. A certificate rule still needs a second administrator (`service.rs:570-580`). That is outside the six steps, but on a one-administrator installation step 6 cannot work. Recommendation: let the proposer count when `required = 1` and the installation has one administrator, recorded in the ledger. Or keep it and say so. Needs the owner.
2. The device session lasts at most 8 hours and ends with the approving browser session. A person then types a code once a day. Recommendation: accept in alpha.8; a longer device session is the DPoP step's design.
3. How the "fresh SSO" requirement of B9 returns the person to the typed code. Recommendation: reuse the existing login redirect; if it cannot return to `/devices`, keep E13's rule (a live admitted session) for alpha.8 and record that B9's recency is not met.
4. Whether the browser spike on Windows may delay Windows real mode to the next release. Recommendation: yes.
5. Signing and notarization. The owner provides: an Apple Developer ID and a notarization credential for the macOS bundle; for Windows, a code-signing certificate. Without them the macOS download opens only after "Open anyway" in System Settings, which a non-technical person may not manage, and `xattr` is not acceptable. Everything else works unsigned.
6. Pairing has not been tried by the owner on a real installation; this plan is re-read against what that finds.

## Unverified

- The rcgen API at the locked 0.14.10 (read at 0.14.7).
- That the gateway can set a client-address header the Vault trusts, and its exact name.
- That the `sh` wrapper keeps Chrome's pipe working on macOS (fd 3 and 4 after `exec`): Chromium's comment says "in=3, out=4"; it was not run.
- That `Fetch.authRequired` fires for the proxy's challenge on a browser-level auto-attach: the test kit does it per page (`devtools.rs:278-295`).
- Windows inheritance of `std::io::pipe` handles and the exact behaviour of `--remote-debugging-io-pipes`.
- The locked `Cargo.lock` has no `command-fds`, `nix`, `tungstenite` or WebSocket crate; `cargo deny` was not run for anything.
- The body of `custody.a1_usage_proposer`, the Edge's `SessionVerifier` implementation in the Vault client, and `crates/sinete-vault/src/custody/login_pairing_http.rs` beyond the line cited.
- The "Open anyway" behaviour of the current macOS release on a downloaded copy; a Mac not yet tried by the owner.
- The 8-hour session ends with the browser session: read in the SQL (`pairing.rs:262-275`); not run.
