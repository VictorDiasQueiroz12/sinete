# Threat model v2

Status: draft. It replaces `docs/threat-model.md` once the rewrite described
in ADRs 0011 to 0014 and `docs/protocol/protocol.md` lands. Reviewed with STRIDE.
Revised on 2026-12-06 after an independent review, using decision record
parts A and B ("B<n>" below is a part B decision).

Checked against: v0.1.0-alpha.5 plus one test-only lint fix. Every
`path:line` below is relative to the repo root. "Today" means that code.
Nothing in the new layout (DPoP, the WebSocket tunnel, tenants, the two Vault
parts, key providers, the tenant CA, HPKE import) exists yet.

How controls are labelled in this document:

- **Exists** (with a citation): the code does it today.
- **New, unimplemented**: a design decision, not code. Most B items are this.
  The label says what must be built, not what is there.
- **Restated risk**: no control removes it. The document says who bears it.

Decisions are taken as given (P1 to P7, A1 to A11, B1 to B24). A citation that
the author did not open in this revision is marked inline "(from the code survey, not
re-read)". The list of lines actually read is at the end.

Decisions cited as P<n>, A<n>, B<n> and C<n> are in the [decision record](plans/0000-decision-record.md).

**As built, 2026-12-06 (login inside the Vault).** Login moved from the Console into
the Vault (plan 0003, pull requests 30 to 43 and 48 on `v2`). Entries changed by
that step carry a paragraph that starts "As built". What `v2` does is stated as
what the code does, and what closes only with the contract migrations of the
following release (plan 0003, K1 to K3) is stated as open until then: those
migrations are not in `v2`, so the Console's database role still holds every
grant it had. Nothing else in this document was re-checked against `v2`: the
design below still describes the target layout, and its "today" statements about
the old Console are history. The operator's view is in
[`upgrade.md`](upgrade.md). Not verified outside CI: the gateway through a real
browser, a login through a real identity provider, and any of this on a deployed
installation.

**As built, 2026-12-07 (the agent's first run, alpha.8).** The agent takes only
the Sinete's address, reads `/.well-known/sinete`, makes its own device key and
receives a device certificate that the Vault signs; an administrator releases
each computer; the Edge records metadata only; the proxy password is answered
over the browser's control pipe (plan 0005). Entries changed by that step carry
a paragraph that starts "As built, alpha.8". The operator's view is in
[`upgrade.md`](upgrade.md).

**Alpha.9.** The desktop agent uses native certificate requests and the
Windows KSP. The proxy and browser-control descriptions below apply to
older releases or the proposed rewrite. For current mitigations see
[Windows native certificates and Vault signing](threat-model.md#windows-native-certificates-and-vault-signing).

## Assets

1. Private keys of imported certificates (A1) and the wrapping keys (KEKs),
   one per tenant. New: the master key provider reference of each tenant.
2. Holder authorizations for cloud A3: the stored provider token that lets
   the Vault have the provider sign (ADR 0013, B14). New asset.
3. The audit ledger (one chain per tenant), its checkpoints, and recorded
   session content. New: the per-tenant content public key and the private
   half in the key part (B3).
4. Policies, usage grants, admin registry, quorum membership, SSO policy.
5. People's sessions on government portals: the portal cookies in the
   isolated browser profile, and the live tunnel.
6. People's Sinete credentials: the DPoP key in the OS keystore, the access
   and refresh tokens, the admin passkeys.
7. Tenant isolation itself: tenant A cannot read, act on or affect tenant B.
8. Trust anchors the clients hold: the tenant CA (public key pinned by the
   agent at pairing), the checkpoint signing key. The tenant CA private key
   lives in the key part, wrapped by the tenant KEK (B2). Today it is the
   "company CA" file `crates/sinete-edge/src/ca.rs:1-8`.
9. Availability of the Vault for every tenant (a shared service now).
10. The setup token of a new tenant, and the import key pair used for
    PKCS#12 upload (B4, B8). New assets.
11. Idempotency records and pending-login state (protocol section 1, ADR
    0012).
12. The operator realm: operator identities and the operator API (B10).

## Actors

| Actor | Capability assumed |
|---|---|
| Anonymous internet client | Reaches the public origin: discovery, login, device grant start, token endpoint, tunnel upgrade, setup and emergency request endpoints. Today the edge accepts any TLS client and refuses at `CONNECT` (`crates/sinete-edge/src/identity.rs:202-206`, `crates/sinete-edge/src/proxy/mod.rs:5-8`); the console is behind a gateway |
| Person (user, admin, auditor) | Authenticated through the tenant's SSO |
| Phisher | Starts a device grant with a name of their choice and tries to get a person to approve it (T-device-1) |
| Malicious tenant | A paying tenant whose admins want to reach another tenant, the platform or a third party. Controls its SSO issuer URL, hostname, rules, uploaded certificates, users |
| Neighbour tenant | A tenant on a sibling subdomain of the same SaaS domain; may set cookies for the parent domain (T-cookie-1) |
| Compromised site | The admin UI (Ryro's or a third party's) serves hostile HTML or JavaScript, or its host is taken over |
| Compromised ingress | The Ingress, Gateway, stock proxy or load balancer. Terminates public TLS |
| Compromised exposed part | Code execution in the exposed container (parser bug, dependency) |
| Compromised key part | Code execution in the key container. The worst case |
| Compromised agent or stolen device | Malware running as the person, or a stolen laptop |
| Service operator | Ryro staff with the operator role (SaaS), or the person who ran `sinete init` (self-hosted) |
| Platform administrator | Whoever runs the cluster or VPS. In SaaS this is the same company as the service operator (B10) |
| Portal | A government portal, honest, hostile or compromised |
| Cloud signing provider | A PSC (or later a Cloud Signature Consortium service) that holds the holder's A3 key |
| SSO provider | The tenant's OpenID Connect issuer |
| Database or bucket reader | Copy of Postgres or S3 |
| Malicious admin or auditor | Inside one tenant |

## Trust boundaries

```text
 browser (isolated profile) ──┐
                              ▼
 agent (loopback proxy) ──HTTPS+WebSocket, DPoP──▶ INGRESS ──HTTP or TLS──▶ exposed part
 site (admin browser) ──HTTPS, DPoP─────────────▶ (public TLS ends here)       │ one peer on the
                                                                               │ Unix socket
 portals ◀──TLS client auth, opened by the exposed part──────────────────────┤ (B6)
                                                                               ▼
        SSO issuer, PSC, KMS ◀────outbound HTTPS──────────────────────────  key part ──▶ Postgres, S3
                                                                         (only holder of DB credentials, B17)
```

- **Internet and ingress to exposed part.** Untrusted network and clients. The
  ingress is trusted for availability and TLS and sees everything that is not
  end-to-end encrypted (see "What gets worse").
- **Exposed part to key part.** The inner boundary. It replaces today's mTLS
  between the edge or console and the Vault, where identity came from a
  certificate SAN and each RPC had a per-peer allow list
  (`crates/sinete-vault/src/server.rs:259-273`). With one peer the allow list
  no longer separates anything (T-socket-1, B6). Authorization never rests on
  the peer.
- **Exposed part to database.** None (B17). Only the key part holds database
  credentials. Unverified: throughput. If too slow, the fallback is a
  restricted insert-only role for the exposed part, which would put a database
  credential back in the exposed container and must be re-analysed then.
- **Tenant to tenant.** ADR 0014. Resolved by hostname before anything else;
  row-level security, KEK, chain and CA per tenant; the tenant id inside every
  credential. A logical boundary inside one set of processes.
- **Service operator to tenant data.** A role boundary in an API. It is not a
  boundary against the platform administrator (B10).
- **Site to Vault.** The site is an untrusted client with no key and no
  database (P2). It is still trusted for what it shows and collects (Open
  question 3).
- **Agent to Vault.** The agent is an untrusted client with a DPoP key. One
  profile (key, session, browser profile) per Sinete.
- **Key part to outside services.** Outbound HTTPS to URLs a tenant controls
  or selects: issuer, JWKS, provider endpoints. The code today applies the
  rule that issuer, authorization, token and JWKS endpoints share the
  issuer's HTTPS origin (`docs/adr/0006-login.md:15-21`); the new design must
  keep it (T-ssrf-1).
- **Processes to Postgres.** `NOLOGIN` roles with `NOBYPASSRLS` created by
  migration (`crates/sinete-db/migrations/20261127000001_roles.sql:30-34`:
  `sinete_vault`, `sinete_edge`, `sinete_console`). No `ROW LEVEL SECURITY`
  statement exists in the migrations at this tag (a grep over
  `crates/sinete-db/migrations` found none).

### The same-Pod socket: what it isolates and what it does not

Default mode (A4): two containers in one Pod, one Unix socket on a shared
volume, a peer-credential check, a per-RPC allow list, no internal
certificates. One replica until login state is shared (B20).

What it isolates, if the chart does the work (all **new, unimplemented**, and
all release gates in ADR 0012):

- Filesystem and mounted Secrets, if projected per container.
- Process memory, if `shareProcessNamespace` stays off.
- User id. The peer check must use the uid because pids are not comparable
  across containers. Today the chart sets one uid for the whole Pod
  (`deploy/helm/sinete-custody/templates/_helpers.tpl:19-27`, uid 65532).
- Database role: moot under B17, because only the key part has one.
- Cloud identity: the Pod-level `automountServiceAccountToken: false` exists
  today (`_helpers.tpl:20`); a projected token for the key container only is
  new.

What it does not isolate (restated risks):

- **The network namespace.** NetworkPolicy applies per Pod. Whatever egress the
  key part needs (SSO issuer, KMS, PSC, S3, TSA) is open to the exposed
  container as well, and the reverse. Today the two are separate Pods with
  separate policies. Compromised exposed-part code can use the Pod's network
  position to reach those destinations and the node metadata service.
- **Cloud identity** on platforms where it is per Pod or per node (Unverified
  per platform).
- **The kernel.** A container escape reaches both.
- **The socket's caller.** The exposed part is the single legitimate caller of
  every RPC. See T-socket-1.
- **Pod-level admins.** `kubectl exec`, `debug`, `port-forward`.

### Optional split mode

The key part as its own Deployment with mTLS issued by cert-manager (A4). It
restores network separation and gives the exposed Pods no cloud identity.
Costs (ADR 0012): cert-manager is a dependency, its issuer key is as powerful
as the old internal CA key, and Compose and systemd have no split mode.
B20: split mode is recommended, not the default, for SaaS. This document
agrees with the recommendation for SaaS and for any install holding remote
signing authorizations or customer KMS keys. It is not a decision of the
owner (ADR 0012 records it as a recommendation). See Open question 8.

## What a compromised exposed part can do

This answers the blocker raised on the merged peer. The exposed part serves
login, the token endpoint, the admin API, the tunnel and recording, and calls
the key part for everything that needs authority. The exact RPC list is not
defined in the drafts (Unverified); by call class, and with B6 in force:

| Call class (exposed to key) | What the key part verifies itself | What a compromised exposed part can do with it |
|---|---|---|
| Resolve host to tenant | The key part answers from its own database lookup; the exposed part never queries the database and may cache the answer for at most 60 seconds (ADR 0014) | Ask for any host name, so it can enumerate which hosts exist, are suspended or in setup if the answer differs (it must not: unknown, suspended and deleted all give the same generic 503 to unauthenticated callers, T-enum-1), and load the key part and the database with resolve calls. A stale cache delays a suspension by up to 60 seconds. Limits: per-source rate limits on the exposed part and a per-call rate limit in the key part |
| Validate token and DPoP proof | Token, `jkt`, proof, nonce, replay | Nothing new. It cannot mint a token. It sees live tokens and proofs and can replay them toward the key part only inside the proof window and for the URL and method the proof names |
| Login steps (OIDC callback, device approval, WebAuthn ceremony) | State and nonce bound to the browser; fresh SSO login; passkey assertion | Drop, delay or observe logins. Capture the authorization code and the browser's cookie; the code is bound to PKCE and a DPoP key it does not hold. Cannot complete a login for a person it does not control |
| Sign (TLS client authentication) | Session, device, rule, certificate. Not the host in TLS 1.3 (B5) | Obtain signatures for any user with an open tunnel, within rules and the ledger, over transcripts of servers of its choice. See T-sign-1 |
| Leaf certificate for host H | `H` in the tenant's active applications | Leaves for catalogue hosts only. Leaf private keys it generated are in its memory anyway |
| Append ledger event, put recorded content | Tenant from the credential, not from the caller (must be built) | Write false request or session records, or omit them. The ledger proves the key part was told, not that the exposed part told the truth. Today the recorder is the edge, which owns the "fail closed" rule (`crates/sinete-edge/src/proxy/mod.rs:19-23`); a compromised part can ignore it |
| Admin change (apply, approve, passkey, SSO) | WebAuthn assertions over canonical, tenant-bound change bytes | Withhold or reorder. It cannot create approvals. It can display or forward different text than the signed bytes (Open question 3) |
| Revoke, suspend | Role and assertion where required | A call that needs only a valid admin token (not a quorum) is limited by that admin's live session |
| PKCS#12 import | HPKE decryption, quorum for apply | Serve a substituted import key before the client has checked it (T-import-1); drop uploads |
| Holder authorization, provider callbacks | Provider-issued state | Relay the redirect or the callback; misuse a live grant (T-psc-1) |

The sentence that must stay true in every draft: the key part stops the
exposed part from creating authority it does not hold; it does not stop it
from using authority that exists (live sessions, open tunnels, live holder
authorizations). That is a residual risk for every tenant with a live session
on that instance (Residual risk 2).

## Compromise scenarios

| Compromised | Attacker can | What limits the damage | Control state |
|---|---|---|---|
| User's PC or agent | Use that user's tunnel and sessions within their rules and hours; read the isolated profile's portal cookies; ride the loopback proxy. With the DPoP key (software keystore, same user) obtain new tokens until revoked | Key never on the PC; DPoP key per Sinete; refresh rotation with reuse detection; revocation by device or user; a newly approved device has no certificate access until named (B9); full history | Revocation and per-call session check exist (`crates/sinete-vault/src/custody/agent.rs:497-530`). DPoP, rotation, hardware-bound key: new. Today the device key is a file (`device_cert`, `device_key`, `crates/sinete-agent/src/portal/config.rs:34-35`). **As built, alpha.8:** the agent makes a P-256 key and keeps it in `device-key.pem` (mode 0600, in a folder of mode 0700, `crates/sinete-agent/src/portal/key.rs`); the private key is never sent, only the public key is. The Vault signs a 24-hour device certificate for that key. A paired computer gets no certificate access until one administrator releases it and a published rule names the person: `custody.agent_session` refuses an unreleased or revoked device on every connect and signature. Same-user malware can still read the file and ride the session while it lasts |
| Compromised site | Act as any admin whose browser loads it, within the session's role; show an admin a different description than the bytes signed; collect a PFX and its password only if the upload does not use the import key (B4) | Quorum of passkey assertions over exact bytes verified by the key part; HPKE upload (B4); no database or key in the site | Quorum verification exists (`crates/sinete-core/src/webauthn.rs:1-24`). HPKE: new. "What you see is what you sign" exists nowhere. A site that fetches the import key can be handed a substituted one (T-import-1) |
| Compromised ingress | Read every token, DPoP proof, device code, authorization code, setup token and passkey assertion body of every tenant; replay a proof inside its window to the same URL and method; drop or reorder traffic; serve a forged discovery document; swap the import key on a first fetch | DPoP; `htu` and `htm` from the tenant's canonical origin; inner TLS of the tunnel runs between browser and exposed part; B12 same-origin rule; B2 pin at pairing; PKCS#12 and password are ciphertext (B4) | Partly new. Today the agent's TLS passes the gateway untouched and cookies and authorization are stripped towards the console (ADR 0012 quoting `deploy/custody-gateway`); that goes away. The ingress terminates public TLS only: it does not see the inner TLS of the tunnel, so it does not see portal traffic in clear unless it also holds the exposed part's inner keys, which it does not |
| Compromised exposed part | See the section above. In short: portal traffic in clear for live tunnels, live tokens and proofs, signatures for users with open tunnels within rules, leaf keys, false ledger records for traffic it carries; no KEK, no certificate private key, no content decryption key, no database credential | Key part re-checks session and rule on every `Sign`; ledger records each signature; per-tenant limits; signing never retried; B5 structure checks; B3 content encrypted to a public key | Per-call session check exists (`agent.rs:497-530`). The digest weakness exists today (`agent.rs:309-336`: any 32-byte digest is accepted when the purpose is `TlsClientAuth`). Caller-supplied host exists (`proto/sinete/vault.proto:45`) |
| Compromised key part | Everything the key part reaches: database credentials, KEKs of loaded tenants, DEKs it opens, tenant CA keys, content private keys, holder authorizations, checkpoint signer; forge ledger entries going forward; RLS does not help because the process sets the tenant itself | Customer-owned KMS (auditable, revocable); chain and checkpoints in Object Lock expose rewriting of the past | Multi-tenancy turns a one-installation exposure into an all-tenant one (T-keypart-1). B17 and B2 to B4 move more secrets into this process: this is the cost of keeping them out of the exposed part |
| Malicious tenant | Attack the platform through the paths it controls: issuer URL, portal catalogue, PKCS#12 upload, hostname, setup, tunnel and storage load; try cross-tenant reads by hostname, token or SQL | RLS, per-tenant KEK with tenant id in AAD, tenant id in every credential, per-tenant limits, URL and address filters | All new. T-tenant-1 to T-tenant-6, T-ssrf-1 |
| Service operator (role) | Create, suspend, resume, delete tenants; set limits; issue the SaaS setup token after DNS proof; read tenant metadata | No grants on tenant tables; every action in the tenant ledger; cannot change the KEK reference of an active tenant (B10); cannot start emergency access; cannot complete setup | New. T-operator-1, T-operator-2, T-setup-1 |
| Platform administrator (in SaaS, also the operator) | Everything: read Secrets and the KEK file, read Postgres, deploy a modified binary, attach a debugger | Customer-owned KMS (audit, kill switch), per-tenant bucket, Object Lock | Not a goal to resist in v1 (see "Out of scope"). Stated plainly in Residual risk 4 |
| Portal (hostile or compromised) | Send hostile HTTP and TLS to the exposed part; set cookies for the isolated browser; observe the Vault's source address | Upstream certificate verification; bounded buffers; TLS 1.3 signature context | Verification exists (`proxy/mod.rs:24-26`). The portal sees the Vault's address, not the person's |
| Cloud signing provider | Sign anything with the holder's key; deny service; learn which certificates are used and when; return malformed signatures | Provider-side authorization by the holder; shortest lifetime; signature verified before use; ledger intent before the call (B14) | New. T-psc-1 to T-psc-3 |
| SSO provider | Log in to a tenant as any person it asserts, including admin under SSO-only assurance; during setup, whoever controls the configured issuer becomes the first admin | Quorum for changes; passkey enrolment needs the existing quorum (B7); MFA `acr` and `max_age` | Policy v1 exists (`docs/adr/0006-login.md`, from the code survey, not re-read beyond lines 12-22). B7 is new. T-sso-1, T-setup-1 |
| Database or bucket copy | Nothing usable without KEKs. Recorded bodies are readable only with the content private key (B3) | Envelope encryption; KEK outside the database; tenant id in AAD | Envelope exists (`crates/sinete-vault/src/a1/envelope.rs`, from the code survey, not re-read). Tenant id in AAD: new |
| Database superuser | Edit history, bypass RLS (owner role) | Chain breaks; checkpoints in S3 Object Lock expose it | **No process runs the checkpointer today**: `sinete-tasks` is a workspace member (`Cargo.toml:15,35`) and no crate's `Cargo.toml` depends on it |
| Malicious admin or auditor in one tenant | Propose a rule for themselves; read others' sessions | Quorum for passkey and policy changes; second person for content; ledger; alert | Quorum exists. Content-access quorum exists in `sinete-console` only (from the code survey, not re-read). **Usage rules have no second approver (G11):** one administrator can publish a rule for themselves or for the whole organization (G10); the ledger names the administrator and says no second approver was involved; an administrator with a live lease is the control. **Known residual risk (alpha.8 review, L3):** publishing a rule trusts the caller identity the console passes to the Vault, so a compromised console process can publish a rule as any administrator; accepted under G11, not changed |
| Kubernetes namespace admin | Read Secrets, exec into Pods, port-forward | Pod Security `restricted`; KMS instead of a mounted file | Unchanged. In same-Pod mode one Pod holds both parts' Secrets |

## Decision record part B: control or restated risk

Each B item, what it mitigates, and what it is. Everything is design: none is
implemented or measured.

| B | What it says | Mitigates | State |
|---|---|---|---|
| B1 | The exposed part holds no certificate private key, no KEK, no long-lived secret, with two exceptions: the optional listener TLS key (when the Vault terminates public TLS itself on a VPS) and the restricted database credential if the B17 fallback is ever used. It holds short-lived leaf keys and session state | Wrong claim of "no keys" in drafts | Wording control. Restated risk: leaf keys and live session state are in a process that parses hostile input |
| B2 | One CA per tenant, key in the key part wrapped by the tenant KEK; exposed part generates leaf keys and asks for short-lived leaves for active application hosts; agent pins the CA key at pairing, in the isolated profile only; a later change needs the person's approval | CA key in the exposed part; discovery replacing the CA; leaf for hosts outside the catalogue | New, unimplemented. T-ca-1 records that the browser may not enforce the name constraint with today's pinning mechanism |
| B3 | Recorded bodies encrypted to a per-tenant public key; private key in the key part | Content key in the exposed part (the edge holds `kek_file` for audit today: `deploy/helm/sinete-custody/templates/config.yaml:104-105`; per-session DEKs wrapped by that KEK: `crates/sinete-edge/src/content.rs:3-7`) | New, unimplemented. The exposed part still sees bodies in clear before encryption. **As built, alpha.8:** superseded by decision G13: the Edge records metadata only (person, device, application, host, method, path, certificate, status, byte counts, start and duration) and never a body or a query string, so there is no content key and the Edge holds no audit KEK (`kek_file` is removed). A recording failure blocks the exchange |
| B4 | PKCS#12 and password encrypted by the client to an import public key (HPKE) | Secret visible to ingress, exposed part and pending change bytes (`change.rs:28` carries `pfx` and `password` today) | New, unimplemented. T-import-1 for the first-fetch substitution |
| B5 | The key part never signs a caller-supplied digest for TLS client authentication: TLS 1.3 gets the transcript hash and builds the `CertificateVerify` input; TLS 1.2 gets the handshake messages and checks the server certificate host | The digest oracle | New, unimplemented, and not proven possible with rustls (Unverified). Until prototyped the oracle is an open risk (T-sign-1, Residual risk 1) |
| B6 | One peer on the socket; authorization never rests on the peer; key part validates tokens and DPoP; admin changes by WebAuthn over tenant-bound bytes | The per-peer allow list that no longer separates traffic | New, unimplemented. Restated risk: live sessions can be misused (Residual risk 2) |
| B7 | After setup, a passkey enrolment or replacement needs the existing quorum; SSO-only cannot create a quorum member | Self-enrolled quorum by IdP or stolen admin session | New, unimplemented. T-sso-3 |
| B8 | Mandatory one-time setup token; setup state accepts only SSO config and first quorum | First visitor wins; certificates in an unfinished tenant | New, unimplemented. T-setup-1 |
| B9 | No `verification_uri_complete`; typed code; fresh SSO login at approval; page shows device name, OS, address and time; new device has no certificate access until named; tenant policy on by default | Device-grant phishing | New, unimplemented. T-device-1. **As built, alpha.8:** typed code, no complete-URI link and a new device with no certificate access until an administrator releases it are built (see the paragraph under T-device-1); the fresh-login requirement is not |
| B10 | Operator API on its own hostname and identity realm; not in the protocol; cannot change the KEK reference of an active tenant; in SaaS the operator is also the platform administrator | Operator surface on tenant origins; operator redirecting a tenant's keys | New, unimplemented. Restated risk: the platform administrator (Residual risk 4) |
| B11 | Suspended tenant: generic 503 for unauthenticated requests including discovery; 403 `tenant_suspended` for authenticated clients; discovery does not publish state | Tenant state enumeration | New, unimplemented. T-enum-1 |
| B12 | Every discovery endpoint on the tenant's origin; clients reject documents that point elsewhere | Tokens and proofs sent to another origin by a forged document | New, unimplemented. T-discovery-1 |
| B13 | Emergency access: 30 minutes; quorum of custody passkeys over a canonical tenant-bound change; no certificates; only SSO config and admin registry; recorded and announced | Emergency path as an SSO bypass | New, unimplemented. T-emergency-1 |
| B14 | Ledger records the attempt before the provider call and the outcome after; no automatic retry; holder tokens wrapped by the tenant KEK, shortest lifetime, never refreshed silently | Unrecorded or repeated provider signatures; plaintext token at rest | New, unimplemented. Restated risk for the live token (T-psc-1, Residual risk 3) |
| B15 | Tunnel authenticated at the upgrade; Vault re-checks session and device while open and closes on revocation or session end; access-token expiry alone does not close it | A revoked session keeping a tunnel; a tunnel that closes every 10 minutes | New, unimplemented. T-tunnel-1 |
| B16 | Exact host matching in v1; today's observation mode is an operator-only diagnostic, off by default, never tenant-configurable, outside the protocol | A tenant turning its domain into a recorded open proxy | New, unimplemented. Observation mode exists today (`crates/sinete-edge/src/apps.rs:8-25,197-212`). T-host-1 |
| B17 | The exposed part has no database access; events and content go to the key part over the socket | A compromised exposed part writing to Postgres; database credential in the exposed container | New, unimplemented. Unverified throughput; fallback role would weaken it. T-db-1 |
| B18 | Platform owns logins; `sinete migrate` creates schema and `NOLOGIN` roles and grants them to configured logins; `sinete init` creates logins in Compose and on a VPS | Roles with passwords baked into migrations; missing separation | Restated: today only `sinete database migrate` exists (`crates/sinete/src/admin.rs:107-113`) and `sinete init` fails by design (`crates/sinete/src/main.rs:143-145`). Both are work |
| B19 | Primitives and traits stay in `sinete-core`; `sinete-keys` holds server-side providers and alone loads or uses certificate private keys on the server; `sinete-packs` (AGPL-3.0-only for now, C14); `sinete-vault` depends on `sinete-tasks` | Key handling spread across crates; checkpointer that nothing runs | New control (a source scan, plan 0001 S6). Two named exceptions remain until later steps: the checkpoint signer and the CA key |
| B20 | One Vault Pod by default until login state is shared; split mode recommended, not default, for SaaS | Replay cache and pending login state split across replicas | New. A single Pod is a single point of failure and a restart ends every tunnel (ADR 0012) |
| B21 | Imported A1 is a bounded path: Resolution CG ICP-Brasil 211/2024 ends A1 and A2, use reported until about March 2029, dates only partly verified | Not a threat: a continuity risk | Restated risk. If cloud A3 does not ship (Residual risk 3) and A1 ends, there is no signing path. Unverified dates |
| B22 | ADR 0010, CLA, trademark policy and Apache-2.0 `sinete-proto` are merged on `main` | None | No threat-model content. The open licence questions in earlier drafts are closed |
| B23 | Citations not opened must be verified or marked | Unfounded claims in the model | Applied to this document. The list of lines read is at the end |
| B24 | `crates/sinete-agent/tests/portal-smoke.mjs` is not run by CI | Tests assumed to run | Superseded by the server `test` job. In alpha.9 the smoke covers discovery, pairing, release, native listing and signing through the gateway, revocation, a disabled user and the ledger. See the [native threat model](threat-model.md#windows-native-certificates-and-vault-signing). |

## Threats in the new layout

Rows use STRIDE letters.

### The exposed part (replaces the edge, the console's HTTP and the gateway)

| | Threat | Mitigation | Control state | Residual |
|---|---|---|---|---|
| S | **T-exposed-1.** A client poses as a person or device with a stolen access token | DPoP proof on every request and the upgrade; `jkt`; `ath`; `jti` replay cache kept by the key part in Postgres; refresh rotation; nonce required at the token endpoint; `htu` from the tenant's canonical origin, never from `Host` or `X-Forwarded-*` | New (protocol section 5). Today a bearer `sat.` token bound to a device id (`agent.rs:497-530`) | A proof captured by the ingress is valid for its URL and method inside the 60 s window. Resource requests need no nonce (proposed). Theft of the key is not covered. Replay cost per request is Unverified |
| S | Host header or SNI mismatch picks the wrong tenant | Tenant from the verified host only; a host that names no tenant, a suspended tenant and a deleted tenant all get the same generic 503 of B11 when unauthenticated; trusted proxies from a configured list, default none | New. Today NGINX returns 421 for an unlisted host (`deploy/custody-gateway/default.conf.template:100`) | A wrong trusted-proxy list turns `X-Forwarded-Host` into a tenant switch |
| T | A request body or response is altered after the recorder accepted it | Record before forwarding, fail closed: a recorder failure gives 503 and nothing goes to the portal | Exists (`proxy/mod.rs:19-23`) | The part sees traffic in clear, so a compromised part can change what it sends within a legitimate session, and can skip recording for requests that need no signature (see the call-class table) |
| R | A user denies a request | Ledger event per request and per signature, in the same transaction as the key part's commit | Exists for signatures and recorded requests (`crates/sinete-edge/src/ledger.rs:1-9`). Moving the append behind the socket is new (B17) | The ledger shows what the exposed part reported |
| I | Recorded bodies hold credentials and personal data | Per-session DEK; hashed cookies and authorization (`ledger.rs:16-17`); B3: bodies encrypted to the tenant content public key; no decryption key in the exposed part | Hashing exists. B3 is new. Today the edge holds the audit KEK (`config.yaml:104-105`, `content.rs:3-7`) | Bodies are in clear in the exposed part's memory until encrypted. Old alpha content stays wrapped by the audit KEK (plan 0002 open question 8). **As built, alpha.8:** no body or query string is recorded any more; the Edge streams bodies through and counts their bytes. The `content_staging` table stays, unused and no longer written, until the contract release drops it, so rows written by earlier releases remain wrapped by the old audit KEK |
| I | **T-leaf-1.** Leaf private keys for the inner TLS are in the exposed part | Short validity (proposed one hour); generated per stream or host; only for catalogue hosts; never leave memory (`ca.rs:6-8` says the same today) | Exists in shape (`ca.rs:1-8`). Key-part issuance is new (B2) | A compromised part can impersonate catalogue hosts to browsers that trust the tenant CA, for the leaf lifetime |
| D | Floods of tunnels, large bodies, slow readers, pre-auth requests; one tenant starves others | Per-tenant, user, device and address limits; bounded buffers; 30 s header timeout | Header timeout and body limits exist (`proxy/mod.rs:101`, `crates/sinete-edge/src/config.rs:49,53`). Per-tenant accounting is new | Tunnels are long-lived and hold memory. The key part is now on the path of every ledger event (B17): its capacity bounds the exposed part's |
| E | A client reaches a host outside the catalogue | Exact-host catalogue per tenant (B16), no wildcards, IP literals refused, private and link-local addresses refused after DNS resolution, resolved address pinned for the connection, no redirects to other hosts | Exact host exists (`apps.rs:181-188`). Observation mode today accepts subdomains of an observed domain (`apps.rs:197-212`). Address filtering is not built | See T-host-1 and T-tenant-2 |

**T-sign-1 (digest oracle, B5).** Today `Sign` takes a SHA-256 digest and a
purpose chosen by the caller. The custody implementation accepts any 32-byte
digest when the purpose is TLS client authentication
(`crates/sinete-vault/src/custody/agent.rs:309-336`, `vault.proto:84-91`).
The key part cannot tell a TLS handshake digest from a document digest. An
ICP-Brasil certificate also signs documents with legal effect, so for an
imported A1 this is already true, and for cloud A3 it matters more.
B5 controls, all **new, unimplemented**:

- TLS 1.3: the key part receives the transcript hash and builds the
  `CertificateVerify` input itself (64 spaces, a context string, a zero byte,
  then the hash; RFC 8446 section 4.4.3, from memory, not re-read), so the
  signature is usable only as a TLS 1.3 client `CertificateVerify`.
  **Residual risk, stated plainly:** the key part cannot see which server the
  transcript belongs to. A compromised exposed part can open a TLS session to
  any server that accepts the person's certificate, including a host outside
  the tenant's catalogue, and obtain a valid signature for it. The host
  allow-list is not enforced against a compromised exposed part in TLS 1.3.
  Limits that remain: an open session, a rule that allows the certificate,
  one ledger event per signature, per-tenant rate limits.
- TLS 1.2: the key part receives the handshake messages, parses them, checks
  that the server certificate is valid for an allowed host, and computes the
  hash. Control, decided (ADR 0013 TLS 1.2 rules, protocol 8.10): the key
  part also verifies the server's own signature over its key exchange
  (ServerKeyExchange) with the certificate the handshake names, so a hostile
  server cannot present a portal's public certificate without owning its key.
  Where it cannot, for example a cipher suite with no signed key exchange such
  as static RSA key exchange, it refuses TLS 1.2 for that connection. New,
  unimplemented. The message types and order to accept are not specified (ADR
  0013 open question 7). A provider that cannot do PSS forces TLS 1.2 (A10), so the
  weaker mode is chosen by provider data; the version choice must be a Vault
  decision, not influenced by tenant-editable data.
- Context fields from the exposed part (host, application) are never trusted
  for authorization alone. Today they are trusted: `vault.proto:44-45` and
  `agent.rs:334-336` check the caller's `host` and `app_id` against the portal
  list.
- Unverified: whether rustls gives the signer the bytes needed in each
  version. Until a prototype proves it, the digest oracle remains an open
  risk, and this model does not count B5 as a mitigation.

### The key part (replaces the Vault, and gains login code)

It runs login (OIDC, device grant, WebAuthn), rules, quorum, tenants, the
ledger, signing, and now all database access. In the default mode it does
not listen on the network. Split mode adds a network listener (port 8443 in
plan 0002) protected by mTLS from cert-manager, whose trust anchor and issuer
key then become part of this boundary (ADR 0012).

| | Threat | Mitigation | Control state | Residual |
|---|---|---|---|---|
| S | A process that is not the exposed part opens the socket | Socket mode 0600 owned by the key uid; peer uid check; allow list | Allow list exists by certificate identity (`server.rs:259-273`). Peer uid check: new | A container with the same uid, or `shareProcessNamespace`, defeats it. Chart must use distinct uids. A second caller that gets past the peer check still faces B6 (credentials verified by the key part) |
| S | **T-keypart-2.** A forged or substituted ID token or discovery document from the IdP | Exact issuer, HTTPS discovery, PKCE S256, nonce, state bound to the browser, signature, audience, expiry, `acr`, `max_age` | Exists in the custody console (`docs/adr/0006-login.md:15-21`; `oidc.rs:456,604` from the code survey, not re-read). **As built:** it lives in the Vault (`crates/sinete-vault/src/login/oidc.rs`) with the same checks and the same vectors; the Console has none | A compromised IdP can assert any claim |
| T | A change altered between approval and apply | Approvals sign SHA-256 of canonical bytes that carry the tenant id; the key part re-verifies the quorum and base revision | Exists in kind (`change.rs:18-30`, `webauthn.rs:1-24`). The tenant field is new: `rule.set` and `certificate.import` have none today (`change.rs:27-28`) | WebAuthn shows nothing to sign. Open question 3 |
| R | An operator or admin denies an action | Ledger in the same transaction; operator actions in the tenant's chain | Ledger rule exists (CLAUDE.md). Tenant chain: new | Operator-level log before the tenant chain has no integrity design |
| I | **T-keypart-1.** One bug in the key part leaks the KEKs, CA keys, content keys and database credentials of all tenants | KEK per tenant; lazy load, drop on suspension; tenant id in AAD; customer KMS; small surface | Trait exists (`crates/sinete-core/src/crypto.rs:144`). Registry, lazy load, AAD binding: new | Login code, JWT, WebAuthn and the socket parser now share a process with every tenant's keys, and B2 to B4 and B17 add more to it. Today the Vault has no OIDC code and one KEK. See Open question 2. **As built:** the login module (OIDC client, JWT, WebAuthn registration, HTTP handlers) already shares the Vault process and its database role with the KEK. It receives a `LoginPendingKey` that seals and opens and never `LocalA1Vault`, a `KekProvider` or certificate key types (`crates/sinete/tests/boundaries.rs` scans for the first two), and `sinete_vault` now holds the login writes as well as the key tables' |
| I | **T-keypart-3.** Outbound requests to a URL a tenant chose | T-ssrf-1 | New for the layout. **As built:** the Vault's fetch guard exists (see T-ssrf-1) | Egress cannot be separated from the exposed part in same-Pod mode; in the chart the NetworkPolicy `oidcEgress` rules apply to the whole Vault Pod |
| I | PKCS#12 import parses hostile input in the process with the keys | Size limit; parse only after the upload is limited by role or quorum; HPKE decryption inside the key part (B4) | `sinete-rc2-ffi` is the only FFI crate (from the code survey, not re-read) | A crafted PFX that triggers a memory bug reads all tenants' memory. Consider a short-lived parser process without the KEK (T-tenant-4) |
| D | Sealed or unavailable KMS stops all signing; one tenant's KMS outage blocks others; the key part is on the path of every ledger event | Per-tenant timeout and circuit breaker; no retry of `Sign` | `Sign` never retried (`crates/sinete-edge/src/grpc.rs:18-19`) | A slow KMS call holds a worker; needs per-tenant concurrency caps. B17 throughput is Unverified |
| E | The exposed part asks for something outside its allow list | Per-RPC allow list on the socket | Exists in kind (`server.rs:259-273`), new in shape | The allow list does not stop abuse of allowed calls |

**T-socket-1 (the merged peer, B6).** At this tag `Sign` is allowed only for
the edge, `ApplySignedChange` only for the console, and every `VaultAdmin`
RPC only for the operator identity (`server.rs:262-265`). The exposed part is
all of them at once: login, token endpoint, admin API, tunnel. So the
allow list "short per-RPC list" of A4 cannot stay short and cannot separate
portal traffic from admin traffic (ADR 0012 admits the import and deletion
distinction is lost). Controls, **new, unimplemented**:

- The key part validates access tokens and DPoP proofs itself (protocol
  section 5). The exposed part forwards them.
- Admin changes are authorized only by WebAuthn assertions over canonical,
  tenant-bound change bytes verified by the key part. Revocation, passkey
  changes and SSO changes are changes; the exact list of operations that
  carry a quorum and those that carry only a live admin session is not
  written down (Unverified).
- Fields the exposed part supplies (`host`, `app_id`, `source_ip`,
  `device_attested` in `vault.proto:40-48`) are never trusted for
  authorization alone; `device_attested` is read from the device record.
- Residual: a compromised exposed part still uses live sessions (see the
  call-class table and Residual risk 2). This is not mitigated.
- Optional hardening not in the decision record: two sockets or two socket
  identities (portal only, and API) would restore part of the separation.
  Open question 13.

### Agent: DPoP key, profiles, loopback proxy (`sinete-agent`)

| | Threat | Mitigation | Control state | Residual |
|---|---|---|---|---|
| S | Malware as the same user reads the DPoP key | OS keystore; hardware-bound where available | New. Today the device key is a file (`config.rs:34-35`). **As built, alpha.8:** the key is generated on the computer and never leaves it (`key.rs`: 0600 file in a 0700 folder, never replaced if unreadable, zeroized buffers, no `Debug`); the test `agent_debug_and_logs_hold_no_key_token_or_password` scans logs and `Debug` output for it | Keychain, Secret Service and kernel keyring are readable by same-user processes on a logged-in desktop. A software key is as good as a file |
| S | **T-agent-1.** Another local process uses the loopback proxy | Bind to loopback only; random credential per browser session; HMAC of it kept by the proxy | Partly exists: loopback bind on an ephemeral port (`crates/sinete-agent/src/portal/browser.rs:87`), random Basic credential, only an HMAC kept (`browser.rs:85-86`, `crates/sinete-agent/src/portal/event.rs:86-89`) | Any local process that can read the browser's command line or the credential event can ride the session; DNS rebinding and `Host` or `Origin` checks were not read (Unverified). Today the proxy forwards to the edge on a device certificate; in v1 it forwards to a WebSocket tunnel and must be re-tested. **As built, alpha.8:** nobody types or sees the credential. The agent answers the proxy's `Fetch.authRequired` over the browser's control pipe (`--remote-debugging-pipe`, `crates/sinete-agent/src/portal/cdp.rs`), only for a Basic challenge of its own proxy; the password is not on the command line, in an event, in the UI or in a log, and only its HMAC is kept by the proxy. Another local process cannot reach the pipe (no extra port). Residual: a process of the same user that reads the agent's or the browser's memory, and the throughput cost of the Fetch domain on every request, which is not measured |
| S | **T-agent-2.** The person types a Vault URL of an attacker | Show host and tenant name; the device grant is approved on the tenant's own site; the tenant CA pin is stored at pairing after the person sees its fingerprint | New | A rogue Vault can serve a catalogue naming real portal hosts and its own CA. The profile is isolated, so damage is limited to that profile. A typo may go unnoticed |
| T | A hostile update or discovery document replaces the CA pin | B2: the pin is stored at pairing; a later change needs a new approval by the person; the document alone cannot change it | New. **As built, alpha.8:** the agent stores the discovery document in its folder after a successful pairing and never refetches it; a changed Edge CA makes the connection fail and asks the person to pair again (`changed_edge_ca_asks_to_pair_again`) | See T-ca-1 and T-discovery-1. The portal CA is not covered by that check: a document that names another portal CA changes nothing for an agent that already paired |
| R | A person denies a tunnel | Ledger per session and request | Exists in kind | |
| I | The isolated profile's cookies hold portal sessions | OS file permissions; the profile is temporary and removed (`Profile::create`, `Profile::remove` in `browser.rs`, from the code survey, not re-read) | Unverified for v1 | Revocation does not recall a cookie the portal already issued |
| D | Stolen laptop used offline | Short session (8 hours), idle limit, refresh rotation | Session TTL exists (`crates/sinete-custody-console/src/auth.rs:17`, from the code survey, not re-read) | |
| E | One Sinete's profile reads another's | One keystore entry, session and browser profile directory per Sinete | New | Same OS account: no hard separation |

### The tunnel and the inner TLS (`sinete-portal`)

| | Threat | Mitigation | Control state | Residual |
|---|---|---|---|---|
| S | **T-ingress-2.** A compromised ingress, or a hostile network path with a stolen certificate for the Vault name, serves a forged discovery document with its own CA at first contact | The pin is stored at pairing and shown to the person; later documents cannot change it (B2); certificate transparency monitoring of the public name | New | **Trust on first use.** At pairing the pin comes through public TLS, which the ingress terminates. A compromised ingress at pairing time puts its CA in the profile. The second channel (QR, the admin) is a recommendation, not a decision. **As built, alpha.8:** the agent fetches `/.well-known/sinete` only over HTTPS verified with the system roots (a typed `http://` is refused before any connection), follows no redirect, and refuses a document whose Edge host is not the typed host or whose paths leave the origin; the test fixtures cover each refusal. The document is public, static, cacheable for five minutes and holds no secret; the Vault refuses to start on a CA file that holds a private key |
| T | A hostile portal sends a smuggled or oversized response | Strict HTTP/1.1 parsing; bounded tee; HTTP/1.1 only to the browser | Bounded tee exists (`proxy/mod.rs:29-30`) | Parser bugs in the exposed part |
| I | Plain-HTTP hop between ingress and exposed part carries tokens in clear on the Pod network | Optional TLS file; mesh | New default is plain HTTP (ADR 0012) | A node-level observer or a compromised sidecar reads tokens. DPoP limits the damage |
| D | Slow-loris on the upgrade; a tunnel that never closes | Idle timeouts, ping every 20 s, 60 s without pong closes | New (protocol 8.4, 8.8) | Ingress idle timeouts are Unverified per controller |
| E | The tunnel opens a host not in the catalogue | See T-host-1 | | |

**T-tunnel-1 (tunnel lifetime, B15).** The tunnel is authenticated at the
upgrade and may live up to 8 hours, longer than the 10-minute access token.
B15 says the key part re-checks the session and the device while the tunnel
is open (on revocation events and at least every 60 seconds, proposed) and
the Vault closes with 4401 on revocation or session end; token expiry alone
does not close it. **New, unimplemented.** Residual: up to the re-check
interval a revoked person's open tunnel keeps working. A revoked device
whose tunnel the exposed part ignores (compromised part) is not closed by
anyone: the exposed part owns the socket to the browser. Revocation still
stops new signatures, because each `Sign` is re-checked.

**T-host-1 (host matching, B16).** Protocol v1 matches exactly. Today's
observation mode accepts any subdomain of an observed domain and tunnels it
recorded, without a certificate (`crates/sinete-edge/src/apps.rs:8-25,
197-212`). If packs move into the database and a tenant can set
`observation`, its domain becomes a recorded open proxy to every subdomain.
B16: observation mode is an operator-only diagnostic, off by default, never
tenant-configurable, outside the protocol. **New, unimplemented.** Test: a
tenant cannot enable it by any API. Residual: the diagnostic exists in the
binary.

### Login code next to keys: SSO, passkeys, device grant (in the key part)

| | Threat | Mitigation | Control state | Residual |
|---|---|---|---|---|
| S | **T-sso-1.** A compromised IdP asserts an admin | Admission claim and role mapping; accepted `acr`; `max_age`; admin changes need a passkey quorum; B7 | Policy v1 exists. Quorum exists. B7 is new | Under SSO-only admin assurance (commit `8c69527`) the IdP alone can administer rules and usage. The quorum is the only independent check for passkeys and policy and is independent only if B7 holds. Usage rules have no quorum since G11, so under SSO-only assurance the IdP alone decides who may use a certificate, including for the whole organization (G10) |
| T | **T-sso-2.** Pending login state lost or split across replicas | State in the database, sealed, or a shared key | **As built: exists.** The row is in Postgres, sealed with a key derived (HKDF-SHA256) from the mounted KEK with the info `sinete login pending` plus the `kek_id` (`crates/sinete-keys/src/a1/login_key.rs:23,129-132`), so every Vault replica derives the same key; no key is generated per process or stored (D3). The associated data binds the state, the browser hash, the flow and, for a confirmation, the session (`crates/sinete-vault/src/login/oidc.rs:275-300`). The chart runs two Vault replicas | A callback to another browser fails (it cannot open the row). Whoever holds the mounted KEK can derive the key and read a pending login for at most 5 minutes, and holds more than that. A KEK change makes logins in flight fail; the person starts again |
| E | **T-sso-3.** An admin session registers a passkey and manufactures approvals | Today the console role may insert registrations (`crates/sinete-db/migrations/20261128010010_custody_approval_passkeys.sql:11-12`) and the vault reads console identities (`.../20261128000030_vault_reads_console_admins.sql:1-8`). New: the key part owns the registry and the site has no database. B7: after setup `passkey.enrol` is a change that needs the existing quorum; SSO-only assurance cannot create a quorum member; every enrolment is a ledger event and notifies other admins | B7 new, unimplemented (protocol 7.3) for the layout. **As built: the SSO-session path is closed.** A passkey registered through a session is stored with `counts = false` and the quorum query ignores it (`crates/sinete-db/src/changes.rs:126-130`). It counts only after an applied `custody.passkey.enrol` change that the existing quorum approved (`custody.apply_passkey_change`, executable by the Vault role only) or after `sinete quorum-member --passkey` or `--all-passkeys` under the owner credential (migration `20261206000010`). Neither `sinete_console` nor `sinete_vault` can insert `counts = true` (column-level `INSERT` leaves it out) or update it. Test: `passkey_enrolment_after_setup_needs_existing_quorum` (`crates/sinete-vault/src/login/approval_tests.rs:799`) | **Open until the contract release (K2): the site-credential path.** The Console's database role still has `INSERT` and `DELETE` on `public.console_group_members`, `INSERT` and `UPDATE (name, admin)` on `public.console_groups`, `UPDATE (enabled)` on `public.console_users`, and `INSERT`, `DELETE` on credentials. With that credential an attacker cannot make a new passkey count, but can add a person who already holds a counting passkey to an admin group, set `admin` on a group, enable a disabled user, disable approvers, or delete credentials. Those edit who counts among holders of counting passkeys, not which passkeys exist. Backfill: only passkeys that counted before the migration count; passkeys of former administrators, disabled users and non-members do not. **During setup there is no existing quorum**: the first passkeys rest on the owner command today, and on the setup token and one SSO login in the target layout (T-setup-1). A rolling upgrade or a rollback of the Vault reopens the old behaviour while an older Vault replica serves. A delay before a new passkey counts is proposed, not adopted |
| E | The WebAuthn counter check is off in the vault | Counter stored and checked where the approval is made | `webauthn.rs:16-20`: a stored counter of 0 disables the check "since the console checks and stores the counter". With the console gone nobody checks it. **As built:** the check moved into the Vault at approval: `POST /internal/login/approval` verifies the assertion against the stored counter and `custody.vault_advance_passkey_counter` advances it once, in the transaction that links the ledger event (`crates/sinete-vault/src/login/approval.rs`). A table of accepted assertion hashes stops the same assertion being presented again for a passkey whose counter stays 0 (`custody.passkey_assertions_seen`). At apply the registry still hands `verify_quorum` a counter of 0 (`crates/sinete-db/src/changes.rs:109-113,142`), because other approvals move the stored counter in between | Cloned passkeys go unnoticed unless the Vault stores and checks counters; now it does at approval, not at apply. The Console records the approval row after the Vault answers, so a failed Console insert leaves the counter advanced and the approver signs again |
| E | A third-party site has its own origin, so its WebAuthn origin differs | `rp_id` equal to the tenant host; origins listed per tenant | Origin check exists (`webauthn.rs:10-12`). `rp_id` rule new | A malicious site added to the list can phish approvals (Open question 3) |
| D | IdP down | Emergency access by quorum, 30 minutes (B13) | New | T-emergency-1 |

**T-setup-1 (setup state and first-admin bootstrap).** A new tenant accepts
only the SSO configuration and the enrolment of the first quorum, and no
certificate (A9, B8). Threats:

- Whoever holds the setup token is the root of trust for a new tenant, and
  chooses the issuer. Decided binding (ADR 0014, protocol 7.9): the creator
  names the first administrator's e-mail address (or a required e-mail domain)
  at `sinete init` or in the operator's create-tenant request, and setup
  completes only through an SSO login whose verified claim matches it.
  Residual: the token holder still chooses the identity provider, so a holder
  who controls an issuer can assert the named e-mail. The token is the only
  authenticator in setup. The ingress sees it (`Authorization: Setup`), a Job
  log or CI log may hold it, an email may carry it. On Kubernetes the token
  reaches the init Job through an operator-provided Secret
  (`secrets.setupToken`, plan 0002, ADR 0012): it sits in clear there until the
  Job runs, readable by anyone who can read Secrets in the namespace and by
  any GitOps repository that stores it. A 256-bit token that
  leaks is a tenant takeover. If no token were required, the first visitor
  would win; B8 makes it mandatory.
- In SaaS the operator API issues the token after DNS proof. The operator
  cannot complete setup by rule (B10), but the operator is also the platform
  administrator, who can read the token on its way to the customer or read
  the database before it is consumed.
- The first quorum is enrolled with no existing quorum to approve it. Its
  root of trust is the setup token plus one fresh SSO login.
- The SSO configuration validates a test login, which makes the key part
  fetch the issuer's URLs before any admin exists (T-ssrf-1).
- Setup endpoints are unauthenticated apart from the token: they are a
  brute-force and denial-of-service target, and a probe for which hosts are
  in setup (T-enum-1).

Controls, **new, unimplemented** (protocol 7.9, plan 0002 init): token of at
least 256 bits, stored only as a hash. One life-cycle rule everywhere: it
authorizes only the setup calls, is valid for 24 hours (proposed), and dies at
`setup/complete` or at expiry, whichever comes first. The passkey enrolment
calls during setup need the setup token plus an SSO session whose verified
claim matches the named first administrator. Rate limits and logs on the setup
endpoints, endpoints refused once the tenant is `active`, no certificate or
tunnel in `setup`. Residual: token delivery is outside the protocol and the
weakest point (cluster Secret readers, GitOps repositories, CI logs, e-mail),
and the token holder chooses the identity provider.

**T-device-1 (device-grant phishing).** `POST {device_authorization_endpoint}`
is anonymous. An attacker starts a grant with a chosen `device_name`,
`platform` and their own `dpop_jkt`, then persuades a person to approve the
code. The person signs in through SSO and approves; the attacker, who holds
the device code and the DPoP key, redeems a session for the victim. DPoP does
not help: the attacker's key is the bound key. Today the same shape exists
(`crates/sinete-custody-console/src/device_pair.rs:35-37`: start and token are
public machine endpoints) without a complete-URI shortcut. B9 controls, **new,
unimplemented**:

- No `verification_uri_complete`; the person types the code.
- The approval page demands a fresh SSO login (`prompt=login`, `max_age=0`)
  and shows the device name (labelled as reported), the operating system,
  the source address of the start request and the time.
- A newly approved device has no certificate access until a rule or an admin
  approval names it (tenant policy `device_approval_required`, on by
  default). Turning it off is a quorum change.
- The user code is 40 bits, single use, voided after 5 wrong entries, valid
  300 seconds (proposed).

**As built:** the pairing endpoints are served by the Vault with the same wire
as before (anonymous `start` and `token`, a typed code). The confirmation page
is rendered by the Vault in the response to the form post and no address
carries a code or a pairing; the Console's `/devices` page ignores a code in
its query. The confirmation page shows the device identifier and the pairing code, nothing
about the operating system, the source address or the time. The approval does
not demand a fresh SSO login (a live admitted SSO session is enough); the other
B9 controls (no certificate access until named, the fresh-login page, the
details) are not built.

**As built, alpha.8:** the start request carries the agent's public key, a name
and an operating system string, and no device id: the Vault derives the id from
the key (the first 16 bytes of its SHA-256, base32), so one key is one device.
Redeeming an approved pairing returns a token and a 24-hour device certificate
for that key, signed by the device CA the Vault holds as a file; the token is
useless until one administrator releases the computer (`POST /devices` with
`action=release`, a lease the Vault checks, no quorum, recorded in the ledger in
the same transaction). A person's own revoke stays, and an administrator's
revoke is final for that key. The Edge answers a refused connect for an
unreleased device with `X-Sinete-Auth-Result: device-not-released`. Release
does not let anyone use a certificate: a published usage rule still names the
person. Residual: the device CA key is a file in the Vault's Pod; an
administrator who releases a computer on the strength of a name the agent
chose is trusting display text (the page escapes it); one administrator is
enough, by decision. The release page's own wording and the fresh-login
requirement of B9 are not part of this step.

**Residual, device-code phishing (alpha.8 review, L6):** the flow is a device
code flow, so an attacker who starts a pairing and persuades a person to type
its code gets a device that waits for release. What limits it: the device is
useless until an administrator releases it, each person may leave at most five
computers waiting, and names are filtered of control, format and separator
characters. The administrator sees the computer's address as the gateway saw
it; the Vault does not store the address of the browser that confirmed the
code (the gateway does not send it on `/devices`), so the two cannot be shown
side by side. A release on the strength of a name the agent chose stays a
judgement of the administrator.

Residual: a person who types a code a caller dictated, and approves a
device whose reported name looks right, still creates a session. The
default policy limits what it can reach; a tenant that turns the policy off
loses that limit. The source address shown is the proxy's unless trusted
proxies are configured (ADR 0012 open question 7).

**T-emergency-1.** Emergency access (A9, B13) lets a quorum of custody passkeys
open a session without SSO. It is a second login path whose strength is that
of the quorum alone. B13 controls, **new, unimplemented**: 30 minutes, not
renewable without another quorum; the quorum signs canonical bytes carrying
`tenant_id`, the requester's DPoP `jkt`, `not_after`, a server nonce, a
proposal id and a single-use flag, so an assertion captured by the ingress
cannot be replayed elsewhere (protocol 7.8); the session cannot use
certificates, read content or approve certificate or rule changes and can
only repair SSO configuration and the admin registry; start and end are
ledger events and every admin is notified. The request endpoint is
unauthenticated and rate limited. Residual: the people who hold the passkeys
can replace the IdP configuration, and the notification channel is not
chosen (Unverified). Emergency access needs N of M custody passkeys, the
tenant's quorum rule, not all of them; protocol 7.8 says the same N of M as
for changes, and the test list follows it.

### Tenancy (ADR 0014)

| | Threat | Mitigation | Control state | Residual |
|---|---|---|---|---|
| I | **T-tenant-5.** Cross-tenant read through a missed `SET LOCAL`, a pooled connection, or a function that bypasses RLS | `FORCE ROW LEVEL SECURITY`; one helper is the only way to get a connection; runtime roles not owners and `NOBYPASSRLS`; missing setting returns no rows; tests run every query as the wrong tenant | Roles are `NOBYPASSRLS` (`roles.sql:30-34`). No RLS exists today. Everything else is new | RLS protects against bugs in the key part, not against a compromised key part, which sets the tenant itself (ADR 0014). Several functions are `SECURITY DEFINER`: `custody.agent_session` (`crates/sinete-db/migrations/20261128010008_custody_agent_pairing.sql:47-54`, executable by `sinete_vault`, line 94) and others in `...010003`, `...010004` and `...010007` (grep). Whether policies apply to them depends on `FORCE`, the owner and its attributes. Unverified: the function bodies were read only in part |
| I | The tenant id comes from a client-controlled value | Tenant from the verified host only; the same id in the token, the audience, the AAD, the chain name and every canonical change; reject on any mismatch | New | A bug in one of those places is a cross-tenant bug. Hence defence in depth |
| I | A credential of tenant A is accepted by tenant B | Every credential is looked up by (tenant, value): access and refresh tokens, codes, device and user codes, tunnel tickets, setup tokens, idempotency keys, WebAuthn challenges, emergency grants (protocol section 1); `rp_id` equals the tenant host | New. Today `rule.set` and `certificate.import` carry no tenant (`change.rs:27-28`) | Each of those is a place a test must cover (tests 1, 4, 11) |
| T | Ledger chains interleave or one tenant's traffic delays another's | Chain per tenant; checkpoint lock per chain | Chain parameter exists in the store (`crates/sinete-db/src/ledger.rs:112,157,209`, from the code survey, not re-read); custody code is hard-wired to `'main'` (`custody_ledger.rs:86,97`, from the code survey, not re-read) | Advisory lock key must include the chain |
| D | **T-tenant-6.** A tenant exhausts shared resources | Per-tenant limits in both parts; per-tenant bound on buffered bytes | New. No limiter was found in the custody console (`http.rs:98-106` read: router setup and a quorum range check) | One database, one set of workers |
| E | Hostname takeover or dangling DNS gives an attacker a tenant's hostname | DNS proof at creation and periodic re-check; a hostname stays bound to its tenant; operator-only hostname changes | New | The attacker has no Vault TLS name; users' logins at that name are still captured |
| E | Same IdP subject in two tenants links to one person | `(tenant_id, issuer, subject)` key | Today the key is `(issuer, subject)` (per ADR 0014, not re-read) | |

**T-ssrf-1 (outbound fetches from tenant data).** One policy applies to every
URL the key part or exposed part fetches because tenant data or a discovery
document named it, not only the issuer:

- the issuer discovery document, the JWKS URL, the token endpoint, and any
  later back-channel call to the IdP;
- provider endpoints for remote signing, per provider and per tenant;
- the portal catalogue hosts (exposed part), which are also a connect target;
- any URL carried by a pack or a discovery document.

**As built (2026-12-06), for the Vault's identity-provider fetches** (`crates/sinete-vault/src/login/fetch.rs`): HTTPS only; no IP literal as issuer or endpoint host;
a resolver of its own that resolves once, drops refused addresses and connects to
the answer of that lookup (no connection reuse, so no later request rides an
earlier check); loopback, private, CGNAT, link-local (the metadata address),
unspecified, multicast, unique-local, IPv4-mapped IPv6 of any refused range,
NAT64, 6to4, Teredo and the reserved ranges refused; no redirects; body, connect
(3 s) and total (5 s) limits; `Content-Encoding` refused; one log line per fetch
with the host and the outcome, never the URL query or the body; the endpoints
must share the issuer's HTTPS origin. `[unsafe] private_idp_addresses` is an
operator setting, off by default, outside the registration fingerprint and
never tenant data; it relaxes loopback and the private classes only. Residual:
the platform's metadata hop limit is a node setting the chart README names and
cannot enforce; in same-Pod mode egress shares the Pod. Provider endpoints for
remote signing, the portal catalogue and pack URLs have no such guard yet.

Controls for the rest, **new, unimplemented**: HTTPS only; resolve then refuse private,
loopback, link-local and unique-local addresses; pin the resolved address
for the connection; refuse redirects off the host; size and time limits; per
tenant allow-list where the platform wants it; log each fetch; the test login
of setup before an issuer is accepted; the platform's metadata-service hop
limit or off switch. Today the custody policy requires the authorization,
token and JWKS endpoints to share the issuer's HTTPS origin
(`docs/adr/0006-login.md:20-21`). Keep that rule: it removes the common need
for off-host `jwks_uri` and lets "refuse redirects off the issuer host"
stand without breaking issuers. An IdP that really uses another host for the
JWKS needs an explicit tenant setting that is off in SaaS. Self-hosted
installs may need private issuers (Keycloak in the cluster); that is an
explicit setting, off in SaaS. Provider endpoints are safe only if the
provider table is Ryro-signed (ADR 0013 says "fixed endpoints"; pack data is
not signed at this tag, Unverified).

**T-tenant-2 (the catalogue chooses where the Vault connects).** If a tenant
admin can add a host, the exposed part opens a connection to it and may even
present the tenant's certificate. Effects: abuse from Ryro's addresses;
probes of internal addresses. Controls: packs carry trust anchors and
certificate profiles and must be signed or reviewed by Ryro in SaaS; a tenant
only enables or disables hosts of signed packs; no custom hosts in SaaS;
address filtering. **New, not decided.**

**T-tenant-4 (hostile PFX).** A tenant admin can upload many files. Limit by
size, rate and tenant; consider a short-lived parse process with no KEK. The
decryption now happens in the key part (B4), so the hostile bytes reach the
process with the keys after the HPKE step.

### Certificate scope: the tenant CA (B2)

**T-ca-1.** The tenant CA is installed (or pinned) in the browser profile.
A CA key leak, a rogue Vault, or a substituted CA lets its holder impersonate
hosts to that browser profile. Controls, **new, unimplemented**:

- One CA per tenant, key in the key part wrapped by the tenant KEK. A leaf
  for tenant A cannot be issued by tenant B.
- Leaves issued by the key part, short lived, only for hosts of the tenant's
  active applications.
- `pathLen` 0 and an X.509 name constraint limited to the hosts of the active
  packs; the agent refuses a CA without the constraint (protocol 8.5).
- The pin is stored at pairing, applied only in the isolated profile, and
  cannot be changed by the discovery document.

**Conflict to resolve (found while reading the agent).** Today the agent does
not install a CA in the profile. It starts the browser with
`--ignore-certificate-errors-spki-list`, which "skips certificate
verification for any chain the server presents that contains a certificate
with one of those keys. It does not check that the key signed the chain, nor
the host name" (`crates/sinete-agent/src/portal/browser.rs:49-51,187-193`).
With that mechanism a name constraint in the CA has no effect, because the
browser does not run path validation for such chains. The name constraint of
B2 therefore holds only if the pin is installed as a trust anchor of the
profile, which is how protocol 8.5 reads, and which the agent does not do
today. Whether Chrome, Firefox and Safari enforce name constraints for a
locally installed root is Unverified (protocol 8.5 already asks for a test).
Until proven, treat the name constraint as unproven and the leaf-issuance
check in the key part as the real control. Additionally, the same CA key signs
the import public key (protocol 7.1), so a CA compromise also breaks the
authenticity of the HPKE import key.

### Discovery document and same-origin rule (B12)

**T-discovery-1.** The agent trusts a discovery document fetched over public
TLS and checks `issuer`. A forged or hostile document could point
`token_endpoint`, `device_authorization_endpoint`, `api_base`,
`tunnel.endpoint` or `revocation_endpoint` at an attacker origin, which then
receives refresh tokens and DPoP proofs. B12, **new, unimplemented**: every
endpoint URL has the same scheme (`https`, or `wss` for the tunnel), host
and port as `issuer`; the client refuses a document where one differs and
never sends a token or proof to another origin (protocol section 2). The
agent keeps the pin and the endpoints it stored at pairing; a later change
warns the person. Residual: first contact (T-ingress-2); a document that is
internally consistent but points everything at an attacker who also holds
the ingress.

### Holder-authorization URI shown to a person

**T-holder-uri-1.** `authorization_required` carries a `verification_uri` that
the client shows or opens (protocol section 9). The string comes from the
provider configuration. A malicious tenant, a compromised exposed part or a
forged discovery document could make the agent open a phishing page or a
custom-scheme URL in the person's system browser. Controls, **new,
unimplemented**: the client checks it itself: scheme `https`, no userinfo, no
IP literal, default port, at most 2048 characters, host in the provider allow
list of the pack, shown to the person before opening, never a custom
scheme; a failure refuses the prompt and closes the stream. Residual: the
allow list is only as trustworthy as who can edit it; pack data is not
signed at this tag (Unverified). A compromised exposed part controls what
the stream says, and a legitimate provider host does not prove the request
is for the person's own signature.

### Same-origin cookies and tokens (B12 neighbours)

**T-origin-1.** The API, discovery, login pages and the tunnel share one
origin. HTML pages use cookies (login, device approval); the API and the
tunnel use `Authorization: DPoP`. Risks: an accidental cookie fallback in
the API; cross-site WebSocket hijack; clickjacking of the approval page.
Controls, **new, unimplemented** (protocol section 1): API and tunnel ignore
cookies; the upgrade is refused when an `Origin` header is present, because a
browser page cannot set `Authorization` and always sends `Origin`; pages
use `__Host-` cookies, `SameSite=Strict`, a strict CSP and
`frame-ancestors 'none'`; POSTs carry a CSRF token and an `Origin` check;
no wildcard CORS. The reasoning that a browser page cannot set
`Authorization` is correct for a cross-origin script that has no token; a
script running inside the Vault's own origin (XSS on a login page) can reach
tokens only if the site keeps them in script-readable storage. The CSP is the
control for that. Residual: one XSS on any page of the origin is more
dangerous than on a separate origin.

**T-cookie-1 (sibling subdomains, SaaS).** Tenants share a parent domain.
A neighbour tenant, or an attacker who controls a subdomain, can set cookies
for the parent domain ("cookie tossing") and shadow or fixate a session on
another tenant's host. Tenant-controlled strings (`display_name`) and
anonymous strings (`device_name`, `platform`) are rendered on pages from the
platform domain. Controls, **new, unimplemented**: `__Host-` cookies (no
`Domain`, so they cannot be set by a sibling) or a SaaS domain on the Public
Suffix List; escape and length-limit every rendered string; `rp_id` equal to
the tenant host; a cookie from one tenant host is never valid on another.
Whether Ryro's SaaS domain is on the Public Suffix List is a deployment
decision (Unverified, ADR 0014).

### Enumeration through discovery and errors (B11)

**T-enum-1.** An unauthenticated caller can learn which hostnames are tenants,
which are suspended or in setup, and tenant configuration, from different
status codes, error codes (`tenant_unknown`, `tenant_suspended`,
`tenant_setup`), and from discovery fields (state, quorum, approver roles).
B11, **new, unimplemented**: unauthenticated requests to an unknown or
suspended host, including discovery, get the same generic 503 with no body
detail; authenticated clients of a suspended tenant get 403
`tenant_suspended`; the discovery document carries no state, quorum or
approver data (quorum is read after login). `tenant_setup` is returned only
to a caller with the setup token or a session. Residual: timing, TLS
certificate presence and DNS reveal that a name exists; a setup tenant answers
the setup endpoints to anyone with the token, and the presence of those
endpoints is itself an oracle if not rate limited.

**As built:** the unauthenticated login endpoints (`login`, `callback`, pairing
`start` and `token`) have fixed-window request budgets and, per route group, a
limit on how many requests may hold a database connection. Both are **per
process** (`crates/sinete-vault/src/custody/login_http.rs:71`,
`crates/sinete-vault/src/custody.rs:101-110`). With two Vault replicas behind
the gateway a client that spreads its requests gets up to twice the stated
rate. Moving the budgets to the database is not done (plan 0003, L12). The
pairing routes answer `429` when no connection is free, not `503`, because the
shipped agent retries only `429`.

### Idempotency storage

**T-idem-1.** Every `POST` that creates or applies accepts an
`Idempotency-Key` and the Vault keeps the response for 24 hours (proposed).
A record that keeps a token endpoint response, a one-time ticket, an
authorization code or a setup response would hold secrets in plain storage,
and a record keyed by key alone could be replayed across users or tenants.
Controls, **new, unimplemented** (protocol section 1): scope by (tenant,
subject, method, path); never store a secret body, store a reference and
return `409` `already_applied` without the secret on a repeat; encrypt stored
responses under the tenant KEK; short retention. Residual: the key is chosen
by the client, so the scope must be enforced in the lookup, and tests must
cover token, ticket, setup and emergency responses.

### Import of a PKCS#12 file (B4)

**T-import-1.** The `.pfx` and its password are the most sensitive upload.
Today `certificate.import` carries both in the canonical change bytes
(`crates/sinete-core/src/change.rs:28`), so a pending change holds the secret
until quorum acts. B4, **new, unimplemented**: HPKE (RFC 9180) to an import
public key whose private half stays in the key part; the change bytes carry
the ciphertext hash, not the file or password; the key is returned signed by
the tenant CA key and the client checks it against the pin or an out-of-band
fingerprint (protocol 7.1). Residual: a compromised exposed part or
ingress that serves a substituted import key to a client that has not yet
checked it can read the upload; a site (not an agent) has no pinned CA and
depends on an out-of-band fingerprint, which is not designed (protocol open
question). The parse still runs in the key part (T-tenant-4).

### Database access (B17)

**T-db-1.** With B17 the exposed part has no database access: a compromised
exposed part cannot read or write Postgres, take head locks or forge
chain rows directly. That closes the case where it sets any tenant id itself
(today the edge's database role may insert content and append to the ledger,
`crates/sinete-edge/src/ledger.rs:26-27`). What remains: the key part is on
the path of every ledger event and every recorded body; it must derive the
tenant from the verified credential, not from the exposed part; a flood of
events from the exposed part is a denial of service on the key part and on
the chain's head lock (a per-chain lock). Unverified: throughput. The
fallback (an insert-only role for the exposed part) restores a database
credential in the exposed container and must be re-analysed: it would again
let a compromised exposed part append to any chain unless the role is
per-tenant, which it cannot be with RLS set by the caller. RLS is not a
boundary against a compromised key part.

### Cloud signing provider and holder authorizations (ADR 0013)

| | Threat | Mitigation | Control state | Residual |
|---|---|---|---|---|
| I | **T-psc-1.** The Vault stores a provider token that lets the provider sign for the holder. Anyone who gets it can have the provider sign digests until it expires, not only TLS handshakes | Shortest lifetime the provider offers; Sinete expiry never longer; stored wrapped by the tenant KEK with key, user and app as AAD; never in the ledger or logs; dropped on revocation of user, grant or key; never refreshed silently (B14); structure checks (B5) | New. The envelope for A1 exists (`a1/envelope.rs`, from the code survey, not re-read) | **No complete mitigation (Residual risk 3).** While a token is live, a compromised key part, a database copy plus the KEK, or the platform administrator can use it. A session-wide token lets them obtain many signatures inside the time box; B5 and the ledger are the only limits, plus a per-session count and rate cap proposed here and not in the decision record. The promise that the A3 key never leaves the holder's device weakens to "the key stays with the provider, and the Vault holds a time-boxed power of attorney". Legal weight of ICP-Brasil A3 signatures is not checked here (Unverified). Whether a provider restricts a token to a purpose or one signature is Unverified (ADR 0013 open question 6) |
| S | A fake provider or a redirect takes the holder's authorization | Fixed provider endpoints per certificate from a signed pack; HTTPS with verified chain; no tenant-controlled redirect URI; the holder confirms in the provider's own app; T-holder-uri-1 | New | The redirect and callback endpoints are new public routes |
| T | The provider returns an invalid signature or one over another digest | The key part verifies against the public certificate and the digest before use | New | |
| R | The provider or the holder denies a signature | **Intent event committed before the provider call, result event after** (B14); provider's own request id recorded; a retry is a new `Sign` with a new intent | New | A provider-side signature cannot be undone if the outcome commit fails; the intent event shows an attempt without an outcome |
| I | The provider learns each holder's usage pattern | Contract and processing terms | None technical | By nature |
| D | Provider outage, or an authorization that expires mid-session | Health state per key; clear errors; no fallback to another key | New | The portal's handshake timeout may be shorter than the holder's approval (protocol 9) |
| E | PSC client credentials shared by Ryro across tenants | One credential per tenant if the provider allows, else per-tenant quotas and audit | New. ADR 0013 open question 2 | A leaked shared secret affects every tenant on that PSC |

### Service operator and platform administrator (B10)

| | Threat | Mitigation | Control state | Residual |
|---|---|---|---|---|
| E | **T-operator-1.** The operator role writes configuration that carries the KEK reference, SSO policy or hostnames | The operator is served by its own process mode (`sinete operator`, SaaS only, own Deployment) with its own database role, limited to the tenant life-cycle tables (ADR 0014). It may write only `tenants.state`, limits and row creation. The KEK reference lives in its own table (`tenant_kek_refs`) that the role can insert into at tenant creation and cannot update; SSO, admins and quorum live in tables it cannot write; the operator cannot change the KEK reference of an active tenant (B10); changes need the tenant's quorum; every action is in the tenant ledger | New | The KEK reference is split from the `tenants` row by decision (ADR 0014); the split is not built. Until it is, an operator that can write the row can point a tenant at a KEK it controls. An operator that adds a hostname without DNS proof has a takeover path |
| E | **T-operator-2.** The operator role is an application role; the people who hold it also run the platform | Customer-owned KMS; a customer bucket for Object Lock; separate duties; signed binaries | None stops a modified binary, a Secret read or a database superuser | "Cannot read tenant data" is a property of the operator API and of customer-held KEKs, not of the platform (Residual risk 4) |
| E | **T-operator-3.** The operator API is reachable on a tenant origin | Own hostname and own identity realm; not in the protocol (no `/api/operator`, no `operator` scope); never served on tenant hostnames; separate WebAuthn relying party | New. Earlier drafts put it in the protocol; B10 removes it | A test must show no operator route resolves on a tenant host |
| R | An operator action before the tenant chain exists has no record the tenant can verify | Genesis entry names the operator identity; operator log with its own integrity design | New | The operator-level log has no design |
| S | An operator impersonates a tenant admin | No impersonation call; no tokens minted for tenants; separate realm | New | Operator SSO and WebAuthn (ADR 0014) |
| D | An operator suspends a tenant in error or bad faith | Ledger entry visible to the tenant; contract | New | Suspension stops signing and tunnels at once, by design |

### Ledger, checkpoints, export (run by the key part)

| | Threat | Mitigation | Control state | Residual |
|---|---|---|---|---|
| S | Forged checkpoints | Signature plus RFC 3161 TSA token, Object Lock copies | Code exists (`crates/sinete-tasks/src/signer.rs:1-8`: a local signer holds the key in memory; `Cargo.toml:15,35`). **No process runs it** | A signer shared by all tenants lets a key-part compromise forge all chains. Per-tenant signer or the KMS; B19 names the checkpoint signer as a known exception |
| T | Database superuser rewrites history | Chain, checkpoints, Object Lock | Verification exists in `sinete ledger verify` (`admin.rs:121-126`, from the code survey, not re-read) | In SaaS the bucket and database belong to the platform. A per-tenant bucket in the customer's account is the only real defence against the platform |
| I | Export leaks personal data | Masking per destination | Exists (current model) | |
| D | Many tenants multiply checkpoint and export work | A scheduler that iterates tenants under per-chain locks, run by the Vault (B19) | New | |

## What gets worse than today

1. **The Vault answers more of the internet.** Today the edge listener accepts
   any TLS client (`identity.rs:202-206`, `allow_unauthenticated`) and refuses
   at `CONNECT` without a device certificate (`proxy/mod.rs:5-8`), and the
   gateway allows a short list of console routes. In v1 the public origin
   accepts anyone on discovery, login, device start, token, setup, emergency
   request and the upgrade, and relies on tokens, an in-code route list and
   rate limits. Every parser on the exposed part (HTTP, JSON, JWT and DPoP,
   WebSocket, OIDC callback) is reachable before authentication. The part
   holds no KEK, certificate private key, content decryption key or database
   credential (B1 to B3, B17), but it holds live tokens, short-lived leaf keys
   and plaintext traffic, and it can ask the key part to sign.
2. **Tokens, codes and the setup token are visible to the ingress.** The
   ingress sees access tokens, DPoP proofs, device and authorization codes,
   the setup token and passkey assertion bodies. The PKCS#12 and its password
   are ciphertext only because of B4, which is not built. Today the agent's
   TLS passes the gateway untouched (ADR 0012). In SaaS the ingress is
   Ryro's, for every tenant.
3. **Login code moves next to the keys, and the key part gets more
   responsibilities.** The Vault had no OIDC, WebAuthn registration or device
   code; the console held it. The key part now holds it, plus outbound HTTP to
   tenant-chosen URLs, plus the tenant CA, content private keys and the only
   database credential. B2 to B4 and B17 moved secrets out of the exposed
   part by moving them here. (T-keypart-1, T-keypart-3, T-ssrf-1.)
4. **The allow list no longer separates traffic.** One peer calls everything
   (T-socket-1). Today `Sign`, `ApplySignedChange` and the admin RPCs are three
   different peers (`server.rs:262-265`).
5. **Multi-tenancy.** One process holds many tenants' keys. Isolation is
   logical (RLS, AAD, credential binding). A single bug can cross tenants.
   A malicious tenant is a new actor with inputs that were operator-only
   before: issuer URL, portal catalogue, PFX files, hostnames.
6. **Holder authorizations for cloud A3 are stored by the Vault.** A new
   bearer-like asset with legal weight (T-psc-1).
7. **The same-Pod default drops network isolation between the parts.** Today
   they are separate Pods with separate policies. The default is weaker than
   today unless the chart enforces distinct uids and per-container mounts.
8. **The agent no longer authenticates with an operator-issued certificate.**
   DPoP with an OS keystore key is easier to roll out and weaker unless the
   key is hardware-backed. An "attested" policy OID exists today
   (`crates/sinete-edge/src/identity.rs`, from the code survey, not re-read).
9. **The Vault sees all portal traffic of all tenants** (A1). A compromised
   exposed part exposes every connected person's portal sessions in clear,
   across tenants, as a compromised edge does today but for one installation.
10. **The digest oracle persists and grows in value with cloud A3** until B5 is
    prototyped, and in TLS 1.3 the host cannot be checked even then.
11. **Trust in the site rises** when third-party sites exist (Open question 3).
12. **First-contact trust.** The CA pin and the import key rest on public TLS
    at pairing (T-ingress-2).
13. **A single Pod by default** (B20) is a single point of failure and a
    restart ends every tunnel and login.
14. **The setup token and passkey bootstrap are new, security-critical
    paths** with no code behind them (T-setup-1).

## What gets better

1. **The site can no longer register a passkey for an admin by itself.** Today
   the console role may insert registrations
   (`...010010_custody_approval_passkeys.sql:11-12`) and the vault reads the
   console's identities (`...000030_vault_reads_console_admins.sql`). In v1
   the site has no database and the key part owns the registry, and after
   setup enrolment needs the existing quorum (B7). Not the full fix:
   T-sso-3. As built on `v2`: a registered passkey does not count until the
   existing quorum or the owner marks it, and the Vault is the only writer of
   registrations in code; the Console's database role loses its writes only with
   the contract migrations of the following release, so the site-credential path
   is still open until then.
2. **No standing bearer tokens.** A token copied from a log or proxy is
   useless without the DPoP key. Today `sat.` is a bearer credential that the
   vault re-verifies per call without a key binding (`agent.rs:497-530`).
3. **Refresh reuse detection** ends a stolen session.
4. **No internal certificates in default mode.** The internal CA key and its
   `operator` leaves go away in default mode and reappear with cert-manager in
   split mode.
5. **The exposed part holds no certificate key, KEK, content key or database
   credential** if B1 to B4 and B17 are built. Today the edge holds a CA key,
   an audit KEK and a database role that can append to the ledger.
6. **The setup path has a stated bootstrap** (B8) instead of a first visitor.
7. **One KEK, chain and CA per tenant** bound damage to a tenant for most bugs.
8. **Time-boxed, quorum-gated emergency access** replaces ad hoc database
   edits when the IdP fails.
9. **Periodic tasks run inside the Vault with a lock** and so actually run
   (today nothing runs them), if A6 and B19 are built.
10. **Fewer Secrets** (ADR 0012).
11. **One profile, one chart, one site.** The workspace console and its local
    auth code go away (per the console survey), pending the inventory.

## Residual risks

Ranked by what an attack costs a tenant and how little the design in part B
reduces it. None of these is solved by part B.

1. **The digest oracle, until B5 is prototyped.** A compromised exposed part
   can obtain signatures with a user's certificate over chosen content, within
   rules and an open session. B5 would turn this into "usable only as a TLS
   client `CertificateVerify`", but it is not proven possible with rustls,
   and in TLS 1.3 the key part cannot check the host. Even after B5 a
   compromised exposed part can authenticate to any server that accepts the
   certificate, for users with open tunnels. ICP-Brasil certificates carry
   legal weight.
2. **Live sessions misused by a compromised exposed part.** B6 stops new
   authority; it does not stop use of existing authority. Tokens, proofs,
   open tunnels, leaf keys and plaintext traffic are all in the exposed
   part's memory. This applies across tenants on one instance.
3. **Holder-authorization tokens.** A live token is a time-boxed power of
   attorney held by the Vault. B14 shortens and wraps it; it does not remove
   it. If a provider cannot restrict a token to TLS client authentication or
   one signature, cloud A3 should not ship in v1 (ADR 0013 open question 1).
   Combined with B21 (A1 ending, dates unverified) this is a product risk as
   well as a security one.
4. **The operator is also the platform administrator in SaaS.** "The operator
   cannot read tenant data" is true of the API and of customer-held KEKs. With
   a file or Secret KEK the platform can read everything by operating the
   infrastructure. Customer-owned KMS gives audit and a kill switch, not
   prevention. The owner must decide what is promised in SaaS terms.
5. **The same-Pod network namespace and cloud identity.** NetworkPolicy cannot
   separate the parts, and the Pod's egress and cloud identity are shared.
   Mitigation needs distinct uids, per-container mounts and a render-tested
   chart; split mode is recommended, not default.
6. **First-contact trust and bootstrap.** The CA pin and import key come
   through public TLS at pairing; the first quorum rests on the setup token
   and one SSO login. Both are exposed to a compromised ingress.
7. **Key part concentration.** Login code, outbound requests and all tenants'
   keys in one process (T-keypart-1, Open question 2).
8. **Passkey enrolment before a quorum exists, and SSO-only admin assurance**
   (T-sso-3, T-sso-1).
9. **What you see is what you sign.** WebAuthn shows nothing; a compromised or
   third-party site chooses the text (Open question 3).
10. **Ledger content asserted by the exposed part.** The ledger proves the key
    part was told, not that the exposed part reported the truth.
11. **Observation mode and tenant-edited packs** until B16 is built and a pack
    signing rule exists (T-host-1, T-tenant-2).
12. **Browser enforcement of the CA name constraint** is unproven and
    conflicts with today's pinning mechanism (T-ca-1).
13. **Unsealing.** The current model has Shamir shares and a sealed KEK file
    (`sealed_kek.rs`, from the code survey, not re-read); the custody profile mounts a raw
    KEK file. The new design lists file, KMS and customer KMS and does not say
    what happens to Shamir.
14. **Metrics** are still absent, and now needed per tenant.

As built on `v2` (2026-12-06), residual risks of the login step that are not
closed by the design above:

15. **The Console's database credential, until the contract release.** The
    migrations of `v2` only add grants. `sinete_console` can still write sessions,
    links, pairings, agent sessions, approval registrations, groups, group
    members, credentials (without `counts`) and `enabled`, and append any
    `sinete.*` ledger event, because the kind check is a format check. The code
    no longer does any of that and the Vault does not trust the rows alone
    (E15, plan 0003 section 6), but the credential could. K1 to K3 close this; they
    also have hazards that must be handled first (plan 0003, amendments).
16. **Check-then-write at the site is not atomic (D6).** The Console asks the
    Vault who the person is, in a request that ends before the Console opens its
    own transaction and writes. A session revoked in that window can leave a stale
    inventory row, usage draft or proposal, with the actor named in the ledger. It
    cannot make the Vault apply a change or accept an upload: the Vault re-checks
    at `custody.lock_a1_usage_rule`, `custody.vault_a1_authorize` and
    `custody.apply_passkey_change`. The only handler that holds a row across the
    Vault call is the approval (the proposal row, bounded by a 2 s client timeout).
    Moving those writes behind the Vault belongs to the site-as-a-client step.
17. **Per-process rate limits with two Vault replicas** (T-enum-1): up to twice the
    stated budget until L12.
18. **A compromised Console can misuse live sessions.** It holds the cookie hash of
    every request it serves, can ask the Vault about any hash it holds, and can
    show a person false pages. A cookie hash is a lookup, not a credential: the
    Console cannot mint a session. The Console and the Vault share one browser
    origin, so XSS on a Console page can call the Vault's login routes with the
    person's cookie; the CSP is the control and this step does not weaken it.
19. **The device identity on the PC is a key file with no protection beyond file
    permissions.** Until alpha.7 it was an operator-provisioned PEM file named in
    the agent's configuration. Since alpha.8 the agent makes the key itself and
    keeps it in `device-key.pem` (mode 0600, folder 0700) next to the
    certificate the Vault issued. Whoever copies the file can present the device
    to the Edge while its certificate (24 hours) and session (8 hours) last.
    Pairing binds the agent token to a live SSO session, not to the file; a
    token without the key opens no tunnel. DPoP with a keystore key (A3) is not
    built. The device CA key is a file in the Vault's Pod.
20. **Self-hosted bootstrap now trusts the schema owner and the configured IdP**
    (T-setup-1; [ADR 0016](adr/0016-single-organization-bootstrap.md)). The schema
    owner binds the exact issuer and subject before first sign-in. Only that
    admitted account, with the administrator claim and configured privileged
    assurance, can create the organization. There is no public setup token.
    An IdP that can impersonate the bound subject can still complete setup,
    and older Vaults do not enforce the binding. Stop them before preparation.
21. **A Vault replica keeps the registration it started with.** After
    `activate-policy` its login and native certificate routes answer `503`
    for valid requests until it restarts. A replica running an older release
    ignores `counts` during a rolling upgrade.

### Work required before 1.0

Each is a gate for this model to be true. The first nine map to ADR 0012
release gates or plans 0001 and 0002.

1. No digest signing; B5 prototyped on rustls, both TLS versions.
2. Passkey enrolment by existing quorum (B7); setup token (B8); notifications.
3. One outbound fetch policy for every tenant-named URL (T-ssrf-1).
4. Distinct uids, per-container Secrets, no shared process namespace, no
   cloud identity in the exposed container; render tests blocking the first
   release.
5. Replay cache and pending login state in Postgres through the key part
   (B20, T-sso-2).
6. Per-tenant CA with key in the key part; name constraint proven or replaced;
   pin at pairing (B2, T-ca-1).
7. Exposed part has no database credential and no content key; throughput
   measured (B3, B17).
8. KEK reference split from the `tenants` row (T-operator-1).
9. Checkpoint signer per tenant, wired into a started process.
10. Observation mode removed from the tenant surface (B16).
11. Local proxy tested against DNS rebinding in the tunnel design.
12. Hardware-bound DPoP keys where available, a visible warning where not.
13. `sinete migrate`, `sinete init` and login creation built (B18).

## Security properties that need explicit tests

Each is a test that fails when the property is broken. Names are proposals.
`crates/sinete-agent/tests/portal-smoke.mjs` runs end to end in CI (job
`test`, B24) and exercises the integrated Custody deployment.

Tenancy
1. `tenant_a_credential_rejected_on_tenant_b_host` for access and refresh
   tokens, authorization codes, device and user codes, tunnel tickets, setup
   tokens, idempotency keys, WebAuthn challenges, emergency grants, and the
   tunnel upgrade.
2. `tenant_from_host_only` (headers, body, query; `X-Forwarded-Host` ignored
   unless the peer is a trusted proxy).
3. `rls_blocks_every_tenant_table_when_setting_missing` and
   `rls_blocks_cross_tenant_reads_for_every_table_and_function`, run for each
   runtime role, including `SECURITY DEFINER` functions.
4. `dek_wrapped_for_a_fails_under_b` (wrong AAD); `approval_for_a_refused_by_b`
   (change bytes carry the tenant id).
5. `kek_dropped_on_suspend`; `suspended_tenant_signs_nothing`;
   `tunnels_close_on_suspend`.
6. `operator_role_cannot_select_any_tenant_table`;
   `operator_cannot_write_kek_sso_admin_or_quorum_tables`;
   `operator_cannot_change_kek_reference_of_active_tenant`;
   `operator_cannot_complete_setup`.
7. `operator_action_appears_in_tenant_chain_same_transaction`;
   `no_operator_route_resolves_on_a_tenant_host`.
8. `setup_tenant_accepts_no_certificate_and_no_tunnel`.
9. `chain_per_tenant_head_lock_isolated`; `checkpoint_lock_key_includes_chain`.
10. `limits_per_tenant_return_429_and_do_not_affect_other_tenant`.
11. `same_issuer_subject_in_two_tenants_are_two_users`.
12. `webauthn_rp_id_equals_tenant_host`; `parent_domain_rp_id_refused`.

Protocol, tokens and the browser
13. `bearer_scheme_rejected`; `dpop_wrong_key`, `dpop_wrong_htu`,
    `dpop_wrong_htm`, `dpop_replayed_jti_across_replicas`, `dpop_old_iat`,
    `dpop_alg_none_and_hs256_rejected`, `dpop_ath_mismatch`,
    `dpop_htu_ignores_forwarded_headers`, `dpop_nonce_required_at_token_endpoint`.
14. `refresh_token_reuse_ends_session_and_writes_event`; `refresh_cannot_extend_session`.
15. `authorization_code_single_use`; `pkce_plain_refused`; `dpop_jkt_binds_code`.
16. `non_protocol_routes_return_404` (on a host that resolves to a tenant, a path outside `/api/`, `/.well-known/` and `/vault/` is not an exposed-part route); `vault_prefix_pages_reach_exposed_part`; `unknown_suspended_and_deleted_host_return_identical_generic_503`; `tenant_resolution_goes_through_key_part_and_cache_expires_within_60_s`.
17. `request_without_tls_or_from_untrusted_proxy_does_not_set_client_ip`.
18. `api_and_tunnel_ignore_cookies`; `websocket_upgrade_with_origin_header_refused`;
    `html_pages_use_host_prefix_cookies_and_csp_frame_ancestors_none`;
    `cookie_from_tenant_a_not_accepted_on_tenant_b`;
    `rendered_tenant_and_device_strings_escaped_and_length_limited`.
19. `unauthenticated_unknown_and_suspended_host_return_identical_503`
    (discovery included); `suspended_tenant_authenticated_gets_403_tenant_suspended`;
    `discovery_carries_no_state_quorum_or_approver_data`.
20. `idempotency_record_scoped_by_tenant_subject_method_path`;
    `idempotency_record_never_stores_token_ticket_code_or_setup_secret`;
    `idempotency_repeat_returns_409_without_secret`.

Discovery and agent pairing
21. `client_rejects_discovery_with_endpoint_on_another_origin` (each field);
    `client_never_sends_token_or_proof_to_another_origin`.
22. `discovery_ca_change_does_not_change_pin`; `ca_pin_change_needs_person_approval`.
23. `agent_refuses_ca_without_name_constraint_and_pathlen_zero`;
    `profile_rejects_leaf_for_host_outside_active_packs` (blocked until the
    browser enforcement question is answered).

Device grant
24. `device_authorization_response_has_no_verification_uri_complete`;
    `approval_requires_fresh_sso_login`;
    `approval_page_shows_device_os_address_time_and_escapes_them`;
    `user_code_bruteforce_limited`; `device_code_polling_rate_limited`;
    `device_grant_cannot_outlive_approving_session`.
25. `newly_approved_device_has_no_certificate_access_until_named`;
    `unsolicited_approval_gives_no_certificate_access_with_policy_on`.

Key part and exposed part
26. `key_part_authorizes_by_credential_not_peer`: every admin and signing RPC
    called from the allowed peer without a valid token, proof or assertion is
    refused. `admin_change_without_webauthn_assertion_refused_from_exposed_peer`.
    This replaces `exposed_part_cannot_call_admin_rpcs`, which contradicts
    protocol section 7.
27. `socket_refuses_other_uid`; `allow_list_denies_unknown_method`.
28. `sign_requires_open_session_and_host_from_key_part_context` (host and app
    never trusted from the caller).
29. `sign_never_accepts_a_caller_digest_for_tls_client_auth`;
    `tls13_input_has_fixed_prefix_and_context`;
    `tls12_transcript_with_unlisted_server_host_refused`;
    `tls12_server_key_exchange_signature_verified`;
    `sign_never_retried`; `sign_commit_failure_releases_no_signature`.
    Gated on the rustls prototype (B5).
30. `exposed_part_has_no_kek_no_cert_key_no_content_key_no_db_credential` (read
    from the chart and from a started process: environment, mounts, grants).
31. `key_part_has_no_listening_socket_in_default_mode` (split mode has one, with mTLS; tested separately).
32. `exposed_container_cannot_use_cloud_identity` (chart render test).
33. `outbound_fetch_refuses_private_loopback_linklocal_and_redirect` for issuer,
    JWKS, token endpoint and provider URLs, including DNS that resolves to a
    private address and DNS rebinding between check and use;
    `jwks_on_another_host_refused_unless_tenant_setting`.
34. `pkcs12_hostile_inputs_do_not_panic_or_read_other_tenants` (fuzz target).
35. `pkcs12_upload_is_ciphertext_at_ingress_and_exposed_part`;
    `change_bytes_carry_ciphertext_hash_not_pfx_or_password`;
    `import_key_signature_checked_before_use`.
36. `recorded_body_encrypted_to_tenant_public_key_before_leaving_exposed_part`;
    `exposed_part_cannot_decrypt_recorded_content`.
37. `key_part_derives_tenant_from_credential_for_ledger_and_content_writes`;
    `exposed_part_events_cannot_target_another_tenants_chain`.

Login, admins, quorum, setup
38. Keep: `oidc_state_nonce_pkce_issuer_checks`, `acr_and_max_age_enforced`,
    `activating_policy_revokes_only_that_tenant_sessions`.
39. `passkey_enrolment_after_setup_needs_existing_quorum`;
    `sso_only_assurance_cannot_create_quorum_member`;
    `passkey_enrolment_alerts_other_admins`. As built: the first two exist
    (`crates/sinete-vault/src/login/approval_tests.rs:799`,
    `crates/sinete-db/tests/passkey_quorum.rs:843`); the third does not.
40. `quorum_needs_distinct_admins_not_proposer`; `one_bad_assertion_rejects_all`;
    `assertion_wrong_origin_wrong_rp_wrong_challenge_cross_origin_rejected`;
    `counter_regression_detected_in_key_part`.
41. `site_registered_origin_only_in_webauthn_origins`.
42. `setup_requires_token`; `setup_token_hashed_valid_24h_and_dies_at_complete_or_expiry`; `setup_passkey_calls_need_token_and_matching_sso_session`; `setup_complete_only_with_sso_claim_matching_named_admin`;
    `setup_endpoints_rate_limited_and_refused_once_active`;
    `setup_accepts_only_sso_config_and_first_quorum`;
    `setup_complete_needs_working_sso_and_enough_passkeys`.
43. `emergency_needs_n_of_m_custody_passkeys`; `emergency_expires_in_30_minutes`;
    `emergency_grant_bytes_bind_tenant_jkt_nonce_single_use`;
    `emergency_cannot_use_certificates_read_content_or_approve_certificate_changes`;
    `emergency_alerts_all_admins`; `operator_cannot_start_emergency_access`.
44. `local_login_disabled_when_sso_only`. As built: the setting is gone and
    the test is `the_moved_and_removed_paths_have_no_route_in_the_console`
    (`crates/sinete-site/src/http.rs:505`).

Tunnel
45. `open_host_not_in_catalogue_refused`; `ip_literal_refused`;
    `resolved_private_address_refused`;
    `host_matching_is_exact_no_suffix`;
    `tenant_cannot_enable_observation_mode`;
    `tenant_cannot_add_host_outside_signed_pack` (SaaS profile).
46. `recorder_failure_blocks_forwarding_and_closes_4409`.
47. `tunnel_streams_and_bytes_capped_per_tenant`.
48. `leaf_for_tenant_a_not_issued_by_tenant_b_ca`;
    `leaf_issued_only_for_active_application_hosts`.
49. `tunnel_closes_on_revocation_policy_change_device_removal_and_session_end`
    (4401, within the re-check interval); `tunnel_survives_access_token_expiry`.

Agent
50. `profiles_do_not_share_key_session_or_browser_profile`.
51. `loopback_proxy_refuses_unauthenticated_local_clients`;
    `loopback_proxy_binds_loopback_only`.
52. `tenant_ca_installed_only_in_isolated_profile`.
53. `dpop_key_not_written_to_disk_in_clear`.

Holder authorization
54. `holder_authorization_encrypted_under_tenant_kek_with_aad`;
    `holder_authorization_never_in_ledger_logs_or_debug`;
    `holder_authorization_dropped_on_revoke_user_grant_key`;
    `holder_authorization_expires_at_min_of_provider_and_sinete`;
    `holder_authorization_never_refreshed_silently`.
55. `signature_from_provider_verified_before_use`;
    `ledger_intent_committed_before_provider_call_and_outcome_after`;
    `remote_signature_never_retried_automatically`.
56. `client_refuses_verification_uri_that_is_not_https_on_allowed_host_without_userinfo`;
    `client_never_opens_custom_scheme`.

Ledger
57. `checkpoint_runs_in_a_started_process` (fails today),
    `checkpoint_signer_per_tenant`, `checkpoint_in_object_lock`.
58. `audit_event_has_no_debug_or_serialize` (existing rule, keep).

Deployment
59. Chart render tests: default values render (B20); distinct uids; no
    `shareProcessNamespace`; per-container mounts; no service-account token
    in the exposed container; no Secret with a certificate key, KEK or database
    credential in the exposed container; split mode NetworkPolicies; no
    wildcard CORS; trusted proxies empty by default.
60. `processes_refuse_incompatible_schema`, for each of the exposed part, the
    key part and migrate.
61. Access logs of the reference proxy configs contain no `Authorization`,
    `DPoP`, `Setup` or request bodies (config test).
62. `migrate_creates_nologin_roles_and_grants_to_configured_logins`;
    `init_creates_logins_in_compose_and_vps_only`.

## Out of scope for 1.0

- A compromised host with root access on a key-part node; mitigated later by
  enclaves.
- A platform administrator who deploys a modified binary or reads the KEK
  file when the KEK is not in a customer-owned KMS. Customer KMS and
  per-tenant buckets reduce and expose it; they do not prevent it.
- Attacks on the WebAuthn authenticator, the OS keystore, or the SSO
  provider's own security.
- Portals that authenticate certificates in the page instead of TLS client
  authentication (`docs/packs.md`, from the code survey, not re-read), until the
  document-signing connector exists.
- The PC-side crates `sinete-ksp` and `sinete-pkcs11`, which offer
  certificates to desktop programs. The `device` and `pkcs11` key providers
  are not out of scope: they are in the data model from v1 and are
  implemented in the Brazil order (B19), so their threats (a signing relay
  through the agent; an HSM on the server) are to be added to this model
  when their design is written.

## Open questions

Settled by part B and no longer open: where the tenant CA key lives (B2: the
key part), the content key in the exposed part (B3), the operator API
placement (B10), the passkey enrolment control (B7), the setup token (B8) and
its first-admin binding, emergency access parameters (B13), the answer for an
unknown host (generic 503), and tenant resolution through the key part.

1. **What is promised in SaaS terms about the operator.** See Residual risk 4.
   The owner must decide.
2. **Login code, outbound HTTP and every tenant's keys in one process (A4,
   A11, B2 to B4, B17).** If the owner wants the key part small, OIDC
   verification could be a stateless helper with no KEK in memory; this
   contradicts A11 as written.
3. **P2 says the site has "no power of its own". It has two.** It chooses what
   an admin sees before signing, and (without B4's key check) it collects the
   PFX. WebAuthn does not show the signed text. A Vault-hosted approval page
   limits P2. The owner must choose.
4. **Cloud A3 and holder authorizations (T-psc-1).** If a provider cannot
   restrict a token to TLS client authentication or one signature, cloud A3
   should not ship in v1; ADR 0013 should carry that as a release gate.
5. **First-contact trust.** How the agent and a site confirm the CA pin and
   the import key without trusting the ingress: a second channel, a QR code,
   an admin-shown fingerprint, certificate transparency. Not decided.
6. **Browser enforcement of the name constraint** and how the pin is installed
   on each OS (T-ca-1, protocol 8.5). Prototype.
7. (Settled, kept as a number so references hold.) The first admin binding and
   the Kubernetes delivery of the setup token are decided in T-setup-1.
8. **The default same-Pod mode** loses NetworkPolicy separation. For SaaS this
   document recommends split mode; the owner has not required it.
9. **SSO-only admin assurance (commit `8c69527`) and A9.** The independence of
   the quorum depends on B7. Whether a delay before a new passkey counts is
   adopted.
10. (Settled, kept as a number.) The KEK reference is split from the `tenants`
    row (T-operator-1). Hostname changes by the operator remain a takeover path
    that DNS proof must cover.
11. **Contradictions between the code and the decisions that affect
    security:**
    - Device certificates go away (A3), but the custody pairing binds the
      credential to one (`crates/sinete-custody-console/src/device_pair.rs:1-2`)
      and the agent reads `device_cert` and `device_key` from files
      (`crates/sinete-agent/src/portal/config.rs:34-35`). Migration of alpha
      installs is open. **As built, alpha.8:** the agent makes its key, the
      Vault issues the certificate, and no state is migrated: every earlier
      session stops validating and every computer pairs again and is released
      (`upgrade.md`).
    - No client certificate at the edge (A2), but the custody console calls
      the Vault with one (`custody_gateway.rs:15-27`, from the code survey, not re-read).
    - Vault identity today comes from certificate SANs
      (`crates/sinete-core/src/pki.rs:80-91`, from the code survey, not re-read); A4 uses
      socket credentials, and the chart uses one uid
      (`_helpers.tpl:24`).
    - A6 and B18 say `sinete migrate` creates roles. The migration creates
      only `NOLOGIN` roles (`roles.sql:30-34`) and `sinete init` fails by
      design (`main.rs:143-145`).
    - A6 says periodic tasks run in the Vault. No process runs them today
      (`Cargo.toml:15,35`).
    - The custody Vault accepts the portal host and app from the caller
      (`vault.proto:44-45`, `agent.rs:334-336`).
    - The agent pins the CA with a switch that skips verification
      (`browser.rs:49-51,187-193`); B2's name constraint assumes it does not.
12. **Whether to keep Shamir sealing as a KEK provider.**
13. **Two socket identities or two sockets** (portal only; API) as hardening
    on top of B6. Not in the decision record.
14. **Threats not analysed in depth.** Supply chain and release signing;
    backups and restore across tenants (a restore of one tenant must not
    rewind another); log content; the update channel of the agent; legal
    status of recorded content across jurisdictions (P7); the `device` and
    `pkcs11` providers (see "Out of scope").

## Unverified

- Whether rustls gives the signer the bytes needed to build the TLS 1.3 and
  TLS 1.2 signing inputs (B5). Prototype item.
- Whether browsers enforce X.509 name constraints for a locally installed
  root on Chrome, Firefox and Safari; and how the pin is installed per OS.
- Whether the SQL `SECURITY DEFINER` functions run under RLS. The list of
  such functions comes from a grep; only `custody.agent_session` was read in
  part.
- That a projected service-account token or workload identity can be mounted
  in one container only, on each platform, and that the node metadata service
  can be hidden from one container.
- That `SO_PEERCRED` uid values are correct on a shared `emptyDir` socket on
  every runtime, including sandboxed ones.
- The throughput of ledger events and recorded content over the socket (B17).
- How the agent's loopback listener resists DNS rebinding and `Host` or
  `Origin` tricks (the bind and credential were read; the request handling was
  not).
- The exact list of RPCs the exposed part may call, and which carry a quorum.
- Whether any provider restricts tokens by purpose or to one signature, and
  whether a provider signs a TLS handshake digest (ADR 0013).
- RFC 8446 section 4.4.3, RFC 9180, RFC 9449 and the TLS 1.2 handshake
  signature input: cited from memory, not re-read for this document.
- The behaviour of `sinete-rc2-ffi` and `a1/pkcs12.rs` on hostile input.
- That every process refuses an incompatible schema.
- Whether Ryro's SaaS domain is on the Public Suffix List.
- Whether pack data (provider endpoints, allow lists) can be signed; it is
  not at this tag.
- The notification channel for emergency access and passkey enrolment.
- Dates of the A1 sunset (B21).
- Lines read for this revision (all in the checkout at
  `v0.1.0-alpha.5` plus one test-only lint fix):
  `crates/sinete-vault/src/server.rs:255-275`,
  `crates/sinete-vault/src/custody/agent.rs:305-340,495-532`,
  `crates/sinete-core/src/webauthn.rs:1-30`,
  `crates/sinete-core/src/change.rs:18-48`,
  `crates/sinete-core/src/crypto.rs:140-150`,
  `crates/sinete-edge/src/ledger.rs:1-30`,
  `crates/sinete-edge/src/ca.rs:1-30`,
  `crates/sinete-edge/src/apps.rs:1-30,178-215`,
  `crates/sinete-edge/src/identity.rs:188-216`,
  `crates/sinete-edge/src/proxy/mod.rs:1-40,99-102`,
  `crates/sinete-edge/src/grpc.rs:10-40`,
  `crates/sinete-edge/src/config.rs:47-54`,
  `crates/sinete-edge/src/content.rs:1-10`,
  `crates/sinete-tasks/src/signer.rs:1-14`,
  `crates/sinete-custody-console/src/approval_keys.rs:40-60`,
  `crates/sinete-custody-console/src/device_pair.rs:1-48`,
  `crates/sinete-custody-console/src/oidc.rs:431-447`,
  `crates/sinete-agent/src/portal/browser.rs:44-60,82-100,183-215`,
  `crates/sinete-agent/src/portal/event.rs:84-96`,
  `crates/sinete-agent/src/portal/config.rs:30-38`,
  `crates/sinete/src/main.rs:141-146`, `crates/sinete/src/admin.rs:105-115`,
  `proto/sinete/vault.proto:38-92`,
  `crates/sinete-db/migrations/20261127000001_roles.sql:22-42`,
  `20261128000030_vault_reads_console_admins.sql:1-12`,
  `20261128010008_custody_agent_pairing.sql:40-75` (and the grep for
  `FUNCTION custody.agent_session` and `SECURITY DEFINER`),
  `20261128010010_custody_approval_passkeys.sql:8-14`,
  `deploy/helm/sinete-custody/templates/_helpers.tpl:17-30`,
  `deploy/helm/sinete-custody/templates/config.yaml:102-106`,
  `deploy/custody-gateway/default.conf.template:96-102`,
  `docs/adr/0006-login.md:12-22`, and a grep of `Cargo.toml` and
  `crates/*/Cargo.toml` for `sinete-tasks` and of the migrations for
  `ROW LEVEL`. Of the drafts, read for this revision: protocol sections 1 to 5,
  6 (table), 7.1, 7.3, 7.5 to 7.9, 8, 9 and 11; ADR 0014 (isolation layers,
  service operator, lifecycle, domain proof, emergency access, blast radius);
  ADR 0012 ("What is lost" through "Release gates", open questions); ADR 0013
  (planning constraint, settled items, open questions); ADR 0011 (open
  questions); plan 0001 sections 3.5 and 5; plan 0002 (migrate and init, open
  questions). The rest of those drafts was not read for this revision and the
  review findings about them were taken from the review file.
