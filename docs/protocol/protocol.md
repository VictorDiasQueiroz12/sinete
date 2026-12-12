# Sinete Vault the protocol (draft)

Status: proposed

[ADR 0016](../adr/0016-native-first-vault-boundary.md) separates the
as-built native routes (see [section 12b](#12b-native-signing-plan-0006))
from the proposed public contract. This draft as a whole is not a supported
third-party interface. Its portal tunnel and RFC 9449 sections do not
describe the native flow or its current proof.

Checked against: v0.1.0-alpha.5. At that tag nothing in this document is
implemented as written. The "Today" column says which code does the nearest
thing. "New" means there is none. Decision record: ADR 0011. Revised on
2026-12-06 after an independent review, using decision record parts A and B;
where this text cites "B<n>" it means that part B decision.

Each section is marked "Stable enough to prototype" or "Needs design".
Values marked "proposed" are starting points, not measured.

Terms: the Vault is the exposed part plus the key part (A4); a client talks
only to the exposed part. The exposed part serves clients and portals. It
holds no certificate private key, no KEK and no long-lived secret, with two
exceptions: the optional listener TLS key, when the Vault terminates public
TLS itself on a VPS, and the restricted database credential if the B17
fallback is ever used. It does hold short-lived leaf keys for the inner TLS
and session state (B1). In the default mode the key part does not listen on
the network (split mode adds a network listener with mTLS, ADR 0012). It
validates credentials, decides, signs, and is the only part with database
credentials (B17). A tenant is one
customer of one Vault. A person uses a site or an agent. A provider is the
tenant's OpenID Connect provider.

Decisions cited as P<n>, A<n>, B<n> and C<n> are in the [decision record](../plans/0000-decision-record.md).

## 1. Conventions

Status: Stable enough to prototype.

- Base URL. The tenant's URL, for example `https://sinete.example.com`. The
  tenant is resolved from the host name before anything else (A8). A path
  prefix is not allowed. Everything below is relative to the base URL.
- One origin. API, discovery, login pages and the tunnel share it (A2). Every
  URL the protocol hands out (discovery fields, tunnel endpoint, redirects)
  is on this origin (B12, section 2).
- Reserved prefixes. The Vault owns three path prefixes on the tenant origin:
  `/api/` (the API), `/.well-known/` (discovery) and `/vault/`. Every page and
  browser-facing endpoint the Vault serves lives under `/vault/`: the
  authorization endpoint of section 3 (proposed `/vault/authorize`), the
  provider callback (proposed `/vault/callback`), the re-authentication page
  and the device approval page `/vault/device` (section 4). Anything else on
  the origin belongs to the site. A proxy or chart routes the three prefixes
  to the exposed part (plan 0002, `routes.protocolPrefixes`). The exact names
  under `/vault/` are proposals.
- One protocol. There is one protocol and no version: no version in a path,
  a name, a media type, a subprotocol or a token prefix, and no negotiation.
  Clients must be current. A client that is not current is refused with a
  fixed answer, `426` with code `update_required`, whose body names no
  version and offers no older shape. Clients ignore unknown JSON fields.
  Decision record P8.
- Transport. HTTPS only, TLS 1.2 or later. HTTP/1.1 and HTTP/2. Over plain
  HTTP the Vault answers nothing but a redirect, and only if the operator
  turns that on. Loopback listening is the default and anything wider is
  explicit configuration (project rule).
- Content types. Requests and responses are `application/json` (UTF-8)
  unless a section says otherwise. Errors are
  `application/problem+json`. The login pages are HTML.
- Time. Timestamps are RFC 3339 in UTC. Durations are integer seconds.
- Identifiers. Opaque strings. Clients must not parse them. Certificate ids
  are opaque and are returned unchanged to the signing step, as in
  `proto/sinete/vault.proto:57-61`.
- Authorization. `Authorization: DPoP <access_token>` plus a `DPoP` proof
  header (section 5). A request with a Bearer scheme is rejected.
- Pagination. List endpoints take `limit` (default 50, maximum 200) and
  `cursor`. They return `items` and `next_cursor` (absent at the end).
  Today: the custody console lists 50 rows at a time
  (`crates/sinete-custody-console/src/review.rs:29`).
- Concurrency. Resources that change under approval carry a `revision`.
  A write sends `If-Match: "<revision>"`. A stale write gets
  `412` with code `revision_stale`. Today: a stale rule version is
  `FAILED_PRECONDITION` (`proto/sinete/vault.proto:32-34`).
- Idempotency. Every `POST` that creates or applies something accepts
  `Idempotency-Key` (16 to 64 URL-safe characters). The Vault keeps the key
  and the response for 24 hours (proposed; shorter is fine). The record is
  scoped by (tenant, subject, method, path). A repeat with the same key and
  the same body returns the first response. A repeat with a different body
  gets `422` `idempotency_key_reuse`. The Vault never stores a secret in an
  idempotency record: for a response that carries a token, ticket, code or
  other secret (token endpoint, `POST /api/portal-sessions`, setup and
  emergency endpoints) it stores only a reference, and a repeat gets `409`
  `already_applied` without the secret. Stored responses are encrypted with
  the tenant KEK. Signing is not exposed as an endpoint and is never
  retried by the Vault (see section 9). Today: `ApplySignedChange` answers
  `ALREADY_EXISTS` for a change applied twice
  (`proto/sinete/vault.proto:32-36`); `Sign` is never retried
  (`crates/sinete-edge/src/grpc.rs:14-20`).
- Request size. 64 KiB for JSON bodies unless stated (proposed). Today the
  device pairing endpoints limit bodies to 1 KiB
  (`crates/sinete-custody-console/src/device_pair.rs:44-48`).
- Request id. The Vault returns `X-Request-Id`. A client may send its own,
  up to 64 characters.

### Error format

Status: Stable enough to prototype.

Body (RFC 9457 problem details plus one stable field):

```json
{
  "type": "https://sinete.example.com/errors/policy_denied",
  "title": "Denied by policy",
  "status": 403,
  "code": "policy_denied",
  "detail": "No rule allows this certificate for this application.",
  "request_id": "…",
  "event_id": "…"
}
```

- `code` is stable and machine readable. `title` and `detail` are for people
  and may change. `event_id` is the ledger event of the decision when there
  is one. Today the denial title, detail, rule and event id travel as gRPC
  metadata (`crates/sinete-edge/src/grpc.rs:30-36` describes the keys).
- Secrets never appear in an error.

Codes (starting set):

| code | HTTP | Meaning |
|---|---|---|
| `invalid_request` | 400 | Malformed body, parameter or header |
| `invalid_token` | 401 | Missing, expired or revoked access token |
| `invalid_dpop_proof` | 401 | Proof missing, bad signature, wrong `htm`/`htu`/`ath`, stale `iat` or reused `jti` |
| `use_dpop_nonce` | 401 | The Vault wants a nonce; header `DPoP-Nonce` carries it |
| `tenant_suspended` | 403 | The operator suspended the tenant. Only authenticated clients see this code (B11) |
| `tenant_setup` | 409 | The tenant is in the setup state (A9, section 7.9). Only a caller with the setup token or a session sees this code |
| `sso_required` | 401 | The session must be renewed through the provider |
| `assurance_insufficient` | 403 | The provider did not attest the needed MFA or `acr` |
| `forbidden` | 403 | The role does not allow this operation |
| `policy_denied` | 403 | A rule denied the use of a certificate |
| `not_found` | 404 | No such resource, or not visible to this person |
| `revision_stale` | 412 | `If-Match` does not match |
| `update_required` | 426 | The client is not current; fixed answer, no negotiation |
| `idempotency_key_reuse` | 422 | Same key, different body |
| `quorum_not_met` | 403 | Not enough distinct approvals |
| `approval_invalid` | 403 | An assertion failed verification |
| `already_applied` | 409 | The change was applied before |
| `holder_authorization_required` | 409 | See section 9 |
| `sealed` | 503 | The key part is sealed or unreachable |
| `rate_limited` | 429 | See section 11 |
| `unavailable` | 503 | Backend outage; nothing was done |

Fail closed: when the Vault cannot record an event in the ledger, the action
does not happen and the answer is `unavailable`.

The exposed part resolves the host by asking the key part over the socket and
caches the answer for at most 60 seconds; it never queries the database (ADR
0014). An unauthenticated request to a host that names no tenant, to a
suspended tenant, or to a deleted tenant, gets the same generic `503` with no detail and no code, including the
discovery request (B11). `tenant_unknown` is therefore not on the wire. An
authenticated client of a suspended tenant gets `403` `tenant_suspended`. The
discovery document does not publish the tenant state.

### Tenant binding and browser rules

Status: Stable enough to prototype.

- Tenant binding (A8). The tenant is resolved from the host before anything
  else. Every credential is bound to it and is looked up by (tenant, value):
  access and refresh tokens, authorization codes, device codes and user
  codes, tunnel tickets, setup tokens, idempotency keys, WebAuthn
  challenges, emergency grants. A value from tenant A presented to tenant
  B is refused as if unknown. Every canonical change, approval and grant
  byte string carries the tenant id as a field (sections 7.3 and 7.8), so an
  approval for one tenant cannot be applied to another. Today the change
  kinds `rule.set` and `certificate.import` have no tenant field
  (`crates/sinete-core/src/change.rs:20-34`); the new field is work. (The
  `custody.a1_usage.set` kind no longer exists: usage rules are published
  by one administrator, section 7.2.)
- WebAuthn. `rp_id` must equal the tenant host. A parent domain shared with
  sibling tenants is refused.
- Cookies never authenticate an API or tunnel call. Those endpoints ignore
  cookies and accept only `Authorization: DPoP`. The HTML pages (login,
  device approval) use `__Host-` cookies (no `Domain`, `Path=/`, `Secure`),
  `SameSite=Strict`, a strict Content-Security-Policy and
  `frame-ancestors 'none'`. A cookie from one tenant host is not valid on
  another.
- The WebSocket upgrade is refused if it carries an `Origin` header
  (section 8.2). A browser page cannot set `Authorization` and always sends
  `Origin`, so it cannot open a tunnel.
- Every string chosen by a tenant or by an anonymous caller that a page
  renders (`display_name`, `device_name`, `platform`) is length-limited and
  escaped. SaaS tenants are served from a domain on the Public Suffix List
  or rely on `__Host-` cookies only. Unverified: the Public Suffix List
  choice is a deployment decision (ADR 0014).

## 2. Discovery document

Status: Stable enough to prototype (field names), Needs design (the
`tunnel` object).

New. Nothing like it exists today; the closest are the console's fixed
paths (`crates/sinete-custody-console/src/oidc_routes.rs:26-28`).

`GET /.well-known/sinete-configuration` (no authentication, cacheable for
300 seconds with `Cache-Control`). It is modelled on RFC 8414 but is not an
OAuth issuer metadata document, because the Vault is a relying party to the
provider and an authorization server to its own clients.

Fields (all required unless marked optional):

| Field | Type | Meaning |
|---|---|---|
| `issuer` | string | The tenant base URL; must equal the URL the document was fetched from |
| `tenant` | object | `id` (opaque) and `display_name` |
| `authorization_endpoint` | string | Site login (section 3) |
| `token_endpoint` | string | Code, device and refresh grants |
| `device_authorization_endpoint` | string | Agent login (section 4) |
| `revocation_endpoint` | string | RFC 7009 |
| `pushed_authorization_request_endpoint` | string, optional | RFC 9126, if enabled |
| `grant_types_supported` | array | `authorization_code`, `urn:ietf:params:oauth:grant-type:device_code`, `refresh_token` |
| `code_challenge_methods_supported` | array | `["S256"]` only |
| `dpop_signing_alg_values_supported` | array | `["ES256"]` |
| `token_endpoint_auth_methods_supported` | array | `["none"]`; clients are public and sender-constrained |
| `api_base` | string | `<issuer>/api` |
| `tunnel` | object | `endpoint` (a `wss://` URL), `subprotocols` (`["sinete.tunnel"]`), `max_frame_bytes`, `max_streams_per_session`, `ca` (see below) |
| `tunnel.ca` | object | `sha256` fingerprint and `pem` of the tenant CA public key (section 8.5). Informative after pairing: the agent trusts the pin it stored at pairing, not this field |
| `webauthn` | object | `rp_id` (equal to the tenant host) and `origins` the Vault accepts for admin assertions |
| `packs` | array | `id`, `status`, `country` for each active certificate pack (A10) |
| `limits` | object | The numbers in section 11 that clients need |
| `service_documentation` | string, optional | URL of this document's rendered form |

Rules:

- Same origin (B12). A client must fetch the document over HTTPS, compare
  `issuer` with the URL it typed, and refuse a mismatch. Every endpoint URL
  in the document (`authorization_endpoint`, `token_endpoint`,
  `device_authorization_endpoint`, `revocation_endpoint`,
  `pushed_authorization_request_endpoint`, `api_base`, `tunnel.endpoint`,
  `service_documentation` excepted) must have the same scheme (`https`, or
  `wss` for the tunnel), host and port as `issuer`. A client refuses a
  document where any does not, and never sends a token or proof to another
  origin. Today the console does the issuer check for the provider ("the
  discovery issuer must exactly match the configured issuer",
  `docs/adr/0006-login.md:15-20`).
- The document carries no version. A client that cannot read it as written
  is not current and must update.
- The agent stores `issuer` as the key of one Sinete profile (P3). It stores
  the tunnel CA pin at pairing (section 8.5). A later change of any endpoint
  or of the CA in the document does not change what the agent trusts; the
  agent warns the person, and a new CA needs a new approval by the person.
- The document is public and carries no tenant state, quorum or approver
  data. Quorum settings are read after login (`GET /api/admin/quorum`,
  section 7.5).
- `dpop_signing_alg_values_supported` is `["ES256"]`; nonces are always
  required at the token endpoint (section 5), so there is no flag for it.

## 3. Login for a site

Status: Stable enough to prototype.

The Vault is a relying party to the tenant's provider and an authorization
server to the site. The site never talks to the provider.

Registration. A site client has a `client_id` registered in the tenant
through the admin API (section 7.5). Proposed: it is a public client with
exact redirect URIs (`token_endpoint_auth_methods_supported` is `["none"]`).
Today: one issuer and one client per installation, from a file
(`docs/adr/0006-login.md:15-18`); it moves into the database per tenant
(A8).

Flow (authorization code with PKCE S256, RFC 7636):

1. The site generates `code_verifier`, `state` and a DPoP key pair.
2. The site sends the browser to
   `GET {authorization_endpoint}?response_type=code&client_id=…&redirect_uri=…&code_challenge=…&code_challenge_method=S256&state=…&dpop_jkt=<thumbprint>&scope=…`.
   `dpop_jkt` binds the code to the site's key (RFC 9449, section 10).
   `plain` is refused.
3. The Vault starts its own login with the provider: authorization code with
   PKCE S256, `nonce`, `state`, and the `acr`/`max_age` the tenant policy
   needs. Pending logins live 300 seconds. Today:
   `crates/sinete-custody-console/src/oidc.rs:39` (`LOGIN_TTL = 300`),
   `OidcClient::begin` at `oidc.rs:456`, callback at `oidc.rs:42` and
   `oidc.rs:604`.
4. The provider returns to the Vault callback. The Vault validates the ID
   token signature, issuer, audience, nonce and expiry, and checks the
   tenant policy: admission claim, role claim mapping to `admin` or
   `auditor` or `user`, accepted `acr`, `max_age`, and MFA for login and
   privileged actions. Accounts are linked by exact issuer and subject.
   Today: policy v1 in `crates/sinete-custody-console/src/oidc/settings.rs`
   (version switch near `:36-50`), checks at `oidc.rs:832-870`
   (as reported by the code surveys; those lines were not opened for this draft),
   linking rule in `docs/adr/0006-login.md:9-10`.
5. The Vault redirects to the site's `redirect_uri` with `code` and `state`
   (and `iss`, RFC 9207). The code lives 60 seconds and works once
   (proposed).
6. The site calls `POST {token_endpoint}` with `grant_type=authorization_code`,
   `code`, `code_verifier`, `redirect_uri`, `client_id` and a DPoP proof.
   The Vault checks that the proof key matches `dpop_jkt`.
7. The Vault answers with the token response (section 5).

Rules:

- A person with no admission or no role gets `forbidden` and no session.
- Changing the tenant SSO policy ends all earlier sessions. Today:
  "activating a revision revokes prior sessions" (console survey, citing
  `docs/adr/0006-login.md:61-64`; not opened).
- Step-up. A privileged endpoint may answer `403` with
  `assurance_insufficient` and a `WWW-Authenticate` challenge naming the
  needed `acr` and `max_age`. The site repeats step 2 with `prompt=login`
  and `max_age`. Today: re-authentication via `/auth/oidc/reauth`
  (`crates/sinete-custody-console/src/oidc_routes.rs:28`) with a 300 second
  privileged window (`oidc.rs:41`).
- Local passwords and TOTP do not exist in v1. Today the custody console
  has no local login route and no `sso_only` key.
- The only exception is emergency access (section 7.8).

## 4. Login for the agent

Status: Stable enough to prototype (flow), Needs design (approval page
details, device attestation).

Device authorization grant (RFC 8628). The agent has no embedded browser for
login and never sees the person's password or provider session.

1. The person gives the app the Vault URL. The app fetches discovery
   (section 2), checks it, and creates a Sinete profile for that `issuer`: a
   new DPoP key pair in the OS keystore, a new isolated browser profile
   directory.
2. The app calls `POST {device_authorization_endpoint}` with `client_id`
   (`sinete-agent`), `scope`, `device_name`, `platform` (`macos`, `linux`,
   `windows`) and `dpop_jkt`. The caller is anonymous, so `device_name` and
   `platform` are claims only. The Vault answers:

   ```json
   {
     "device_code": "…",
     "user_code": "WDJB-MJHT",
     "verification_uri": "https://sinete.example.com/vault/device",
     "expires_in": 300,
     "interval": 5
   }
   ```

   There is no `verification_uri_complete` (B9): the person types the code
   on the approval page, so an unsolicited link cannot carry a prefilled
   code. The user code is 8 characters from a 32-character alphabet without
   look-alike characters (40 bits, proposed), single use, valid 300 seconds, and
   voided after 5 wrong entries. Today: `POST /agent/pair/start` returns
   `pair_id`, `user_code` and `verification_uri`, expires after 5 minutes,
   and takes a 32-byte challenge and a device id
   (`crates/sinete-custody-console/src/device_pair.rs:66-103`, from the code survey, not
   re-read). The user code alphabet drops look-alike characters
   (`device_pair.rs:40`).
3. The app shows the `user_code` and `verification_uri`, and opens
   `verification_uri` in the system browser. The URI must be `https` on the
   issuer origin; the app refuses any other.
4. Approval page. The Vault serves `GET /vault/device`. The person types the code.
   The Vault then requires a fresh SSO login (`prompt=login`, `max_age=0`;
   an earlier session does not count) with the tenant's assurance rules.
   The page shows the device name (labelled as reported by the device), the
   operating system, the source address of the start request and the time
   of the start request, and the Vault URL. The person chooses Approve or
   Deny. The approval is a `POST` with a CSRF token, a `__Host-` cookie and
   an `Origin` check. All request-supplied strings are escaped and
   length-limited. The source address is taken from the trusted-proxy list,
   not from client-supplied headers. Today the approval is `approve` at
   `device_pair.rs:371`, behind the `/devices` page (`device_pair.rs:44`).
5. The app polls `POST {token_endpoint}` with
   `grant_type=urn:ietf:params:oauth:grant-type:device_code`, `device_code`,
   `client_id` and a DPoP proof, not faster than `interval`. Answers follow
   RFC 8628 section 3.5: `authorization_pending`, `slow_down`,
   `access_denied`, `expired_token`, or the token response. At approval the
   token response also carries the tunnel CA public key, which the app
   stores as its pin (section 8.5). Today the agent redeems with a verifier
   whose SHA-256 matches the stored challenge (`device_pair.rs:120-135`).
6. Session lifetime. The device session never outlives the approving
   session and is at most 8 hours (proposed to keep today's rule). Today:
   TTL is the smaller of the browser session expiry and 8 hours (`issue`,
   `device_pair.rs:221`; browser session 8 hours at
   `crates/sinete-custody-console/src/auth.rs:17`).
7. The policy revision must be current at start and at redemption; if the
   tenant SSO policy changed meanwhile, the pairing fails. Today:
   `policy_revision::require_current` at `device_pair.rs:84` and
   `device_pair.rs:129`.
8. A newly approved device has no certificate access. Until a rule or an
   admin approval (section 7.7) names the device, its certificate lists are
   empty and portal sessions are refused with `forbidden`. This is a tenant
   policy (`device_approval_required`), on by default; turning it off is a
   quorum change (section 7.3).

Device management is in section 7.7. A person may see their devices and
revoke one; an admin may revoke any.

Open design point: how a device reports attestation (today a policy OID marks
TPM attestation, `crates/sinete-edge/src/identity.rs`, from the code survey, not
re-read). The question whether the person confirms the code on the device is
settled: the person types it on the approval page.

## 5. Tokens and DPoP

Status: Stable enough to prototype (rules), Needs design (nonce policy,
cross-instance replay cache).

New. Today the credential is a bearer `sat.` token of 43 base64url
characters, stored as a SHA-256 hash and checked with the device id
(`crates/sinete-vault/src/custody/agent.rs:497-531`).

Token response (RFC 6749 with RFC 9449):

```json
{
  "access_token": "…",
  "token_type": "DPoP",
  "expires_in": 600,
  "refresh_token": "…",
  "scope": "person",
  "session_expires_at": "2026-12-06T21:00:00Z"
}
```

Lifetimes (proposed):

| Token | Lifetime |
|---|---|
| Authorization code | 60 s, single use |
| Device code | 300 s, from today's pairing window (`device_pair.rs:93`, from the code survey, not re-read) |
| Access token | 10 minutes |
| Refresh token | until the session ends; rotated at every use |
| Session (site) | at most 8 hours; idle limit set by tenant policy |
| Session (agent) | at most 8 hours, never longer than the approving session |
| Tunnel | no lifetime of its own: ends with the session or on revocation (section 8.2) |
| Emergency session | 30 minutes, not renewable (section 7.8) |

Today: sessions 8 hours (`auth.rs:17`), WebAuthn ceremony 120 seconds
(`auth.rs:18`), invites 24 hours (`auth.rs:19`).

Access tokens are opaque to clients. The Vault may use JWT or references.
They are valid only for the tenant that issued them (A8): the tenant id is
part of the token and is checked against the tenant resolved from the host of
every request. The same holds for every other credential (section 1, tenant
binding).

Proof rules (RFC 9449). Every request to a protected endpoint, and every
call to the token endpoint, carries a `DPoP` header with a JWT:

- header `typ` is `dpop+jwt`, `alg` is `ES256`, `jwk` is the public key.
  `none` and symmetric algorithms are refused.
- claims: `jti` (unique), `htm` (HTTP method), `htu` (URL without query and
  fragment), `iat`, and `ath` (base64url SHA-256 of the access token) on
  resource requests. `nonce` when the Vault asked for one.
- The Vault accepts `iat` within 60 seconds of its own clock (proposed) and
  remembers `jti` for that window. It rejects a repeat. The replay cache is
  kept by the key part in Postgres, so it is shared by all replicas.
  Unverified: the cost per request; it must be measured.
- `htu` is computed by the Vault from the tenant's canonical origin (stored
  with the tenant, equal to `issuer`) and the request path. It never uses
  `Host`, `Forwarded` or `X-Forwarded-*`, because the hop from the ingress to
  the exposed part is plain HTTP (ADR 0012).
- The key thumbprint (`jkt`) in the token must equal the thumbprint of the
  proof key. A mismatch is `invalid_dpop_proof`.
- Nonce. A DPoP nonce is always required at the token endpoint, for every
  grant including refresh. A request without a valid nonce gets `401`,
  `use_dpop_nonce` and a `DPoP-Nonce` header, and the client retries once.
  Resource requests do not need a nonce (proposed); the `iat` window and
  `jti` cover them.
- The key is generated by the app and kept in the OS keystore (Keychain,
  Secret Service or kernel keyring, DPAPI or TPM) and never leaves it.
  One key per Sinete profile. Sites keep a non-extractable WebCrypto key.
- WebSocket upgrade. The proof is on the `GET` upgrade request (`htm` is
  `GET`, `htu` is the tunnel URL with `https` scheme normalised as in
  RFC 9449).

Where proofs are checked (B6). The exposed part forwards the `Authorization`
and `DPoP` headers, the method, the path and the source address to the key
part. The key part validates the access token and the DPoP proof itself:
signature, `htm`, `htu`, `ath`, `iat`, `jti`, nonce and `jkt`. The exposed
part's own checks are an early filter and are never relied on. Values the
exposed part supplies (host, application, source address) are never trusted
for authorization alone. There is no `device_attested` field from the caller;
the key part reads it from the device record. Today `RequestContext` carries
`device_attested`, `host` and `source_ip` asserted by the edge
(`proto/sinete/vault.proto:40-48`) and the Vault checks only the token
hash and the device id (`crates/sinete-vault/src/custody/agent.rs:497-531`).
Residual risk: a compromised exposed part can still misuse sessions that are
live, because it sees live tokens and proofs; it cannot mint new ones.

Refresh. `POST {token_endpoint}` with `grant_type=refresh_token`, the refresh
token and a proof from the same key. The Vault returns a new access token and
a new refresh token and invalidates the old one. A reused refresh token ends
the whole session and writes an event (replay signal, RFC 9700). A refresh
cannot extend the session past its end time.

Revocation. `POST {revocation_endpoint}` (RFC 7009). Revoking a device, a
user or the SSO policy revision makes every affected token fail at once and
closes any open tunnel of that session (section 8.2); the Vault checks
session state on every request, as it does today
(`agent.rs:497-531` re-verifies per call).

## 6. Resource API: person

Status: Stable enough to prototype (list and open), Needs design (session
resource details).

Roles: `person` is any admitted user. Admin and auditor are in 7.

| Operation | Method and path | Today |
|---|---|---|
| Who am I | `GET /api/me` | New. Session fields come from `custody.agent_session` (`crates/sinete-vault/src/custody/agent.rs:154,497-531`) |
| List allowed certificates for an application | `GET /api/applications/{app_id}/certificates` | `ListAllowedCertificates` (`proto/sinete/vault.proto:11`; handler `crates/sinete-vault/src/custody/agent.rs:282`) |
| List applications the person may use | `GET /api/applications` | Pack data `packs/br-icp/pack.toml` read by the Vault (`agent.rs:50-148`, from the code survey, not re-read); `AppRegistry` in `crates/sinete-edge/src/apps.rs:181` |
| Open a portal session | `POST /api/portal-sessions` | New. Edge opens it on `CONNECT` (`crates/sinete-edge/src/proxy/mod.rs:7-20`) |
| Read a portal session | `GET /api/portal-sessions/{id}` | New |
| Close a portal session | `DELETE /api/portal-sessions/{id}` | New |
| Choose a certificate for a session | `PUT /api/portal-sessions/{id}/certificate` | The chooser page (`crates/sinete-edge/src/proxy/chooser.rs`) |
| List my devices | `GET /api/me/devices` | `/devices` page (`device_pair.rs:44`) |
| Revoke one of my devices | `DELETE /api/me/devices/{id}` | `revoke` at `device_pair.rs:414` |
| End my session | `POST /api/me/sessions/revoke` | Logout and revoke (code survey: `/auth/logout`) |

`GET /api/applications/{app_id}/certificates` response item:

- `id` (opaque), `holder_name`, `holder_document`, `serial`,
  `not_after` (RFC 3339), `type` (`a1` or `a3`), `provider`
  (`imported`, `remote`, `device`, `pkcs11`, A10; `device` and `pkcs11` are in
  the data model from v1 and are implemented in the Brazil order, B19),
  `needs_holder_authorization`
  (boolean). No chain is returned to people; the chain stays server side
  because the Vault, not the client, presents it (A1). Today the response
  carries a DER chain because the edge needs it
  (`proto/sinete/vault.proto:62-64`).

The answer depends on the person, the device, the application and the rules.
A rule may deny. A device that no rule or admin approval names gets an empty
list (section 4, step 8). The Vault records the decision in the ledger.

`POST /api/portal-sessions` body: `application_id`, optional `certificate_id`,
optional `client_session_hint`. Response: `id`, `tunnel` (the `endpoint` and
a one-time `ticket` valid for 30 seconds, proposed), `expires_at`, and
`certificate_choices` when the person must choose. The ticket is bound to
the tenant and the DPoP key; the WebSocket upgrade must present both the
ticket and a proof from the same key.

## 7. Resource API: admin

Status: Stable enough to prototype for 7.1 to 7.4, 7.8 and 7.9. Needs design
for 7.5 to 7.6.

An admin has role `admin` (from the provider claim). An auditor has read
access only. Changes that need approval follow section 7.3.

### 7.1 Certificates

| Operation | Method and path | Today |
|---|---|---|
| List certificates | `GET /api/admin/certificates` | Custody inventory (`crates/sinete-custody-console/src/inventory.rs:29-35`) |
| Get one | `GET /api/admin/certificates/{id}` | Same |
| Import A1 (PKCS#12) | `POST /api/admin/certificates/imports` (creates a change, 7.3); the import key is `GET /api/admin/import-key` | Kind `certificate.import` (`crates/sinete-core/src/change.rs:40-46`), applied by the Vault (`crates/sinete-vault/src/service.rs:18-30`). The custody routes at `inventory.rs:29-35` list and grant; they are not an upload route. The custody upload path is not re-read (from the code survey, not re-read) |
| Register A3 record (label and reference) | `POST /api/admin/certificates/a3` | `inventory.rs:32` |
| Update or delete a record | `PATCH` or `DELETE /api/admin/certificates/{id}` | `inventory.rs:33-34` |
| Revoke use | `POST /api/admin/certificates/{id}/revoke` | `VaultAdmin.RevokeCertificate` (`proto/sinete/vault.proto:120-135`; at alpha.5 it is served to the gRPC peer with the operator identity, `crates/sinete-vault/src/server.rs:259-273`; that identity is not the service operator of section 7.5) |

Import encryption (B4). The `.pfx` and its password never reach the ingress,
the exposed part or a pending change in clear.

- The key part holds an import key pair per tenant (HPKE, RFC 9180:
  DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM; proposed). The
  private key never leaves the key part.
- `GET /api/admin/import-key` returns `key_id`, the suite, the public key,
  `not_after`, and a signature over those fields made with the tenant CA key
  (section 8.5). Rotation: a new key every 30 days (proposed); an old key
  stays until the pending changes encrypted to it are applied or expired.
- The client checks the key before using it: it verifies the signature with
  the tenant CA public key it pinned at pairing (agent) or obtained out of
  band (site, see Open questions), and compares `key_id` and the fingerprint
  shown by the key part's own tooling. It refuses an unsigned or unknown
  key. Residual risk: a compromised exposed part that serves a substituted
  key before the first check can read the upload. The signature and the
  out-of-band fingerprint are what stops it.
- The client encrypts a message holding the file and the password (length
  prefixed) to the public key, with `info` set to the protocol label,
  the tenant id and the `key_id`, and the tenant id and `file_name` as
  associated data. The upload body is `{key_id, enc, ciphertext}` in JSON,
  up to a stated size.
- The change bytes (7.3) carry `tenant_id`, `key_id`, `file_name` and the
  SHA-256 of the ciphertext, not the file or the password. The ciphertext is
  kept by the key part as pending change data. At apply the key part
  decrypts, and seals the key with the tenant KEK. Neither value appears in a
  log, an event or an error (project rule).
- Today `certificate.import` carries `pfx`, `password` and `file_name` in the
  canonical bytes (`crates/sinete-core/src/change.rs:20-34`), so a pending
  change holds the secret until the quorum acts. That changes.

### 7.2 Rules and usage grants

| Operation | Method and path | Today |
|---|---|---|
| List rules | `GET /api/admin/rules` | Workspace `/rules` backed by an empty in-memory book in production (console survey: `RuleBook` stub) |
| Get rule | `GET /api/admin/rules/{id}` | Same |
| Propose rule change | `POST /api/admin/rules/{id}/changes` | `rule.set` (`crates/sinete-vault/src/service.rs:18-30`) |
| Usage rules for a certificate | `GET /api/admin/certificates/{id}/usage` | `usage.rs:188-190` (console survey) |
| Publish or withdraw a usage rule | `POST /api/admin/certificates/{id}/usage` | `POST /certificates/{id}/usage` with `operation` `publish` or `withdraw`, by one administrator, at once |

Rules are Cedar policies validated against the schema before apply
(`crates/sinete-vault/src/service.rs:18-30`, step 3). Per-user usage rules
(`/admin/users/{id}/certificate-usage`) become `GET` and changes under
`/api/admin/users/{id}/usage`.

A usage rule names a certificate, a portal application and either one person
or the whole organization (decisions G10 to G12):

- **Whole organization.** A rule with no person means "everyone admitted to
  this organization may use this certificate on this portal". A person who
  signs in through the organization's SSO and is admitted is covered with no
  per-person row; a disabled or unadmitted person, and a person of another
  organization, are not (the agent session is refused). A person's own rule
  keeps working next to it. Each use is a ledger event naming the actual
  person, device, certificate version and portal.
- **One administrator.** Publishing or withdrawing a rule needs an
  administrator with a live administrator lease and no second approver. The
  ledger event (`console.a1_usage.published_by_administrator` or
  `console.a1_usage.withdrawn_by_administrator`) carries
  `approval = administrator_without_second_approver`. The quorum is not used
  for usage rules; it stays for passkey enrolment and the other changes of
  section 7.3.
- **Renewal.** The rule names the certificate, not a version. The version in
  use at signing time is the current one and the `certificate.used` event
  records it; a selection of an earlier version is refused. Deleting a
  certificate deletes its rules and drafts.

### 7.3 Changes and quorum approval with WebAuthn

Status: Stable enough to prototype.

A change is a canonical byte string of a kind, with exact fields. Every kind
carries `tenant_id`, `proposal_id` and `proposed_by`, so an approval cannot
be moved to another tenant or another change (section 1, tenant binding).
Today the Vault accepts `rule.set`, `certificate.import` and the custody A1
usage kind (`crates/sinete-vault/src/service.rs:18-30`,
`crates/sinete-core/src/change.rs:40-46`). The challenge is `SHA-256(change)`
(`crates/sinete-core/src/change.rs:186`). Kinds added by this document:
`sso.set`, `passkey.enrol`, `passkey.remove`, `device_policy.set`,
`emergency.grant` (7.8).

| Operation | Method and path | Today |
|---|---|---|
| List changes | `GET /api/admin/changes?state=` | `/approvals` (`crates/sinete-custody-console/src/review.rs:28-36`) |
| Get a change with its challenge | `GET /api/admin/changes/{id}` | Same |
| Get WebAuthn options for approving | `POST /api/admin/changes/{id}/approval-options` | Browser JS in `approval_keys.rs` (code survey) |
| Approve | `POST /api/admin/changes/{id}/approvals` | `/approvals/{id}/approve` (`review.rs:30-32`, `actions.rs`) |
| Refuse | `POST /api/admin/changes/{id}/refusals` | Workspace only (`/approvals/{id}/refuse`, console survey) |
| Apply | `POST /api/admin/changes/{id}/apply` | `ApplySignedChange` (`proto/sinete/vault.proto:37`; `crates/sinete-vault/src/service.rs:551`) |
| Enrol a passkey: options and finish | `POST /api/admin/passkeys/options`, `POST /api/admin/passkeys` | `/account/passkeys/start`, `/account/passkeys` (`approval_keys.rs:28-38`, from the code survey, not re-read) |
| List and remove own passkeys | `GET /api/admin/passkeys`, `DELETE /api/admin/passkeys/{id}` (removal is a change) | New |

Approval body (same fields as `WebAuthnAssertion`,
`proto/sinete/vault.proto:98-103`): `credential_id` (unpadded base64url),
`authenticator_data`, `client_data_json`, `signature`, all base64url.

Rules the Vault enforces (today in `ApplySignedChange`,
`crates/sinete-vault/src/service.rs:18-30`):

- Each approval is an ES256 assertion (ECDSA P-256 with SHA-256) over the
  challenge of the exact change bytes, by a registered passkey of an enabled
  admin of this tenant who is not the proposer. WebAuthn Level 2 section 7.2
  steps: credential id, `type` `webauthn.get`, challenge, origin from the
  configured list, no `crossOrigin` (`crates/sinete-core/src/webauthn.rs:1-12`).
- The number of distinct approvers reaches the tenant quorum. One bad
  approval rejects the whole request, and the rejection is recorded.
- The change is applied and the ledger event is committed in one
  transaction. If the commit fails, nothing applies.
- Origin. The assertion `origin` must be one in `webauthn.origins` of the
  discovery document. A site on another origin works only if the tenant
  lists it. Needs design: how a replaceable third-party site can have its own
  origin without weakening phishing resistance. Options are a Vault-hosted
  approval page, or related origin requests (WebAuthn Level 3). Not decided.

Passkey enrolment (B7). After the setup state (section 7.9), enrolling or
replacing an admin passkey is the change `passkey.enrol`: the registration
ceremony produces a credential public key, the change bytes name
`tenant_id`, the admin, the credential id and the public key, and the passkey
counts toward the quorum only once the existing quorum has approved the
change. Removal is a change as well. SSO-only assurance can administer
everything else the policy allows but cannot create a quorum member. Every
enrolment and removal writes a ledger event (`passkey.enrol_proposed`,
`passkey.enrolled`, `passkey.removed`) and notifies the other admins.
Proposed, not adopted: a waiting delay before a new passkey counts. Today an
admin enrols a passkey without a second control (`approval_keys.rs:28-38`, per
code survey, not re-read).

Errors: `approval_invalid`, `quorum_not_met`, `revision_stale`,
`already_applied`, `sealed`. Today these are `PERMISSION_DENIED`,
`FAILED_PRECONDITION`, `ALREADY_EXISTS` and `UNAVAILABLE`
(`proto/sinete/vault.proto:28-36`).

### 7.4 History

Status: Stable enough to prototype.

| Operation | Method and path | Today |
|---|---|---|
| Search events | `GET /api/admin/history?from=&to=&actor=&certificate=&type=` | Custody `/history` (read-only list) and workspace `/history` (filters; console survey) |
| Get an event | `GET /api/admin/history/{id}` | Workspace `/history/{event}` |
| Chain proof for an event or range | `GET /api/admin/ledger/proof?from_seq=&to_seq=` | `sinete_db::custody_ledger::verify` (`crates/sinete/src/admin.rs:121-126`) |
| Latest signed checkpoint | `GET /api/admin/ledger/checkpoint` | Checkpointer (`crates/sinete-tasks/src/checkpoint.rs:294`, run by no process today) |
| Request content access | `POST /api/admin/history/{id}/content-requests` (needs quorum) | Workspace `/history/{event}/content` (console survey) |

Audit events are never returned as logs and the client types that hold them
must not derive `Debug` or `Serialize` (project rule). The history API
returns a view, not the stored event.

### 7.5 Tenant admin and SSO policy

Status: Needs design.

| Operation | Method and path | Today |
|---|---|---|
| Read SSO policy and revision | `GET /api/admin/sso` | `/admin/sso` read-only (`policy_admin.rs`, console survey) |
| Propose a new SSO policy | `POST /api/admin/sso/changes` (quorum) | CLI `activate-policy --expected-revision` (`crates/sinete/src/main.rs:146-154`, code survey); policy comes from a file |
| Users: list, disable, set role | `GET /api/admin/users`, `POST /api/admin/users/{id}/disable` | `/admin/users` (`http.rs:199,201`, console survey) |
| Quorum members and quorum settings | `GET /api/admin/quorum`, `PUT /api/admin/quorum/members` (change) | `sinete quorum-member` (`crates/sinete-db/src/custody_quorum.rs:51`, code survey) |
| Site clients | `GET`, `POST`, `DELETE /api/admin/clients` | New |
| Application packs | `GET /api/admin/packs`, `PUT /api/admin/packs/{id}/state` | `PackStatus` draft, confirmed, active (`crates/sinete-edge/src/packs.rs:61`, code survey) |

Tenant configuration lives in the database through this API (A8). The
service operator is not part of the protocol (B10): its API is served by its
own process mode of the same binary (`sinete operator`, SaaS only, ADR 0014),
not by the exposed part or the key part, on a separate
hostname with a separate identity realm, never served on a tenant hostname,
and is described in ADR 0014. A tenant client never sees an operator
endpoint or scope.

### 7.6 Admin-site plumbing

Status: Needs design.

A site is proposed to be a public client (section 3), registered through
`/api/admin/clients`. The scopes are `person`, `admin` and `auditor`. How a
third-party site obtains its WebAuthn origin is open (7.3).

### 7.7 Device management (admin)

| Operation | Method and path | Today |
|---|---|---|
| List devices | `GET /api/admin/devices` | `/devices` (`device_pair.rs:44`) |
| Revoke a device | `DELETE /api/admin/devices/{id}` | `revoke` at `device_pair.rs:414` |
| Transfer a pairing to another browser session | none in v1 | `transfer` at `device_pair.rs:458`; dropped, since the flow is now the device grant |
| Approve a device for certificate access | `POST /api/admin/devices/{id}/approve` | New (section 4, step 8) |
| Device approval policy | `GET /api/admin/devices/policy`, change `device_policy.set` | New |

### 7.8 Emergency access

Status: Stable enough to prototype (rules), Needs design (notification
channel).

A9 and B13: access without SSO for a quorum of custody passkeys. Nothing
like it exists today: the custody console disables local auth (`lib.rs:106`,
from the code survey, not re-read).

- Request. `POST /api/emergency/requests` is unauthenticated and rate limited
  (section 11). It returns an emergency change to sign: canonical bytes
  with `tenant_id`, the requester's DPoP `jkt`, `not_after` (now plus 30
  minutes), a server `nonce`, `proposal_id`, and a single-use flag. Assertions
  are `POST /api/emergency/requests/{id}/approvals`.
- Quorum. The same N of M distinct custody passkeys as for changes, each an
  assertion over `SHA-256` of those bytes, so an assertion captured by a
  compromised ingress cannot be replayed on another tenant, key or time.
- Result. A session with scope `emergency`, bound to that `jkt`, lasting 30
  minutes and not renewable.
- Limits. It cannot use certificates, read content, or approve certificate
  or rule changes. It can only repair the SSO configuration (`sso.set`) and
  the admin registry (`passkey.enrol`, `passkey.remove`, quorum members).
- Record. Ledger events at request, each approval, use and end. Every
  admin is notified at request and at end. Unverified: the notification
  channel (email or webhook) is not chosen.

### 7.9 Setup state

Status: Stable enough to prototype.

A new tenant is in the setup state (A9). A one-time setup token is mandatory
(B8): in a self-hosted install it is printed once by `sinete init`; in SaaS
the operator API issues it after domain proof by DNS (a TXT record, ADR
0014). At the tag `sinete init` fails by design and only
`sinete database migrate` exists, so both are work (plan 0001).

- The token is at least 256 bits, stored only as a hash, and valid for 24
  hours (proposed). It authorizes only the setup calls below, and dies at
  `POST /api/setup/complete` or at expiry, whichever comes first. It is sent
  as `Authorization: Setup <token>`. Failed attempts are rate limited.
- First administrator binding. Whoever holds the setup token is the root of
  trust for a new tenant. In addition, the creator names the first
  administrator's e-mail address (or a required e-mail domain) at
  `sinete init` or in the operator's create-tenant request. Setup completes
  only through an SSO login whose verified claim matches it. Residual risk:
  the token holder still chooses the identity provider.
- In the setup state the tenant accepts only `PUT /api/setup/sso` (the SSO
  configuration, validated by a test login) and the enrolment of the first
  quorum (`POST /api/setup/passkeys/options`, `POST /api/setup/passkeys`). These
  passkey calls need the setup token plus an SSO session that satisfies the
  binding above (a fresh login whose verified claim matches).
  `POST /api/setup/complete` succeeds when SSO works and the quorum has
  enough passkeys. It accepts no certificate, import or portal session.
- After completion enrolment follows section 7.3.

## 8. The portal tunnel

Status: Needs design. Nothing is implemented. Today's equivalent is the
device-certificate TLS listener plus `CONNECT`
(`crates/sinete-edge/src/proxy/mod.rs:1-40`).

### 8.1 Roles and path of the bytes

```
browser --(local proxy)--> agent --WebSocket/TLS--> exposed part --TLS client auth--> portal
        inner TLS (browser <-> exposed part) is carried inside the WebSocket
```

The agent runs a local forward proxy on loopback. The isolated browser
profile is configured to use it. The agent never terminates or reads the
inner TLS. For each browser `CONNECT host:port` the agent opens or reuses one
WebSocket tunnel and one stream.

### 8.2 Opening a tunnel

1. The client calls `POST /api/portal-sessions` (section 6) and receives a
   `ticket`.
2. The client opens `GET {tunnel.endpoint}` with `Upgrade: websocket`,
   `Sec-WebSocket-Protocol: sinete.tunnel`, `Authorization: DPoP …`, a
   `DPoP` proof and the header `Sinete-Ticket: <ticket>`. Today the
   equivalent is TLS with the device certificate and
   `Proxy-Authorization: Bearer <token>` on each `CONNECT`
   (`crates/sinete-edge/src/identity.rs:410-420`).
3. The Vault checks the origin host (tenant), the token, the proof, the
   ticket, the device and the policy revision. The request must not carry
   an `Origin` header and cookies are ignored: a browser cannot open the
   tunnel (`403` `forbidden`). A failure is an HTTP error before the
   upgrade, with the problem document of section 1: `401` `invalid_token`,
   `403` `forbidden`, `429` `rate_limited`. Today: `407` for no token,
   `403` and a block page for refusals, `503` if the verifier is down
   (`proxy/mod.rs:7-12`).
4. After `101 Switching Protocols`, the Vault sends a text frame
   `{"type":"ready","session":"…","max_frame":65536}`.

Lifetime (B15). The tunnel is authenticated at the upgrade. While it is open
the key part re-checks the session and the device (on revocation events and at
least every 60 seconds, proposed) and the Vault closes the tunnel with 4401
on revocation or session end. Expiry of the access token alone does not
close a tunnel. A tunnel never outlives its session (at most 8 hours).

### 8.3 Naming the target host

The first message for each stream is a text frame from the client:

```json
{"type":"open","stream":1,"host":"cav.receita.fazenda.gov.br","port":443,"application_id":"br/ecac"}
```

- `host` is an ASCII (punycode) DNS name, lower case, no trailing dot. IP
  literals are refused.
- The Vault checks `host` and `port` against the application catalogue of the
  active packs for this tenant. Matching is exact (B16): the normalised host
  equals a listed host and the port equals the listed port. There are no
  wildcards and no suffix matching (`AppRegistry::resolve`,
  `crates/sinete-edge/src/apps.rs:181-190`). A host that does not match gets
  `{"type":"refused","stream":1,"code":"host_not_allowed"}`. Today there is
  also an observation mode that accepts any subdomain of an observed domain
  (`crates/sinete-edge/src/apps.rs:200-212`). It is not part of v1: it
  becomes an operator-only diagnostic, off by default, never configurable
  by a tenant, and outside this protocol.
- The Vault answers `{"type":"opened","stream":1}` or `refused`. After
  `opened` the stream carries inner TLS bytes.
- The Vault never connects to a host the client names unless the catalogue
  allows it. This is the main defence against turning the Vault into an open
  proxy (SSRF). Private, loopback and link-local addresses are refused after
  DNS resolution (proposed).

### 8.4 Framing

- Binary frames carry data. The first 4 bytes are the stream id (unsigned,
  big endian); the rest is payload of at most `max_frame` bytes minus 4
  (proposed: 65536). Text frames carry JSON control messages
  (`open`, `opened`, `refused`, `close`, `ready`, `authorization_required`,
  `authorization_granted`, `ping`).
- Several streams share one WebSocket. Client-opened streams use odd ids.
- Flow control. The Vault reads from a stream only while the other side
  drains; it uses bounded buffers per stream and per session, and stops
  reading from the WebSocket when a buffer is full. Today response bodies go
  through a bounded tee (`crates/sinete-edge/src/proxy/tee.rs`, code survey).
  A credit scheme per stream (as in HTTP/2) is an option. Not decided.
- `close` message: `{"type":"close","stream":N,"code":"…"}` ends one stream.
  A binary frame of zero payload length is half-close from the sender.
- WebSocket ping every 20 seconds (proposed). No pong in 60 seconds closes
  the tunnel.

### 8.5 The inner TLS

The exposed part terminates the browser's TLS itself, as the edge does today
(`crates/sinete-edge/src/proxy/mod.rs:7-20`). It reads plain HTTP/1.1 from the
browser, checks `Host` against the tunnel host, selects the certificate,
buffers the request body, waits for the recorder, and connects to the portal.

Leaf-certificate model (B2).

- Each tenant has one CA. Its private key lives in the key part, wrapped by
  the tenant KEK. The exposed part never holds it.
- For a stream, the exposed part generates a leaf key pair and asks the key
  part for a leaf certificate for `host`. The key part issues it only if
  `host` is in the tenant's active applications, with a short validity
  (proposed: one hour). The leaf key lives in memory of the exposed part
  until the leaf expires (B1).
- The CA certificate has `pathLen` 0 and an X.509 name constraint whose
  permitted subtrees are the hosts of the tenant's active packs
  (proposed). The agent refuses a CA without the constraint. Unverified:
  whether each browser enforces name constraints for a locally installed
  root; it needs a test on Chrome, Firefox and Safari. A second conflict: the
  agent today pins with `--ignore-certificate-errors-spki-list`, which "does
  not check that the key signed the chain, nor the host name"
  (`crates/sinete-agent/src/portal/browser.rs:187-193`, read; the switch
  constant is at `:51`). A name constraint on the tenant CA is therefore a
  control only after the agent installs the CA as a trust anchor of the
  isolated profile, instead of the SPKI pin.
- Today there is one company CA and a `LeafIssuer` seam
  (`crates/sinete-edge/src/ca.rs`, from the code survey, not re-read) and a Secret
  `edgeProxyCa` with `ca.crt` and `ca.key` (deploy code survey).

Consequences for clients.

- The browser must trust the tenant CA. The agent stores the CA public key
  as a pin at pairing (section 4, step 5; the approval page shows the
  fingerprint), and installs it only in the isolated browser profile, never
  in the system store. The discovery document alone cannot change the pin: a
  different CA in discovery makes the agent stop and ask the person, and the
  new pin needs a new approval by the person. How the pin is installed on
  each OS is open.
- Each tenant has its own CA. A leaf for tenant A cannot be issued by
  tenant B (A8).
- Only HTTP/1.1 is spoken to the browser (today's limit).
- The portal sees a TLS handshake from the Vault with the certificate the
  provider signs for. TLS 1.3 needs RSA-PSS from the provider (A10). The
  connector chooses the version by what the provider declares (today the
  edge client prefers ECDSA, then Ed25519, then RSA-PSS, then PKCS#1:
  `crates/sinete-edge/src/signer.rs:47-57`).

### 8.6 What the Vault checks, per stream and per request

1. Tenant (from the host) and session are active; the key part validates
   the access token and the DPoP key itself (section 5). Re-checked on every
   stream, as the Vault re-verifies the token on every call today
   (`crates/sinete-vault/src/custody/agent.rs:497-531`).
2. The application and host are in the catalogue (exact match, 8.3).
3. For each HTTP request inside the stream: `Host` equals the stream host;
   the allowed certificates are listed again (`ListAllowedCertificates`,
   `crates/sinete-edge/src/grpc.rs:14-20`); a rule decides; the recorder
   accepts the event. If the recorder fails, the person gets `503` and
   nothing goes to the portal (`proxy/mod.rs:7-25`).
4. Each signature is a policy decision and a ledger event before the
   signature is used. Signing is not retried (`grpc.rs:14-20`).
5. Recorded content (B3). The exposed part encrypts each recorded body to a
   per-tenant content public key before it leaves its memory. The private
   key stays in the key part, so the exposed part holds no content
   decryption key. This replaces the symmetric audit content key held by the
   edge today (from the code survey, not re-read).
6. Ledger events and recorded content go from the exposed part to the key
   part over the internal socket, and only the key part holds database
   credentials (B17). Unverified: throughput. It must be measured before it
   is committed; if too slow, the fallback is a restricted insert-only
   database role for the exposed part (plan 0001).

Residual risk (B6). The exposed part is a single peer on the socket, so the
per-peer allow list no longer separates portal traffic from admin traffic.
Authorization never rests on the peer: the key part validates tokens and
proofs, and admin changes need WebAuthn assertions over tenant-bound change
bytes. A compromised exposed part can still misuse sessions that are live
and can use leaf keys until they expire.

### 8.7 Close codes

WebSocket close codes (proposed; 4000-4999 is the private range):

| Code | Name | Meaning |
|---|---|---|
| 1000 | normal | Client or Vault closed on purpose |
| 1001 | going away | The Vault is shutting down; reconnect with a new ticket |
| 1008 | policy | Generic policy refusal |
| 1009 | too big | A frame was larger than `max_frame` |
| 1011 | internal | Unexpected error; nothing is known about the state |
| 4401 | session ended | Session revoked, device revoked, SSO policy changed, or the session end time reached. Access-token expiry alone does not use this code |
| 4402 | tenant suspended | The tenant was suspended while the tunnel was open |
| 4403 | forbidden | Rule denied or role lost |
| 4408 | holder timeout | Holder authorization expired (section 9) |
| 4409 | recorder failed | The recording could not be written |
| 4413 | limit | A limit in section 8.8 was exceeded |
| 4429 | rate limited | See section 11 |
| 4503 | sealed or unavailable | Key part sealed or backend down |

Per-stream `close` and `refused` use the string codes of section 1 plus
`host_not_allowed`, `upstream_unreachable`, `upstream_tls_failed`,
`stream_limit`.

### 8.8 Limits (proposed)

| Limit | Value |
|---|---|
| WebSocket tunnels per session | 1 |
| Streams per tunnel | 32 |
| Frame size | 64 KiB |
| Idle stream | 120 seconds |
| Idle tunnel | 10 minutes |
| Buffered request body | 16 MiB (today `DEFAULT_MAX_REQUEST_BODY`, `crates/sinete-edge/src/config.rs:49`) |
| Recorded response body | 8 MiB (today `DEFAULT_MAX_RECORDED_RESPONSE_BODY`, `config.rs:53`) |
| Header read timeout | 30 seconds (today `proxy/mod.rs:101`) |

The Vault must cap the sum of buffered bytes per tenant so that one tenant
cannot starve others (A8 per-tenant limits).

### 8.9 Reconnection

A dropped WebSocket loses its streams. The agent opens a new tunnel with a
new ticket. The browser sees a connection reset and retries. Inner TLS
session tickets are per-process in the exposed part and do not survive a pod
change. Streams are not migrated between replicas in v1.

### 8.10 What the key part signs for the portal

The key part never signs a caller-supplied digest for TLS client
authentication (B5).

- TLS 1.3. The key part receives the transcript hash and builds the
  `CertificateVerify` input itself (the fixed 64-space prefix and context
  string of RFC 8446 section 4.4.3), so the signature is usable only as a TLS
  1.3 client `CertificateVerify`. The key part cannot verify the host in this
  case. Residual risk: the exposed part could ask for a signature for a
  transcript with another server.
- TLS 1.2. The key part receives the handshake messages, parses them,
  checks that the server certificate in them is valid for a host in the
  tenant's allowed applications, verifies the server's own signature over its
  key exchange (ServerKeyExchange) with the certificate the handshake names,
  and computes the hash itself. Without the signature check, a hostile
  exposed part could present a portal's public certificate in a forged
  handshake. Where the key part cannot verify it, for example a cipher suite
  with no signed key exchange such as static RSA key exchange, it refuses
  TLS 1.2 for that connection.
- Context fields from the exposed part (host, application) are never
  trusted for authorization alone.
- Unverified: whether rustls gives the signer the bytes needed in each
  version. This is a prototype item. Until it is proven, the digest oracle
  stays an open risk in the threat model. Today `Sign` takes a handshake
  digest (`crates/sinete-edge/src/grpc.rs:14-20`).

## 9. Holder authorization

Status: Needs design.

A provider may need the holder to approve each signature or each session
(for example a cloud A3 through a PSC API, A10). The local file provider does
not. Unverified: whether a PSC API signs a TLS handshake digest and with
which schemes.

Proposed flow, for a certificate whose summary says
`needs_holder_authorization: true`:

1. During the tunnel, when the inner handshake to the portal needs a
   signature, the Vault sends on the tunnel
   `{"type":"authorization_required","stream":N,"authorization_id":"…","expires_in":120,"channel":"push"|"redirect"|"device","verification_uri":"…"}`.
   `verification_uri` is present only for `redirect`.
2. The `channel` value says how the holder is asked, and who shows what.
   `push`: the provider asks in its own app; the client shows only a waiting
   message with the remaining time (Needs design: whether the client can show
   a QR code or a provider reference). `redirect`: `verification_uri` is a
   redirect URL the person opens, shown by the client under the rules of step 3.
   `device`: an on-device prompt for a token held by the agent; the agent shows
   it and the person confirms there (PIN or touch). In all three cases the
   holder completes the step with the provider or the token, never in Sinete.
3. The client shows the prompt. A `verification_uri` is shown or opened only
   if it passes all of: scheme `https`; no userinfo; no IP literal; default
   port; at most 2048 characters; host in the provider allow list of the
   pack (shipped with the Vault release, not tenant-editable). The client
   checks this itself and never opens a custom scheme. It shows the host
   to the person before opening it. A failure refuses the prompt and the
   stream is closed with `holder_authorization_denied`. Unverified: pack
   data is not signed at the tag, so who may edit the allow list is a
   deployment fact. The holder completes the step with the provider.
   The Vault learns the result by callback or polling and sends
   `authorization_granted`, or closes the stream with
   `holder_authorization_denied` or the WebSocket code 4408 on expiry.
4. A site or agent may also read the state with
   `GET /api/portal-sessions/{id}/authorizations/{authorization_id}`.
5. A grant covers exactly one signature unless the provider says it covers a
   session. The ledger records the attempt before the provider is called and
   the outcome after (B14). A signature is never retried automatically.
6. Holder-authorization tokens are stored wrapped by the tenant KEK, with the
   shortest lifetime the provider allows, and are never refreshed silently.
   Residual risk: a stored token is a credential at the provider; the threat
   model lists it.
7. The wait is bounded (120 seconds proposed). The portal's handshake timeout
   bounds it too; if it is shorter, the portal drops the connection.
   Open: whether to run the holder step before the handshake by opening the
   upstream connection only after the grant.

Device provider (A3 token or smartcard signed by the agent through PKCS#11):
the Vault asks the agent over the tunnel for a signature. This reverses the
direction of the request and needs its own message pair
(`sign_request`, `sign_response`). The `device` and `pkcs11` providers are in
the data model from v1 and are implemented in the Brazil order (B19). The PC
side crates `sinete-ksp` and `sinete-pkcs11`, which offer certificates to
desktop programs, are out of v1. Needs design.

## 10. Packs, providers and connectors

Status: Needs design.

The protocol does not change with the certificate type. The resource model
carries three independent attributes (A10): `pack`, `provider`, `connector`.
Clients show them and never act on them. Today there is one pack,
`packs/br-icp/pack.toml`, and two parsers (edge `packs.rs`, vault
`custody/agent.rs:50`, per the code survey).

## 11. Rate limits

Status: Needs design (numbers).

- Limits are per tenant, per user, per device and per source address, and are
  returned in headers `RateLimit-Policy` and `RateLimit` (IETF draft
  `ratelimit-headers`), with `429` `rate_limited` and `Retry-After`.
- Proposed per source address, before login: 10 starts of login or device
  authorization per minute. Token polling follows the device `interval`;
  faster polling gets `slow_down`.
- Proposed per user: 120 API requests per minute, 5 new portal sessions per
  minute.
- Tunnel: the limits in section 8.8 apply per session.
- Today: no limiter was found in the custody console. Lines 98-106 of
  `crates/sinete-custody-console/src/http.rs` (read) are router setup and a
  quorum range check, and a search of that file for `rate`, `budget` and
  `limiter` finds none.
- The shared counters need a store all replicas see (Postgres, through the
  key part). Needs design.
- Also limited per source address: wrong user codes, setup token attempts,
  `POST /api/emergency/requests`, and unauthenticated requests to a suspended
  or unknown host.

## 12. Conformance test suite

Status: Needs design.

A suite that a client or a Vault can run. It uses a fake provider and a fake
portal. Minimum coverage:

Conventions and errors
- Every error is `application/problem+json` with a `code` from the table.
- Unknown fields are ignored; a client that is not current gets `426` `update_required`.
- `Idempotency-Key` repeats return the first response; a changed body gives
  `idempotency_key_reuse`.
- `If-Match` stale gives `revision_stale`.

Discovery
- Document `issuer` equals the fetched URL; clients refuse a mismatch.
- A host that names no tenant, a suspended tenant and a deleted tenant give
  the same generic `503` to an unauthenticated request, discovery included. An authenticated
  client of a suspended tenant gets `tenant_suspended`.
- A document with any endpoint on another origin is refused; a changed CA in
  discovery does not change the agent's pin.

Login (site)
- `plain` challenge refused; wrong `code_verifier` refused; reused code
  refused; `state` and `iss` returned.
- Provider token with bad signature, wrong audience, wrong nonce, expired,
  missing admission claim, or too-low `acr` is refused. Today's tests cover
  PKCE S256, MFA required, bad token and state
  (`crates/sinete-console/tests/oidc.rs`, console survey).
- Changing the SSO policy revision ends earlier sessions.
- A token from tenant A does not work on tenant B.
- A token, code, refresh token, ticket, setup token and approval assertion
  from tenant A are refused on tenant B.
- A cookie never authenticates an API call; `rp_id` other than the tenant
  host is refused.
Login (agent)
- `authorization_pending`, `slow_down`, `access_denied`, `expired_token`.
- A user code works once and expires in the window.
- Approval needs a signed-in person who passes the tenant policy, with a
  fresh SSO login. There is no complete URI. An approval of a code the
  person did not type is not possible; a code voided after 5 wrong entries.
- A newly approved device gets an empty certificate list until a rule or an
  admin names it.
DPoP
- Missing proof, wrong `htm`, wrong `htu`, wrong `ath`, stale `iat`, reused
  `jti`, wrong key, and `alg` `none` are refused.
- Nonce is enforced at the token endpoint and on refresh.
- `htu` is computed from the canonical origin and ignores `Host` and
  `X-Forwarded-*` (`dpop_htu_ignores_forwarded_headers`).
- A proof forwarded by a fake exposed part to the key part is validated by
  the key part.
- A stolen access token without the key fails.
- A refresh token used twice ends the session.

Person API
- A person sees only certificates the rules allow; a deny rule produces
  `policy_denied` and a ledger event.
- Revoked device cannot open a tunnel.

Admin and changes
- Approval by the proposer, by a non-admin, by a disabled admin, with a wrong
  challenge, wrong origin, wrong credential, wrong key, and a duplicate
  approver all fail. Today `sinete-core` tests the verifier
  (`crates/sinete-core/src/webauthn.rs`) and the quorum rule
  (`verify_quorum`, `:190`, code survey).
- A change applied twice gives `already_applied`.
- Ledger failure means nothing applied.
- Auditor cannot write. Missing CSRF or wrong `Origin` on a browser call is
  refused.
- `passkey.enrol` needs the existing quorum; SSO-only assurance cannot
  create a quorum member.
- The import key response is refused without a valid signature; the
  PKCS#12 and password do not appear in the exposed part's memory dump, in
  the pending change or in idempotency records.
- A secret-bearing response is never stored by an idempotency key.
- Emergency: an assertion for another tenant, key, nonce or time is refused;
  the session ends at 30 minutes; it cannot use certificates or approve
  certificate changes.
- Setup: a certificate import is refused in the setup state; a wrong, expired
  or post-completion setup token is refused; setup completes only with an SSO
  login whose verified claim matches the named e-mail address or domain; the
  passkey enrolment calls need the setup token and that SSO session.
- Routing: `/vault/device`, `/vault/authorize`, `/api/` and `/.well-known/` all
  reach the exposed part and `/` reaches the site, on the default routes.

Tunnel
- Upgrade without ticket, proof or token fails before `101`; an upgrade
  with an `Origin` header fails.
- `open` for a host outside the catalogue is refused, including a subdomain
  of a listed host; IP literal refused; private address after DNS refused.
- Frame larger than `max_frame` closes with 1009.
- Recorder failure gives close 4409 and no upstream bytes.
- Streams over the limit are refused.
- Revoking the session or the device closes the tunnel with 4401. Expiry of
  the access token alone does not close it.
- A leaf certificate request for a host outside the tenant's active
  applications is refused by the key part.

Holder authorization
- Timeout gives 4408; denial closes the stream; one grant covers one
  signature. A `verification_uri` with a custom scheme, userinfo, IP literal
  or host outside the allow list is refused by the client.

Tenancy
- No endpoint returns another tenant's data; a suspended tenant gives
  `tenant_suspended`; a tenant in setup accepts no certificate (A9).

## 12a. What alpha.8 serves today (plan 0005)

This draft describes the target. The first run of the agent in alpha.8 uses the
smaller wire below, served by the Vault on the public origin. Nothing in it is
negotiated or versioned: there is one current shape.

`GET /.well-known/sinete` (not `sinete-configuration`): no authentication,
`Cache-Control: max-age=300`, `application/json`, no redirect, under 32 KiB.
The same bytes for every caller. Fields: `edge_address` (`host:port`, the host
is the Sinete's), `edge_ca` and `portal_ca` (PEM, public certificates only),
`portal_url` (https), `pairing_start` and `pairing_token` (absolute paths on
the same origin, no query). A Vault with no `[vault.agent]` answers `404`.

`POST <pairing_start>` (`/agent/pair/start`, JSON, at most 2 KiB):
`{public_key, device_name, os, challenge}`. `public_key` is standard padded
base64 of the DER `SubjectPublicKeyInfo` of a P-256 key. `device_name` and `os`
are display text, at most 128 characters, no control character. `challenge` is
the unpadded base64url SHA-256 of the verifier the agent keeps. There is no
`device_id`: the Vault derives it, as the first 16 bytes of the SHA-256 of the
DER, in lower case base32 without padding (26 characters). Any other field is
`400`. Answer `{pair_id, user_code, verification_uri}`, where
`verification_uri` is `<origin>/devices`. The gateway sets the
`X-Sinete-Client-Address` header the Vault stores with the pairing for the page.

`POST <pairing_token>` (`/agent/pair/token`, JSON): `{pair_id, verifier}`.
`202` while no person confirmed the code, `404` for an unknown pairing or a
wrong verifier, `403` for a device an administrator revoked, `200` with
`{token, expires_at, device_certificate}` once. `device_certificate` is one PEM
certificate for the agent's key: one URI name `urn:sinete:device:<id>`, client
authentication, no CA flag, valid for 24 hours, signed by the device CA the Edge
trusts. It is under 16 KiB. The token alone does not open a tunnel: the device
must be released.

`POST /devices` (browser form, existing fields): `action=release` with
`device_id` releases a device that is waiting; `action=revoke` with `device_id`,
by an administrator, ends the device for everyone (its sessions and unredeemed
pairings too), and by any other person ends that person's own sessions for it.
One administrator is enough. Each is one ledger event
(`console.device.released`, `console.device.revoked` with `scope=administrator`)
written in the transaction that changes the row. The answer is a `303` to
`/devices?notice=released`, `revoked`, `revoked_own` or `invalid`.

`POST /agent/portals` is gone (plan 0006): the agent opens no portal, so the
Vault no longer lists portals. The path is not mounted and answers `404`.

At the Edge, a session of an unreleased device is refused with `403` and
`X-Sinete-Auth-Result: device-not-released`, as one exact value, next to the
existing `assurance-required` and `session-invalid`. A revoked device is
`session-invalid`.

## 12b. Native signing (plan 0006)

Two machine routes for the agent, served by the Vault on the public origin
behind the gateway's `@vault_machine` location, with the same rules as the
pairing routes: JSON only, at most 3 KiB, a request that carries `Origin`,
`Cookie` or a cross-site `Sec-Fetch-Site` is `403`, 120 requests a minute per
client address and per authenticated device, shared by both routes and all Vault
replicas. They replace the portal list of plan 0005. The Vault is never told a host: the operating system hands over a
digest, so no portal rule applies.

### The proof

Every request carries the bearer session and a proof by the device key, and has
these fields besides the route's own:

| Field | Value |
|---|---|
| `device_id` | the id the Vault derived at pairing (26 characters) |
| `token` | the `sat.` session token of the pairing |
| `timestamp` | integer seconds since the epoch on the agent's clock |
| `nonce` | 16 to 32 random bytes, unpadded base64url, never reused |
| `proof` | 64 bytes, unpadded base64url: ECDSA P-256 with SHA-256, fixed `r` then `s`, big endian |

The proof signs this message: the label `sinete.native.proof`, then each of the
following in order, every one (the label too) preceded by its length as four
bytes, big endian. The label is a fixed constant, not a version.

1. the route's path, `/agent/native/certificates` or `/agent/native/sign`;
2. the device id, ASCII;
3. the SHA-256 of the token's bytes (32 bytes);
4. the timestamp in decimal ASCII;
5. the nonce, decoded (the raw bytes);
6. the route's own fields, below.

The Vault accepts a proof only if the timestamp is within 60 seconds of its
clock, the key is the one stored for the device at pairing (the device id is
derived from it), the signature verifies and the nonce was not used by that
device in the last five minutes. The nonce is recorded only for a proof that
verified. A session that is not live, a revoked device, another device's token
or key, a stale, future or replayed proof and a field changed after signing all
answer the same `401` with no reason. Unknown fields are `400`.

### `POST /agent/native/certificates`

Request: the five fields above; the route has no fields of its own. Answer:

```
{released, list_revision, certificates: [{id, label, not_after, chain, ready}],
 organization?, person?}
```

`released` is `false`, with no certificates, until an administrator releases the
computer. `certificates` holds the certificates the person may use natively:
those with an active native grant for the person or for the whole organization,
while the organization has native use on (an organization that never turned it on
has it off, and the list is empty). A portal rule is not a native grant.
`id` is opaque and binds the certificate, its current version and the grant's
identity and revision; `label` is the name the person sees; `not_after` is seconds since the
epoch; `chain` is the DER of the leaf then the intermediates, each in standard
base64, and a certificate outside its validity is left out; `ready` is `false`
for a grant that needs a recent confirmation of the person's identity
(`verified_mfa`) that was not given. `list_revision` is the SHA-256 in hex of the
ids and `ready` flags, and changes when the list changes.
`organization` and `person` are the organization's display name and the display
name of the person behind the session, for the agent's screen. They are sent only
for a released computer, and each only when it is trimmed, not empty, at most 128
characters and holds no control character; otherwise the field is absent (the Vault
never cuts or repairs a name). The agent applies the same rule again to what it
receives and shows nothing else. They are not part of `list_revision`. At most 128
certificates and 3 MiB of chain DER before base64 encoding; a larger list is `503`. The agent installs what
is in the answer and removes what is not. Read-only: no ledger event.

### `POST /agent/native/sign`

Request, besides the common fields: `certificate_id` (an `id` of the list),
`algorithm`, `digest` (unpadded base64url) and optionally `program`:
`{path, sha256, publisher}`, each text optional, a claim by the agent that is
recorded and never trusted for a decision (`path` at most 512 bytes, `publisher`
at most 256, `sha256` 64 lower case hex digits, no control character). The route's
own fields signed in step 6 are, in order: `certificate_id`, `algorithm`, the
decoded digest, then the program's `path`, `sha256` and `publisher` (an absent
part is the empty string).

`algorithm` is one of `rsa-pkcs1-sha256`, `rsa-pkcs1-sha384`, `rsa-pkcs1-sha512`,
`rsa-pss-sha256`, `rsa-pss-sha384`, `rsa-pss-sha512`. PKCS#1 v1.5 signs the
digest as a `DigestInfo` of that hash; PSS uses MGF1 with the same hash and a salt
as long as the hash. The digest must be 32, 48 or 64 bytes for the SHA-256, 384 or
512 schemes. The certificates are RSA, so ECDSA is not offered. An unknown
algorithm, a digest of another length, a malformed `certificate_id` or `program`
is `400`, and nothing is recorded.

The Vault decides in one transaction, in this order, and writes a ledger event for
every refusal after the first:

1. session, release of the device and proof (`401`, no event);
2. the organization has native use on;
3. the certificate exists at the version named by the id and the leaf and
   intermediates are within their validity periods;
4. an active native grant covers the person (their own first, then the
   organization's). Both its identity and revision must match the id;
5. the grant's confirmation: `provider_session` needs the live session,
   `verified_mfa` a recent confirmation of the person's identity;
6. the signing budgets: 60 signatures a minute and 2,000 a day (UTC) per person
   and certificate across devices, and the same limits per person and device
   across certificates. A refused signature spends neither budget.

A refusal of 2 to 5 is `403` with `{"denied": reason}`, `reason` being
`native_off`, `certificate_version`, `native_grant` or `confirmation_required`; a
spent signing budget is `429` with `Retry-After` in seconds until the exhausted
UTC minute or day resets (the later reset if both are exhausted). A storage,
ledger or key failure is `503`.
Otherwise the key signs, the event is written, the transaction commits, and only
then the answer `{signature, ledger_seq}` is sent, the signature in unpadded
base64url.

The event is `sinete.certificate.used_native` (a refusal is
`sinete.policy.denied` with `reason`). Its attributes are the person (the actor),
the organization, the session, the `device`, the `certificate_id` and `version_id`,
the grant's `usage_revision` and `usage_audience` (`person` or `organization`;
`requested_revision` when no grant matched), the `scheme`, `digest_sha256` (the
SHA-256 of the digest, never the digest), `used_at` (seconds since the epoch) and
the agent's claim as `program_claim_path`, `program_claim_sha256` and
`program_claim_publisher`. It has no host, no portal and no address.

### The local broker's frames

The macOS extension and the Windows provider talk to the agent's local broker
in length-prefixed JSON frames (a 4-byte big-endian length, then the body).
A request frame is at most 64 KiB. A response frame is at most 512 KiB:
only the answer to `chain` can be large, because the DER of the leaf and
the intermediates travels in standard Base64, and the Vault accepts chains
of up to 256 KiB of DER (about 342 KiB of Base64). A client reads the
announced length and refuses a frame above 512 KiB before allocating. The
broker gives a peer 30 seconds to send a frame or take an answer and lets
it go after that; at most 16 connections are served at once.

## Open questions

Settled by part B and moved into the body: who holds the tenant CA key
(section 8.5), the emergency access shape (7.8), the operator surface
(7.5), whether the person confirms the code on the device (section 4), and
the licensing of `sinete-proto` (ADR 0010, the CLA and the Apache-2.0 crate
are merged on `main`; the alpha.5 file still says AGPL-3.0-only at
`crates/sinete-proto/Cargo.toml:4`).

- The endpoints and fields of the alpha.5 proposal are not a supported
  client contract. Section 12b separately documents the native operation.
- Where the WebAuthn origin of a replaceable third-party site comes from
  (section 7.3).
- How a site client gets an independent copy of the tenant CA fingerprint to
  check the import key (7.1), and how the agent installs the CA pin in the
  isolated profile on three systems. Needs the owner or a prototype.
- Whether the tunnel needs per-stream credit flow control (section 8.4).
- Whether holder authorization happens before the upstream handshake
  (section 9).
- Whether rustls gives the key part the bytes it needs in TLS 1.2 and 1.3
  (section 8.10). Prototype.
- Throughput of ledger and recording traffic to the key part (section 8.6).
  Prototype.
- Browser enforcement of the CA name constraint (section 8.5), and moving the
  agent from the SPKI pin switch to a trust anchor in the isolated profile
  (without it the constraint is no control). Prototype.
- The notification channel for emergency access and passkey enrolment.
- Migration of existing alpha installs, whose paired credential is bound to a
  device certificate (`crates/sinete-custody-console/src/device_pair.rs:1-2`;
  the edge accepts connections without one at the TLS layer and refuses
  `CONNECT`, `crates/sinete-edge/src/identity.rs:205`,
  `crates/sinete-edge/src/proxy/mod.rs:7-8`).
- The ledger chain is hard-wired to `main` in custody code
  (`crates/sinete-db/src/custody_ledger.rs:86,97`, code survey), so the
  per-tenant chain in A8 needs a change.
- Which admin features of the workspace console (generic quorum, refuse,
  content-access requests, groups and JIT provisioning, overview, session
  replay) the custody-based site must gain before the workspace console is
  retired (A5). The console survey lists them; the list is not an inventory.
- The number values in sections 5, 8.8 and 11.

## Unverified

- Whether a PSC API signs a TLS handshake digest, and with which schemes.
- That DPoP, the WebSocket tunnel and the discovery document work as
  described; they are design only.
- That the proposed token and limit values suit real use.
- That `Sinete-Ticket` and the `ready` and `open` messages are enough for a
  third-party client; no client was written.
- Provenance. Citations marked "(from the code survey, not re-read)", "from the code survey",
  "code survey", "console survey" or "deploy code survey" come from code survey and
  were not opened. Every other `path:line` citation in this document was
  read in the checkout of v0.1.0-alpha.5 during the revision of 2026-12-06,
  at these places: `crates/sinete-vault/src/server.rs:255-275`,
  `crates/sinete-vault/src/custody/agent.rs:154,282,494-531`,
  `crates/sinete-vault/src/service.rs:18-30,551`,
  `crates/sinete-edge/src/identity.rs:205-216,410-420`,
  `crates/sinete-edge/src/proxy/mod.rs:7-40`,
  `crates/sinete-edge/src/signer.rs:47-57`,
  `crates/sinete-edge/src/apps.rs:181-190,200-212`,
  `crates/sinete-edge/src/grpc.rs:14-36`,
  `crates/sinete-edge/src/config.rs:49,53`,
  `crates/sinete-core/src/change.rs:15-46,186,274`,
  `crates/sinete-core/src/webauthn.rs:1-12`,
  `crates/sinete-custody-console/src/device_pair.rs:1-4,40-48,84,120-135,221,371,414,458`,
  `crates/sinete-custody-console/src/oidc.rs:36-48,456,604`,
  `crates/sinete-custody-console/src/oidc_routes.rs:26-28`,
  `crates/sinete-custody-console/src/auth.rs:17-19`,
  `crates/sinete-custody-console/src/review.rs:28-36`,
  `crates/sinete-custody-console/src/inventory.rs:29-35`,
  `crates/sinete/src/admin.rs:121-126`,
  `crates/sinete-tasks/src/checkpoint.rs:294`,
  `proto/sinete/vault.proto:8-135`, `crates/sinete-proto/Cargo.toml:4`.
  The citation `docs/adr/0006-login.md` ranges were read in the first draft
  only (not re-read in this revision).
