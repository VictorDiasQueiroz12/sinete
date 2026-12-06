# Internal session endpoint, contract v1

Specified by plan 0003, section 4.2. Transitional transport between the site (`sinete-site`, process `console`) and the Vault's custody listener. Replaced by the protocol API when the site becomes a protocol client.

## Transport

- HTTPS on the custody listener, mTLS. Only the peer whose leaf has the DNS SAN `sinete-custody-console` is served (the `Peer::Console` group, next to `/a1/delete`). Any other peer, or no client certificate, gets the listener's usual refusal for a route outside its group.
- JSON in and out, `Content-Type: application/json`, request body limit 4 KiB, every response `Cache-Control: no-store`.
- The site calls with a total timeout of 2 seconds and no retry.

## `POST /internal/login/v1/session`

Request:

```json
{ "proof": "<base64url, no padding, of the 32-byte SHA-256 of the session cookie value>",
  "origin": "https://console.example",
  "kind": "session" }
```

- `proof` is exactly what the site's `Origin::cookie_hash(headers, CookieKind::Session)` returns today. The cookie value itself never leaves the site.
- `origin` is the site's configured public origin (what `store::session` receives as `origin` today).
- `kind` is `"session"` (semantics of `read_session_in_tx`) or `"admin"` (semantics of `require_admin`, without the `x-sinete-workspace` comparison, which stays in the site because only the site has the header).

Response `200`, a session exists and is acceptable under the active registration:

```json
{ "status": "active",
  "session": {
    "issuer": "https://idp.example",
    "id": "<uuid>", "user_id": "<uuid>", "organization_id": "<uuid>",
    "is_admin": false, "is_auditor": false,
    "oidc_registration": "<base64url, no padding>" ,
    "oidc_admin_issued_at": null, "oidc_auditor_issued_at": null,
    "expires_at": 0, "oidc_privileged_until": null,
    "display_name": "", "organization_name": "" },
  "local": false,
  "may_elevate": false,
  "may_elevate_admin": false,
  "server_now": 0 }
```

- `session` carries the fields of the site's `store::Session` after `session_access` has run in the Vault: `is_admin` and `is_auditor` are the effective values (lease checked against the link's last observed role), and `oidc_privileged_until` is null when the lease is not current. `oidc_registration` is null only for a local (non-SSO) session, which the Vault never returns (see `local`).
- `issuer` is the exact issuer of the identity provider the Vault's active registration names (the configured client's issuer). The site uses it wherever it needs the person's `custody.console_oidc_links` row (`issuer`, `user_id`); it never derives an issuer from the rows. It is required and never empty: the site treats an answer without it as unavailable.
- `local` is the boolean `session_access` returns. It is always `false` from the Vault, which serves SSO sessions only: a session with no registration gives `{ "status": "none" }`.
- `may_elevate` is `eligible_role(admin_only = false)`, `may_elevate_admin` is `eligible_role(admin_only = true)`.
- `server_now` is the Vault's clock in Unix seconds.
- For `kind = "admin"` the answer has the same shape. The site decides: `is_admin` gives the session; otherwise `may_elevate_admin` gives `AssuranceRequired`; otherwise `Forbidden`.

Response `200` with no session (unknown or expired proof, another origin, disabled user, a session that belongs to another registration than the Vault's, or a session without a registration):

```json
{ "status": "none" }
```

The site treats it as signed out (`Unauthorized` for `kind = "admin"`). The Vault does not say which reason applied.

Errors:

| Status | Body | Meaning for the site |
|---|---|---|
| 400 | `{"error":"invalid_request"}` | bug; the site answers 500 |
| 503 | `{"error":"unavailable"}` | database or policy not available, including "the policy file of this Vault is not the active revision" (whatever the proof); the site answers 503, never "signed out" |
| timeout, connection or TLS failure | none | same as 503 |

The Vault performs the lookup, the registration check (`require_current`) and the access derivation in one transaction of its own. The site's later writes are not covered by that transaction (decision D6).

## `GET /internal/login/v1/ready`

- `200 {"ready":true}` only on a Vault that carries the login handlers and whose OIDC policy file matches the active revision.
- `503 {"ready":false}` when the policy file is absent or does not match.
- A Vault without this slice answers 404. The site reports not ready on anything but 200. There is no database source.

## Versioning

The path carries `v1`. A change that removes or renames a field is a new path. Adding a response field is allowed; the site ignores unknown fields. `issuer` is part of the answer from the start; there is no older shape to accept.
