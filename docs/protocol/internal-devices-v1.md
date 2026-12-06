# Internal devices endpoint, contract v1

Specified by plan 0003, section 4.2 and slice L9. Transitional transport between the site (`sinete-site`, process `console`) and the Vault's custody listener, for the `/devices` page. Replaced by the protocol API when the site becomes a protocol client. It sits next to `docs/protocol/internal-session-v1.md` and shares its transport.

The page stays in the site. The pairing itself (`POST /agent/pair/start`, `POST /agent/pair/token`, and the review, approve and revoke forms of `POST /devices`) is served by the Vault, which writes `custody.agent_pairings` and `custody.agent_sessions`. This endpoint only reads what the page shows.

## Transport

- HTTPS on the custody listener, mTLS. Only the peer whose leaf has the DNS SAN `sinete-custody-console` is served (the `Peer::Console` group, next to the session endpoint). Any other peer, or no client certificate, gets the listener's usual refusal for a route outside its group.
- JSON in and out, `Content-Type: application/json`, request body limit 4 KiB, every response `Cache-Control: no-store`.
- The site calls on the same client and with the same limits as the session endpoint: a total timeout of 2 seconds and no retry. It derives the URL from `session_url` by replacing the path with `/internal/login/v1/devices`.
- The site uses it only when `console.session_source = "vault"`. With the database source it keeps its own queries, which are the ones this endpoint runs.

## `POST /internal/login/v1/devices`

Request:

```json
{ "proof": "<base64url, no padding, of the 32-byte SHA-256 of the session cookie value>",
  "origin": "https://console.example" }
```

- `proof` and `origin` are exactly what the session endpoint takes. The cookie value never leaves the site.
- No other field is accepted: a request with an unknown field, `review_code` included, is `400`. The endpoint never takes or returns a user code or a pairing id, and the page can never be made to show a confirmation from an address (decision B9: the person types the code).

Response `200`, the session exists and is acceptable under the active registration:

```json
{ "status": "active",
  "devices": ["PC-1"],
  "pending": ["PC-2"] }
```

- `devices`: the device ids of the person's agent sessions that are not revoked and have not expired, under the active registration, while the person's browser session is live. Sorted, without repeats.
- `pending`: the device ids of the person's approved pairings that no machine redeemed yet and have not expired. Sorted, without repeats. The page lists the union of `devices` and `pending`, as it does today.

Response `200` with no session (unknown or expired proof, another origin, disabled user, a session of another registration than the Vault's, or a session without a registration):

```json
{ "status": "none" }
```

The site treats it as signed out. The Vault does not say which reason applied.

Errors:

| Status | Body | Meaning for the site |
|---|---|---|
| 400 | `{"error":"invalid_request"}` | bug; the site answers 500 |
| 503 | `{"error":"unavailable"}` | database or policy not available, including "the policy file of this Vault is not the active revision"; the site answers 503, never "signed out" |
| timeout, connection or TLS failure | none | same as 503 |

The Vault resolves the session, checks the registration and reads the lists in one transaction of its own. Nothing is written.

## What the browser forms do (for the page's author)

`POST /devices` is served by the Vault from slice L9, with the page's existing form fields (`action` of `review`, `approve` or `revoke`, `session_id`, `code`, `pair_id`, `device_id`).

- `review` with the typed code: `200` with an HTML confirmation page rendered by the Vault (the device id, the code, a Confirm form that posts `approve` with the pairing id and the session id back to `/devices`, and a Cancel link). It is the answer to that `POST` and nothing else, so the code and the pairing id are in no address, no history entry and no `Location` header. The page carries `Content-Security-Policy` with `form-action 'self'` and `Referrer-Policy: same-origin`, the only Vault page that does. A code that names no live pairing answers `303` to `/devices?notice=invalid`.
- `approve` and `revoke` answer `303 See Other` to `/devices` with one constant query parameter, and the page words it:

| Query | Meaning |
|---|---|
| `notice=approved` | the pairing was approved; the page tells the person to go back to the agent |
| `notice=revoked` | the device's access was revoked |
| `notice=invalid` | the code names no live pairing, or approval was refused |

Any other value is ignored, and the page reads nothing else from its query. A form the Vault refuses answers with a status and no redirect: `400` malformed, `401` no live session, `403` origin or fetch site, `409` the form is for another session than the cookie's, `413` body too large, `429` budget spent, `503` login not available.

The machine endpoints answer `429` with `Retry-After`, never `503`, when the Vault has no free database permit: the shipped agent retries a `429` and gives up on anything else.

## Versioning

The path carries `v1`. A change that removes or renames a field is a new path. Adding a response field is allowed; the site ignores unknown fields.
