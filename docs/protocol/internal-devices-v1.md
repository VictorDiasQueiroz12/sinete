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
  "origin": "https://console.example",
  "review_code": "ABCDE-FGHJK" }
```

- `proof` and `origin` are exactly what the session endpoint takes. The cookie value never leaves the site.
- `review_code` is optional. It is a user code the person typed on the page, to look up the pairing it names (the "check the device" step before approving). Letter case and surrounding space do not matter.

Response `200`, the session exists and is acceptable under the active registration:

```json
{ "status": "active",
  "devices": ["PC-1"],
  "pending": ["PC-2"],
  "review": { "pair_id": "<uuid>", "device_id": "PC-3" } }
```

- `devices`: the device ids of the person's agent sessions that are not revoked and have not expired, under the active registration, while the person's browser session is live. Sorted, without repeats.
- `pending`: the device ids of the person's approved pairings that no machine redeemed yet and have not expired. Sorted, without repeats. The page lists the union of `devices` and `pending`, as it does today.
- `review`: present only when `review_code` named a pairing that no person approved yet and that has not expired; otherwise `null`. A malformed code is `null`, not an error. It carries no secret: the pairing id is what the approve form posts back, and the device id is what the person compares with the agent's screen.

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

`POST /devices` is served by the Vault from slice L9, with the page's existing form fields (`action` of `review`, `approve` or `revoke`, `session_id`, `code`, `pair_id`, `device_id`). It answers `303 See Other` to `/devices` with one query parameter, and the page words it:

| Query | Meaning |
|---|---|
| `review=<code>` | the code names a pairing awaiting approval; the page asks this endpoint for it with `review_code` and shows the confirmation |
| `notice=approved` | the pairing was approved; the page tells the person to go back to the agent |
| `notice=revoked` | the device's access was revoked |
| `notice=invalid` | the code names no live pairing, or approval was refused |

Any other value is ignored. The code is a one-time, 5-minute value the person typed; the page carries it in the URL only for the confirmation step, with `Referrer-Policy: same-origin`.

A form the Vault refuses answers with a status and no redirect: `400` malformed, `401` no live session, `403` origin or fetch site, `409` the form is for another session than the cookie's, `429` budget spent, `503` login not available.

## Versioning

The path carries `v1`. A change that removes or renames a field is a new path. Adding a response field is allowed; the site ignores unknown fields.
