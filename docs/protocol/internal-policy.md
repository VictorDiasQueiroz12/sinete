# Internal policy endpoint

Specified by the follow-ups of plan 0003, slice L11. Transitional transport between the site (`sinete-site`, process `console`) and the Vault's custody listener, for the `/admin/sso` page. Replaced by the protocol API when the site becomes a protocol client. It sits next to `docs/protocol/internal-session-v1.md` and shares its transport.

The policy file belongs to the Vault, which reads it and talks to the identity provider. The site holds no copy of it. This endpoint tells the site what the active policy says, so the page can show it. It reads nothing about a person and writes nothing.

## Transport

- HTTPS on the custody listener, mTLS. Only the peer whose leaf has the DNS SAN `sinete-custody-console` is served (the `Peer::Console` group, next to the session endpoint). Any other peer, or no client certificate, gets the listener's usual refusal for a route outside its group.
- JSON out, every response `Cache-Control: no-store`. There is no request body.
- The site calls on the same client and with the same limits as the session endpoint: a total timeout of 2 seconds and no retry. It derives the URL from `session_url` by replacing the path with `/internal/login/policy`. The page is only shown to an administrator the Vault has just named, so the endpoint takes no proof.

## `GET /internal/login/policy`

Response `200`, login is built and the policy file this Vault serves is the active revision:

```json
{ "revision": 3,
  "issuer": "https://idp.example",
  "client_id": "sinete",
  "organization": "Example Org",
  "admission_claim": "roles",
  "admission_values": ["sinete-access"],
  "role_claim": "roles",
  "admin_roles": ["sinete-admin"],
  "auditor_roles": ["sinete-auditor"],
  "login_requires_mfa": false,
  "privileged_requires_mfa": true,
  "accepted_acr": ["urn:example:mfa"],
  "max_age_seconds": 300 }
```

- `revision`: the active revision number of `custody.sso_policy`, read before the readiness check, so it is never newer than the policy the other fields describe.
- `issuer`: the exact provider issuer; `client_id`: the OAuth client identifier.
- `organization`: the organization label the policy sets up, or `null` when the policy maps no administrator role.
- Admission rule: `admission_claim` is the ID token claim a person needs and `admission_values` the values of which one is enough. A legacy policy has no admission rule: `admission_claim` is `null` and `admission_values` is `[]`.
- Role mapping: `role_claim` is the claim that maps to roles (`null` when none), `admin_roles` and `auditor_roles` the values that grant each role.
- Assurance: `login_requires_mfa` (an ordinary sign-in needs proven MFA), `privileged_requires_mfa` (administrator and auditor access needs fresh MFA), `accepted_acr` (the authentication context classes accepted as MFA evidence; a legacy policy lists its one class) and `max_age_seconds` (how long fresh MFA lasts).
- No secret is in it: no client secret, key, registration, fingerprint or token. The file the values come from holds none of those either; the answer is the display subset only.

Response `503` with `{"error":"unavailable"}` when login is not built (no policy file, or the provider could not be reached yet), the policy file of this Vault is not the active revision, or the database could not be read. The site answers 503 and shows no stale facts.

Any other peer: the listener's refusal. Any method other than `GET`: `405`.

## Versioning

The path carries no version. Adding a response field is allowed; the site ignores unknown fields. A field the site needs is never removed or renamed without changing the site in the same release.
