# Internal approval endpoint, contract v1

Specified by plan 0003, slice L8 (decision D14). Transitional transport between the site (`sinete-site`, process `console`) and the Vault's custody listener, like `internal-session-v1.md`. Replaced by the protocol API when the site becomes a protocol client.

## What it is for

When an administrator approves a proposal, the passkey's assertion is verified by the Vault, not by the site. The Vault checks the session, verifies the assertion against the stored public key and the **stored signature counter**, advances the counter, records a fingerprint of the assertion (each assertion is accepted once, including for authenticators whose counter stays 0) and links a ledger event in one transaction. The site records the approval row only after the Vault has answered `200`. The apply-time check is unchanged: at apply the registry reports a counter of 0 to `verify_quorum`, because other approvals move the stored counter between an approval and the apply.

## Transport

- HTTPS on the custody listener, mTLS. Only the peer whose leaf has the DNS SAN `sinete-custody-console` is served (the `Peer::Console` group). Any other peer, or no client certificate, gets the listener's usual refusal for a route outside its group.
- JSON in and out, `Content-Type: application/json`, request body limit 32 KiB, every response `Cache-Control: no-store`.
- The site calls with a total timeout of 2 seconds and no retry. The URL is the `session_url` authority with the path `/internal/login/v1/approval`.

## `POST /internal/login/v1/approval`

Request:

```json
{ "proof": "<base64url, no padding, of the 32-byte SHA-256 of the session cookie value>",
  "origin": "https://console.example",
  "challenge": "<base64url, no padding, of the 32 challenge bytes>",
  "assertion": {
    "credential_id": "<base64url>",
    "authenticator_data": "<base64url>",
    "client_data_json": "<base64url>",
    "signature": "<base64url, DER>",
    "user_handle": "<base64url>" } }
```

- `proof` is what `Origin::cookie_hash` returns on the site. The cookie value never leaves the site.
- `origin` is the site's configured public origin. The Vault refuses any other value than its own configured console origin.
- `challenge` is the SHA-256 of the canonical change bytes, exactly what the site hands the browser to sign today (`Challenge::for_change`). It is exactly 32 bytes.
- `assertion` carries what `navigator.credentials.get()` returned. `user_handle` is `null` or absent for authenticators that return none; when present it must equal the user's handle. No field may be empty. Decoded limits: `credential_id` 1023 bytes, `authenticator_data` 4096, `client_data_json` 4096, `signature` 512, `user_handle` 64. Unknown fields anywhere are refused.

What the Vault does, in one transaction of its own:

1. Resolves the session behind `proof` under the active registration and requires an administrator lease that is current.
2. Resolves the approver with `custody.vault_approver`: the Workspace user of the session, enabled, an SSO user, a local member of an administrator group, under the same lease (the checks the console applies for `POST /account/passkeys`).
3. Refuses a `user_handle` that is not the approver's.
4. Finds the credential of that user by `credential_id`, reads its public key and counter.
5. Verifies the assertion with `sinete_core::webauthn::verify_assertion` against that key, that counter, the console's relying party (the host of the console origin) and `challenge`.
6. Calls `custody.vault_advance_passkey_counter(credential_id, user_id, expected, new, assertion_sha256)` with the counter it read as `expected` and a SHA-256 of the assertion (authenticator data, hash of the client data and signature, each length-prefixed). In one statement sequence the function locks the credential, requires that the stored counter still is `expected` and that the counter grew (or both are 0), records the pair (credential, assertion) in a table no application role can touch, and updates the counter. **Each assertion is accepted once**: the same assertion again is refused, which matters for authenticators whose counter stays 0 (synced passkeys), where the counter alone would accept the same assertion for ever. A fresh assertion over the same challenge is another assertion (other signature, usually a higher counter): an approver whose approval the site failed to record signs again and is accepted. The table keeps a pair for 30 days; the function deletes that credential's older pairs when it records a new one. A concurrent approval with the same counter makes exactly one of them succeed; if the counter moved between the read and the update, the Vault reads it again and verifies and applies the assertion once more (two valid assertions in a row both succeed; a replayed one is still refused). Residual: after the 30 days a counter-0 assertion is forgotten and could be presented again, but only inside a live administrator session of that user with a current lease, and a session lives 8 hours.
7. Appends a `console.approval.assertion_verified` event to the ledger and commits.

Response `200`:

```json
{ "credential_id": "<base64url>", "user_id": "user:...", "sign_count": 7 }
```

- `user_id` is the Workspace user that owns the credential, the registry's `user_id`. The site checks that `credential_id` is the one it sent and that `user_id` is the approver it resolved, and records nothing otherwise.
- `sign_count` is the counter now stored.
- Extra response fields may be added later; the site ignores them.

Response `403 {"error":"refused"}`: the approval is not accepted. **One answer for every reason**: no session, an expired lease, another origin, a user that does not qualify, a handle that does not match, an unknown credential, a bad client data, authenticator data or signature, a counter that did not advance, a lost race on the counter. The body and the status never say which. The stored counter is unchanged on every refusal.

Other answers:

| Status | Body | Meaning for the site |
|---|---|---|
| 400 | `{"error":"invalid_request"}` | bug of the site; it answers 500 |
| 503 | `{"error":"unavailable"}` plus `Retry-After: 1` | no permit is free: the endpoint has its own small pool of concurrent verifications (a quarter of the database pool, at least one), separate from the browser routes'; the site answers 503 and records nothing |
| 503 | `{"error":"unavailable"}` | database, ledger or policy not available, including "the policy file of this Vault is not the active revision"; the site answers 503 and records nothing |
| timeout, connection or TLS failure | none | same as 503. The Vault may have committed before the answer was lost: the counter has then advanced, and the approver signs again |
| 404 | none | a Vault without this slice; same as 503 |

## Transaction boundary

The Vault's transaction commits before the site inserts the approval row in its own. If the site's insert then fails, the counter has advanced and the same assertion cannot be replayed; the approver signs again (a fresh assertion has a higher counter), and nothing was recorded without a verified assertion. The reverse case does not exist: the site cannot record an approval the Vault did not verify, and the Vault re-verifies every assertion at apply.

## Versioning

The path carries `v1`. A change that removes or renames a field is a new path. Adding a response field is allowed; the site ignores unknown fields.
