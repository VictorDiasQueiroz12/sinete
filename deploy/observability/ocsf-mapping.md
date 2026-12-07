# Sinete events in OCSF

How a SIEM that normalizes to the [Open Cybersecurity Schema Framework
(OCSF) 1.x](https://schema.ocsf.io/) should map the audit records Sinete
exports over OTLP. Sinete sends its own field names
(`crates/sinete-tasks/src/export.rs`); the mapping is done in the SIEM or in
a collector transform, never in Sinete, so the ledger hash and the exported
fields stay comparable.

Class UIDs and activity ids are from the OCSF 1.x schema; check them against
the version your SIEM uses.

## Common fields (every event)

| Sinete (OTLP) | OCSF | Notes |
|---|---|---|
| `time_unix_nano` | `time` (ms) | Ledger commit time |
| `observed_time_unix_nano` | `metadata.logged_time` | Export time |
| `event.name` | `metadata.event_code` | e.g. `sinete.certificate.used` |
| `sinete.event.id` | `metadata.uid` | UUID of the event |
| `sinete.ledger.chain`, `sinete.ledger.seq` | `metadata.correlation_uid` = `<chain>:<seq>` | Deduplication key (at-least-once delivery) |
| `sinete.ledger.hash`, `sinete.ledger.prev_hash` | `unmapped.sinete.ledger.*` | Evidence; keep verbatim |
| `sinete.actor` (`user:<id>`, `process:<name>`, `anonymous`) | `actor.user.uid` (users) / `actor.process.name` (processes) | Masked per destination |
| resource `service.name` = `sinete` | `metadata.product.name` = `Sinete`, `metadata.product.vendor_name` | |
| scope version | `metadata.product.version` | |
| `sinete.event.source_ip` | `src_endpoint.ip` | |
| `sinete.event.device` | `device.uid` | PC device id from the device certificate |
| `sinete.event.trace_id` | `metadata.correlation_uid` (secondary) / `unmapped` | |
| `sinete.payload.invalid = true` | `status_id = 99`, `severity_id = 5` (Critical) | Entry whose payload does not decode |
| everything else `sinete.event.<key>` | `unmapped.sinete.event.<key>` unless listed below | |

`severity_id` is 1 (Informational) unless stated otherwise.

## Per event

| `event.name` | OCSF class (uid) | `activity_id` | `status_id` | Specific fields |
|---|---|---|---|---|
| `sinete.certificate.used` | Authentication (3002) or Authorize Session (3003), see below | see below | 1 Success | see below |
| `sinete.certificate.used_native` | Authorize Session (3003) | 1 Assign Privileges | 1 Success | `user.uid` = actor, `device.uid` = `device`, `unmapped.scheme`, `unmapped.digest_sha256`; no `dst_endpoint`: the native path never learns a host |
| `sinete.policy.denied` | same class as `sinete.certificate.used` | see below | 2 Failure | `status_detail` = `sinete.event.reason`; `severity_id` 3 (Medium) |
| `sinete.session.opened` (`phase = opened`) | Network Activity (4001) | 1 Open | 1 | `dst_endpoint.hostname` = `host`, `app_name` = `app` |
| `sinete.session.opened` (`phase = closed`), `sinete.session.closed` | Network Activity (4001) | 2 Close | 1 | `traffic.packets`/`unmapped.requests` = `requests` |
| `sinete.request.forwarded` (`phase = request`) | HTTP Activity (4002) | by `method` (1 Connect, 2 Delete, 3 Get, 4 Head, 5 Options, 6 Post, 7 Put, 8 Trace, 99 Other) | 1 | `http_request.http_method` = `method`, `http_request.url.path` = `path`, `http_request.length` = `body_len` |
| `sinete.request.forwarded` (`phase = response`), `sinete.response.recorded` | HTTP Activity (4002) | same as the request | 1 | `http_response.code` = `status`, `http_response.length` = `body_len`; `content.sha256` → `unmapped` |
| `sinete.rule.changed` | Entity Management (3004) for rules, grants and imports; **Account Change (3001)** for `stage` = `user-created`, `user-provisioned`, `admin-granted` | Entity Management: 1 Create (`proposed`), 3 Update (`approved`, `applied`); Account Change: 1 Create (`user-created`, `user-provisioned`), 99 Other with `activity_name` = `stage` for `admin-granted` | 1 | `entity.name` = `rule_id` / `change`; `entity.uid` = `proposal`; `entity.version` = `base_version` |
| `sinete.console.login` | Authentication (3002) | 1 Logon | `outcome`: `success` 1, `failure` 2, `pending` 99 (second factor pending) | `auth_protocol_id` 99 with `auth_protocol` from `method` ("WebAuthn" for `passkey`, "Password", "TOTP", "OpenID Connect" for `oidc`); `is_mfa`; `status_detail` = `reason`; `user.uid_alt` = `account` (SHA-256 of the e-mail on failures) |
| `sinete.history.searched` | API Activity (6003) | 2 Read | 1 | `api.operation` = `history.search`; `query` → `unmapped` (may hold personal data; mask) |
| `sinete.content.read` | API Activity (6003) | 2 Read | 1 | `api.operation` = `content.read`; `resources[].uid` = `target`; `unmapped.proposal` |
| `sinete.report.exported` | API Activity (6003) | 2 Read | 1 | `api.operation` = `report.export` |
| `sinete.process.started` | Application Lifecycle (6002) | 3 Start (`phase = unsealed`: 99 Other, `activity_name` = "Unseal") | 1 | `app.name` = process |

### Certificate use and denials

A use of a certificate is the vault signing on behalf of a user, decided by
policy. Two reasonable mappings, pick one per SIEM and keep it:

- **Authentication (3002), activity 1 Logon**, when the SIEM treats the
  portal login (TLS client authentication, `action = tls_client_auth`) as the
  user authenticating to the portal with a certificate: `auth_protocol_id`
  99 (`auth_protocol` = "TLS client certificate"), `dst_endpoint.hostname` =
  `host`, `service.name` = `app`, `certificate.serial_number` from the
  certificate catalog (`certificate` is the Sinete id), `status_id` 1 for
  `sinete.certificate.used`, 2 for `sinete.policy.denied`.
- **Authorize Session (3003)**, when the emphasis is the authorization
  decision: activity 99 Other (`activity_name` = "Sign"), `privileges` =
  `policies` (the Cedar policy ids that matched), `status_detail` = `reason`.

Field mapping for both:

| Sinete | OCSF |
|---|---|
| `sinete.event.certificate` | `unmapped.sinete.certificate` (Sinete certificate id) |
| `sinete.event.action` | `activity_name` (`tls_client_auth`, `sign_hash`, ...) |
| `sinete.event.algorithm` | `unmapped.algorithm` |
| `sinete.event.digest` | `unmapped.digest` (hash that was signed) |
| `sinete.event.app` | `service.name` |
| `sinete.event.host` | `dst_endpoint.hostname` |
| `sinete.event.device` | `device.uid` |
| `sinete.event.source_ip` | `src_endpoint.ip` |
| `sinete.event.policies` | `policy.uid` (comma-separated) |
| `sinete.event.reason` (denials) | `status_detail` |

### Change denials

`sinete.policy.denied` with `action = apply_signed_change` is the vault
refusing a quorum-approved change (bad signature, stale version, wrong
quorum). Map it to **Entity Management (3004)**, activity 3 Update,
`status_id` 2, `severity_id` 4 (High): it means the console sent a change
the vault did not accept.

## Gaps

- `sinete.session.closed` and `sinete.response.recorded` are new kinds whose
  names `EventKind::from_name` does not list yet
  (`crates/sinete-core/src/audit.rs`), so the console's history may show them
  by name only; the export is unaffected (it uses the stored name).
- Certificate details (subject, serial, expiry) are not in the event; join
  on `sinete.event.certificate` with the certificate catalog if the SIEM
  needs `certificate.*`.
- Masked fields stay masked: a SIEM with the `strict` profile receives
  `[cpf]`/`[cnpj]` and file names only.
