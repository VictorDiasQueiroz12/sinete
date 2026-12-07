# Threat model

Working draft, reviewed on significant changes using STRIDE. Covers phase 0
integration, Custody OIDC and alpha.9 native signing.

## Assets

1. Private keys of imported certificates.
2. The audit history and the recorded session content.
3. Policies and grants.
4. Users' sessions on government portals.
5. The keys that protect the above: the KEK keyring and its Shamir shares,
   the internal CA, the device CA, the company CA, the checkpoint signing
   key, administrators' passkeys.

## Trust boundaries

```text
 PCs (agent, browser) ──device mTLS + session token──▶ edge ──mTLS──▶ vault
                                                        │               │
 admins (browser) ──HTTPS (ingress)──▶ console ──mTLS───┼───────────────┘
                                         │              │
                                         ▼              ▼
                S3 (Object Lock), TSA, OTLP        Postgres (per-process roles)
```

- **PC ↔ edge**: untrusted network, untrusted PC.
- **edge, console ↔ vault**: internal network; every call is mTLS with a
  per-process identity, and each RPC is allowed only for some identities.
- **processes ↔ Postgres**: verified TLS, one role per process, ledger and
  evidence tables insert-only.
- **console ↔ outside services**: S3, the TSA and OTLP collectors are third
  parties; nothing they return is trusted without verification (TSA tokens) or
  they only receive data (S3, OTLP).
- **vault ↔ OIDC provider**: the Vault is the only process that contacts the
  identity provider (discovery, JWKS, token endpoint) and verifies ID tokens. Its
  requests go through a guard that refuses loopback, private, link-local and
  other internal addresses unless the operator sets `[unsafe]
  private_idp_addresses` (T-ssrf-1 in `threat-model-v2.md`). The Console has no
  network path to the provider.

### Custody with a single browser origin

The gateway terminates browser TLS. Its process and anyone who can modify it
can read the PFX and password during an upload. The Console serves code on
the same browser origin and can also affect the upload form. Treat control
of TLS termination, HTML, JavaScript and deployment as custody privileges.
Keep body logging, tracing of request data, disk buffering and TLS interception
out of this path, including any load balancer placed in front of the gateway.

The gateway strips browser cookies from traffic to the Vault on the upload
path. On the login routes (sign-in, callback, step-up, sign-out, user disable,
passkey registration and device approval) it forwards `Cookie`,
`Sec-Fetch-Site` and `Accept` to the Vault with a fixed header set, and the
Vault's `Set-Cookie` reaches the browser; the agent's pairing calls carry no
cookie at all. The Vault checks an exact Origin, authenticated service identity,
one-use grant and current administrative privilege. The Console sends deletion grants directly
over its own mTLS channel. Only the Vault receives the wrapping key. Keeping
separate public origins remains an option when browser isolation and TLS
termination at the Vault are required. Custody derives its short-lived
inventory privileges from the configured identity provider. The Workspace
compromise scenarios below use the Workspace passkey and quorum controls.

## Compromise scenarios

| Compromised | Attacker can | What limits the damage |
|---|---|---|
| User's PC | Use the person's authorized certificates while their session and device remain active | The certificate key stays in the Vault. Native requests need the session and device proof, pass grant and budget checks, and commit a ledger event. Revocation ends further use |
| Edge | Request signatures for users with active sessions, within what rules allow; read and alter proxied traffic in clear | The vault verifies every user token itself. The edge holds no certificate keys; its role cannot read keys or policies |
| Console | See configuration, metadata and history the console role allows; insert a passkey row for an administrator, which does not count toward a quorum (see residual risks) | No keys; the vault applies changes only with a quorum of admin passkey signatures it verifies itself |
| SSO provider | Log in to the console as an employee | The Sinete passkey is still required to administer; group claims never grant the admin role |
| Database or bucket copy | Nothing usable | Keys and content encrypted; KEKs live outside the database |
| Malicious admin | Propose a rule for themselves | Quorum approval, immediate alert (`SineteRuleChanged`), ledger record |
| Curious auditor | Read other people's sessions | Second-person approval to open content; every read is recorded |
| Database superuser | Edit or delete history | The chain breaks, and TSA-stamped checkpoints in S3 Object Lock expose the divergence |
| One Shamir custodian | Nothing alone | Threshold m-of-n; a wrong share resets the unseal attempt and is logged |
| Kubernetes namespace admin | Read the Secrets (sealed KEK file, mTLS keys, DB URLs), exec into pods | The sealed file is useless without the shares; a running vault's KEK is only in its memory (see residual risks) |

## Components built so far, by STRIDE

### Internal mTLS PKI (`sinete_core::pki`)

ECDSA P-256 internal CA (path length 0) issues 24 h leaves with one SPIFFE-
style identity URI (`spiffe://sinete/vault|edge|console|operator`); TLS 1.3
only; peers are accepted only with an expected identity; leaves are re-read
from disk on rotation.

| | Threat | Mitigation | Residual |
|---|---|---|---|
| S | A pod or host on the network poses as the edge or the console | Client certificate from the internal CA with exactly one Sinete identity; per-RPC allow list in the vault (`sinete_vault::server::authorize`) | Whoever holds the internal CA key can mint any identity, including `operator` |
| T | Traffic altered between processes | TLS 1.3, both sides authenticated | — |
| R | A process denies a call | Calls that matter are ledger events | — |
| I | Eavesdropping inside the cluster | TLS 1.3 | The custody console can serve native TLS (`console.tls`); behind a proxy it listens on loopback or the pod network in plain HTTP (custody chart README) |
| D | Expired leaf stops the system | 24 h leaves, rotation without restart | Rotation tooling (`sinete init`, renewal job) is not built yet; a missed renewal stops traffic within a day |
| E | The edge calls `VaultAdmin` | `VaultAdmin` paths allowed only for `operator` | An `operator` leaf is as powerful as the CA key that issued it; its lifetime and storage are operational controls |

### Sealed KEK with Shamir (`sinete_core::sealed_kek`, `shamir`, `sinete_vault::kek`)

The KEK keyring is one AES-256-GCM ciphertext in a file whose key derives
from a 32-byte secret split m-of-n; the vault starts sealed (`/readyz` 503)
until custodians submit shares through `VaultAdmin.Unseal`; the unseal is a
ledger event, and an unseal that cannot be recorded seals again.

| | Threat | Mitigation | Residual |
|---|---|---|---|
| S | Someone submits shares as a custodian | `VaultAdmin` only over mTLS with the operator identity | The vault does not know *which* custodian sent a share; that is in the operator's process, not in the ledger |
| T | Header or keyring altered, version removed | Header bound as AAD; tampering fails to open | Replacing the file with an *older* sealed file of the same split is not detected by the file (documented); the database records which KEK version each envelope needs |
| R | An unseal nobody admits to | `ProcessStarted phase=unsealed` in the ledger, fail closed | — |
| I | Shares or secret leak through logs or memory | Redacted `Debug`, zeroized buffers; secret exists only between the last share and the opening | While unsealed the KEK is in vault memory: a root compromise of a vault node reads it (out of scope for 1.0) |
| D | Wrong shares lock the vault | A wrong share resets the attempt; the vault stays sealed but serves health | Each vault replica must be unsealed separately, after every restart: availability depends on custodians being reachable |
| E | — | — | — |

### Edge: device mTLS and session token (`sinete_portal::identity`, `signer`)

The optional Edge process authenticates an outer TLS client with a device
certificate (`urn:sinete:device:<id>`) and a session token. The Vault checks
the token, active user, application, host, certificate version and portal
grant for each TLS signature. Edge's ALPN route is dormant for native use
and the Custody chart leaves it disabled by default.

| | Threat | Mitigation | Residual |
|---|---|---|---|
| S | Another PC poses as a device; a stolen token is replayed | Two independent proofs (device certificate and token); the vault verifies the token itself | A token stolen together with the device key works until revoked or expired. Device revocation relies on the CRL files configured in the edge (`device_crls`) |
| T | Requests altered after the policy decision | Each forwarded request is recorded (ledger, encrypted body) before it is forwarded; fail closed. The one thing that can reach a portal earlier is the TLS handshake that finds out whether it asks for a client certificate: it carries no request data, its answer is cached per application and host for ten minutes, and each device is limited in concurrent and per-minute handshakes | The edge sees and could alter traffic in clear: a compromised edge can change what is sent within a session it legitimately opened |
| R | A user denies a request | Metadata in the ledger, bodies encrypted in S3, credentials hashed | — |
| I | Recorded bodies contain credentials and personal data | Per-session DEK, AES-256-GCM, object key and header as AAD; cookies and authorization headers stored as SHA-256 | The company CA key is a file in the edge (development only, `ca.rs`); with it an attacker can impersonate portals to PCs that trust the CA |
| D | Floods of tunnels or large bodies | Body limits (413), vault timeouts, `Sign` never retried; HPA | No per-user rate limit on the edge yet |
| E | A PC reaches portals outside the policy | Only listed hosts are tunneled with a certificate; observation mode records unlisted hosts without one | Observation mode tunnels unlisted hosts of the observed domains (no certificate) |

### Windows native certificates and Vault signing

```text
Windows browser (CNG KSP) ── per-user pipe ──▶ agent ── HTTPS ──▶ gateway ── mTLS ──▶ Vault
```

The Vault checks the organization switch, device release, live provider
session and the applicable certificate grant. A successful signature
requires the ledger transaction to commit. The ledger records the person,
device, certificate version, scheme, digest hash and time, plus any program
claim from the agent.

| | Threat | Mitigation | Residual |
|---|---|---|---|
| T/E | A bug in the KSP DLL affects the browser process that loads it | The CNG provider forwards supported RSA digest requests over the pipe and holds no certificate private key | The DLL runs with the browser's privileges. A provider fault can disrupt or compromise that process |
| S | Another process connects to the named pipe or claims to be a browser | The pipe rejects remote clients and its ACL allows the user and LocalSystem. The agent checks the peer's user and uses the executable name and verified publisher to classify browsers | A process under the same user can invoke the OS signing API. Publisher and executable identity do not establish what a site asked to sign |
| E | A local program requests signatures after a user approves one | Verified browsers get a ten-minute window per certificate and browser identity. Other programs prompt each time. Denial, timeout and session end close access. The Vault independently checks the grant's SSO confirmation | An approved browser can request further signatures inside its window. The agent and Vault receive a digest without the destination site |
| S/T | A bearer token is stolen or a native request is modified or replayed | Each request is bound to its route and fields, the session token hash, the device id, a timestamp and a random nonce by the paired P-256 key. The Vault checks freshness and consumes the nonce in Postgres | Alpha.9 stores the device key in a user-readable file. Malware with both the key and a live token can make fresh requests |
| D | An authorized signer or an HTTP flood exhausts service capacity | Signature limits are 60 per minute and 2,000 per UTC day for each person and certificate, and for each person and device. The native routes also share HTTP request limits per address and per device | An authorized caller can consume its allowance and delay legitimate work |
| T/E | A tampered installer or DLL runs with elevated or browser privileges | Obtain the MSI from the official release and verify its SHA-256 against the published checksums before approving elevation | Alpha.9 ships without Authenticode signatures. Expect a SmartScreen warning. The checksum depends on the integrity of the release channel, and managed Windows policy may block execution |

### Console: browser security, OIDC and quorum (`sinete_site`, `sinete_vault`)

Server-side sessions (`__Host-` cookie, strict CSP), exact `Origin` and
`Sec-Fetch-Site` checks on browser writes, OIDC with PKCE and MFA verified
from the signed identity token (policy in the next section). Approval of A1
usage proposals needs a quorum of administrators' passkey assertions over the
canonical change bytes; the vault verifies them again.

The console holds no login code (plan 0003, slice L11). Sign-in, the callback,
step-up, sign-out, user disabling, passkey registration and device pairing are
served by the Vault, and the console has no route for them or for the removed
local passkey login (`/claim`, `/auth/enroll/*`, `/auth/login/*`,
`/admin/invites*`). `local_login_disabled_when_sso_only` is therefore a
statement about the router, not a setting: the test
`the_moved_and_removed_paths_have_no_route_in_the_console` asserts that no such
route exists, and `crates/sinete/tests/boundaries.rs` asserts that the console
names no JWT library and builds no OIDC client. The console reads sessions from
the Vault; it still holds a database role that can write the login tables until
the contract release.

The workspace console (`sinete_console`) was removed (ADR 0015). Its CSRF
synchronizer token, idle session timeout, password and TOTP login with the
per-account rate limit, generic quorum approval of rule, certificate and
content-access changes, group management and content access are **no longer
present**. The vault still verifies quorum for those change kinds, but no
console submits them.

| | Threat | Mitigation | Residual |
|---|---|---|---|
| S | Phished credentials; rogue IdP | No password login. Require MFA from the configured issuer. Bind approval passkeys to the console origin | The custody console has no login rate limit of its own; it relies on the IdP |
| T | A change altered between approval and application | Approvals sign SHA-256 of the canonical bytes; the vault re-verifies the quorum and the base version | — |
| R | An admin denies approving | Each approval is a WebAuthn signature stored and recorded | — |
| I | Session theft, XSS, cross-site writes | `HttpOnly`/`Secure`/`SameSite=Strict`, session id hashed at rest, CSP without inline script, exact `Origin` and `Sec-Fetch-Site` checks (`crates/sinete-site/src/http.rs`, `auth.rs`; the cookie is set by `crates/sinete-vault/src/login/session.rs`) | No CSRF synchronizer token and no idle session timeout: a session lives until its absolute expiry |
| D | Login brute force locks users out | Sign-in is delegated to the OIDC provider | The old per-account window is gone |
| E | A compromised console grants itself admin power | The vault checks admin membership and passkeys itself | The Vault, not the console, registers approval passkeys, and a registered passkey counts toward a quorum only after an applied quorum change (plan 0003, slice L10). Until the contract release the console's database role can still write the login and registry tables, so a console compromise with that role can add a passkey row; it does not count without the quorum change. Local admin groups (`20261128000030_vault_reads_console_admins.sql`) are read by the vault and managed by `sinete quorum-member` under the owner credential; until the contract release the console's database role can still edit group membership, set `admin` on a group and set `enabled` on a user at the SQL level, so a console compromise can change who counts among holders of counting passkeys (`threat-model-v2.md`, T-sso-3) |

### Custody Console: OIDC policy (`sinete_site`)

In alpha.3, a Custody installation can activate a policy for one OIDC
client. The IdP is inside the authorization trust boundary for user identity,
admission, administrator and auditor role claims, and MFA evidence. The
deployment operator and database schema owner are inside the policy
activation boundary. Starting with alpha.4, an operator can explicitly
trust an admitted provider session for privileged roles. A compromised
session carrying the permitted role can then administer the installation
for the session lifetime. Verified MFA for certificate use and passkey
quorum for rule publication keep their independent checks.

| | Threat | Mitigation | Residual |
|---|---|---|---|
| S | Rogue issuer, callback injection or account substitution | Verified HTTPS discovery with exact issuer and same-origin endpoints, Authorization Code with PKCE S256, browser-bound state, nonce and ID token verification. Reauthentication must return the signed-in issuer and subject | A compromised IdP can assert allowed claims and impersonate subjects |
| T | File replacement, stale Vault replica or policy rollback | The Vault binds to the active database registration when it builds its OIDC client and keeps it, so a replica that started before an activation serves no login until restarted. Activation advances the revision and revokes sessions, dependent grants and pending logins atomically. Vault checks the active registration when authorizing A1 mutations | An operator with schema-owner credentials can change policy or the database. Disaster recovery from an old backup also restores the older database state |
| R | An operator denies changing the active policy | Activation and its ledger record commit together | Operator attribution comes from the operator identity supplied at activation and the controls on access to migration credentials |
| D | Discovery failure, wrong organization name or invalid claim mapping blocks sign-in | Keep the exact stored organization name and a known-good policy. Activate recovered policy at a higher revision and restart the Vault | New sign-ins and reauthentication depend on IdP availability and correct configuration |
| E | A provider session or forged MFA class unlocks protected actions | Separate admission and role mappings. First administrator bootstrap and protected role use require a signed accepted `acr` and recent `auth_time`. Privilege expires and the Vault rechecks it for inventory writes | The IdP must reserve each accepted `acr` for real MFA. At revision zero no policy is active and there is no sign-in |

### Ledger checkpoints with TSA and S3 Object Lock (`sinete_tasks::checkpoint`, `verify`)

Every few minutes the console verifies the new entries as a chain, builds an
RFC 6962 Merkle tree, signs the statement (ECDSA P-256), stamps it with an
RFC 3161 TSA (token verified), stores it and uploads it to S3 with Object
Lock in compliance mode. `verify` re-checks chain, checkpoints and tokens
from the database or an exported bundle.

| | Threat | Mitigation | Residual |
|---|---|---|---|
| S | Forged checkpoints | Signature by the checkpoint key and TSA token | **The checkpoint key is held in console memory** (`LocalP256Signer`); a console compromise can sign checkpoints over a rewritten chain. The TSA time and the S3 copies of earlier checkpoints still bound the rewrite to entries after the last uploaded checkpoint |
| T | Database superuser rewrites history | Chain hashes, contiguous checkpoints, S3 Object Lock (compliance) | Entries after the last checkpoint (minutes) are only protected by the chain itself |
| R | — | Timestamps from an independent TSA | TSA certificate revocation is not checked |
| I | — | Checkpoints hold hashes only | — |
| D | TSA or S3 down | Retries; uploads recorded when done | While down, the unanchored window grows (alerts `SineteCheckpointStale`) |
| E | — | — | — |

### OTLP export (`sinete_tasks::export`, `mask`)

One OTLP log record per ledger entry, at least once, cursor per destination,
masking per destination (CPF, CNPJ, user names in paths); `sinete.ledger.*`
never masked.

| | Threat | Mitigation | Residual |
|---|---|---|---|
| S | A fake collector receives the export | HTTPS with configured roots; optional client identity (mTLS) | — |
| T | Records altered in the SIEM | Records carry chain, sequence and hash, verifiable against the ledger | Masked records cannot be re-hashed; they are matched by sequence and hash only |
| R | — | — | — |
| I | Personal data reaches a third-party SOC | Masking profiles (`standard` by default, `strict` available) | Pattern-based masking: names and e-mails in free-text attributes are not detected |
| D | Collector down | Cursor waits; outbox pruned only when all destinations acknowledged | The outbox grows in Postgres while a destination is down |
| E | — | — | — |

### Kubernetes deployment (`deploy/helm/sinete-custody`)

Non-root pods with a runtime-default seccomp profile, no service account
tokens, NetworkPolicies with explicit flows, secrets as files from existing
Secrets. The workspace chart (`deploy/helm/sinete`), with its CloudNativePG
cluster and synchronous standby, was removed (ADR 0015) and those
mitigations are no longer present: the custody chart expects an
operator-provided PostgreSQL.

Residual: a namespace administrator can read every mounted Secret and exec
into pods; node-level compromise of a vault node reads the unsealed KEK;
kubelet probes and `kubectl port-forward` bypass NetworkPolicies; the
migration owner role must be kept out of every running pod (no migration Job
yet).

## Residual risks to resolve before 1.0

1. **Console-managed admin identities.** Passkey enrolment now needs the
   existing quorum or the owner (plan 0003, slice L10), so a console compromise
   cannot make a new passkey count. Until the contract release the console's
   database role can still edit admin group membership and `enabled`, and so
   change who counts among holders of counting passkeys; that closes with the
   contract migrations (K2).
2. **Checkpoint key in console memory.** Move the signer to the vault or an
   HSM/KMS (`CheckpointSigner` is already a trait).
3. **Company CA key in the edge.** Move leaf issuance to the vault or an HSM
   (`LeafIssuer` is already a trait).
4. **Internal CA key custody and `operator` leaves.** Define where the CA key
   lives after `sinete init`, how short `operator` leaves are, and record who
   requested each.
5. **Session token backend.** The production `SessionVerifier` (shared with
   the console's sessions) is not wired yet; until it is, the token proof is
   only as strong as its implementation.
6. **Unsealing at scale.** Every vault replica and restart needs the
   custodians; consider auto-unseal through a KMS as an opt-in.
7. **Console TLS inside the cluster.** Serve TLS in the console, or require
   encrypted pod networking.
8. **Metrics.** No `/metrics`: certificate expiry, export lag and checkpoint
   age are inferred by the collector or from logs.
9. **Recorded paths.** The ledger keeps the path of every request verbatim,
   segment by segment (without the query string, fragment and path
   parameters). A portal that puts an identifier in a path segment, such as a
   taxpayer number or a document key, has it recorded in clear in the ledger,
   which is not encrypted per field. Recording the path as is a product
   decision; the only reduction is the cut at 2048 bytes. Pack authors and
   operators should treat the ledger as holding what the portal puts in URLs.
   Events of a third-party pass-through host carry `passthrough_for`, so the
   audit can tell a captcha host from the application's own host.
## Out of scope for 1.0

- A3 certificates on tokens or smart cards (the key cannot leave the hardware).
- A compromised vault host with root access; mitigated later by enclaves.
- Portals that authenticate certificates in the web page instead of TLS
  client authentication (for example the Mexican SAT e.firma), see
  `docs/packs.md`.
