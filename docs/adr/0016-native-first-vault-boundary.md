# 16. Native signing, the Vault client boundary, and public HTTPS

Status: proposed; approval requires the [sign-off below](#sign-off).

Decision for [#140](https://github.com/ryro-hq/sinete/issues/140), tracked by
[#135](https://github.com/ryro-hq/sinete/issues/135). As-built baseline:
[`main` at `b53948d` (`v0.1.0-alpha.9`)](https://github.com/ryro-hq/sinete/tree/b53948d2922958adca6a9d6080415bc7b055b73b).
This is a source baseline, not evidence of a published installer, a production
deployment, or a completed Windows pilot. This ADR changes no transport,
configuration, client, or database.

On acceptance, this supersedes the conflicting portal-first, transport and
client assumptions in ADRs 0001 and 0011–0014 and the retirement question
in plan 0006. It does not approve the rest of those proposals as runtime
behavior.

## As built

The Vault owns login and certificate use. A device joins by entering the Vault
URL and completing browser pairing with SSO. An administrator releases the
device and separately enables native use and grants access to a certificate.
The alpha.9 Windows provider exposes eligible certificate identities through
the system store. The application connects to its destination itself. The
provider hands a digest to the agent, which requests the signature from the
Vault over the installation's normal HTTPS origin. macOS native support is
not a shipped capability at this baseline.

```text
Browser: Console pages, Vault login and A1 upload ----+
                                                      | HTTPS
Windows app -> OS provider -> agent: list/sign -------+
                              also discovery/pairing  |
                                                      v
Bundled NGINX [trusted public TLS terminator; one configured public origin]
  |-- private TLS --> Console [site; still has Postgres and audit access]
  |                    `-- private mTLS --> Vault for session facts and select operations
  `-- private mTLS --> Vault [single configured installation/organization;
                             verifies login and signing policy, uses A1 keys]
                        |-- upstream OIDC --> configured IdP
                        `-- Postgres [append to custody chain and commit]
                              `-- only then may Vault return a native signature

Import: Vault-served browser form -> NGINX -> Vault (PFX and password).
Third-party API client: no supported public contract yet.
Legacy when enabled: NGINX passes custom ALPN through to Edge (device mTLS);
                     Edge connects to the portal and calls Vault over private gRPC/mTLS.
```

The gateway admits the configured authority; sign requests use the
organization of the Vault-validated session, not a client-selected tenant.
Organization IDs in the database and the custody chain `main` are not a
shared-tenant isolation boundary. The upload is routed to the Vault, not the
Console. The Console helps obtain the import grant; the browser form, NGINX
and Vault can see the upload, and the same-origin browser UI is in the trust
boundary. TLS between processes does not hide the upload from NGINX.

The agent no longer has a portal launcher or tunnel client. The chart defaults
`agent.enabled` to false; enabling it today also deploys Edge and supplies
portal discovery settings and device CA material. Native list/sign do not
use that tunnel or authenticate with its device certificate. See the
[gateway routes](../../deploy/custody-gateway/default.conf.template),
[chart runtime](../../deploy/helm/sinete-custody/templates/runtime.yaml),
[native proof](../../crates/sinete-vault/src/custody/native/proof.rs),
[signing transaction](../../crates/sinete-vault/src/custody/native/sign.rs)
and [alpha.9 upgrade notes](../upgrade.md#010-alpha8-to-010-alpha9).

## Decision

### Native signing is the default flow

The default is the OS certificate picker in a compatible application,
backed by an explicit native grant and a Vault signature. Default *flow*
does not mean native use is enabled by default for an organization.
Keep server-side custody and authorization, URL-based onboarding, and no
portal launcher. Retire the legacy Edge/ALPN **deployment** at the qualified
cutover below. Do not carry its tunnel into the new front door.

| Mode | What can be authorized | What the audit can establish |
|---|---|---|
| Native, current and target | The Vault checks the live session, the proof of the paired and released device, the organization's native-use switch, the certificate and grant revision, the grant's required assurance, allowed scheme and signing limits. It cannot enforce a destination or program allowlist from those inputs. | The authenticated identity and device requested an authorized signature under a certificate version and grant revision. The event records the scheme, a hash of the digest and time, and labels any program information as a claim. It establishes no host, document, successful TLS handshake, portal action or user intent. |
| Legacy broker, current only when enabled | Edge authenticates the device and checks the requested application host, connects to the upstream and verifies its TLS identity. Vault decides certificate use based on the session, portal grant and context from the trusted Edge over private mTLS; it does not infer the destination from the digest. | Vault records the signing decision, and Edge records request/session metadata at its own boundary. These records depend on the integrity of Edge. They are not browser activity outside the proxy, a transcript, or evidence of a business action. |
| Future portal broker, not approved here | A separate feature may enforce an allowlist only if its trusted connector controls the upstream connection and the broker's signing path is bound to verified context. It must state separately what the connector and key process can verify. | Separate event types and evidence for the observed destination and the configured metadata. A new ADR must define the trust, privacy, retention and fail-closed recording policy before making any portal attestation claim. |

Native mode intentionally accepts an opaque digest: a valid signature can be
used outside TLS. A local prompt or an agent-supplied program name does not
change that. A malformed or unauthenticated request need not create an
attributed ledger event. Do not relabel native events as portal use or
automatically turn portal rules into broader native grants. A future portal
broker needs a named client and a separate contract, including how to prevent
bypass through native access for certificates that must remain portal-restricted.
Keep ADR 0013's separation of pack, key provider and connector where
applicable. Its structured TLS input and portal restrictions apply to a
proposed broker, not to the native digest operation. Connector or A3 work is
not required for the native contract.

### One product-owned HTTPS boundary

`sinete front` is the target TLS terminator in Compose, Kubernetes and
standalone installations. A direct listener is sufficient. The supported
platform exception is **L4 forwarding only** (a TCP load balancer or a
passthrough `TLSRoute`); the client TLS session still ends in `front`. Do not
ship a platform-terminated `HTTPRoute`, a second bundled HTTP gateway, a
public Vault listener, or a switch between ingress implementations. The
platform still issues, renews and mounts the TLS material; Sinete does not
run ACME.

`front` owns the typed method/path fence, request limits and header policy.
It holds the public TLS identity and private transport credentials, not a
custody key, KEK, import decryption key or database credential. Private mTLS
authenticates the service hops for the cutover; peer identity cannot
authorize a person's signature. The Vault independently validates the
request and owns key use through `sinete-keys`. Do not require the older Unix
socket proposal or a split deployment to replace NGINX.

```text
Agent / browser for official site / registered third-party client
  | direct or TLS passthrough via a platform L4 forwarder
  v
sinete front [trusted HTTPS terminator; validates canonical public authority]
  |-- private mTLS --> official site [UI; target: no database access]
  |                    `-- Vault client for authorized operations
  `-- private mTLS --> Vault [canonical origin -> tenant; rechecks credential,
                             audience, tenant and current policy; only key process]
                        |-- upstream OIDC --> tenant IdP
                        `-- tenant-scoped Postgres state and ledger [commit]
                              `-- only then release signature / audited result

Target import: authorized client encrypts PFX + password -> front relays only
               ciphertext -> Vault decrypts with the tenant's import key.
```

Tenant selection is from an admitted canonical HTTPS origin over the
authenticated service hop. `front` must not trust caller-supplied forwarding
headers as the public authority; the Vault resolves and checks the origin
against the tenant, credential and resource. An unknown origin never falls
back to another tenant. Start with one tenant per deployment. Keep separately
scoped identity, wrapping keys and ledger as the design direction of ADR 0014.
Shared hosting and tenant-aware storage are gated by
[#145](https://github.com/ryro-hq/sinete/issues/145), not enabled by this ADR.

**Import confidentiality has two stages.** On the ingress-only cutover,
`front` replaces NGINX in the trust boundary and can still read the PFX and
password. This does not make the existing upload a public client operation.
Before offering public client imports or claiming that the terminator cannot
see imports, require client-side authenticated encryption to a tenant-bound
Vault import key (HPKE is the design in ADR 0011). The importing client needs
an authenticated key binding and rotation path that do not rely on a key
supplied only by the terminator. The import UI or executable must also be
trusted independently of a compromised terminator: a terminator that can
replace the upload code can read the material before encryption. The target
confidentiality claim applies to a trusted client using the verified key;
it is not protection from an administrator who controls the privileged Vault.

### Client authority and failures

- **Upstream identity:** the Vault is the OIDC client of the configured IdP.
  It validates the IdP response and maps the identity to local policy. The
  IdP's tokens are not credentials accepted by the Vault's signing API.
- **Browser clients:** keep Vault-hosted login and a secure, origin-scoped
  browser session for the first-party site. For delegated third-party
  clients, the direction is registered clients, exact redirect URIs and
  authorization code with S256 PKCE, with a Vault-issued, scoped credential.
  Neither share the Console cookie nor grant third-party clients a database
  role. The Vault hosts WebAuthn ceremonies on the tenant origin, checks
  canonical tenant-bound changes and enforces quorum where required;
  OIDC alone cannot create new quorum authority.
- **Devices:** the pairing code and poll flow on `main` is not a claim of
  RFC 8628 conformance. The direction for a standardized public device
  flow is RFC 8628, with user approval in the browser, independent admin
  release, and a separate certificate grant. Keep proof-of-possession of
  the enrolled key; require an OS-protected device key before native use
  leaves alpha (plan 0006, H11). The current proof is a custom request
  signature over the route, device, token hash, timestamp, one-time nonce
  and operation fields, using the enrolled key. It is **not RFC 9449
  DPoP**. Evaluate RFC 9449 for sender-constrained public tokens; using it
  would not by itself carry over the signing request's binding to its body.
  Do not remove that binding or the replay, revocation and grant checks
  when changing the client proof.
- **Fail closed:** if the Vault cannot establish current authorization,
  no signature is released. An unavailable IdP means no new upstream login
  or step-up, not elevated or extended access. An already-issued session
  can be used only while it is valid and still meets current policy.
  Emergency repair access, if implemented, cannot sign. For local signing,
  the Vault can calculate a signature before commit, but returns it only
  after the transaction with the ledger event commits. Storage, key or
  audit failure returns no signature; a network failure after commit does
  not undo the event, and signing is not automatically retried. For the
  old Edge all forwarded application requests require the recorder to
  succeed first; response outcomes are recorded after streaming, not
  atomically with the remote action. Any future broker must also define
  its pre-forward audit boundary and handle unknown remote outcomes.
- **Public compatibility:** the public contract is what the release
  documents and passes in black-box conformance, not every route present
  on `main` and not internal gRPC, local IPC, or the protocol draft. One
  current shape per release per P8/P9: no wire version, negotiation, alias
  or fallback. Announce affected releases, clients and operations, with
  the upgrade matrix in [`docs/upgrade.md`](../upgrade.md). Do not promise
  an update hint where a removed shape is only refused as unknown. Keep
  the bytes of existing audit and cryptographic labels unchanged.
  [#148](https://github.com/ryro-hq/sinete/issues/148) starts with discovery
  and one authenticated read, an Apache-2.0 black-box suite and fixtures,
  without AGPL-only client dependencies or privileged access.
  [#142](https://github.com/ryro-hq/sinete/issues/142) moves the history
  operation to the Vault: no audited result before its audit commit. It
  does not claim to remove all Console database access in one slice.

## Front-door disposition, migration and rollback

1. **Revise [#90](https://github.com/ryro-hq/sinete/issues/90) in place.**
   Retain the Rust route fence, header and body limits, private upstream
   authentication, certificate reload and security review. For
   [#133](https://github.com/ryro-hq/sinete/pull/133) open question 18, drop
   custom ALPN splicing, tunnel/heartbeat work and the older portal agent
   compatibility requirement; do not replace them with a WebSocket.
   Replace the tunnel-based pilot gate with the
   [#138](https://github.com/ryro-hq/sinete/issues/138) native Windows
   journey: real deployment over the current gateway, released device,
   picker, signature, corresponding audit event and revocation. Verify
   actual Edge use before retiring it; an installation that still depends
   on it blocks cutover until an explicit migration is agreed. Do not
   treat [#134](https://github.com/ryro-hq/sinete/pull/134) as runtime
   approval or evidence that the pilot passed. Reuse its typed table and
   parity tests after review, rebaseline against native routes, and record
   whether its early test-only start is accepted in #133's gate revision.
2. **Cut the deployment once.** Keep NGINX on the preceding release. On
   the cutover release, switch Helm and Compose to `front` and stop exposing
   Edge/ALPN. Preserve the public origin, certificate validation and
   then-current native wire contract in an ingress-only change. Rehearse
   browser login, import, pairing, list/sign, audit, revocation, TLS reload,
   and refusal of unsupported paths, headers and origins before shipping.
   No NGINX fallback flag or alternate gateway in that release. Roll back
   the image, deployment values, manifests and transport credentials as
   a unit to the preceding compatible release. Prove against its schema
   with expand/contract migration tests; do not restore a stale database
   over a live ledger or assume a destructive contraction is reversible.
3. **Cut the client contract separately.**
   [#141](https://github.com/ryro-hq/sinete/issues/141) removes portal/Edge
   details from native discovery, pairing and deployment. Verify all
   consumers before deleting the device CA material; do not remove the
   device key or proof with it. Verify a supported upgrade with a stored
   profile, or document and test required re-pairing if the binding cannot
   be safely carried forward. Coordinate client/server updates for one
   current contract; no legacy client compatibility branch in the server.
   Client rollback requires a matching server/contract and a valid device
   binding. Preserve certificates, explicit grants and audit history
   across both cuts. Keep required release and prior-state checks in the
   individual implementation PRs.

## Sign-off

Both reviews must be recorded against this ADR revision before acceptance
and before breaking contract work in #141, #142 or #148 is unblocked.
Approval of this ADR does not replace the later implementation security
reviews or the native pilot. Record the reviewer, date and review link here.

| Required review | Reviewer / date / link | Status |
|---|---|---|
| Sinete maintainer: product flow, Edge retirement, topology and cutover | — | Pending |
| Independent reviewer: authority, import confidentiality, audit and rollback boundaries | — | Pending |
