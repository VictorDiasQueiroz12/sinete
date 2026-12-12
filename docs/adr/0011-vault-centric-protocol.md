# 11. The Vault is the product, and it speaks a public protocol

Status: proposed

[ADR 0016](0016-native-first-vault-boundary.md) reconciles this alpha.5
proposal with native signing and gives the proposed replacement direction
for portal access, public HTTPS, and client authorization. Do not read the
portal tunnel or DPoP below as shipped or required by the native flow.

Checked against: v0.1.0-alpha.5. Decisions taken 2026-12-05/06 by the owner
(P1, P2, P3) and delegated to the architecture work (A1, A2, A3); the A
decisions are reversible until implemented. Revised on 2026-12-06 after an
independent review (decision record part B, cited as B<n>). Extends ADR 0002.

Decisions cited as P<n>, A<n>, B<n> and C<n> are in the [decision record](../plans/0000-decision-record.md).

## Context

At v0.1.0-alpha.5 the product is spread over three processes that trust each
other through mutual TLS and a private gRPC API:

- The edge accepts the PC agent on a TLS listener that asks for a device
  certificate from an operator-supplied "device CA", with ALPN
  `sinete-edge`. The verifier allows unauthenticated clients and the
  proxy answers every `CONNECT` without a valid device certificate with
  `403` (`crates/sinete-edge/src/identity.rs:205-216`,
  `crates/sinete-edge/src/proxy/mod.rs:7-8`).
- The agent sends `CONNECT host:port` with `Proxy-Authorization: Bearer
  sat.…` (`crates/sinete-edge/src/identity.rs:410-420`,
  `crates/sinete-edge/src/proxy/mod.rs:11-16`).
- The edge and the console reach the Vault over gRPC with mTLS. An allow list
  maps a peer identity to a method
  (`crates/sinete-vault/src/server.rs:259-273`). The methods of the `Vault`
  service are `ListAllowedCertificates`, `Sign` and `ApplySignedChange`
  (`proto/sinete/vault.proto:11,25,37`). A second service, `VaultAdmin`
  (`SealStatus`, `Unseal`, `ImportPkcs12`, `RevokeCertificate`, `RotateKek`,
  `proto/sinete/vault.proto:120-135`), is allowed only to the peer with
  the operator identity (`server.rs:259-273`).
- The `sat.` token is a bearer secret. The Vault stores its SHA-256 and looks
  it up with the device id (`crates/sinete-vault/src/custody/agent.rs:497-531`).
  The request context (`host`, `source_ip`, `device_attested`) is asserted by
  the edge (`proto/sinete/vault.proto:40-48`).
  Anyone who holds the token and a device certificate can use it. The token
  is not bound to a key held by the app.
- The admin site is the only place that logs people in, pairs devices and
  collects approvals. It writes to the database itself
  (`crates/sinete-custody-console/src/device_pair.rs:66-135`, only 120-135
  re-read; `crates/sinete-custody-console/src/review.rs:28-36`). There is no document
  that lets someone else write a site or an agent.

There is no protocol a third party can implement. The agent depends on
private behaviour of two processes. Moving to many tenants (P4), many Sinetes
per PC (P3) and simple setup (P6) is hard while the real interface is
mutual-TLS gRPC between processes we deploy together.

## Decision

1. The Vault is the product and the centre (P1). It exposes one public
   protocol, with no version,, defined in `docs/protocol/protocol.md`. Everything else is a
   client of it.
2. The Vault enforces external SSO (OpenID Connect) itself (P1). Clients do
   not talk to the identity provider on their own account. A client sends the
   person to the Vault, and the Vault verifies the tenant's provider.
3. The admin site is a replaceable client with no power of its own (P2). It
   has no database access and no key. Ryro ships one. Another may be written
   from the protocol document.
4. The desktop agent talks only to the Vault (P3). It holds one profile per
   Vault URL ("Sinete"): a device key, a session and an isolated browser
   profile each.
5. The portal connection is always opened by the exposed part of the Vault;
   the signature comes from a key provider (A1). "The agent connects to the
   portal itself" is out of v1.
6. The protocol is plain HTTPS on one origin: HTTP for the API and WebSocket
   for the portal tunnel (A2). There is no custom ALPN and no client
   certificate at the edge. Public TLS belongs to the platform. The code does
   not do ACME.
7. Tokens are sender-constrained with DPoP (RFC 9449), using a key the app
   generates and keeps in the OS keystore (A3). Device certificates and the
   device CA go away. Sites use authorization code with PKCE (RFC 7636). The
   agent uses the device authorization grant (RFC 8628). A discovery document
   modelled on RFC 8414 describes the Vault. Admin actions use WebAuthn
   passkeys and quorum.
8. Wording of A4 (B1). The exposed part holds no certificate private key, no
   KEK and no long-lived secret, with two exceptions: the optional listener TLS
   key, when the Vault terminates public TLS itself on a VPS, and the
   restricted database credential if the B17 fallback is ever used. It does
   hold short-lived leaf keys for the
   inner TLS and session state. The key part has the database credentials;
   the exposed part has none and sends ledger events and recorded content to
   the key part over the socket (B17).
9. No trust in one caller (B6). The exposed part is a single peer on the
   socket, so authorization never rests on the peer. The key part validates
   access tokens and DPoP proofs itself. Admin changes are authorized only
   by WebAuthn assertions over canonical, tenant-bound change bytes. A
   compromised exposed part can still misuse live sessions; this is a
   residual risk.
10. Certificates and content. One CA per tenant, its key in the key part,
    wrapped by the tenant KEK. The exposed part generates leaf keys and asks
    for short-lived leaf certificates for hosts of the tenant's active
    applications. The agent pins the CA public key at pairing, in the
    isolated browser profile only (B2). Recorded bodies are encrypted to a
    per-tenant public key whose private half stays in the key part (B3).
    PKCS#12 imports are encrypted by the client to an import public key of
    the key part (HPKE, RFC 9180) (B4). The key part never signs a
    caller-supplied digest for TLS client authentication (B5).
11. Login and setup. The device grant has no `verification_uri_complete`;
    approval needs a fresh SSO login and a new device has no certificate
    access until a rule or an admin names it (B9). Enrolling a passkey after
    setup needs the existing quorum (B7). A setup token is
    mandatory (B8). It authorizes only the setup calls, is valid for 24 hours
    and dies at `setup/complete` or at expiry. Whoever holds it is the root of
    trust for a new tenant, and setup completes only through an SSO login whose
    verified claim matches the first administrator's e-mail address (or
    domain) named at creation (ADR 0014). Emergency access lasts 30 minutes and cannot use
    certificates (B13).
12. Edges of the protocol. Every discovery endpoint is on the tenant origin
    (B12). A host that names no tenant, a suspended tenant and a deleted tenant all
    give the same generic `503` to anonymous callers; a suspended tenant gives
    `403` `tenant_suspended` to authenticated ones (B11). Tunnels are
    authenticated at the upgrade and the Vault closes them on revocation or
    session end, not on access-token expiry (B15). Portal host matching is
    exact (B16). The service operator API is outside the tenant protocol
    (B10, ADR 0014); in SaaS the operator is also the platform
    administrator, so "cannot read tenant data" is a property of that API
    and of customer-held KEKs, not of the platform.

## What changes in the code

| Today | After |
|---|---|
| gRPC over mTLS between processes is the real API | HTTPS and WebSocket on one origin is the public API; internal calls between the two Vault parts (A4) are not public |
| Device certificate and device CA | DPoP key per app profile |
| `sat.` bearer token | DPoP-bound access token plus rotating refresh token |
| `/agent/pair/start`, `/agent/pair/token` on the console | device authorization grant on the Vault |
| Console talks to the database and the Vault | Site talks only to the protocol |
| ALPN `sinete-edge`, `CONNECT` over the device-cert TLS | WebSocket tunnel on the public origin |
| `VaultAdmin` over mTLS to the operator peer | Proposed: `RevokeCertificate` becomes `POST /api/admin/certificates/{id}/revoke`; `ImportPkcs12` becomes the encrypted import of protocol 7.1; `Unseal` and `RotateKek` stay local to the key part (`sinete` CLI). Not decided in detail |
| Console database writes | Key part only; the site and the exposed part have no database access |

`sinete-proto` becomes the home of the public protocol (A11). It is
Apache-2.0 on `main` by P5 (ADR 0010, the CLA and the relicense are merged;
the alpha.5 branch is being merged into `main` in pull request 14). At the
alpha.5 tag it is AGPL-3.0-only (`crates/sinete-proto/Cargo.toml:4`); ADR 0007
is the licensing ADR at that tag.

## Consequences

- A client needs only the Vault URL. That serves P6.
- The agent loses the ability to reach a portal on its own. A portal that
  accepts only requests from the user's own IP address will see the Vault's
  address instead. Unverified: whether any target portal does this.
- The tunnel makes the Vault carry the portal traffic of every connected
  person. Capacity, limits and cost move to the server (see the tunnel
  section of the protocol).
- The browser TLS is terminated by the exposed part, as today
  (`crates/sinete-edge/src/proxy/mod.rs:7-20`), with short-lived leaf
  certificates from the tenant CA held by the key part. The agent must pin
  that CA in its isolated browser profile. Needs design.
- Residual risks, stated plainly: a compromised exposed part can misuse live
  sessions and leaf keys until they expire; for TLS 1.3 the key part cannot
  verify the portal host it signs for; a substituted import key served
  before the first client check would expose an upload.
- DPoP and the WebSocket tunnel are design only. Nothing in v0.1.0-alpha.5
  implements them.
- ADR 0002 said the exporter and tasks run in the console. The Vault now owns
  them (A6, A11).

## Alternatives considered

- Keep gRPC with mTLS as the public API. Rejected: it needs custom ALPN or
  client certificates at the edge, which fight Ingress, Gateway and stock
  proxies (A2).
- Let the agent open the portal connection and ask the Vault only for
  signatures. Rejected for v1 (A1): the Vault could not record the session
  or fail closed on a recorder error, which the edge does today
  (`crates/sinete-edge/src/proxy/mod.rs:7-25`).
- Keep bearer tokens. Rejected (A3): a stolen token is enough.

## Open questions

- What `sinete-proto` holds once the public API is JSON over HTTP: an OpenAPI
  file, JSON Schemas, generated types, or protobuf messages with JSON
  mapping. (The licensing question is closed: B22.)
- The decision record says device certificates go away. The code binds the
  paired credential to a device certificate
  (`crates/sinete-custody-console/src/device_pair.rs:1-2`) and the agent reads
  `device_cert` and `device_key` from a file
  (`crates/sinete-agent/src/portal/config.rs:34-35`, as reported by the code
  code survey; not opened for this ADR). Migration for existing alpha installs is
  not decided.
- The decision record says "no client certificate at the edge". The custody
  console still calls the Vault over HTTPS with a client certificate
  (reported by the console survey, `custody_gateway.rs:15-27`; not opened).
  That call must move to the protocol or to the internal channel.
- What the agent's local proxy looks like (system proxy, a PAC file, or a
  browser flag) is not decided. It decides how the browser reaches the
  tunnel.
- How the tenant CA pin is installed in the isolated browser profile on
  macOS, Linux and Windows, and whether browsers enforce its name
  constraint (protocol 8.5). Prototype. The agent today pins with
  `--ignore-certificate-errors-spki-list`, which "does not check that the key
  signed the chain, nor the host name"
  (`crates/sinete-agent/src/portal/browser.rs:187-193`, read; the switch
  constant is at `:51`). A name constraint on the tenant CA is
  therefore a control only after the agent installs the CA as a trust anchor
  of the isolated profile.
- Whether the Vault may be asked to proxy portals that restrict by source
  address (see Consequences).
- (Closed 2026-12-06, decision record P8.) The public protocol has no
  version: no prefix, no media type, no negotiation. Clients must be current.

## Unverified

- That a Brazilian portal accepts connections coming from a data-centre
  address.
- That browsers accept a per-tenant CA installed in an isolated profile on
  all three desktop systems without a system-wide trust change.
- That the WebSocket tunnel can carry the throughput of portal downloads
  within the default limits (`crates/sinete-edge/src/config.rs:49,53` give
  16 MiB for request bodies and 8 MiB for recorded responses today).
- That a DPoP-bound access token can be checked cheaply enough on every
  tunnel upgrade, now by the key part. No measurement exists.
- That ledger and recording traffic through the socket to the key part has
  enough throughput (B17). If not, the fallback is a restricted insert-only
  role for the exposed part.
- Whether rustls gives the key part the bytes it needs to build the TLS 1.3
  `CertificateVerify` input and to parse TLS 1.2 handshake messages (B5).
  Until proven, the digest oracle stays an open risk.
- The text of ADRs 0001 to 0009 was only read in part (0002 and 0006).
  Lines cited in this ADR without a code survey mark were read in the alpha.5
  checkout during the revision of 2026-12-06; `device_pair.rs:120-135` and
  `agent.rs:497-531` were read, `device_pair.rs:66-119` was not, `custody_gateway.rs` and `config.rs:34-35`
  of the agent were not.
