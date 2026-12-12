# 0013. Certificate model: pack, key provider, portal connector

Status: proposed

[ADR 0016](0016-native-first-vault-boundary.md) distinguishes the native
digest operation on `main` from the brokered connector design below. The
structured TLS signing input and portal checks do not apply to native use.

Checked against: v0.1.0-alpha.5.
Web research done on 2026-12-06. Paths are relative to the repo root.

Provenance: the author re-read the code lines cited below as `path:line`
on 2026-12-06 (`signer.rs`, `packs.rs`, `a1.rs` (the `SignatureScheme` enum
and `sign_authorized`), `signing.rs`, `vault.proto`, `custody/agent.rs`,
`upstream.rs`, `device_pair.rs:775`). A citation marked "(from the code survey, not
re-read)" was not opened. This ADR follows decision records A and B
(2026-12-06); part B overrides part A where they differ.

Decisions cited as P<n>, A<n>, B<n> and C<n> are in the [decision record](../plans/0000-decision-record.md).

## Context

Sinete lets a person use a digital certificate on a government portal
without holding the private key. Today that means one thing: a Brazilian A1
certificate, imported into the Vault and used for TLS client authentication
(decisions P7 and A10).

The code mixes three questions that have different answers in different
countries:

1. Which country rules apply (trust anchors, holder fields, portals)?
2. Where does the private key live and who must approve each use?
3. How does the portal ask for the certificate?

This ADR separates them into three axes. Each axis has a Rust interface and
its own data. A certificate is one choice on each axis. Only Brazil, A1 and
A3 are in scope for v1. The other packs stay data.

## Planning constraint: the A1 sunset

Resolution CG ICP-Brasil 211/2024 (31 Oct 2024) ends the A1 and A2
certificate types. The author read the resolution text and verified:
Art. 3 I ("Ficam extintos ... certificado de assinatura dos tipos A1 e A2")
and Art. 10 (DOC-ICP-04 item 1.1.6: A3 and A4 only for natural persons).
Not verified: the dates. Use of A1 is reported until about March 2029
(2 March 2029 in ITI FAQ pages as summarised by search, and in a news
article of 12 Dec 2024); the same summaries conflict on a "fevereiro 2029"
issuance date for legal persons. The article with the dates (Art. 13 per
the summary) and the FAQ pages were not read. Details are in the research
section.

Consequence for planning: A1 imported is a bounded path, not the long-term
one. The A3 paths (remote, device, pkcs11) are the long-term ones, and the
spike below gates the first of them. Treat 2029 as a planning date, not a
verified deadline.

## What the code does today

### Pack (country)

- Packs are TOML files in `packs/<id>/pack.toml`: `br-icp`, `es-fnmt`,
  `eu-eidas`, `mx-sat`, `pt`.
- `Pack` has: `id`, `name`, `locale`, `timezone`, `certificate_profile`,
  `application` list (`crates/sinete-edge/src/packs.rs:109`).
- `CertificateProfile` holds only three ICP-Brasil OIDs, "not used by the
  edge yet" (`packs.rs:72-80`; `packs/br-icp/pack.toml:9-13`).
- `PackApplication` has `id`, `name`, `hosts` (exact), `port`, `status`,
  `sources`, `observe_domains` (`packs.rs:84-104`). `PackStatus` is
  confirmed, active or draft (`packs.rs:58-67`). Draft hosts are skipped when
  the allow list is built (`packs.rs:138-180`, `from_pack`; from the code survey, not
  re-read).
- The EU pack says its profile fields are "documentation" because
  `[certificate_profile]` has only the ICP-Brasil fields
  (`packs/eu-eidas/pack.toml:27-29`). It also says Sinete does not check
  the EU trusted list (`packs/eu-eidas/pack.toml:23-25`).
- The Vault has a second parser for the same file (`crates/sinete-vault/src/custody/agent.rs:50`,
  `:70`; the file is embedded with `include_str!` at `:267`; from the code survey, not
  re-read).
- Nothing in a pack says which key providers or connectors a portal accepts.

### Key provider (where the key lives)

- Only one exists: A1 imported. `LocalA1Vault` opens an envelope with the
  KEK and signs (`crates/sinete-vault/src/a1.rs:69` (from the code survey, not
  re-read); `sign_authorized` at `:201`).
- `sign_authorized` takes a request (context, scheme, 32-byte SHA-256
  digest), the stored certificate and the envelope, plus an `authorize`
  closure that must return true before the key is opened
  (`a1.rs:201-232`). Schemes: RSA PKCS#1 v1.5 SHA-256 and RSA-PSS SHA-256
  only (`a1.rs:39-42`, `:222-225`).
- `sinete-core` has a more general `SigningKey` (RSA, ECDSA P-256) with
  `sign_digest` for several digest sizes (`crates/sinete-core/src/signing.rs:153`,
  `:219`; algorithms at `:17` and `:38` (from the code survey, not re-read)). The custody path does not use it;
  it calls `LocalA1Vault`.
- A3 exists only as an inventory record: `custody.console_a3_inventory` has
  `label` and `reference`, and "no field for a private key, certificate
  password, or device PIN"
  (`crates/sinete-db/migrations/20261128010001_custody.sql:190-201`; from the code survey,
  not re-read).
  Nothing signs with an A3 today. `sinete-pkcs11` is a stub
  (`crates/sinete-pkcs11/src/lib.rs`).
- A1 rows: `custody.vault_a1_inventory` (certificate DER, envelope,
  fingerprint, `version_id`; migration `20261128010001_custody.sql:152-162`;
  from the code survey, not re-read).

### Portal connector (how the portal asks)

- The edge builds a rustls `SigningKey` whose private half is remote:
  `RemoteSigningKey` (`crates/sinete-edge/src/signer.rs:205`). It chooses a
  scheme from what the portal offers, in `SCHEME_PREFERENCE` order
  (`signer.rs:47`, `choose_scheme` at `:226`).
- The trait the edge uses is `RemoteSigner` with `allowed_certificates`,
  `certificate` and `sign` (`signer.rs:183`). `RemoteCertificate` carries the
  chain, key algorithm and the schemes the Vault can sign
  (`signer.rs:115-122`).
- `SignRequest` in the edge carries the handshake `message`; "the signer
  hashes it per scheme" (`signer.rs:126-137`). The Vault's `Sign` RPC takes a
  `digest` and an `algorithm` string (`proto/sinete/vault.proto:84-91`),
  and the custody path accepts only a 32-byte SHA-256 digest and the two
  RSA schemes (`crates/sinete-vault/src/custody/agent.rs:309-336`), whatever
  the caller says the digest is a digest of. Unverified: where the edge
  hashes the message for the gRPC call. The
  mismatch matters for ECDSA P-384 (SHA-384) and for PSS with SHA-384/512,
  which the edge prefers (`signer.rs:47-57`) but the custody Vault refuses.
- The upstream connector is `RustlsConnector`: TLS 1.2 and 1.3, client
  certificate in the initial handshake. TLS 1.2 renegotiation is an extension
  point with no implementation; the proxy refuses `CONNECT` to apps marked
  `legacy_tls` (`crates/sinete-edge/src/proxy/upstream.rs:1-20`;
  `crates/sinete-edge/src/apps.rs:79`, from the code survey, not re-read).

### The Sign RPC and `SignPurpose`

- `SignPurpose` has TLS client auth, token and document
  (`proto/sinete/vault.proto:71-76`). The workspace path maps them to
  policy actions (`crates/sinete-vault/src/service.rs:453-464`;
  `crates/sinete-core/src/policy.rs:32-41`; both from the code survey, not re-read).
- The custody path rejects everything but `TlsClientAuth` and any
  `process` field (`custody/agent.rs:309-320`).

### Authorization and ledger today

- Custody checks the usage rule for the user (or the whole organization),
  certificate and application; the version in use is the current one and the
  ledger records it (decisions G10 and G12). Its `confirmation` is `provider_session` or `verified_mfa`.
  For `verified_mfa` the session must have a `use_confirmed_until` in the
  future (`custody/agent.rs:345-366`). The column is
  `oidc_use_confirmed_until` on the agent session
  (`crates/sinete-db/migrations/20261128010005_custody_a1_usage_confirmation.sql:11-14`,
  from the code survey, not re-read),
  and the pairing code sets it to now plus 2 minutes
  (`crates/sinete-custody-console/src/device_pair.rs:775`).
- A denial is a ledger event with a reason (`certificate_version`,
  `mfa_required`, `usage_grant`; `custody/agent.rs:341-364`).
- The custody `Sign` accepts any 32-byte digest as long as the purpose is
  TLS client authentication and the scheme is one of the two RSA ones
  (`custody/agent.rs:309-336`). It does not look at what the digest covers.
  That makes it a signing oracle for a caller that can reach it; B5 below
  closes this.
- A success appends `EventKind::CertificateUsed` with the algorithm, in the
  same transaction, and the signature is returned only after commit
  (`custody/agent.rs:392-400`).

## Decision

### Three axes

A certificate record names one value on each axis.

| Axis | Question | In the v1 data model | Data only or later |
|---|---|---|---|
| Pack | Whose rules? | `br-icp` | `es-fnmt`, `eu-eidas`, `mx-sat`, `pt` (data) |
| Key provider | Where is the key, who approves a use? | `imported` (A1), `remote` (A3 cloud, PSC), `device` (A3 token via agent), `pkcs11` (A3 HSM). All four exist as values from v1; they are implemented in the Brazil order below | CSC API remote signing for eIDAS (later) |
| Portal connector | How does the portal ask? | `tls_client_auth` (initial handshake) | `tls12_renegotiation`, `document_signing` (later) |

Rules:

- The three are independent. A pack never names a key provider. A key
  provider never knows a portal. A connector never reads a key.
- The Brazil delivery order is: A1 imported, A3 cloud, A3 token via the
  agent, A3 HSM (A10). The `device` and `pkcs11` key providers are in the
  data model from v1 but are implemented last; "implemented in v1" is not
  claimed for them.
- Where each trait lives (A11, B19):
  - The `KeyProvider` and `KekProvider` traits, the key and crypto
    primitives, and `SigningInput` stay in `sinete-core`
    (Apache-2.0). `ContentToSign` and its check are in `sinete-keys`
    (see the KeyProvider sketch). Nothing is moved from an Apache-2.0 crate into an AGPL
    crate.
  - `sinete-keys` (AGPL-3.0-only) holds the server-side providers: imported
    PKCS#12 (with `sinete-rc2-ffi`), the KEK slot, remote signing and
    pkcs11. Only `sinete-keys` loads or uses certificate private keys on
    the server.
  - `sinete-packs` (AGPL-3.0-only for now, C14) holds pack data and the parser.
    `sinete-portal` holds connectors.
  - Test helpers such as `LocalKekProvider` stay where the portal tests can
    use them without depending on `sinete-keys`.

Do not confuse two things that share names:

- The `device` and `pkcs11` **key providers** are server-side values of the
  provider axis. `device` is implemented in `sinete-keys` as a relay to the
  agent; `pkcs11` is implemented in `sinete-keys` as an HSM session on the
  server.
- `sinete-ksp` and `sinete-pkcs11` are **PC-side crates** that would offer
  certificates to desktop programs (a Windows key storage provider and a
  PKCS#11 module). They are out of v1 (A11). They are stubs today
  (`crates/sinete-pkcs11/src/lib.rs`). The agent's own PKCS#11 use to sign
  for the `device` provider does not need them: it is code in the agent,
  also not written yet.

### Pack interface

A pack is data, one parser, one crate (`sinete-packs`). The Vault and the
portal part both load it through that crate; the second parser at
`custody/agent.rs:50` goes away.

What a pack declares today: identity, locale, time zone, three ICP-Brasil
OIDs, and applications with exact hosts, status and sources.

What it must gain:

```toml
# New fields, all optional so existing files keep parsing. A pack carries no
# version (decision record P8).

[[trust_anchor]]                             # who issues valid holder certificates
name = "ICP-Brasil root v10"
source = "https://..."                       # where the anchor comes from
sha256 = "..."                               # pin of the anchor certificate

[certificate_profile]                        # generalised from three OIDs
holder_fields = [                            # name, OID, where, meaning
  { id = "person_data", oid = "2.16.76.1.3.1", in = "san_other_name", kind = "birth_date_and_cpf" },
]
policy_oids = []                             # certificate policy OIDs (EU: QCP-n, ...)
key_types = ["rsa"]                          # what holders have in practice

[[application]]
# existing fields plus:
connector = "tls_client_auth"                # which PortalConnector
accepts = ["imported", "remote", "device", "pkcs11"]
tls = { min = "1.2", client_auth = "initial_handshake" }
```

Notes:

- `trust_anchor` is used to check an imported certificate and to build its
  chain. The EU pack says no trust-list check exists today
  (`packs/eu-eidas/pack.toml:23-25`). For v1 the Brazil anchors are
  pinned in the pack; reading the EU LOTL is later.
- `deny_unknown_fields` is set on `CertificateProfile`, `PackApplication`
  and `Pack` (`packs.rs:73`, `:85`, `:108`). An older Vault refuses
  a pack with the new fields as an unknown field. The pack carries no version
  (decision record P8): everyone runs the current release.
- Pack data is global and read-only. Which packs a tenant enables, and
  which applications, is tenant configuration in the database (A8).

### KeyProvider interface

Sketch. The trait and `SigningInput` live in `sinete-core`. `ContentToSign`,
the check that builds it, and the implementations live in `sinete-keys`. Async,
object safe once the associated type is fixed
(`dyn KeyProvider<Content = ContentToSign>`), no network in `sinete-core`
itself.

Rust cannot restrict construction of a type to one other crate, so the type
must live where its constructor is private. `sinete-core` therefore names the
signed content only through an opaque associated type, `KeyProvider::Content`,
and never defines or constructs it. `sinete-keys` defines `ContentToSign` with a
private field and a private constructor, reachable only from the check that
takes a `SigningInput`. A second guard is a source-scan test (the same kind
of test as the repository's other scans) that fails if any crate other than
`sinete-keys` names `ContentToSign` outside a signature position, or if
`sinete-core` gains a method that takes a byte slice to sign. This is a design
claim until it is compiled: the visibility rules and the object-safety of the
associated type have not been tried.

The key part never signs a caller-supplied digest for TLS client
authentication (B5). `KeyProvider` therefore has no `sign_digest`, and
there is no `signs_raw_digest` capability. A provider receives the exact
bytes to sign, built by the key part from a structured input.

```rust
/// What a provider can do with one key. Declared by the provider
/// implementation and the key type, never by tenant-editable data.
pub struct KeyCapabilities {
    /// Schemes it can produce, in its preference order.
    pub schemes: Vec<SignatureScheme>,        // incl. RSA-PSS, PKCS#1 v1.5, ECDSA
    /// None: the Vault may sign by itself once policy allows.
    /// Some: the holder must authorise first (see below).
    pub holder_authorization: Option<AuthorizationKind>,
}

pub enum AuthorizationKind {
    /// Holder confirms in the provider's own app or page (PSC QR code).
    ProviderApproval,
    /// Holder enters a PIN or OTP on a surface Sinete never sees.
    HolderSecret,
    /// Token PIN or touch on the holder's device (agent).
    DeviceUnlock,
}

/// What the exposed part sends the key part to be signed. The key part
/// builds the bytes to sign from it; the exposed part never sends bytes
/// that are signed as they are.
pub enum SigningInput {
    /// TLS 1.3 client CertificateVerify. The key part receives the
    /// transcript hash and prepends the fixed prefix and context string
    /// of RFC 8446 itself.
    Tls13ClientCertificateVerify { transcript_hash: Vec<u8>, scheme: SignatureScheme },
    /// TLS 1.2 client CertificateVerify. The key part receives the
    /// handshake messages, parses them, checks them (see below) and
    /// computes the hash itself.
    Tls12ClientCertificateVerify { handshake_messages: Vec<u8>, scheme: SignatureScheme },
}

/// In `sinete-keys`, not `sinete-core`: bytes ready to sign, constructible
/// only by the check in that crate from a checked `SigningInput`.
pub struct ContentToSign { /* private field, private constructor */ }

/// In `sinete-core`.
pub trait KeyProvider: Send + Sync {
    /// Opaque to `sinete-core`. `sinete-keys` sets it to `ContentToSign`.
    type Content: Send + Sync;

    /// Public chain, leaf first. Never secret.
    async fn certificate(&self, key: &KeyRef) -> Result<CertificateChain, KeyError>;

    /// Capabilities of this key right now.
    async fn capabilities(&self, key: &KeyRef) -> Result<KeyCapabilities, KeyError>;

    /// Sign content the key part built from a checked `SigningInput`.
    /// `auth` is present when `holder_authorization` is Some.
    /// Must fail, not fall back, if the scheme is not declared.
    async fn sign(
        &self,
        key: &KeyRef,
        content: &Self::Content,
        auth: Option<&HolderAuthorization>,
    ) -> Result<Vec<u8>, KeyError>;

    /// Start a holder authorisation (provider approval, device unlock).
    /// Returns what the person must do and a handle to poll.
    async fn begin_authorization(&self, key: &KeyRef, window: Duration)
        -> Result<AuthorizationChallenge, KeyError>;

    /// Reachability and state: ok, degraded, needs_reauthorization, revoked.
    async fn health(&self, key: &KeyRef) -> KeyHealth;
}
```

Signing input rules (B5, B6). They apply to every provider, including
imported A1:

- **TLS 1.3.** The key part receives the transcript hash and builds the
  CertificateVerify input itself. The signature is then usable only as a
  TLS 1.3 client CertificateVerify. The key part cannot verify which host
  the transcript belongs to: the hash hides it. This is a residual risk. A
  compromised exposed part can get a valid CertificateVerify for a
  handshake with any server that accepts the certificate, not only for the
  hosts of the tenant's active applications. The Vault's checks (session,
  device, rule, usage grant, ledger event per signature) still apply, so
  the damage is bounded to what a live session may use; the host check is
  not enforced in this version of TLS.
- **TLS 1.2.** The key part receives the handshake messages, parses them,
  checks that the server certificate in them is valid for a host in the
  tenant's allowed applications, verifies the server's own signature over its
  key exchange (ServerKeyExchange) with the certificate the handshake names,
  and computes the hash itself. Without that signature check a hostile
  exposed part could replay a portal's public certificate in a forged
  handshake, because the certificate alone proves nothing about who sent the
  key exchange. Where the key part cannot verify it, for example a cipher suite
  with no signed key exchange such as static RSA key exchange, it refuses
  TLS 1.2 for that connection. It also
  reads the negotiated version from the messages, so the exposed part
  cannot present a TLS 1.3 handshake as 1.2 or the reverse. The exact
  message types and ordering to check are part of the prototype (below).
  If the check cannot be implemented for a version, the key part refuses
  that version for every provider; it does not fall back to signing a
  digest.
- Context fields the exposed part supplies (host, application) are never
  trusted for authorization on their own. The key part derives the
  application from the checked server certificate (TLS 1.2) or relies on
  the session and rule (TLS 1.3, residual risk above).
- The TLS version a certificate is offered with is decided by the Vault
  from the key's declared schemes and the pack's `tls` field. Both are
  data a tenant cannot edit (packs are global, the key's schemes come from
  its provider). A tenant setting never selects a weaker mode.
- Unverified: whether rustls gives the signer the bytes needed in each
  version. The edge's `SignRequest.message` is "the TLS handshake message
  to sign" (`signer.rs:126-137`), and whether that is the transcript hash,
  the already-prefixed TLS 1.3 content or the TLS 1.2 handshake messages
  was not checked. If rustls hands over already-prefixed TLS 1.3 content,
  the key part checks that it starts with the fixed prefix and context
  string and carries a transcript hash of the right length, which gives the
  same property. This is a prototype item. Until it is proven, the threat
  model keeps the digest oracle as an open risk.

Time-boxed authorization:

- `HolderAuthorization` is an opaque, secret value (it uses `secrecy` and
  `zeroize`, and has no `Debug`). Examples: a PSC `signature_session` access
  token; an agent-held unlock for one token.
- It is obtained by `begin_authorization`, then completed by the holder
  outside Sinete (QR code or redirect for a PSC; PIN on the device for a
  token).
- It is stored wrapped by the tenant KEK (same envelope as A1,
  `crates/sinete-vault/src/a1/envelope.rs`, from the code survey, not re-read)
  together with `not_after`, the key, the user and the app. It is never
  written to the ledger or logs. The stored value has the shortest
  lifetime the provider allows, and it is never refreshed silently: when
  it expires, the holder authorizes again (B14).
- A session-wide token (PSC `signature_session`, "many signatures across
  calls") lets a compromised key part obtain signatures until it expires.
  The provider does not enforce the (key, user, app) binding that Sinete
  stores. This remains a residual risk (B14; the threat model says so).
  Controls: the signing input rules above, a per-token signature count and
  rate cap in the key part, and the ledger event per attempt. Per-signature
  authorization (`single_signature`) is the safer mode and may be too slow
  for TLS (open question 6).
- The time box has two clocks: the provider's own expiry, and a Sinete
  expiry that is never longer. This mirrors the 2-minute use window
  (`device_pair.rs:775`) but is per key rather than per session.
- Revoking the user, the usage grant or the key drops the stored value.
  Provider revocation is called when the provider supports it.
- `holder_authorization = None` (imported A1): the existing usage grant and
  `confirmation` levels remain the only gate.

How today's code maps:

| Today | Becomes |
|---|---|
| `LocalA1Vault::sign_authorized` (`a1.rs:201`) | `ImportedKeyProvider::sign`. Its `authorize` closure becomes the Vault's policy check done before calling the trait. `SignatureScheme` (`a1.rs:39`) maps into the shared scheme enum. It takes a digest today (`a1.rs:216-228`; the digest is imported at `:218` and signed at `:225`); it must take `ContentToSign` instead. |
| `sinete_core::signing::SigningKey` (`signing.rs:153`) | Internal to `ImportedKeyProvider`. It already handles several digests (`signing.rs:219`); use it so the custody path stops being limited to SHA-256. Its `sign_digest` stays an internal primitive; it is not exposed through `KeyProvider`. |
| `KekProvider` and `KekSlot` | Not a key provider. The `KekProvider` trait stays in `sinete-core`; implementations (KEK slot, KMS) sit in `sinete-keys` and wrap the imported provider's envelopes. `LocalKekProvider` and similar test helpers stay out of `sinete-keys`. |
| `RemoteSigner` in the edge (`signer.rs:183`) | The portal part's view of the Vault: `allowed_certificates`, `certificate`, `sign`. It stays in `sinete-portal` and is the client of the Vault protocol. It is not a `KeyProvider`. |
| `Sign` RPC and `SignPurpose` | The call between the exposed part and the key part. `bytes digest` (`vault.proto:84-91`) is replaced by a `SigningInput` (version, transcript hash or handshake messages). `algorithm` becomes an enum covering all schemes. Digest-only signing is removed, not kept beside it. `SignPurpose` stays (see connectors). |
| `custody.console_a3_inventory` (`label`, `reference`) | Replaced by the certificate record in the data model below. |

### PortalConnector interface

```rust
pub trait PortalConnector: Send + Sync {
    /// Which handshake it handles.
    fn kind(&self) -> ConnectorKind;     // TlsClientAuth, Tls12Renegotiation, DocumentSign

    /// Schemes the portal offered; connector picks one the key declares.
    fn choose(&self, offered: &[SignatureScheme], key: &KeyCapabilities)
        -> Option<SignatureScheme>;

    /// The structured signing input for this handshake, per TLS version.
    /// The connector never builds the bytes that are signed.
    fn signing_input(&self, version: TlsVersion, transcript: &[u8]) -> SigningInput;

    /// Open the connection to the portal and drive the handshake.
    async fn connect(&self, target: &PortalTarget, signer: &dyn RemoteKeySigner)
        -> Result<PortalStream, ConnectError>;
}
```

- v1 has one implementation, `TlsClientAuthConnector`, built from
  `RustlsConnector` and `RemoteSigningKey`. Host matching is exact in v1
  (B16). The suffix-matching observation mode that exists today
  (`observe_domains`) is an operator-only diagnostic, off by default, never
  configurable by a tenant, and outside the protocol.
- The TLS version follows from the key. TLS 1.3 forbids RSA PKCS#1 v1.5 in
  CertificateVerify, so an RSA key needs RSA-PSS (RFC 8446 section 4.2.3:
  the `rsa_pkcs1_*` values "refer solely to signatures which appear in
  certificates", and the PSS salt "MUST be equal to the length of the digest
  algorithm"). TLS 1.2 may use PKCS#1 v1.5 with a DER DigestInfo (RFC 5246
  section 4.7). `choose` therefore removes schemes the key does not
  declare, and the connector limits the maximum TLS version to 1.2 when
  no PSS scheme is available. The existing code already prefers PSS over
  PKCS#1 (`signer.rs:47-57`).
- Because the portal side offers, and the key side declares, a provider that
  declares only PKCS#1 v1.5 limits the portal to TLS 1.2. If the portal
  requires 1.3, the certificate is not offered for that app and the chooser
  says why. This choice is made by the Vault from declared schemes and
  pack data (see the signing input rules), and the key part applies the
  TLS 1.2 checks. Unverified: whether Brazilian portals in the pack accept
  TLS 1.2 client authentication; no portal was contacted.
- `Tls12Renegotiation` is the `UpstreamConnector` extension point that
  exists (`upstream.rs:1-20`). The signing input is a TLS 1.2 one; the
  difference is when it happens. Later.
- `DocumentSign` would use `SignPurpose::Document`. Not in v1; the custody
  path already refuses it (`custody/agent.rs:315`).
- `SignPurpose` is kept so policy and ledger can tell uses apart. The
  connector decides the purpose; the key provider never sees it.

### Signing flow per provider

All flows start the same way: the portal asks, the exposed part
(`sinete-portal`) opens the portal connection and calls the key part's
`Sign` over the private channel (A4) with a `SigningInput`. The key part
checks session, device, tenant, rule and usage grant, checks the signing
input, and builds the content to sign. The exposed part never holds a
certificate private key (A1, B1).

1. **Imported (A1).** Key part loads the envelope, opens it with the tenant
   KEK, signs the content, zeroizes. Same as today
   (`custody/agent.rs:309-400`) except for the input. No holder
   authorization. Ledger: one `CertificateUsed` event in the same
   transaction, signature released after commit
   (`custody/agent.rs:392-400`). The key never leaves the key part, so a
   failed commit simply drops the signature.
2. **Remote signing (A3 in the cloud, PSC).** Key part holds the stored
   `HolderAuthorization` (a PSC token). If missing or expired, `Sign`
   fails with a "needs authorization" error and the handshake fails. The
   site or agent starts `begin_authorization`, the holder approves in the
   provider's app, the key part stores the token with a time box. The
   portal connection is then a new attempt started by the person; the
   failed one is not replayed. `sign` calls the provider's signature
   endpoint with the RAW format over the content the key part built. See
   the research section for what is and is not proven.
3. **Device (A3 token via the agent).** The Vault, not the agent, opens the
   portal connection (A1). The `device` provider in the key part cannot
   reach the token, so it relays one signing request per handshake to the
   agent over the protocol, through the exposed part, which holds the
   agent's session (WebSocket or poll, to be designed with the protocol).
   The request carries the request id and the content the key part built.
   The agent unlocks the token through PKCS#11, signs, and returns the
   signature. The holder's PIN stays on the PC. The agent must be online;
   if not, `Sign` fails fast with "device offline". The agent's reply is
   bound to the request id and to a hash of the content, so the key part
   checks it answered what was asked. This reconciles "A3 via the agent"
   with A1: the agent is a signer, not a connector. It costs one round
   trip to the PC inside every handshake, within the 10 s signing budget
   (`signer.rs:44`). Whether that fits portals with short handshake
   timeouts is untested. This is design only (the agent has no PKCS#11
   signing code; `sinete-pkcs11` is a stub, and the agent crate has no
   Vault signing client at this tag).
4. **PKCS#11 on the server (A3 HSM).** The key part, in `sinete-keys`,
   opens a PKCS#11 session with the HSM and signs. The HSM PIN is a
   Secret mounted only in the key part. Ledger: same as imported, with the
   provider `pkcs11` and the slot label. Not started; no FFI crate for
   PKCS#11 exists (the only FFI crate is `sinete-rc2-ffi`).

Ledger rules for providers where the signing cannot be undone (remote and
device; B14):

- **Attempt before call.** The key part commits a `CertificateUseRequested`
  event (tenant, user, certificate id and version, provider kind, scheme,
  application, device id, attempt id) before the provider is called. If
  that commit fails, the provider is not called and the action does not
  happen (fail closed).
- **Outcome after.** After the provider answers, the key part commits an
  outcome event (`CertificateUsed` with the provider's own request id if it
  gives one, or a failure event) and releases the signature only after
  that commit. If this second commit fails, the signature is dropped, the
  caller gets an error, and the attempt event stays without an outcome. A
  periodic task in the Vault (A6) marks attempts without an outcome after
  a timeout as `outcome_unknown`. This is design; the timeout is not
  chosen.
- **Never retried automatically.** A signature is never retried by the
  Vault or the exposed part after a failure or a timeout. A retry is a new
  `Sign` with a new attempt record. This matches the protocol's rule that
  signing is never retried.
- **Authorization events.** `CertificateAuthorizationRequested`,
  `...Granted` (provider, time box end, no token), `...Expired` or
  `...Revoked`.
- **Holder-authorization tokens.** Stored wrapped by the tenant KEK, with
  the shortest lifetime the provider allows, never refreshed silently,
  never in the ledger or logs. A compromised key part or a stolen database
  plus KEK could use a live token until it expires. This is a residual
  risk and the threat model lists it.
- **Release gate.** Remote signing for TLS client authentication does not
  ship until the spike below shows the PSC capability (padding, schemes,
  terms of use). It also does not ship until the per-token count and rate
  cap exist, or per-signature authorization is the only accepted mode.

Ledger rules for all four:

- The event is in the same transaction as the decision, as today. For
  imported keys the signing happens before the commit and the signature is
  released only after it (`custody/agent.rs:376-400`).
- Events record: tenant, user, certificate id and version, provider kind,
  scheme, application, host, device id. They never record the digest of a
  token, a PIN, a PSC access token or a provider secret.
- Outbound calls to a provider use fixed endpoints from a provider table
  and the same outbound fetch policy as other tenant-influenced URLs
  (scheme, address filter, pinned resolution, size and time limits).
  Unverified: who signs the provider table; the threat model owns the
  outbound policy.

### Data model changes

Replace `vault_a1_inventory` and `console_a3_inventory` with one
tenant-scoped certificate table, with RLS (A8):

```
certificate(
  id, tenant_id, label, version_id,
  pack_id              -- 'br-icp'
  kind                 -- 'a1' | 'a3' (pack vocabulary; a free string per pack)
  provider_kind        -- 'imported' | 'remote' | 'device' | 'pkcs11'
  provider_ref jsonb   -- imported: envelope id; remote: provider id, alias,
                       --   holder CPF/CNPJ hash; device: device id, token
                       --   label; pkcs11: slot, label. No secrets.
  chain_der            -- public chain, leaf first
  fingerprint, not_before, not_after
  capabilities jsonb   -- cached KeyCapabilities, refreshed by health
  status               -- active | needs_authorization | suspended | revoked
)
key_authorization(     -- wrapped by the tenant KEK, per key and user, time boxed
  certificate_id, user_id, app_id, kind,
  sealed_value, not_after, created_at
)
```

- The imported envelope stays in a separate column or table keyed by
  `provider_ref`, readable only by the key part's database role.
- Usage grants (`a1_usage_grants`) become `certificate_usage_grants`; the
  `confirmation` field (`provider_session`, `verified_mfa`) stays and
  applies to every provider. `holder_authorization` is a second, separate
  requirement, not a replacement for it.
- Migration from the current rows: existing A1 rows get `pack_id =
  'br-icp'`, `kind = 'a1'`, `provider_kind = 'imported'`. Existing A3
  records have only a label and a reference; they become `kind = 'a3'`
  with a provider that must be chosen by an admin before they are usable.

## Research

All of this was read on 2026-12-06. I could not extract text from the ITI
PDFs (the fetch tool returned compressed PDF streams), so I did not read
DOC-ICP-17.01 itself. Everything about the PSC API below comes from a
provider's copy of the OpenAPI file that says it is based on the same
document, and from search summaries. Treat the PSC items as indirect.

### DOC-ICP-17.01 and the PSC API

- Document: "Procedimentos operacionais mínimos para os prestadores de
  serviço de confiança da ICP-Brasil". Versions 2.0, 2.2 and 2.3 are on
  gov.br/iti; IN ITI 20/2020 appears in search as approving version 3.0.
  Unverified: which version is in force today. Also unverified: that the
  numbering of these versions is consistent between ITI pages.
- Source used for the endpoints: an OpenAPI file titled "API PSC OAUTH",
  `version: "DOC-ICP-17.01 2.2"`, published by the provider SyngularID:
  `https://psc.syngularid.com.br/kms-api/api_kms_psc_oauth.yaml`. Read
  through a summarising fetch tool, not line by line. It is one provider's
  copy, not the ITI text.
- Endpoints in that file: `POST /application_cert`, `POST /user-discovery`,
  `GET /certificate-discovery`, `POST /signature`, `GET /authorize`,
  `POST /pwd_authorize`, `POST /token`, `POST /ca_authorize`,
  `GET /ca_authorize`.
- OAuth flow: authorization code with PKCE S256 (`/authorize` with
  `response_type=code`, `client_id`, `code_challenge`,
  `code_challenge_method=S256`, `redirect_uri`, `scope`, `state`,
  `lifetime`, `login_hint`; then `/token` with `grant_type=authorization_code`,
  `code`, `code_verifier`). A second path, `/pwd_authorize`, takes an OTP and
  PIN (or an identifier and PIN) and has `lifetime` default 86400 s.
  `/authorize` `lifetime` default is 900 s.
- Scopes: `single_signature` (one hash, the default), `multi_signature` (many
  hashes in one request), `signature_session` (many signatures across calls
  until expiry or revocation). A search summary said another copy of the
  ITI document lists a different default; not resolved.
- `POST /signature` body: `certificate_alias` (optional), `hashes[]` with
  `id`, `alias`, `hash` (Base64), `hash_algorithm` (OID, default SHA-256
  `2.16.840.1.101.3.4.2.1`; SHA-512 `2.16.840.1.101.3.4.2.3`; SHA-1
  `1.3.14.3.2.26` "not recommended"), and `signature_format` required, `RAW`
  or `CMS`. By default only SHA-256 is accepted (it depends on the PSC's
  configuration). Response: `signatures[]` with `id` and `raw_signature`.
- `RAW` is described as "assina apenas o hash informado, sem
  encapsulamento" (signs only the given hash, no encapsulation). `CMS` is a
  detached CMS (ETSI B profile) that includes the holder certificate.
- The file never mentions PKCS#1 or RSASSA-PSS and gives no signature
  algorithm identifier for `RAW`.
- An open-source client (pdfcraft PR 1615) uses authorization code + PKCE,
  scope `signature_session`, `oauth/certificate-discovery` and
  `oauth/signature` with `signature_format: RAW`, and a loopback redirect.
  The PR says it was not tested against a live provider and does not say
  whether the input is a DigestInfo. It names BirdID, VIDaaS, NeoID and
  SafeID as providers implementing the same endpoints; only Certisign has a
  known API base there.
- Not found: any public developer documentation from a PSC that says what
  `RAW` does to the input (hash only, or DigestInfo), or that it supports
  RSA-PSS.

### Cloud Signature Consortium API

- The CSC API is a separate, international standard. Versions listed on
  cloudsignatureconsortium.org include 2.0.0.2 (2023) and a 2025 file.
  The PDFs were not readable by the fetch tool, so I did not read the
  normative parameter tables.
- From a DigiCert tutorial and other vendor pages: the calls are
  `credentials/list`, `credentials/info`, `credentials/authorize` (returns a
  Signature Activation Data, SAD) and `signatures/signHash` with
  `credentialID`, `SAD`, `hash[]`, `hashAlgo` (for example
  `2.16.840.1.101.3.4.2.1`) and `signAlgo` (for example RSA with SHA-256,
  `1.2.840.113549.1.1.11`). The response has Base64 `signatures`.
  The DigiCert page does not discuss PKCS#1 versus PSS.
- Unverified: which `signAlgo` values the standard allows, whether
  `signAlgo` for RSA-PSS (OID `1.2.840.113549.1.1.10`) is defined, and
  whether a provider signs a digest that was not computed from a document.

### TLS client authentication requirements

- RFC 8446 (TLS 1.3), read section 4.2.3 only: `rsa_pkcs1_*` values "refer
  solely to signatures which appear in certificates" and are "not defined for
  use in signed TLS handshake messages"; PSS salt length must equal the
  digest length. I did not get the text of section 4.4.3 (CertificateVerify)
  in the fetch; that section's content is Unverified here. An RSA client
  certificate in TLS 1.3 therefore needs `rsa_pss_*`.
- RFC 5246 (TLS 1.2), read section 4.7 only: RSA signatures use
  RSASSA-PKCS1-v1_5 and "the DigestInfo MUST be DER-encoded". Section 7.4.8
  was not in the fetched text. Unverified: how the CertificateVerify input
  is hashed, from this fetch (it is the handshake messages hashed with the
  negotiated hash).
- Consequence, if a PSC `RAW` signature is raw PKCS#1 v1.5 over the given
  bytes: TLS 1.2 may work if the caller sends a DER DigestInfo itself and the
  PSC does not add its own. If the PSC adds a DigestInfo for SHA-256, the
  caller must send only the 32-byte hash. Both are cases a spike must test.
  TLS 1.3 needs RSA-PSS, which no read document says a PSC offers.

### Will ICP-Brasil stop issuing A1?

Result: partly confirmed, with a different shape than the unconfirmed
source. This is the evidence behind the planning constraint near the top.
Verified: the resolution text (Art. 3 I, Art. 10). Not verified: the dates,
which are "as summarised by search and a news article, not read in the
resolution article".

- Resolução CG ICP-Brasil nº 211, 31 Oct 2024, "pauta modernizante"
  (`https://repositorio.iti.gov.br/resolucoes/Resolucao211_pauta_modernizante.htm`).
  I read: Art. 3 I "Ficam extintos ... certificado de assinatura dos tipos
  A1 e A2" and Art. 10, which sets DOC-ICP-04 item 1.1.6: "Certificados do
  tipo A3 e A4 são certificados de assinatura e devem ser emitidos
  exclusivamente para pessoas físicas."
- ITI FAQ pages (found by search, not opened) were summarised as: A1
  certificates may be issued and used until 2 March 2029; from 3 March
  2029 they can no longer be used. A news article of 12 Dec 2024
  (convergenciadigital.com.br) gives the same dates and cites Resolution 211.
- A draft consultation (01/2024) is also summarised as saying 3 March 2029.
  Another ITI page was summarised as banning issuance of A1/A3 for legal
  persons from "fevereiro" 2029. Not reconciled. I could not read the
  article with the dates (Art. 13 per the summary) because the fetch
  returned only part of the page.
- The replacement for legal persons is the electronic seal (SE-S software,
  SE-H hardware); for servers and applications an application certificate.
  Natural persons keep A3 and A4.
- Effect on this ADR: "A1 imported" has a bounded life in Brazil for
  signatures (about 2029), and A3 becomes natural-person only. The seal
  (SE-S) is a new `kind` in the Brazil pack that will probably use the
  `imported` provider. Whether portals accept the seal for TLS client
  authentication is Unverified.

### Verdict: "A3 in the cloud for TLS client authentication through the PSC API"

Plausible. Not confirmed. Not refuted.

- For: the PSC API has a `RAW` format that signs a caller-supplied hash,
  accepts SHA-256, and a `signature_session` scope that allows many
  signatures within a time box. That is the shape TLS client authentication
  needs (many signatures, short time box, a digest from the caller).
- Against or open: no read document says which padding `RAW` applies; none
  mentions RSA-PSS; and TLS 1.3 requires PSS. Providers may only accept
  SHA-256, which fits TLS 1.2 `rsa_pkcs1_sha256` and `rsa_pss_*_sha256` but
  not SHA-384 or SHA-512 variants. Whether a PSC is permitted by contract
  to be used for non-document signing (CertificateVerify is not a document)
  is also unknown. A provider could refuse, or rate-limit a use that makes
  a signature per new connection.

What a spike must prove (against a real PSC test account, with a test
certificate, never a production holder and never a real portal):

1. `RAW` input handling: send a SHA-256 digest; check the result against the
   public key. Test both "caller sends bare 32 bytes" and "caller sends the
   DER DigestInfo". Find out which verifies as RSASSA-PKCS1-v1_5.
2. Whether any option yields RSASSA-PSS (salt length equal to digest length).
3. Digest sizes: SHA-384 and SHA-512 acceptance for `RAW`.
4. A full TLS 1.2 handshake against a local test server that requires a
   client certificate, with the PSC signing CertificateVerify.
5. A TLS 1.3 handshake, if (2) succeeded.
6. Latency of `/signature` (the edge's budget is a 10 s signing timeout,
   `signer.rs:44`; a handshake blocks on it).
7. `signature_session` lifetime limits, what the holder sees at approval,
   how many signatures a session allows, and rate limits.
8. Terms of use: whether signing non-document handshake data is allowed.
9. The same for at least two providers; the spec is shared but behaviours
   may differ.

If (1) or (2) fail for every provider, remote signing stays a document-signing
provider and A3 cloud is out of v1 for TLS client auth; A3 token via the
agent becomes the first A3 path.

## Consequences

- Adding a country is a pack, a key provider only if the key lives somewhere
  new, and a connector only if the portal asks differently.
- The edge no longer decides whether a certificate can be used for an app;
  the pack and the key's declared capabilities do, and the chooser can
  explain a refusal.
- The custody Vault must stop being limited to SHA-256 and two RSA schemes
  once ECDSA or SHA-384 keys are in scope, and must stop signing
  caller-supplied digests (B5). The signing input check is new work in the
  key part.
- A1 is a bounded path (planning constraint above); the A3 providers carry
  the long term.
- Remote and device providers add states the A1 path does not have
  (waiting for the holder, offline, expired authorization). The protocol,
  site and agent need messages for these states.
- Provider credentials (PSC tokens) are new secrets in the key part and must
  be treated like keys. Their residual risk stays (B14).

## Settled by the decision records

Moved out of the open questions:

- The "A3 via the agent" contradiction with A1: settled in the signing flow
  above. The Vault opens the portal connection and asks the `device`
  provider, which relays one signing request per handshake to the agent.
  The online requirement and the latency are consequences, not open
  design; whether portals with short timeouts tolerate them is a
  prototype item.
- `device` and `pkcs11` against A11: they are key providers in the data
  model from v1 and are implemented in the Brazil order; the PC-side
  crates `sinete-ksp` and `sinete-pkcs11` are out of v1.
- Code that contradicts the model today is work, not a question: the
  custody Vault signs only SHA-256 with two RSA schemes
  (`custody/agent.rs:309-336`) while the edge prefers ECDSA and
  SHA-384/512 variants first (`signer.rs:47-57`); `CertificateProfile` is
  OID-only; there are two pack parsers; `console_a3_inventory` is a label
  only.
- Retention of a stored PSC token: stored wrapped, shortest provider
  lifetime, never refreshed silently (B14). Which scope (session or
  per-signature) is accepted is open question 6.

## Open questions

1. Does the owner accept that "A3 cloud for TLS" may fall out of v1 if the
   spike fails, with A3 token via the agent first?
2. Who holds the PSC client credentials (`client_id` and secret): Ryro for
   all SaaS tenants, or each tenant? PSC application registration
   (`/application_cert`) is per application and per host; this affects the
   SaaS model.
3. Where does the holder authorize a PSC use: always in the PSC's app, or
   may the site/agent start the redirect? The loopback redirect in the open
   client suggests the agent can; the site needs a stable redirect URI per
   tenant.
4. A3 is natural-person only (Resolution 211 Art. 10). Do company-owned
   certificates move to the seal (SE-S), and should the Brazil pack add that
   kind now?
5. Per-tenant provider enablement: may a tenant turn off `device` or
   `remote` providers, and should the SaaS operator be able to?
6. Session-wide PSC tokens (`signature_session`) or per-signature
   authorization only? The first needs the count and rate cap and is a
   standing risk; the second is probably unusable for TLS. Needs the spike
   and the owner.
7. Prototype items, not decisions: whether rustls gives the signer the
   bytes each TLS version needs (B5); the exact TLS 1.2 handshake-message
   check; the latency of the device relay.

## Unverified

- The text of DOC-ICP-17.01 itself (no version read; PDF text could not be
  extracted). The PSC endpoints, scopes and `RAW` description come from one
  provider's OpenAPI copy of version 2.2, read through a summarising tool.
- What `RAW` does to the input, whether PSS is possible, and whether SHA-384
  or SHA-512 are accepted by any real PSC.
- The CSC API v2 normative text (PDFs unreadable); only vendor examples seen.
- RFC 8446 section 4.4.3 and RFC 5246 section 7.4.8 (not in the fetched
  text); only sections 4.2.3 and 4.7 were read. The "fixed prefix and
  context string" of the TLS 1.3 CertificateVerify input comes from
  decision record B5; the constants are not restated here and must be taken
  from the RFC when implemented.
- Whether rustls gives the signer the transcript hash, the prefixed content
  or the handshake messages, per TLS version.
- Throughput and latency of the device relay and of the attempt-before-call
  ledger write.
- The ITI FAQ pages and Resolution 211 Art. 13 for the A1 dates (known only
  from search summaries and a news article); the "fevereiro 2029" issuance
  date.
- Whether Brazilian portals in `packs/br-icp/pack.toml` accept TLS 1.2 only,
  or require 1.3.
- Where in the edge the handshake message is hashed before the gRPC call.
- How a ledger commit failure after a provider-side signature is recorded.
- Whether PSC tokens may be stored encrypted by a third party under each
  provider's terms.
- Everything about the device flow (WebSocket or poll, agent PKCS#11 code):
  design only; `sinete-pkcs11` and `sinete-ksp` are stubs at this tag.
