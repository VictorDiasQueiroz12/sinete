# Decision record for the Vault-centric rewrite

Status: proposed

This record lists the decisions that ADRs 0011 to 0014, the protocol draft
(`docs/protocol/protocol.md`), the plans in this directory and
`docs/threat-model-v2.md` refer to as P<n>, A<n>, B<n> and C<n>. Later parts
override earlier ones where they differ. Nothing here is implemented or
measured.

## Parts P and A

Product direction, decided by the owner on 2026-12-05/06:
P1. The Vault is the product and the centre. It exposes a public, secure protocol (one protocol, no version, P8). External SSO (OpenID Connect) is mandatory and enforced by the Vault itself.
P2. The site (admin UI) is a replaceable client with no power of its own. Ryro ships one; anyone may write another that follows the protocol.
P3. The desktop agent (macOS, Linux, Windows) talks 100% to the Vault. It holds several "Sinetes" (one per Vault URL / tenant) and the person switches between them. Each has its own device key, session and isolated browser profile.
P4. The Vault is multi-tenant: Ryro sells it as SaaS; the same code stays open source for self-hosting (self-hosted = one tenant).
P5. Licensing follows Grafana's model and is already merged: server AGPL-3.0-only; proto, core and PC-side crates Apache-2.0; CLA; trademark policy (ADR 0010).
P6. Setup must be simple on Kubernetes, Docker Compose and a plain VPS, and HA-capable. On the PC the app asks only for the URL.
P7. The architecture must support many certificate types for platform access worldwide. Right now only Brazil, A1 and A3.
P8. One protocol, no version (owner, 2026-12-06: "nao quero version nas configs files e nem protocol"). There is no version in a path, a name, a package, an ALPN identifier, a token prefix or a configuration file, and no negotiation. Clients must be current; a client that is not current is refused with a fixed "update required" answer (`426` `update_required`) and is never served an older shape. Reason, in the owner's words: "isso da falha de seguranca, sempre tem que usar up to date". Several versions leave old shapes reachable; everyone must be on the current one. Constants that are inputs to hashes or signatures already stored by an installation (`sinete.change.v1`, `sinete.checkpoint.v1`, `sinete.custody.sso-registration.v1` with its inner `sinete:oidc:registration:v1` and `privileged-session:v2` labels) are fixed constants, not versions, and are not renamed: renaming them breaks verification of existing data.
P9. Nothing is kept for compatibility (owner, 2026-12-06). No old parameter, key, variable, endpoint or format is accepted in any form: no fallback, no alias, no "legacy" path, no hint that names a removed input. An old file or client is refused by the ordinary "unknown" error. The upgrading tables of the READMEs are the only place that names removed inputs.

Architecture decisions, delegated by the owner and taken on 2026-12-06 (reversible until implemented):
A1. The portal connection is always opened by the Vault's exposed part; the signature comes from a key provider. "The agent connects to the portal itself" is out of v1.
A2. The protocol is plain HTTPS on a single origin (HTTP plus WebSocket for the portal tunnel). No custom ALPN, no client certificate at the edge. Public TLS and its certificate belong to the platform (Ingress or Gateway with cert-manager; a stock proxy in Compose; on a bare VPS the Vault reads a certificate from files). The code does not do ACME.
A3. Tokens are sender-constrained with DPoP (RFC 9449), with a key the app generates and keeps in the OS keystore. Device certificates and the device CA go away. Sites use authorization code + PKCE (RFC 7636); the agent uses the device authorization grant (RFC 8628). A discovery document modelled on RFC 8414. Admin actions use WebAuthn passkeys and quorum.
A4. The Vault has two parts from one binary: the exposed part (serves clients and portals, tunnel, recording; holds no keys) and the key part (login, rules, quorum, signing, ledger; does not listen on the network). By default both run in the same Pod and talk over a Unix domain socket with a peer-credential check and a short per-RPC allow list; no internal certificates. Compose: two containers sharing the socket volume. VPS: two systemd units. Optional chart mode: the key part as its own Deployment with mTLS issued by cert-manager. Known loss: containers in a Pod share the network namespace, so NetworkPolicy cannot separate them; separation is by container (user, filesystem, mounted Secrets, database role).
A5. One profile, one chart, one site, based on the custody profile. sinete-console (the workspace profile) is retired, pending an inventory of what it has that custody lacks.
A6. "sinete init" once, "sinete migrate" per version (a Job in the chart, a one-shot service in Compose; it also creates the database roles); processes refuse to start on an incompatible schema. Periodic tasks run inside the Vault under a Postgres lock; no CronJob. No operator. VPS without Docker: binary plus systemd units.
A7. Master key (KEK): one provider per tenant: file or Secret, cloud KMS, or the customer's own KMS key in SaaS.
A8. Tenancy: the tenant is resolved by hostname/URL before anything else; Postgres row-level security; KEK, ledger chain, SSO policy, admins and quorum per tenant; tokens are not valid across tenants; a service-operator role can create and suspend tenants but cannot read tenant data or approve for them, and its actions appear in the tenant's ledger; per-tenant limits. Multi-tenancy is in the open-source code. Tenant configuration (SSO, admins, rules, packs) lives in the database through the API, not in config files.
A9. Emergency access without SSO: a quorum of custody passkeys, a short time box, loudly recorded. A new tenant starts in a "setup" state: it accepts no certificate until SSO works and the quorum has passkeys; in SaaS, domain proof by DNS.
A10. Certificates have three independent axes. Pack (country / trust framework: trust anchors, certificate profile, portal catalogue): Brazil ICP-Brasil now; es-fnmt, eu-eidas, mx-sat and pt exist as data only. Key provider (where the private key lives): imported (A1, envelope-encrypted, exists today), remote signing (A3 in the cloud through the ICP-Brasil PSC API, DOC-ICP-17.01; later the Cloud Signature Consortium API for eIDAS), device (A3 on a token or smartcard, signed by the agent through PKCS#11), pkcs11 (HSM or token on the server). Portal connector (how the portal asks for the certificate): TLS client authentication in the initial handshake now; TLS 1.2 renegotiation and document signing later. Brazil order: A1 imported, A3 cloud, A3 token via the agent, A3 HSM. A provider declares its signature schemes and whether it needs the holder's authorization; the connector picks the TLS version accordingly (TLS 1.3 needs RSA-PSS).
A11. Modules: sinete-core (types, policy, ledger; gains the pack and key-provider interfaces), sinete-proto (public the protocol), sinete-packs (new, from sinete-edge packs.rs and apps.rs), sinete-keys (new; the only crate that touches private keys: key providers and KEK providers; from sinete-vault a1.rs and kek.rs), sinete-portal (from sinete-edge: connectors, tunnel, recording; the exposed part), sinete-vault (decides: login, rules, quorum, tenants, ledger; receives OIDC, passkeys and device pairing from sinete-custody-console), sinete-db, sinete-tasks (run by the Vault), sinete-site (from the sinete-custody-console UI; protocol only, no database), sinete-agent and sinete-agent-ui, sinete-ksp and sinete-pkcs11 out of v1. Lower modules never know upper ones. Apache-2.0 crates never depend on AGPL crates.

Known to be unverified: whether a PSC API signs a TLS handshake digest and with which schemes; the WebSocket tunnel and DPoP are design only; what sinete-console has that the custody console lacks.

## Part B

Taken on 2026-12-06 after an independent review of the first drafts, under the owner's delegation. Part B overrides the drafts and part A where they differ. Everything here is design: none of it is implemented or measured.

B1. Wording of A4. The exposed part holds no certificate private key, no KEK and no long-lived secret. It does hold short-lived leaf keys for the inner TLS and session state. Drafts must stop saying "holds no keys" without this qualification.

B2. Tenant CA. One CA per tenant. Its private key lives in the key part, wrapped by the tenant KEK. The exposed part generates leaf key pairs and asks the key part for short-lived leaf certificates, only for hosts in the tenant's active applications. The agent pins the tenant CA public key in the isolated browser profile only. The pin is stored at pairing and a later change needs a new approval by the person; the discovery document alone cannot change it.

B3. Recorded content. The exposed part encrypts recorded bodies to a per-tenant public key. The private key stays in the key part. The exposed part holds no content decryption key. This replaces today's symmetric audit content key in the edge.

B4. PKCS#12 import. The client encrypts the file and its password to an import public key of the key part (HPKE, RFC 9180). The ingress and the exposed part see only ciphertext.

B5. Signing input. The key part never signs a caller-supplied digest for TLS client authentication.
- TLS 1.3: the key part receives the transcript hash and builds the CertificateVerify input itself (the fixed prefix and context string of RFC 8446), so the signature is usable only as a TLS 1.3 client CertificateVerify. The host is not verifiable by the key part in this case; say so as a residual risk.
- TLS 1.2: the key part receives the handshake messages, parses them, checks that the server certificate in them is valid for a host in the tenant's allowed applications, and computes the hash itself.
- Context fields supplied by the exposed part (host, application) are never trusted for authorization on their own.
- Unverified: whether rustls gives the signer the bytes needed in each version. This is a prototype item, and the threat model keeps the digest oracle as an open risk until it is proven.

B6. One caller, no trust. The exposed part is a single peer on the socket, so the per-peer allow list of today no longer separates portal traffic from admin traffic. Authorization therefore never rests on the peer:
- The key part validates access tokens and DPoP proofs itself. The exposed part forwards them.
- Admin changes are authorized only by WebAuthn assertions over canonical, tenant-bound change bytes, verified by the key part.
- A compromised exposed part can still misuse sessions that are live. State this as a residual risk.

B7. Passkey enrolment. After setup, enrolling or replacing an admin passkey needs approval by the existing quorum. SSO-only assurance cannot create a quorum member.

B8. Setup. A one-time setup token is mandatory. Self-hosted: printed once by `sinete init`. SaaS: issued by the operator API after domain proof by DNS. In the setup state a tenant accepts only the SSO configuration and the enrolment of the first quorum. It accepts no certificate.

B9. Device grant. No `verification_uri_complete`. The person types the code. The approval page needs a fresh SSO login and shows the device name, operating system, address and time. A newly approved device has no certificate access until a rule or an admin approval names it. This is a tenant policy and it is on by default.

B10. Operator API. Separate hostname and separate identity realm. Never served on tenant hostnames. It is not part of the tenant protocol; remove the `/api/operator` surface and the `operator` scope from the protocol draft and describe it only in ADR 0014. The operator cannot change the KEK reference of an active tenant. The drafts must say plainly that in SaaS the operator is also the platform administrator, so "cannot read tenant data" is a property of the API and of customer-held KEKs, not of the platform.

B11. Suspended tenant. Unauthenticated requests, including discovery, get a generic 503 with no detail. Authenticated clients get 403 `tenant_suspended`. The discovery document does not publish the tenant state.

B12. Discovery. Every endpoint in the document must be on the tenant's own origin. Clients must reject a document that points elsewhere.

B13. Emergency access. 30 minutes. Quorum of custody passkeys over a canonical, tenant-bound emergency change. It cannot use certificates. It can only repair the SSO configuration and the admin registry. Recorded and announced to every admin.

B14. Remote providers. The ledger records the attempt before the provider is called and the outcome after. A signature is never retried automatically. Holder-authorization tokens are stored wrapped by the tenant KEK, with the shortest lifetime the provider allows, and are never refreshed silently. This remains a residual risk and the threat model says so.

B15. Tunnel lifetime. Authenticated at the upgrade. The Vault re-checks the session and the device on its side while the tunnel is open and closes it on revocation or session end. Access-token expiry alone does not close a tunnel. Fix the close-code table accordingly.

B16. Portal host matching in v1 is exact. The observation mode with suffix matching that exists today is an operator-only diagnostic, off by default, never configurable by a tenant, and outside the protocol.

B17. Database. The exposed part has no database access. Ledger events and recorded content go to the key part over the socket, and only the key part holds database credentials. Unverified: throughput. It must be measured before it is committed, and the plan must say what happens if it is too slow (a restricted insert-only role for the exposed part).

B18. Database roles. The platform owns logins and passwords. `sinete migrate`, run with the owner credential, creates the schema and the NOLOGIN roles and grants them to the login names given in configuration. In Compose and on a VPS, `sinete init` also creates the logins. Today only `sinete database migrate` exists and `sinete init` fails by design; the plans must list both as work.

B19. Modules and licenses.
- Key and crypto primitives and the `KekProvider` and `KeyProvider` traits stay in `sinete-core` (Apache-2.0). Nothing is moved from an Apache-2.0 crate into an AGPL crate.
- `sinete-keys` (AGPL-3.0-only) holds the server-side providers: imported PKCS#12 with `sinete-rc2-ffi`, the KEK slot, remote signing, pkcs11. The rule becomes: only `sinete-keys` loads or uses certificate private keys on the server.
- `sinete-packs` is Apache-2.0.
- `sinete-vault` depends on `sinete-tasks`, because it runs them.
- Test helpers such as `LocalKekProvider` stay where the edge tests can use them without a dependency on `sinete-keys`.
- "`sinete-ksp` and `sinete-pkcs11` are out of v1" refers to the PC-side crates that offer certificates to desktop programs. It does not refer to the `device` and `pkcs11` key providers, which are in the data model from v1 and are implemented in the Brazil order.

B20. Chart defaults. One replica of the Vault Pod by default until the login state is shared, which is part of the "login inside the Vault" step. More replicas are a documented value after that. The split mode is recommended, not default, for SaaS. The default values must render.

B21. A1 sunset. The certificate ADR must state as a planning constraint what its author found: Resolution CG ICP-Brasil 211/2024 ends the A1 and A2 types, with use reported until March 2029 (the dates are only partly verified). A3 paths are the long-term ones.

B22. Licensing. ADR 0010, the CLA, the trademark policy and the Apache-2.0 `sinete-proto` are merged on `main`. Close the open questions about them. The v0.1.0-alpha.5 work is merged into `main` (pull request 14).

B23. Provenance. A citation the author did not open must be either verified now or marked inline "(from the code survey, not re-read)". The statement of which lines were read must be true.

B24. Smoke scripts. `crates/sinete-agent/tests/portal-smoke.mjs` is not run by CI. Plans must not say it is. Acceptance that depends on it must say it is run by hand.

## Part C

Taken on 2026-12-06 to close what a second verification left open.

C1. TLS 1.2: the key part verifies the server's own signature over its key exchange (ServerKeyExchange) with the certificate the handshake names, in addition to checking that certificate against the tenant's allowed hosts. Where it cannot (a cipher suite with no signed key exchange, such as static RSA key exchange), it refuses TLS 1.2 for that connection.

C2. First administrator. Whoever holds the setup token is the root of trust for a new tenant. In addition, the creator names the first administrator's e-mail address or a required e-mail domain at `sinete init` or in the create-tenant request, and setup completes only through an SSO login whose verified claim matches it. Residual risk: the token holder still chooses the identity provider.

C3. A host that names no tenant, a suspended tenant and a deleted tenant all get the same generic 503 for unauthenticated requests.

C4. Tenant resolution. The exposed part asks the key part over the socket and caches the answer for at most 60 seconds. It never queries the database.

C5. The "no long-lived secret in the exposed part" wording has two exceptions: the optional listener TLS key when the Vault terminates public TLS itself on a VPS, and the restricted database credential if the B17 fallback is ever used.

C6. Setup token life cycle. It authorizes only the setup calls. It is valid for 24 hours. It dies at `setup/complete` or at expiry, whichever comes first. Passkey enrolment during setup needs the setup token plus an SSO session that satisfies C2.

C7. `ContentToSign` and its check live in `sinete-keys` with a private constructor. The trait in `sinete-core` takes it through an opaque associated type. A source-scan test is a second guard. This is a design claim until compiled.

C8. The operator API is served by its own process mode of the same binary (`sinete operator`), deployed only in SaaS as its own Deployment, with its own database role limited to the tenant life-cycle tables. The KEK reference lives in a table the operator role can insert into at tenant creation and cannot update. Later changes need the tenant's quorum.

C9. All Vault-served browser pages and browser-facing endpoints live under one reserved prefix, `/vault/`, next to `/api/` and `/.well-known/`.

C10. A name constraint on the tenant CA is a control only after the agent installs the CA as a trust anchor of the isolated browser profile. Today the agent pins the public key with a browser switch.

C11. "The key part does not listen on the network" holds in the default mode. Split mode adds a network listener with mTLS.

C12. A setup token reaches a Kubernetes installation through an operator-provided Secret. Residual risk: whoever can read that Secret or the repository it comes from.

C13. Emergency access needs N of M custody passkeys, following the tenant's quorum rule.

C14. The re-modularization step relicenses nothing. Code that is AGPL today stays in an AGPL crate when it moves: `sinete-packs` is created as AGPL-3.0-only, and the WebAuthn registration code stays in an AGPL crate. This overrides the `sinete-packs` line of B19. Moving either to Apache-2.0 is a separate, later decision of the owner.

## Part D

Taken on 2026-12-06 after an independent review of plan 0003 (login inside the Vault) against the code. They concern the login step only, and plan 0003 applies them. Where a decision names a step, plan 0003 gives the slice.

D1. Disabling a user and pruning expired sessions move to the Vault no later than the step that revokes the console's session writes, and both are in that step's acceptance tests. Otherwise the revoke would break user disablement and silently stop pruning.

D2. The console keeps its identity-provider egress and its OIDC mounts until its own login code is deleted. The earlier steps do not assert their absence, so a rollback of the gateway switch still reaches the identity provider.

D3. Pending-login state key. There is no stored key and no key table. `sinete-keys` gains one function on the mounted KEK that derives a purpose-labelled subkey with HKDF (the label is fixed in code, for example "sinete login pending"). Every Vault replica derives the same key, so the pending state is shared from the start. The key rotates with the KEK: logins in flight at a rotation fail and the person retries. The pending state stays short-lived. Only `sinete-keys` touches the KEK.

D4. Closing the site-credential path does not close the SSO-session path. Quorum-approved enrolment of a passkey for an existing quorum member is mandatory before `v2` merges to `main`, not optional. Its test must be one that fails today: an SSO session alone cannot add a credential that counts toward a quorum for an existing member.

D5. Expand and contract across releases. `v2` merges to `main` with the expand migrations and the code. The contract migrations (the revokes) ship in the following release. Rollback of a contract step is a forward re-grant migration, and the plan says so. An upgrade test runs the previous release's site database tests against the new migrations.

D6. Check-then-write at the site is no longer atomic once sessions live in the Vault. The plan states it, lists the operations affected, and relies on the Vault's re-check at apply and at `vault_a1_authorize`. Moving those writes behind the Vault belongs to the "site as a client" step.

D7. The gateway forwards `Cookie`, `Sec-Fetch-Site` and `Accept` on the Vault-served login paths. `test-startup.py` gains an assertion at the gateway level. The Vault's guard is tested through the gateway, not only through its router.

D8. SSRF guard for the Vault's identity-provider fetches. Only `https`. No IP-literal issuer. Resolve once and connect to the resolved address (a custom resolver, pinned per request). Refuse loopback, link-local, private (10/8, 172.16/12, 192.168/16), CGNAT 100.64/10, 0.0.0.0/8, multicast, IPv6 unique-local and link-local, IPv4-mapped IPv6 of any refused range, and the NAT64 and 6to4 prefixes. No redirects. Response size and time limits as today or stricter. One log line per fetch with the host and the outcome, never the body. A test with a fake resolver that changes its answer between calls. "Allow private addresses" is an operator setting in `sinete.toml`, off by default, meant for the lab, never tenant-configurable, and not part of the registration fingerprint.

D9. The Vault's database role is granted `SELECT` on `custody.sso_policy`, which the Vault's start-up check reads and which an earlier migration revoked from it.

D10. Replicas. With D3 the login state is shared from the start, so more than one Vault replica is allowed and the chart default of 2 stays. The console stays at one replica until its own login is removed. Per-process rate limits remain until they are moved to the database, and the plan says what that means with two Vault replicas. The custody database pool size becomes a configuration value, raised for the lookup load, with the sizing marked unverified until measured.

D11. Deployment order. The Vault handlers ship first. The console gains the Vault session source with the default still "database". The console default flips only after the Vault pods carry the endpoint. The gateway routing switch is last and separate.

D12. Paths. The login step keeps every existing browser-facing path, including the ones that are not the OIDC callback, so there is one cutover and no alias period. This is a stated deviation from C9 for this step only. The move under `/vault/` is the protocol step.

D13. The contract release also revokes the console's writes on `public.console_users` (including `enabled`) and `console_sso_identities`, with the registry tables, under D5.

D14. The apply-time counter check stays at 0 as today. The counter is updated when the assertion is verified at approval, in the Vault. The plan specifies the transaction boundary and the internal endpoint's request and response fields.

D15. The plan's section on verification claims only what CI proves. It lists as work: a gateway-level test for the login paths, a fixture identity provider that exercises cookies and redirects, and the upgrade test of D5.
