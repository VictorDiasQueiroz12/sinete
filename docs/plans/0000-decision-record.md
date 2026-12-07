# Decision record for the Vault-centric rewrite

Status: parts A to D proposed; part E (as built) added on 2026-12-06; parts F (the front door, plan 0004) and G (the agent's first run, plan 0005) added on 2026-12-07

This record lists the decisions that ADRs 0011 to 0014, the protocol draft
(`docs/protocol/protocol.md`), the plans in this directory and
`docs/threat-model-v2.md` refer to as P<n>, A<n>, B<n>, C<n>, D<n>, E<n>, F<n> and G<n>. Later parts
override earlier ones where they differ. Parts A to D are decisions; nothing
in them is implemented or measured by this record. Part E records what the code
on `v2` does for the login step (plan 0003) and where it departs from the plan
and from parts A to D.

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

Note of 2026-12-07 on B24: the smoke script runs in CI now, as the job `smoke` (`.github/workflows/ci.yml`, `docs/ci.md`); the text above is kept as written on 2026-12-06. `deploy/custody-gateway/smoke.sh` is still not run by CI.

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

## Part E: as built

Recorded on 2026-12-06 from the code on `v2` at 2b9264a, after the slices of plan 0003 (pull requests 30 to 43, 45 and 48) merged. Each item says what the plan or an earlier part said, what the code does, why, and the pull request. Where they differ, the document describes the code. Anything not run outside CI is unverified, and plan 0003 lists those. Pull request numbers are those of the repository `ryro-hq/sinete`.

Two items were taken by the lead and are **awaiting the owner's confirmation**: E21 and E22.

### Database grants and functions

E1. Passkey counter and approver lookup go through `SECURITY DEFINER` functions, not table grants. Plan (L1, L8): grant `sinete_vault` `UPDATE` on `sign_count` and `last_used_at` of `public.console_webauthn_credentials`. Built: no such grant. `custody.vault_approver` and `custody.vault_advance_passkey_counter` (migration `20261206000008`) are executable by `sinete_vault` only (`REVOKE ALL ... FROM PUBLIC, sinete_console, sinete_vault, sinete_edge`, then one grant, `search_path` pinned). Why: the `upgrade` job runs the previous release's database tests on the new migrations, and `vault_stores.rs::only_local_admins_of_the_org_can_approve` asserts the Vault gets `42501` on that `UPDATE`; the function is also narrower (it advances the counter once, from the value the caller read), and the Vault had no grant to resolve a session's Workspace user or user handle. Same pattern for `custody.apply_passkey_change` (E15). PRs 30, 37, 39.

E2. Replay of one assertion is stopped by a table keyed on the assertion's hash. Plan (L8): the counter check. Built: the counter must grow, or both values are 0; and `custody.passkey_assertions_seen` (primary key: credential id and a SHA-256 of the authenticator data, the client-data hash and the signature, each length-prefixed) refuses an assertion accepted before, so a passkey whose counter stays 0 cannot be replayed. No application role can read or write the table; rows older than 30 days for that credential are deleted when the function runs. Why: keyed on the challenge, an approver whose approval the site failed to record could not sign the same proposal again; keyed on the assertion, a fresh assertion over the same challenge is a new approval. PR 37.

E3. The L1 grants mirror the migrations, not table 2.11. `console_installation` is `SELECT` plus `UPDATE (organization_id)`, and each locked table has column-level `UPDATE` as the console has, because the plan's table was coarser than the real grants. `save_pending` and `issue_session` were ported in L1 as well. The counter columns are not granted (E1). PR 30.

E4. The upgrade harness works by substitution before the build. Plan (4.4, unverified): that `#[sqlx::test]` takes the migrations directory so the previous release's tests can run on the new migrations. Built: the CI job `upgrade` copies the current `crates/sinete-db/migrations` over the previous checkout's and runs `cargo nextest run -p sinete-site -p sinete-db` there (`--no-tests=fail`); both `migrator = "sinete_db::MIGRATOR"` and the bare attribute embed the directory at compile time. The previous release is the merge base with `main` on a pull request and `HEAD^1` on `main`. The plan's seeded-database check of 5.2 item 3 is not a test (E27). PR 30, `.github/workflows/ci.yml`.

### OIDC client, outbound fetches and pending state

E5. The fetch guard is wider than D8 and `allow_private_addresses` is narrower. Plan (D8, L2): the listed refused ranges; the setting is for the lab. Built: the setting relaxes only loopback and the private classes (10/8, 172.16/12, 192.168/16, CGNAT, unique-local). Link-local (the metadata address), unspecified, multicast, NAT64, 6to4 and the reserved ranges stay refused with it on. Extra refusals beyond the plan: `240.0.0.0/4`, IPv6 site-local, IPv4-compatible `::/96`, SIIT, Teredo, and the documentation and benchmarking ranges. NAT64 and 6to4 are refused whole, without reading the embedded IPv4 address. IP literals are refused for the issuer and for the authorization, token and JWKS endpoints; the redirect URI is not fetched and keeps the old rule. Connections are not pooled (`pool_max_idle_per_host(0)`), so that a kept connection never carries a later request to an address that request did not check; the cost is one TLS handshake per fetch. The system lookup has a 2 s timeout and at most 16 answers count. A dropped fetch still writes its one log line, with outcome `cancelled`. `crates/sinete/tests/boundaries.rs` also enforces that only `login/fetch.rs` builds a `reqwest` client in the Vault. PR 31.

E6. The pending-login state is bound to more than the state. Plan (4.5): the sealed format keeps the state as associated data. Built: the associated data is five length-prefixed parts: a tag, the state, the browser hash, the flow (`login`, `reauth` or `link`) and, for a confirmation, the session id. A row whose browser hash, flow or confirmed session was rewritten does not open. The key is the HKDF of the mounted KEK with the info `sinete login pending` followed by the 16 bytes of `kek_id`; neither the label nor the tag has a version (E20). PRs 31, 33, 48.

E7. The Vault builds its OIDC client in the background and keeps one registration. Plan (L3): handlers mounted only when the policy file is present and the active revision matches. Built: a task builds the client and retries every 30 s, so an unreachable provider at start does not disable login for the life of the process; the routes exist and answer `503` until it is built. The Vault binds the registration of the active revision when it builds the client and keeps it: after any later `activate-policy`, including a rollback to a previous fingerprint, it answers `503` until it is restarted. Logout needs no client and clears the cookie on every outcome. PR 33.

E8. The Vault limits its own database concurrency. Not in the plan. Browser login routes and the machine routes take a permit from a semaphore of half the custody pool (at least one), and the approval endpoint a quarter (at least one); with no free permit the browser routes answer `503` with `Retry-After`, and the machine routes answer `429` (E12). A separate callback budget exists next to the sign-in budget. All budgets and permits are per process, so with two Vault replicas the stated rate is up to twice as high (E26). PRs 33, 36, 37.

### Login and session endpoints

E9. The session answer carries `issuer`, and the Console never derives one. Plan (4.2): the answer lists the fields of `store::Session`. Built: `session.issuer`, the issuer of the identity provider that the Vault's active registration names, is required and never empty; the Console refuses an answer without it as unavailable and binds it in every query that needs a person's link row. `oidc_admin_issued_at` and `oidc_auditor_issued_at` are not in the answer. Why: the Console no longer reads the policy file, and an issuer chosen from link rows is wrong when a person has two. `docs/protocol/internal-session.md`. PR 42.

E10. An extra internal endpoint serves the policy's facts. Not in the plan. `GET /internal/login/policy`, for the Console peer, returns the active policy's facts so that `/admin/sso` renders them without the Console reading the policy file; it answers `503` when login is not ready. The Console-peer endpoints are therefore `session`, `ready`, `approval`, `devices` and `policy`, plus `/a1/delete`. `docs/protocol/internal-policy.md`. PR 42.

E11. The internal session endpoint answers `503`, not `none`, when this Vault's registration is no longer the active one, and `kind = admin` and `kind = session` are answered alike. The lookup takes no row locks. The Vault serves SSO sessions only, so `local` is always false and the link flow is refused. PR 33.

E12. Machine routes answer `429` instead of `503` and refuse any `Cookie` with `403`. Plan (L9): the guards of the console's `protect`. Built: for `POST /agent/pair/start` and `/token` the Vault refuses a request that carries `Origin`, any `Cookie`, or a cross-site `Sec-Fetch-Site` with `403`; with no free database permit it answers `429` with `Retry-After: 1`, because the shipped agent retries only `429` and treats any other status as an expired pairing; the per-route budgets answer `429` with `Retry-After: 60`; malformed JSON answers `400`. The gateway has its own location for these routes: it never forwards `Cookie`, answers `403` itself to a request that has one, forwards `Host`, `Content-Type`, `Origin`, `Sec-Fetch-Site` and `Accept`, hides `Set-Cookie`, and accepts JSON of at most 1 KiB. nginx cannot tell an empty `Cookie` header from none. PRs 36, 40.

E13. Device approval is rendered by the Vault in the response to the form post, and no link carries a pairing (B9). Plan (L9): the `/devices` page lists devices through an internal endpoint. Built: `POST /devices` with `action=review` and the typed code answers `200` with a confirmation page rendered by the Vault (`pages::device_review`, escaped, one form that posts `approve` back, `form-action 'self'`, `Referrer-Policy: same-origin`, no `Location`). `approve` and `revoke` answer `303` to `/devices?notice=approved|revoked|invalid`, constants only. The Console's `/devices` reads nothing but `notice` from its query, so a code in an address renders no confirmation. The internal devices endpoint takes no code and refuses unknown fields. The page applies no recency rule beyond a live admitted SSO session of the active registration; B9's fresh login belongs to the agent step. PR 36.

E14. The Vault's disable route does not port the console's workspace header check, and its prune loop runs only with a policy file. Built: `POST /admin/users/{id}/disable` checks the administrator lease itself; `check_workspace_context` (a header only the Console sends) is not ported, and organization isolation is the `organization_id` condition of the update. The prune loop (expired sessions and pending logins, every 60 s) starts only when a policy file is configured, and a transaction-scoped advisory lock lets one replica prune per round. The Console's own prune loop was deleted with its login code, so an installation with no policy file prunes nothing; it has no login either. PRs 35, 41.

### Passkeys and quorum

E15. Quorum-approved passkey enrolment is built as the plan's design with these differences. Plan (L10, open question 6): a `counts` column, existing rows set true, the owner path sets it. Built (migration `20261206000010`): existing rows are set true only where they counted before (an enabled user of the organization who is a local member of one of its admin groups), not every row. Passkeys of former administrators, disabled users and non-members start as not counting. The table-level `INSERT` of `sinete_console` and `sinete_vault` on `public.console_webauthn_credentials` is replaced by a column-level `INSERT` that leaves out `counts`, so neither role can insert `counts = true`, and neither has `UPDATE` on it. The change kinds `custody.passkey.enrol` and `custody.passkey.remove` carry the custody organization and user ids (as the A1 usage kind does), not the Workspace ids. `custody.apply_passkey_change` (executable by the Vault only) maps them and re-checks that the proposer, the approvers and the holder are enabled local admin-group members, that every approver holds a counting passkey, that the stored key matches the reviewed key hash, and that a removal leaves at least the required number of members. It does not check signatures: the Vault's `verify_quorum` does, and anyone holding the Vault's database role can call the function directly. A bridge table `custody.passkey_proposals` (Console `SELECT`, `INSERT`) tells the review pages which proposals are passkey changes. At most one proposal is open per passkey and 5 per person. PRs 39, 41.

E16. `sinete quorum-member` marks nothing unless told which passkeys. Plan (L10): the owner path sets `counts` for the user's credentials in the membership transaction. Built: `--passkey <credential id hex>` (repeatable) or `--all-passkeys` is required to mark; without either the command changes the membership only; it always prints every passkey of the account (id, key SHA-256, creation time, AAGUID, whether it counts, what this run marked); `--revoke` clears the mark on all of the account's passkeys; the ledger event carries ids and key hashes. `set_membership` keeps its signature and marks nothing; the marking is `set_membership_with_passkeys`. Why: marking every passkey of the account would count one that a session registered a minute earlier. PR 39, `crates/sinete/src/main.rs:65-96`.

E17. The approval's transaction boundary is as planned, with one addition and one gap. Plan (L8, D14): the Vault's transaction commits before the site inserts the approval row. Built as planned. Added: the Console keeps the proposal row locked across the Vault call (bounded by the 2 s client timeout), because the challenge is computed from that row. Gap: the failure case where the site's insert fails after a successful Vault answer has a test for the Vault half only. The apply-time check stays at 0. PR 37.

### Console, gateway and deployment

E18. The Console's database source and the rollback switches were removed with its login code, so the rollback by value of L5 and L6 ended at L11. Plan (L5, L6): `console.session_source` and `gateway.loginUpstream` as reversible values, removed in L11. Built: both are gone, with `console.sso_only`; `session_url` is required; the gateway sends the login, passkey, disable and pairing routes to the Vault unconditionally; the chart refuses to render the removed values. A rollback is the previous release's binaries, files, values and gateway template. While it existed, `SessionSource` was an enum with two variants, not a trait. PRs 32, 34, 38, 41.

E19. The gateway was cut over in two steps, with the plan's default flipped. Plan: `gateway.loginUpstream` defaults to `console` until L6. Built: the four login routes moved first, with default `vault` (PR 38); disable, passkeys, `POST /devices` and the pairing calls followed in a second change (PR 40). The gateway has three locations for the Vault: `/a1`, `@vault_login` (adds `Cookie`, `Sec-Fetch-Site` and `Accept`, and lets `Set-Cookie` through) and `@vault_machine` (E12). The chart's gateway template is a link to the Compose one, so there is one file. Gateway-level assertions run in `deploy/custody-gateway/test-startup.py` against a Vault fixture that requires the gateway's client certificate. Two-hostname mode was dropped (the lead's answer to open question 2): login in the Vault needs the one origin, and the lab runs in the gateway layout with its overlay files folded into `deploy/local-sso`. PRs 38, 40.

E20. P8 and P9 applied. Plan (D12): paths unchanged. Built (decision record P8 and P9): the internal paths lost their version segment (`/internal/login/{session,ready,approval,devices,policy}`), the gRPC package is `sinete` (`/sinete.Vault/*`), the ALPN name is `sinete-edge`, the agent token prefix is `sat.`, the discovery document has no list of versions and an out-of-date client gets `426` `update_required`, the tunnel subprotocol is `sinete.tunnel`, and the pending-login HKDF label and associated-data tag lost their `v1`. Every token issued before the upgrade stops validating; logins in flight restart. No removed key, variable or endpoint is accepted or hinted at; only `docs/upgrade.md` and the README upgrade tables name removed inputs. PR 48.

E21. Awaiting the owner's confirmation: labels that are inputs to hashes, signatures or associated data of stored data keep their bytes. Taken by the lead. P8 names `sinete.change.v1`, `sinete.checkpoint.v1` and `sinete.custody.sso-registration.v1` (with `sinete:oidc:registration:v1` and `privileged-session:v2`). Pull request 48 found the same class and left it, each with a comment in the code: `sinete.ledger.v1`, `sinete.envelope.v1.data` and `.dek`, `sinete.kek.local.v1`, `sinete.kek.sealed.v1` with its `.file` and `.file-key` forms, `sinete.share.v1`, and `sinete.content.v1.dek` and `.data`. These are fixed constants, not versions: renaming one makes data written under it fail to verify or decrypt, and accepting two names is the negotiation P8 forbids. Golden tests are untouched. Short-lived labels (the pending-login ones) follow P8. If the owner rules otherwise, each rename is a data migration of its own. PR 48.

E22. Awaiting the owner's confirmation: the protocol document uses `/api/` as the path prefix. Taken by the lead. Plan and P8: remove the version segment. Built: `docs/protocol/v1.md` became `docs/protocol/protocol.md` and every `/v1/` segment became `/api/`. Removing it entirely would put `/admin/...`, `/me` and the rest of the API on the same paths as the Console's pages; `/api/` is a prefix, not a version. It sits next to `/.well-known/` and the reserved `/vault/`. The Vault serves no `/api/` route yet. PR 48.

E23. Configuration shape. Built as decided in the configuration slice (2026-12-06). `sinete.toml` has a top-level `public_origin`, a top-level `[login]` (`policy_file`, `ca_file`) and a top-level `[unsafe]` (`database_tls_disabled`, `private_idp_addresses`; both off; one warning line for each switch that is on and that the process reads). The relying party id is the host of `public_origin`, which must be a lowercase DNS name with a dot (`*.localhost` passes). An explicit `--config` or `SINETE_CONFIG` that names a missing file is an error. The server crates read three environment variables, `RUST_LOG`, `SINETE_CONFIG` and `SINETE_LOG_FORMAT` (`text` or `json`), and `crates/sinete/tests/boundaries.rs` fails on any other. The OIDC policy file has one format and no `version` key; the registration fingerprint of the same content is unchanged. Two-hostname mode, `console.allow_insecure_loopback` and the Vault's separate inputs added in L3 to L5 (`oidc_config_file`, the `SINETE_VAULT_OIDC_*` variables, `allow_private_addresses`) are gone. `[vault.custody] database_max_connections` (default 10, 1 to 100) stayed under `[vault.custody]`. PRs 34, 41, 43, 48.

E24. The Vault takes its own OIDC inputs, not the Console's variables. Plan (4.6): the Vault reads `SINETE_CONSOLE_OIDC_CONFIG` and the CA variable, so there is no operator rename. Built (decided by the lead in L5): the Vault had its own inputs from the start and the Console's variables were no longer read after L11; E23 then replaced all of them with `[login]`. PRs 33, 34, 41, 43.

E25. Console behaviour that differs from the plan after L11. `/admin/sso` shows the policy as the Vault reports it (E10) instead of reading the file; `/readyz` checks the installed origin and the Vault's ready probe, not the policy registration; the inventory grant insert accepts only a current privileged lease and no longer a session without a registration; and the session check is made before the database transaction in every writing handler except `review::actions::approve` (D6; `crates/sinete-site/src/session_source.rs:10-45`), so the Console holds no policy, user or session row lock across the Vault call. PRs 41, 42.

### What is not done

E26. L12 (shared rate limits) is not done in this release. Login budgets (`AuthBudget`) and the permits of E8 are per process. With two Vault replicas a client that spreads its requests gets up to twice the stated rate. Plan D10 accepted this until L12.

E27. Conditions of plan 5.2 not met by a test or a run. No test seeds an organization, users, links, a live session, a pairing, an agent session and a quorum passkey and migrates them with `v2`'s migrations (the CI job `upgrade` runs the previous release's tests; `an_agent_session_the_console_wrote_before_the_migration_validates_as_the_vault` covers one piece). Nobody has rehearsed the lab through a real identity provider, measured the session lookup to size `database_max_connections`, or run an old Console against the new database outside the `upgrade` job. The K1 to K3 contract migrations are for the following release (D5); plan 0003 says which reads of the Console they must not break. Amendment (2026-12-06): the seeded-database check now exists as `crates/sinete-vault/src/login/upgrade_tests.rs`, in the normal `test` job. It brings a fresh database to the previous release's schema with the real migrator (`MIGRATOR.run_to` the last migration of `main` at 114b490, `20261128010011`; the 24 migrations of that prefix are pinned by version and SHA-384, so editing one, removing one or inserting another among them fails the test), seeds it with copies of the previous release's console and owner statements run as the roles that ran them, migrates it with `Db::migrate`, and asserts as the Vault role what the plan's 5.2 item 3 lists: the cookie-hash lookup of both sessions, the active registration and fingerprint, the agent token through `custody.agent_session`, the approved and pending pairings through the Vault's `redeem`, `counts` backfilled for the quorum member's passkey and not for a non-member's or a former member's, `custody.vault_approver`, and the passkey counter advancing once and refused on replay. It also asserts that no seeded row changed and that the previous console's statements still run and its limits still hold. Open from E27 as before: the lab rehearsal, the pool sizing and the old Console outside the `upgrade` job.

## Part F: the product's front door (plan 0004)

Taken on 2026-12-07 by the lead under the owner's delegation, on an independent review of plan 0004. The owner decided that the gateway's limits are to be fixed in the product. F19 to F21 were added the same day, on the owner's direction. Three items await the owner's confirmation: F5 (one release, rollback is the previous release); that TLS ended by the platform stops being a supported layout (it amends A2, and ADR 0012 decision 3); and F10 as part of this step. Each item below was decided; the plan says where it is applied.

F1. The NGINX gateway goes. A security boundary of the product should be code the product tests, in one language; a platform should need nothing but a TCP load balancer or a passthrough route; and the deployment loses a second program with its own configuration language. Considered and rejected: generating NGINX's maps from the typed route table, and a Rust layer-4 splitter in front of NGINX.

F2. The front role is the first form of the exposed part of B1 and B17: its own subcommand `sinete front`, its own configuration scope and its own Deployment, with no database login, no KEK, no audit key, no proxy CA key and no certificate private key other than the public TLS key (and its client key towards the Console and the Vault). It is not part of `sinete all`. It replaces the gateway Deployment one for one; the tunnel process (`edge`) keeps its role. C5's exception for the listener key is now standing on every installation.

F3. HTTP parsing. The analysis rests on what `hyper` and `httparse` do at the versions in `Cargo.lock`, read from their source. The front door does not rely on the library to refuse ambiguous framing: it reads the request head itself, bounded in size and time, and validates the raw bytes before the library sees them (one `Content-Length` at most and none with `Transfer-Encoding`; only `chunked`; no bare LF; no folding; no space before the colon; no repeated singleton header; origin-form only; no control characters). A failing request gets `400` and the connection closes. Every request is re-serialized towards the upstream from the validated parts. A framing error found while a body streams closes the upstream connection. The smuggling matrix is a table of raw inputs with the expected outcome of each.

F4. An upstream connection is not shared between client connections: one upstream connection per client connection and upstream, closed with it. This costs latency and is accepted.

F5. One release and no selector (P9). The work lands on an integration branch where NGINX and the front door coexist and the same generated case file runs against both; the last slice deletes NGINX; the branch merges to `main` as a whole, as `v2` did. No release ships an `entry` switch. Rollback is the previous release.

F6. Agreement tests run in both directions. The case file is generated from the typed table and replayed against NGINX, and a second test reads NGINX's maps and checks that every route they accept is in the table. Every deliberate difference from NGINX is a named, listed exception with its reason, and the test fails on an unlisted difference.

F7. The table rows follow what NGINX does today: six static assets, the certificate id pattern as it is, any query on the `usage` routes, exactly `application/octet-stream` on upload, and `Host` and SNI compared case-insensitively.

F8. The Console's header allow-list includes `X-Sinete-Workspace`. A test in `sinete-site` lists every request header the Console reads and fails when the front door's allow-list for the Console lacks one.

F9. Timeouts are set per route class. The download route (assets up to 256 MiB) has no total deadline, only limits on idle time between reads and writes.

F10. The Console authenticates its caller. This is kept in this step as a security fix: today any workload that reaches the Console's port is served. The front door presents a client certificate, the Console requires it, and probes move to a plain health listener. The upgrade notes say so and `portal-smoke.mjs` changes with it.

F11. Availability. At least two replicas by default, a PodDisruptionBudget and anti-affinity in the chart; graceful shutdown that stops accepting after a drain delay, drains with a deadline, with `preStop` and a termination grace period sized to it. In the front crate the lints `unwrap_used`, `expect_used`, `panic`, `indexing_slicing` and `arithmetic_side_effects` are denied, not warned. The head validator and the route matcher get fuzz targets that run in CI for a bounded time.

F12. Resources. A stated memory budget per connection times the connection cap, and a container limit derived from it; a cap on requests per connection and on connection lifetime; keep-alive figures corrected to what the library enforces. The client address is stated per topology: preserved with `externalTrafficPolicy: Local`, lost behind a passthrough gateway that does not send PROXY protocol, as at Musa.

F13. A proxy in front. The product cannot prevent an operator from putting an HTTP proxy in front; with F3 the front door is strict on its own, so the plan says what is and is not tested and no longer says "refused by the design".

F14. Observability. Counters by outcome and refusal reason; a connection-level log line by default (peer address as seen, SNI, ALPN, outcome; no path and no header), because no hop records who connected today; refusal logs rate-limited; a warning well before the certificate expires; readiness does not fail on a certificate that is merely close to expiry.

F15. Overload on the machine routes answers `429` with `Retry-After`, because the released agents treat anything other than `202`, `200` or `429` on the pairing token route as an expired pairing.

F16. Compose. The front door runs as the image's user (65532, not NGINX's 101); the upgrade notes give the ownership change of the key files and the renamed directory and variables.

F17. From the review of Musa's cluster: a passthrough path can cut a connection that is silent for an hour, an AWS NLB cuts one after 350 seconds, and a passthrough listener may cap simultaneous connections per backend. The agent tunnel gets a keep-alive below 350 seconds as a requirement of the plan, on the agent and in the tunnel process, both in the same release.

Note of 2026-12-07 on F17: superseded by F20. The facts in F17 stand (350 seconds, one hour, the cap per backend); the requirement of a keep-alive on the agent and in the tunnel process is withdrawn from plan 0004 and belongs to the protocol and agent step.

F18. Libraries (owner, 2026-12-07: use the tokio stack and only solid Rust libraries that fit together). The front door is built only on the stack the workspace already runs on and adds no new third-party crate: `tokio`, `hyper` (its HTTP/1 server and client connection types used directly), `hyper-util`, `http`, `http-body-util`, `bytes`, `rustls` with `tokio-rustls` and `aws-lc-rs` (one TLS stack, the ClientHello read with rustls's own acceptor API), `httparse` for the raw-head validator (the parser `hyper` itself uses, so the front door and the upstreams, which are axum on hyper, read a head with the same parser), `tower` only where a layer already exists, and `tracing`. Not used in the front door: another HTTP framework or proxy library, a second TLS implementation, `axum-server`, `reqwest`. The plan lists each crate it uses and each it considered and left out.

F19. Sequencing (the owner, 2026-12-07, through the lead): the front door makes sense, but it enters the product in a coordinated way and not in parallel with everything else. No code of plan 0004 starts before two gates outside this repository have passed: the Musa installation runs `v0.1.0-alpha.7` with the product's NGINX, and the agent pilot there has passed end to end (pairing from a Mac, one certificate use through the tunnel). The pilot is the first real use of the entry path and the tunnel, so its findings go into the plan before the security-relevant slices are written; the plan is re-read against them before the validator slice.

F20. The tunnel keep-alive leaves plan 0004. Decision A3 already replaces ALPN `sinete-edge` and device mTLS with a tunnel on the protocol's own routes, and a framing change now would force every agent to be replaced for a tunnel that is going away. Until that step the tunnel behaves as today: an idle tunnel is closed by the front door's splice idle limit (10 minutes, as NGINX does today) and the agent opens a new one. The agent is not changed by plan 0004, and an alpha.7 agent keeps working against the front door. The heartbeat belongs to the protocol and agent step.

F21. One coordinated sequence for the entry path: NGINX today; plan 0004 (the front door for browsers by HTTPS, the tunnel spliced by ALPN); the protocol and agent step (the tunnel moves to the origin's own routes, ALPN and device mTLS go, the heartbeat lands); B1 and B17 (exposed part and key part); tenancy by host (C4). Plan 0004 section 3.4 lists, for each step, what is added, what is deleted and what an operator changes. Whether a platform may end TLS again is reconsidered at the protocol and agent step, because its main technical reason for passthrough (routing by ALPN) is gone then. Plan 0002 is not edited by plan 0004; section 3.4 lists the amendments for its own revision.

Notes of 2026-12-07 on part F, from re-reading plan 0004 at v0.1.0-alpha.8 (part G, plan 0005). They are proposals for the lead and the owner, not decisions:

- On F20: "the alpha.7 agent" becomes "the alpha.8 agent". Agents older than alpha.8 are refused by the alpha.8 server already (G5), with or without the front door. The front door still changes no agent source file.
- On F7 and F8: the table also needs the discovery document, `POST /agent/portals` and two more `/devices` notices, and the front door sets `X-Sinete-Client-Address` on the Vault's login and machine routes, because the Vault limits requests by it.
- On F11: the drain delay runs in the process only, without `preStop`. Both together count the delay twice and use up the whole grace period (plan 0004, 4.10).
- On F19: the assignee of issue #90 decided to start S1, which adds a table and tests only, before the second gate is shown to have passed; plan 0005 says the owner has not tried pairing yet. This needs the owner's confirmation (plan 0004, open question 17). The pilot's findings still go into the plan before S3.

## Part G: the agent's first run (plan 0005)

Taken on 2026-12-07 by the lead under the owner's delegation, after the owner set the scope for release v0.1.0-alpha.8: there are no real users, nothing is kept for compatibility, and the six-step first run is delivered fast. **All of G1 to G9 await the owner's confirmation.** Where they differ from the target of parts A and B, G is the choice for alpha.8 and the plan names what the later step replaces.

G1. Who validates the code: the person, in their own SSO session (B9). The administrator's control is the release of the device. One behaviour, no setting. Reason: the person is the one who sees the computer's name and the code; the administrator sees only a list.
G2. Order: plan 0005 comes before plan 0004. With G6 the tunnel stays on ALPN, so plan 0004 changes little (plan 0005, section 7). Reason: the first run is the owner's priority and the front door has no user-visible effect.
G3. No hand-made files on the person's computer: no `agent.toml`, no CA file, no operator-signed device certificate, no `openssl`. The agent makes its key; the Vault signs the device certificate at redemption; discovery gives the agent the Edge address, the Edge CA, the portal CA and the portal URL. Reason: these are the manual steps the first real use needed.
G4. No password typed into the browser. The browser is controlled over Chrome's DevTools pipe, which answers the proxy's login; the credential is kept (it keeps other local processes off the proxy) and never shown. Reasons and rejected options in plan 0005, 4.5. Windows is a spike.
G5. No compatibility, no migration, no update-required handling beyond what exists. The agent's file format is deleted. Operator-visible removals are listed in plan 0005, section 8, for `docs/upgrade.md`.
G6. For alpha.8 the device certificate and ALPN `sinete-edge` stay (a deviation from A2 and A3, reversible: the A2/A3 step replaces them with a WebSocket tunnel and DPoP). The key is a 0600 file, not the OS keystore. Reason: about 20 engineer-days instead of about 45, and the mTLS handshake already ties the token to the key. Cost: a same-user process can read the key; the device CA key is a file in the Vault's Pod.
G7. Discovery is one document, `/.well-known/sinete`, served by the Vault, trusted only over public TLS and stored per address at pairing (B2, B12). Not a general standard.
G8. Release of a device is one administrator, no quorum, recorded in the ledger; the device id is derived by the Vault from the public key, so a release survives a new pairing. Reason: release alone lets nobody use a certificate (a published rule does, and it keeps its quorum). Storage is per Sinete address from the start (P3); the switcher and signing are later.
G9. No profile file and no settings screen. The person types the Sinete address; the app keeps its own state per address in its data folder. Which portals "open portal" offers comes from the Vault: the application pack filtered by the person's published usage rules, on a new read-only route. Labs and tests use hidden flags of the `portal` command (`--data-dir`, `--extra-ca`, `--sinete`), not a file. Awaiting the owner's confirmation.

Taken on 2026-12-07 by the owner, after the first real use of the agent at a production installation (three company A1 certificates, no published rule, six unsent drafts, one administrator). Slice S7 of plan 0005.

G10. A usage rule can name the whole organization. Owner: "todos os users da org da Musa têm que ter acesso aos 3". The rule means "everyone admitted to this organization may use this certificate on this portal". A person who signs in through the organization's SSO and is admitted is covered with no per-person row. Per-person rules keep working. Each use is still a ledger event with the actual person, device, certificate version and portal.

G11. An administrator's rule is published at once, with no second approver. Owner: "não precisa de segundo aprovador se o cara for admin; tem que ser assim, a regra tem que poder fazer isso". The ledger event says it was published by an administrator without a second approver. Only an administrator could ever propose a usage rule (`custody.a1_usage_proposer` needs `custody.primary_admin_org`), so the quorum path for usage rules had no remaining use and is removed for usage rules. The quorum stays for passkey enrolment and the other places that use it (B7, D4, E15). This supersedes the last sentence of G8 ("a published rule ... keeps its quorum") and open question 1 of plan 0005. Cost, stated plainly: under SSO-only assurance the identity provider alone decides who may use a certificate.

G12. A rule follows the certificate across renewals. Owner: "quando renovar o certificado tem que manter as regras". A rule names the certificate; the version in use at signing time is the current one, and the ledger records which version signed. A rule is deleted with its certificate, as are its drafts; importing the same file again is a new certificate with no rules.
G14. Portals that ask for the client certificate in a TLS 1.2 renegotiation are reached in alpha.8 (owner, 2026-12-07: "tem que passar na prefeitura de São Paulo"). Measured the same day with one request without credentials: `nfe.prefeitura.sp.gov.br` sends no CertificateRequest in the first handshake, sends a HelloRequest after `GET /loginicp.aspx`, and asks in the second handshake; secure renegotiation is supported; a TLS 1.3-only attempt did not complete; IIS. Taken by the lead under the owner's decision. Choice: a second upstream connector, used only for applications the pack marks `renegotiates = true`, built on AWS-LC's libssl through the locked `aws-lc-sys` 0.47.0 with its `ssl` feature (the same libcrypto that rustls and aws-lc-rs use, no second crypto library family), in a dedicated FFI crate `sinete-reneg-ffi` with a safe API. TLS 1.2 only, one renegotiation per connection and only when the server asks, the server certificate verified by the same rustls verifier and roots as the rustls connector, the private key never in the Edge (libssl's private-key method starts the Vault signature and answers `ssl_private_key_retry`). Rejected: `boring`/`boring-sys` (a second crypto library family and a second libcrypto in the Edge), a C shim of our own (more unsafe and C to review for the same result), and doing without the portal. Cost: the Edge build needs cmake and libclang (`aws-lc-sys` generates the libssl bindings with bindgen) and builds AWS-LC through CMake. Plan 0005, slice S10. Awaiting the owner's confirmation.

## Part H: the native certificate (plan 0006)

Taken on 2026-12-07. H1 and H2 are the owner's. H3 to H12 are proposals by the lead for plan 0006; **all of H3 to H12 await the owner's confirmation.** Where they differ from earlier parts, H is the choice for this plan.

H1. The company's certificate lives inside the computer's own certificate system on macOS and Windows. Owner: he wants it to work on the MacBook and on Windows, with the certificate configured inside the computer, so that when a site asks for a certificate the computer is asked and provides it, which makes it compatible with many sites. Any site in any browser that asks for a client certificate gets the operating system's list; the person chooses the Sinete certificate; the Vault signs each request and the private key stays in the Vault. macOS uses a CryptoTokenKit persistent token, Windows a CNG key storage provider (plan 0006, 4.2 and 4.3).

H2. The agent and the desktop app stop opening portals. Owner: remove the portal opening from the agent; he wants to see the certificates he has by name only, the configured organization, and to log in and out. Removed: "Open portal", the isolated browser, the DevTools pipe, the loopback proxy, the portal list and the Edge tunnel from the agent. The app shows the organization, the certificates by name, the computer's state, the session, and sign in and sign out. The certificates it lists are exactly those it installs in the operating system; signing out removes them (plan 0006, sections 2 and 4.7). This overrides G4 and G9's portal list for the agent, and the "open portal" step of plan 0005's six steps.

H3. The Edge is kept dormant in plan 0006, off by default in the chart, and removal is decided after one production release of native use. Alternatives: remove in a contract release; keep for a named future client. Reason: removing it is a contract release of its own, and the cost of waiting is CI time and surface, listed in plan 0006, section 7.

H4. The rule for native use is a grant per certificate for a person or the whole organization (G10's shape), with a confirmation level, and no portal. The Vault cannot check the portal because the operating system gives the provider only a digest. It replaces the portal rule as the main rule. Existing portal rules are marked inert and the Console offers a one-action "Allow native use"; the alternative is conversion by the migration. G11 (an administrator publishes alone) and G12 (the rule follows renewals) carry over.

H5. On macOS the sandboxed extension reaches the agent through a Unix socket in the app group container, and the agent verifies the peer's code identity; the alternative is XPC. Reason: the agent's local channel is already a Unix socket with a peer verifier.

H6. Defaults for the exposure of native use: the Vault enforces the grant's confirmation and the SSO freshness; the agent asks once per 10-minute window per certificate; 60 signatures per minute and 2,000 per day per person and certificate, with denials recorded; browsers by publisher pass on Windows once the window is open, other programs ask each time. The numbers are unmeasured.

H7. Only the person's own store is touched. The leaf and the intermediates are published; the root is never installed and no trust setting changes. Intermediates added on Windows are tracked and removed with the certificates.

H8. The native request is authenticated by the bearer session plus a per-request signature with the device key, with a single-use nonce; alternatives: mTLS on a second host name, or the Edge's tunnel. This changes the brief's "mTLS" and leaves the device certificate with the dormant Edge as its only consumer.

H9. The app shows each certificate by label and expiry only.

H10. A thin Swift extension for macOS (about 300 lines, forwarding to the agent, no logic), with all other code in Rust. This is an exception to ADR 0004 ("all Rust") and needs an amendment.

H11. The device key moves to the operating system's keystore before native use leaves alpha; a native alpha may ship with the key file of G6. Reason: with native use the agent is a signing relay for any program of the user, and the key file can be read by the same processes.

H12. Native use is a per-organization setting, default off, turned on by an administrator in the Console and recorded in the ledger.
