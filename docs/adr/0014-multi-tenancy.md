# 14. Multi-tenancy

Status: proposed

[ADR 0016](0016-native-first-vault-boundary.md) proposes resolving tenants
in the Vault from an admitted canonical origin and keeping shared hosting
behind an isolation gate. The exposed part below is not a requirement for
the first HTTPS or client-contract cutover.

Note, 2026-12-06: the hidden `sinete init` stub that the text below calls
"today" was removed from the binary. `sinete init` here is a planned command
that does not exist yet.

Checked against: v0.1.0-alpha.5. Paths are relative to the repo root.
Citations were re-read against that checkout unless marked "(from the code survey, not
re-read)". Everything below is design; none of it is implemented or measured.

Decisions cited as P<n>, A<n>, B<n> and C<n> are in the [decision record](../plans/0000-decision-record.md).

## Context

Ryro will sell the Vault as a hosted service (SaaS). The same code stays open
source for self-hosting. A self-hosted installation is one tenant. Decisions
P4, A7, A8 and A9 of the 2026-12-05/06 record apply, as amended by B2, B3,
B6, B8, B10, B11, B13, B17 and B18 of the review record.

Vocabulary: the "exposed part" (crate `sinete-portal`) serves clients and
portals; the "key part" (crate `sinete-vault`, with `sinete-keys`) does login,
rules, quorum, signing and the ledger. They are two parts of one binary. See
ADR 0011 and ADR 0012.

Today the code is single-tenant by construction. These are the points that
must change:

- `custody.console_installation` is a singleton row with one nullable
  `organization_id` (`crates/sinete-db/migrations/20261128010001_custody.sql:28-33`).
- `custody.sso_policy` is a singleton with one revision and one registration
  (`crates/sinete-db/migrations/20261128010004_custody_sso_policy.sql:3-12`).
- `custody.vault_kek_witness` is a singleton (`20261128010011_custody_kek_witness.sql:4-9`).
- The Vault config has one `organization = "<string>"`
  (`crates/sinete-vault/src/config.rs:56`).
- The custody ledger code is hard-wired to chain `'main'`
  (`crates/sinete-db/src/custody_ledger.rs:86,97`). The migration that joins the
  two profiles also checks for `'main'`
  (`crates/sinete-db/migrations/20261128010002_unified_ledger.sql:73-75`).
- The OIDC policy is one mounted file that the CLI activates
  (`crates/sinete/src/main.rs:46-60` shows the policy commands; the loader
  `oidc.rs` was not read in detail, Unverified).
- No row-level security exists. `grep -ri "ROW LEVEL"` over the migrations
  finds nothing (a search for `POLICY` only matched comments about Cedar
  policy sets).

## Decision

### Tenant model

A tenant has a `tenant_id` (uuid), a slug and one or more hostnames. All
tenant data carries `tenant_id`. The word "organization" in the current schema
becomes "tenant" in new code. Self-hosted: exactly one tenant.

### Resolving the tenant

1. The exposed part reads the `Host` header (HTTP) or the request URL and asks
   the key part, over the socket, to resolve it against the `tenant_hostnames`
   table (hostname unique, tenant id). The exposed part never queries the
   database. It may cache the answer for at most 60 seconds, so a suspension or
   a hostname change takes effect within that time. It does this before
   routing, authentication or any other call.
2. A host that names no tenant (unknown or unverified), a suspended tenant and
   a deleted tenant all get the same generic 503 with no detail for an
   unauthenticated request, including the discovery document. An authenticated
   client of a suspended tenant gets 403 `tenant_suspended`. The discovery
   document does not publish the tenant state.
3. The resolved `tenant_id` is the only source of tenancy. It is never taken
   from a body, query, header other than `Host`, or token claim. A token claim
   is checked against it (see "Tokens").
4. The exposed part passes `tenant_id` to the key part in every RPC. The key
   part validates the access token and the DPoP proof itself (the exposed part
   only forwards them) and re-checks `tenant_id` against the token or session.
   It does not trust the caller's value alone. Authorization never rests on
   the identity of the calling peer, because the exposed part is the only peer
   on the socket and carries portal and admin traffic alike.
5. Self-hosted: one tenant, and the hostname is the configured public URL.
   Requests for other hostnames are refused.

Wildcard SaaS hostnames (`<slug>.example`) and customer-owned hostnames use the
same table. Customer hostnames need domain proof (below).

Sibling tenants under one platform domain are exposed to cookie tossing and to
tenant-chosen strings rendered on a shared domain. SaaS tenant hostnames must
be under a domain on the Public Suffix List, or every cookie must use the
`__Host-` prefix with no `Domain` attribute. All tenant-supplied strings
(display name, device name) are escaped and length-limited when rendered. A
test must show that a cookie issued by tenant A's host is not accepted on B's.
Unverified: no draft chose between the two options yet.

Hostnames in an application's portal allow list are matched exactly in v1. The
suffix-matching observation mode of today is an operator-only diagnostic, off
by default, never configurable by a tenant and outside the protocol (B16).

### Isolation layers

Each layer must hold alone.

**What each part can reach.** The exposed part has no database access (B17).
Ledger events and recorded content go to the key part over the socket, and
only the key part holds database credentials. Unverified: throughput of that
path. It must be measured before the design is committed; if it is too slow,
the fallback is a restricted insert-only database role for the exposed part.
This matters for RLS below: RLS protects against bugs in the key part (a
query that forgets a tenant filter, a wrong connection). It does not protect
against a compromised key part process, which holds the database credentials
and sets `sinete.tenant_id` itself. A compromised exposed part cannot reach
Postgres at all, but see the blast radius section for what it can do.

**1. Row-level security (RLS).** Every tenant table gets
`ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`, with a policy
`tenant_id = current_setting('sinete.tenant_id')::uuid`. Each transaction
starts with `SET LOCAL sinete.tenant_id = ...`, set by a single database
helper that is the only way to get a connection. A missing setting makes the
policy return no rows (use `current_setting(..., true)` and a NULL-safe
comparison). The runtime roles are not table owners and not `BYPASSRLS`. The
owner role used by `sinete migrate` bypasses RLS by being the owner; no
running process uses it (this is already a rule in
`crates/sinete-db/migrations/20261127000002_ledger.sql:20-28`, comment).
Only the key part connects to the database, so only its role needs these
policies.

Current state of the schema, from the migrations:

| Table group | Tenant column today | Change |
|---|---|---|
| `custody.console_users`, `console_enrollment_grants`, `vault_a1_inventory`, `console_a3_inventory`, `console_a1_usage_drafts`, `a1_usage_grants` (PK includes it) | `organization_id uuid` (`20261128010001_custody.sql:37,61,154,194,235`; `20261128010007_custody_a1_usage_grants.sql:17,28`; mapping of lines to tables not re-read) | Rename to `tenant_id`, add RLS. |
| `custody.agent_sessions`, `agent_pairings` | No tenant column in `agent_pairings` (`20261128010008_custody_agent_pairing.sql:3-16`). Line 51 of that file is `organization_id` in the result of the function `custody.agent_session`, not a table column; the columns of `agent_sessions` (table at line 23) were not read. Unverified: where the function gets it. | Add `tenant_id` to both, `NOT NULL`, add RLS. |
| `custody.console_organizations` | is the tenant table (`id`, `name`, `origin UNIQUE`, `20261128010001_custody.sql:20-24`) | Becomes `tenants`; `origin` moves to `tenant_hostnames`. |
| `custody.console_sessions`, `console_oidc_links`, `console_oidc_pending`, `console_passkeys`, `console_webauthn_ceremonies`, `approval_registrations`, `a1_usage_proposals`, `agent_pairings` | Not verified to carry a tenant column. Unverified: only some of these were opened. The OIDC link key is `(issuer, subject)` (`20261128010001_custody.sql:114`), and `agent_pairings` references it (`20261128010008_custody_agent_pairing.sql:14`); neither is tenant-scoped. | Add `tenant_id`; make `(tenant_id, issuer, subject)` the key. |
| Workspace tables `console_users`, `console_groups` | `org_id text` (`20261128000020_console_identity.sql:26,55`, from the code survey, not re-read) | Retired with sinete-console (A5) after the inventory. |
| `certificates`, `policy_sets`, `policy_rules`, `applied_changes` | `org text` with a charset check (`20261128000001_certificates.sql:25` read; the other three files from the code survey, not re-read: `20261128000002_policy_sets.sql:16,23`; `20261128000004_policy_rules.sql:13,21`; `20261128000003_applied_changes.sql:16`) | Replace `org text` by `tenant_id uuid`, add RLS. |
| `ledger_head`, `ledger_entries`, `ledger_checkpoints`, `export_outbox`, `export_cursors` | `chain text` (`20261127000002_ledger.sql:31`; `20261127000003_export_outbox.sql:12,22`; `20261128010000_ledger_checkpoints.sql:25`) | One chain per tenant (below). RLS on `chain` through a `tenant_chains` mapping, or add `tenant_id`. |
| `content_staging` | Not verified. Unverified. | Add `tenant_id`. |

Singletons that must change:

| Singleton | New shape |
|---|---|
| `custody.console_installation` | Removed. Tenant state lives in `tenants.state`. |
| `custody.sso_policy` | Keyed by `tenant_id`; the revision counter is per tenant. |
| `custody.vault_kek_witness` | Keyed by `tenant_id` (one witness per tenant KEK). |
| Vault `organization` config | Removed. The tenant comes from the request. |
| `ledger_head` `'main'` | One chain per tenant. |

The `sinete_vault`, `sinete_edge` and `sinete_console` roles are NOLOGIN roles
created by migration (`crates/sinete-db/migrations/20261127000001_roles.sql:30-40`,
`NOSUPERUSER NOBYPASSRLS`). The platform owns logins and passwords (B18):
`sinete migrate`, run with the owner credential, creates the schema and the
NOLOGIN roles and grants them to the login names given in configuration; in
Compose and on a VPS, `sinete init` also creates the logins. Today only
`sinete database migrate` exists and `sinete init` fails by design
(`crates/sinete/src/main.rs:143-145`), so both are work. With the exposed part
off the database, `sinete_edge` is not used by it. The service operator gets
its own role, used only by the operator process (see "The service operator"),
which can write only the tenant life-cycle tables (`tenants`,
`tenant_hostnames` and the KEK reference table) and cannot read any tenant
table. RLS does not replace grants; both apply.

**2. Keys.** One KEK per tenant. The `KekProvider` trait already wraps and
unwraps DEKs under a `KekRef { id, version }`
(`crates/sinete-core/src/crypto.rs:111-122,144`), and the id is "a stable
id of the KEK, such as `local:dev` or a KMS key ARN". A tenant resolves to one
provider instance. The `KekProvider` and `KeyProvider` traits stay in `sinete-core`
(Apache-2.0); the new `sinete-keys` crate (AGPL-3.0-only, B19) holds the
server-side providers and a registry:
`tenant_id -> Box<dyn KekProvider>`, built from the tenant's configuration in
the database (provider kind and key reference, never key bytes). Providers:
file or Secret, cloud KMS, customer-owned KMS key (SaaS). Wrapping binds the
`tenant_id` into the AAD, so a DEK wrapped for tenant A fails to open under
tenant B even if a bug passes the wrong provider. Today `LocalKekProvider`
(`crypto.rs:295`) and the custody raw-file KEK are single instances; the
registry is new work. Suspending a tenant drops its provider from memory.
Customer-owned KMS keys give the customer a kill switch: revoking the key
makes that tenant's signing fail closed. The KEK reference of an active
tenant is changed only by a change approved by that tenant's quorum; the
operator cannot change it.

Two more per-tenant secrets, both with private halves in the key part only:

- **Tenant CA (B2).** One CA per tenant. Its private key is wrapped by the
  tenant KEK. The exposed part generates leaf key pairs for the inner TLS and
  asks the key part for short-lived leaf certificates, only for hosts in the
  tenant's active applications. The agent pins the tenant CA public key in
  the isolated browser profile only. The pin is stored at pairing; a later
  change needs a new approval by the person, and the discovery document alone
  cannot change it.
- **Recorded-content key (B3).** One key pair per tenant. The exposed part
  encrypts recorded bodies to the public key and holds no decryption key. The
  private key stays in the key part. This replaces today's symmetric audit
  content key in the edge.

The exposed part therefore holds no certificate private key, no KEK and no
long-lived secret, with two exceptions: the optional listener TLS key, when the
Vault terminates public TLS itself on a VPS, and the restricted database
credential if the B17 fallback is ever used. It does hold short-lived leaf keys
and session state (B1).

**3. Ledger.** One hash chain per tenant. The chain name becomes
`t-<tenant slug or id>`; the existing check `^[a-z0-9][a-z0-9_.-]{0,62}$` on
`ledger_head.chain` already allows it. The store already takes a chain
parameter (`crates/sinete-db/src/ledger.rs:112,157,209`, read). What
changes:

- `custody_ledger.rs:86,97` replace `'main'` by the tenant's chain.
- The unified-ledger migration joins only `'main'` and refuses to join
  "independently active chains"
  (`20261128010002_unified_ledger.sql:73-75`). Existing data on `'main'` becomes
  the first tenant's chain (see migration section).
- Checkpoints are already per chain
  (`20261128010000_ledger_checkpoints.sql:25,36-37`;
  `crates/sinete-db/src/checkpoint.rs:95-97`). The checkpointer takes one
  advisory lock per chain: `try_lock` locks `(class, name)` with
  `pg_try_advisory_lock($1::int4, hashtext($2))` (`crates/sinete-db/src/lock.rs`,
  read), and `LockClass::Checkpointer` is "of one chain" (`lock.rs:27`). So the
  key already includes the name. With many tenants the Vault runs a scheduler
  that iterates tenants and takes one lock per chain. `sinete-vault` depends on
  `sinete-tasks`, because it runs them (B19). `hashtext` is a 32-bit hash, so
  two chain names can collide and share a lock; that costs throughput, not
  correctness.
- Export cursors are `(destination, chain)` and the outbox is `(chain, seq)`
  (`20261127000003_export_outbox.sql:15,25`, read), so they already separate by
  chain.
- Object Lock storage uses a per-tenant prefix, and the tenant can use its own
  bucket. Unverified: the S3 key layout in `sinete-tasks`.
- Each chain's genesis entry records the tenant id.
- The ledger records a remote-provider signature attempt before the provider
  is called and the outcome after; a signature is never retried automatically
  (B14).
- Ledger verification (`custody_ledger::verify`, `crates/sinete-db/src/custody_ledger.rs`)
  takes a tenant.

Chain per tenant means one tenant's heavy traffic does not lengthen another's
head lock, and a tenant can be exported or deleted with its chain intact.

**4. SSO policy, admins, quorum.** All per tenant, stored in the database and
edited through the API (A8). `custody.sso_policy` becomes a row per tenant.
Activating a revision revokes that tenant's sessions only (today it revokes all;
per ADR 0006 as summarized by the code survey, not re-read). The IdP issuer and client id
are per tenant. The same issuer and subject can exist in two tenants as two
unrelated users. The quorum size and members are per tenant
(`crates/sinete-db/src/custody_quorum.rs:51` `set_membership`, keyed by issuer
and subject today from the code survey, not re-read; it gains `tenant_id`). After setup,
enrolling or replacing an admin passkey needs approval by the existing quorum;
SSO-only assurance cannot create a quorum member (B7). Admin changes are
authorized only by WebAuthn assertions over canonical, tenant-bound change
bytes, verified by the key part (B6). WebAuthn relying party id and origin are the tenant's
hostname, so a passkey for tenant A cannot assert on tenant B.

**5. Tokens.** Every token (browser session, agent session, DPoP-bound access
token) carries the `tenant_id` and an audience equal to the tenant's origin. The
Vault rejects a token whose tenant or audience differs from the resolved
tenant. The token lookup itself is by tenant: today the agent session lookup is
the SQL function `custody.agent_session(bytea, text)`
(`20261128010008_custody_agent_pairing.sql:47`); it gains `tenant_id` and runs
under RLS. A newly approved device has no certificate access until a rule or
an admin approval names it; this is a tenant policy, on by default (B9). The DPoP key thumbprint binds the token to the device key
(A3). Signing keys for tokens, if the Vault signs any, are per tenant.

### The service operator

The service operator is a Ryro (or self-host platform) staff role. It exists
only in SaaS; in self-hosted it is the person who runs `sinete init`.

**Placement (B10).** The operator API is served by its own process mode of the
same binary, `sinete operator`, deployed only in SaaS as its own Deployment. It
is not the exposed part and not the key part, so no second database credential
sits in the exposed part. It has its own database role (B17), limited to the
tenant life-cycle tables: `tenants`, `tenant_hostnames` and the table that holds
the KEK reference. It is not part of tenant protocol. It
has its own hostname and its own identity realm, with its own authorization
server, tokens and WebAuthn relying party id, and it is never served on a
tenant hostname. The protocol has no `/api/operator` route and no `operator`
scope. A test must show that no operator route resolves on a tenant host.
Operators authenticate with external SSO and WebAuthn too (P1), in the
operator realm, separate from every tenant.

**KEK reference.** The reference (provider kind and key id, never key bytes)
is not in the `tenants` row. It lives in its own table, `tenant_kek_refs`. The
operator role can `INSERT` into it at tenant creation and has no `UPDATE` or
`DELETE` grant. A later change needs the tenant's quorum and is written by the
key part. Self-hosted has no operator process; `sinete init` writes the first
row.

**What the operator is, plainly.** In SaaS the operator is also the platform
administrator: the same people deploy the software, run the database and the
hosts, and can read process memory and storage. "The operator cannot read
tenant data" is therefore a property of the operator API and of customer-held
KEKs, not of the platform. Where the KEK is a file or Secret on the platform,
a platform administrator can in principle reach it. Only a customer-owned KMS
key puts a control outside the platform's reach (and even then a running key
part can use the key until the customer revokes it). The blast radius section
below says what a compromise of each part gives.

Through the operator API it can:

- create a tenant (slug, hostname, initial region and limits) in `setup` state;
- set limits;
- suspend and resume a tenant;
- request deletion of a tenant (starts the retention timer);
- read tenant metadata: id, slug, state, hostnames, limits, counters, last
  activity time;
- start a tenant export only if the tenant's quorum approved it (below).

Through the operator API it cannot:

- read any tenant row (certificates, users, rules, ledger entries, audit
  content, sessions). The role has no grants on those tables and RLS has no
  policy that matches it;
- approve, sign, or use a certificate;
- sign in as, impersonate, or mint tokens for a tenant user;
- change a tenant's SSO policy, admins or quorum, or complete its setup (the
  setup token goes to the customer, see "Tenant lifecycle");
- change the KEK reference of an active tenant, or read or touch the KEK. For
  a customer-owned KMS key the operator has no grant on it;
- delete a tenant's ledger before the retention time ends;
- bypass emergency access rules.

Every operator action writes an entry in the tenant's own ledger chain, in the
same transaction as the action (existing rule: audit event and action commit
together; CLAUDE.md "Architecture in one paragraph"). The entry names the
operator identity, action, and reason. The tenant's auditors see it. There is a
second, operator-level log for actions that precede the tenant chain (tenant
creation writes the genesis entry and the first record). A suspension is
visible to the tenant in the ledger even though the tenant cannot act while
suspended.

### Tenant lifecycle

States: `setup` -> `active` <-> `suspended` -> `deleting` -> `deleted`.

- `setup`. Created by the operator, or by `sinete init` in self-hosted. A
  setup token is mandatory (B8), never optional, and is never minted
  into an operator session. Self-hosted: printed once by `sinete init`. SaaS:
  issued by the operator API after domain proof by DNS, and delivered to the
  customer. In `setup` the tenant accepts only the SSO configuration and the
  enrolment of the first quorum; it accepts no certificate import, no rule and
  no portal tunnel. The token authorizes only the setup calls. It is valid for
  24 hours and dies at `setup/complete` or at expiry, whichever comes first. It
  is stored only as a hash, and the setup endpoints are rate-limited, logged and
  refused once the tenant is `active`. The passkey enrolment calls during setup
  need the setup token plus an SSO session that satisfies the binding below. The tenant becomes `active` when: (a) SSO
  works (a test login by the first admin passes the tenant's policy), and (b)
  the quorum has the required number of custody passkeys registered. Only then
  does the key part flip the state to `active`, with a ledger entry. The
  operator cannot complete setup.
  **First admin binding.** Whoever holds the setup token is the root of trust
  for a new tenant. In addition, the creator names the first administrator's
  e-mail address (or a required e-mail domain) at `sinete init` or in the
  operator's create-tenant request, and setup completes only through an SSO
  login whose verified claim matches it. Residual risk: the token holder still
  chooses the identity provider, so a holder who controls an issuer can assert
  any claim. The setup threat analysis is in the threat model and plan 0002.
- `active`. Normal operation.
- `suspended`. Reasons: operator action (abuse, non-payment), tenant request,
  or limit breach policy. Effects: new tokens are refused, existing tokens are
  rejected on next use, tunnels close, no signing. Unauthenticated requests,
  including discovery, get a generic 503; authenticated clients get 403
  `tenant_suspended`; discovery does not publish the state (B11). Data and the
  ledger stay. Resume is an operator action recorded in the ledger. The
  protocol state enum has `setup`, `active` and `suspended` only; `deleting`
  and `deleted` are never visible to a client, which gets the same generic 503
  as an unknown host. Tunnel lifetime: the key part re-checks session and device
  while a tunnel is open and closes it on revocation, session end or
  suspension (B15).
- `deleting`. Tenant quorum approves deletion (a passkey quorum, the same
  mechanism as other changes). A retention period starts (default proposed:
  30 days, configurable by the operator). During it the tenant may cancel.
- `deleted`. The KEK reference is destroyed first (crypto-shred), then rows,
  then objects. The final ledger head hash and the last checkpoint are kept by
  the operator as a deletion receipt and given to the tenant. Ledger entries
  are not rewritten.
- Export. A tenant quorum can request an export of its data: certificates stay
  encrypted under the tenant KEK (the tenant takes the KEK or re-wraps to a key
  it provides), plus the ledger chain, checkpoints and configuration. Export is
  a verifiable bundle. `sinete-tasks` has a `bundle.rs` (`crates/sinete-tasks/src/bundle.rs`,
  387 lines); Unverified whether it fits this use.

### Domain proof

Needed for customer-owned hostnames in SaaS, and before the setup token is
issued (B8). The tenant admin asks for a
challenge; the Vault returns a random value; the tenant publishes it as a TXT
record at `_sinete-challenge.<hostname>`; the Vault resolves it (through a
resolver the platform controls) and activates the hostname. The hostname stays
bound to the tenant. Re-check periodically; a failed re-check marks the
hostname as unverified and the tenant cannot add it anywhere else. Wildcard
hostnames under Ryro's own domain need no proof. Self-hosted skips proof (the
operator owns the host).

### Emergency access without SSO (A9, B13)

If the IdP is down or misconfigured, the tenant's quorum of custody passkeys
can open a time-boxed emergency session. The numbers are the same as in the
protocol:

- N of M custody passkeys of the tenant (the same quorum as for changes), each
  asserting over a canonical, tenant-bound emergency change that names the
  tenant, the reason and the time box;
- the time box is 30 minutes, not renewable without another quorum;
- the session cannot use certificates. It can only repair the SSO configuration
  and the admin registry;
- it is recorded and announced to every admin: a ledger entry at start and end,
  an alert hook, and a banner in the site.

The service operator cannot start emergency access for a tenant; it needs the
tenant's own passkeys. This follows from A8.

### Cross-tenant blast radius

Stated plainly, because the design only reduces it.

- **Compromised exposed part.** It has no database access, no KEK, no
  certificate private key and no content decryption key (B1, B17), so it
  cannot read stored tenant data or sign by itself. But it is one process for
  all tenants, and it is the only caller of the key part. It sees live
  sessions, tokens and DPoP proofs, plaintext of live portal traffic and of
  recorded bodies before encryption, and it can ask the key part for leaf
  certificates and signatures. Because the key part authorizes by validating
  tokens and proofs and not by peer identity (B6), the attacker can misuse any
  session that is live and cannot mint new ones; admin changes need WebAuthn
  assertions it cannot make. This is a residual risk across all tenants with
  live sessions. The TLS 1.3 signing path cannot let the key part check the
  host (ADR 0013); that is a further residual risk.
- **Compromised key part.** It holds the database credentials, all tenant KEKs
  that the platform can reach, the tenant CA keys and the content private
  keys. Every tenant on that instance is exposed: RLS does not help, because
  the process sets the tenant itself. Per-tenant KEKs limit this only for
  customer-owned KMS keys, which the attacker can use while the key part holds
  credentials for them but cannot export. Separate deployments (the split
  mode, or a dedicated installation for a large tenant) are the way to bound
  it.
- **Compromised platform administrator.** In SaaS, the same as the key part
  and more (see "The service operator").

### Limits per tenant

Stored on the tenant row and enforced by the exposed part and the key part:
certificates, users and admins, active devices, concurrent tunnels, signing
rate (requests per minute, per tenant and per certificate), tunnel bandwidth,
recording storage, ledger entries per day, and API request rate. A breach
returns 429 (rate) or 403 with a stable error code (count). Limits are
visible to the tenant. Self-hosted default: no limits. Counters live in
Postgres or memory per replica; exact accounting is not required for rate
limits. No limiter was found: lines 98-106 of
`crates/sinete-custody-console/src/http.rs` (read) are router setup and a
quorum range check, and a search of that file for `rate`, `budget` and `limiter`
finds none. A limiter, if one exists elsewhere, was not located, and any such
code is not tenant-aware.

### Self-hosted is the same code

`sinete migrate`, run with the owner credential, creates the schema and the
NOLOGIN roles and grants them to the login names given in configuration (A6,
B18). In Compose and on a VPS, `sinete init` also creates the logins. Init
then creates the first tenant in `setup` state, with the configured public URL
as its hostname, and writes its genesis ledger entry. It prints the setup
token once; the document set (plan 0002) says what else it prints or stores.
The tenant id is fixed after init. No operator realm is needed: the person
running `init` can use the operator CLI. The multi-tenant code paths run with
one row. This keeps one test matrix.

Note: today `sinete init` is hidden and always errors
(`crates/sinete/src/main.rs:143-145`, read), and only `sinete database migrate`
exists. Both the new `migrate` and the working `init` are work items, to be
listed in the plans.

### Migration of an existing single-tenant installation

Applies to alpha custody installations.

1. `sinete migrate` adds `tenants` and `tenant_hostnames`. It creates one
   tenant from `custody.console_organizations` (one row, `origin` becomes the
   hostname) and the singleton `console_installation.organization_id`.
2. It adds `tenant_id` to all tenant tables, backfills with that tenant, then
   sets `NOT NULL`, indexes and RLS, in that order, in one transaction where
   Postgres allows it.
3. The chain `'main'` is kept and renamed in the tenant mapping: the tenant's
   chain is `main`. The code looks up the chain through the mapping, not by a
   string pattern, so no ledger entry is rewritten and old checkpoints stay
   valid. New tenants get `t-...` names.
4. `sso_policy` and `vault_kek_witness` singleton rows get the tenant id as key.
5. The Vault `organization` setting and the OIDC file are read once to seed the
   tenant's database configuration, then ignored with a warning.
6. The new tenant is `active` directly if SSO and quorum already exist; otherwise
   `setup`.
7. Rollback: take a database backup before. Migration does not support going
   back after RLS is on; this is stated in the release notes.

The workspace tables (`org_id text`, `public.console_*`) follow A5: they are
migrated or dropped after the console inventory is done. Open question below.

## Comparison with other systems

Only from public documentation. Unverified: nothing here was fetched during this
task; both comparisons are from general knowledge and must be re-checked
against current documentation before the ADR is accepted.

- Zitadel has "instances", each with its own domain, settings, identity
  providers and users, and an "organization" level inside an instance. A
  request is routed to an instance by its domain. This is close to our hostname
  resolution. Sinete's tenant is closer to an instance than to an organization.
- HashiCorp Vault Enterprise has "namespaces", isolated sub-Vaults selected by
  a request header or path prefix, with their own policies, auth methods and
  secrets engines, under a shared storage and master key (seal). Sinete differs
  in two ways: the tenant is chosen by hostname, not a header the client
  can set, and each tenant has its own KEK.

## Tests that must prove isolation

All as security tests (CLAUDE.md "Tests"), using `#[sqlx::test]` with two or
more tenants:

1. Cross-tenant read: with `sinete.tenant_id` set to A, `SELECT` on every
   tenant table returns zero rows of B. A test enumerates all tables with a
   `tenant_id` column from `information_schema` and fails if one lacks a policy.
2. Missing setting: a connection without `sinete.tenant_id` reads nothing and
   cannot insert.
3. Cross-tenant write: inserting or updating a row with B's `tenant_id` while
   set to A fails.
4. Runtime roles are not owners and do not have `BYPASSRLS`
   (`pg_roles` check).
5. Service operator role: `SELECT` on any tenant table is denied; writes outside
   `tenants`, `tenant_hostnames` and `tenant_kek_refs` are denied; `UPDATE` and
   `DELETE` on `tenant_kek_refs` are denied.
6. Cross-tenant sign: a valid token from A presented on B's hostname is
   rejected; a sign request for B's certificate id with A's session is refused;
   the signature is never produced and no ledger entry for success is written.
7. Cross-tenant KEK: a DEK wrapped for A fails to open under B's provider
   (wrong AAD, wrong key).
8. Cross-tenant login: an IdP subject admitted in A cannot log in to B unless B's
   policy admits it; a login callback with state from A on B's hostname fails;
   an OIDC link row of A is not visible to B; the same `(issuer, subject)` in two
   tenants yields two users.
9. Cross-tenant passkey: an assertion for A's relying party and challenge is not
   accepted by B; a quorum cannot mix tenants.
10. Cross-tenant ledger: an append to chain A cannot write to chain B; heads
    advance independently; `verify` for A passes after B is tampered with and
    vice versa; checkpoints and exports for A never include B's entries.
11. Hostname resolution: unknown hostname, unverified hostname, suspended tenant
    and deleted tenant all give the same generic 503 without authentication
    (byte-identical body and headers); the exposed part holds no database
    credential and resolves through the key part, with a cache of at most 60
    seconds; `Host` spoofing through `X-Forwarded-Host` is ignored unless a trusted
    proxy is configured.
12. Lifecycle: a tenant in `setup` refuses certificate import and tunnel and
    accepts only SSO configuration and first-quorum enrolment; a missing, wrong,
    expired or post-completion setup token is refused; setup completes only
    with an SSO login whose verified claim matches the e-mail or domain named at
    creation; setup endpoints refuse once `active`;
    `suspended` refuses tokens already issued, gives a generic 503 without
    authentication (discovery included) and 403 `tenant_suspended` with it;
    `deleted` leaves no rows and the KEK reference is gone.
13. Operator audit: each operator action creates an entry in the tenant chain.
14. Emergency access: fewer than the quorum fails; expiry at 30 minutes ends the
    session; the session cannot use certificates and reaches only SSO
    configuration and the admin registry; start and end are in the ledger and
    announced to every admin.
15. Limits: exceeding A's limit does not affect B.
16. Migration: an alpha.5 database migrates to one tenant, `verify` on the old
    chain still passes, and old checkpoints still validate.
17. Operator placement: no operator route resolves on a tenant hostname; the
    operator cannot change the KEK reference of an active tenant.
18. Tenant CA and content key: a leaf certificate request for a host outside
    the tenant's active applications is refused; tenant A's CA does not
    validate a leaf issued for B; the exposed part has no path to a content
    decryption key.
19. Cookies: a cookie from tenant A's host is not accepted on B's.

## Consequences

- Every query path changes. A single connection helper that sets the tenant is
  the main control; code review must reject raw pool use.
- RLS costs some performance and complicates migrations and the `SECURITY
  DEFINER` SQL functions used today (for example `custody.agent_session`,
  `custody.a1_*` authorize functions): each must take or derive `tenant_id`
  explicitly and be reviewed for RLS bypass.
- The ledger scheduler must handle many chains.
- Self-hosting keeps working with one tenant and no limits.

## Open questions

Settled by the review record and moved into the body: operator API placement
and what the operator cannot do (B10), suspended tenant behaviour (B11),
emergency access numbers (B13), setup token (B8), wiring of `sinete-tasks`
into the Vault (B19), the keeping of chain `main` for the first tenant (see
the migration section), and who creates database roles (B18). Statements that
the code contradicts A8 or the single-chain migration are not questions: the
body lists them as work.

1. Which metadata may the operator read for billing and abuse handling
   (proposed list above)? Needs the owner.
2. Retention period after deletion, and whether the operator keeps a deletion
   receipt only or also the final checkpoint. Proposed 30 days. Needs the
   owner.
3. One database for all tenants (RLS) or database per large tenant for the
   SaaS? This ADR assumes RLS in one database and leaves room for sharding by
   tenant later. Needs a prototype and the owner.
4. What the workspace console has that custody lacks (A5 inventory) decides
   what happens to the `org_id text` tables.
5. Are tenant hostnames editable by the tenant, or only by the operator?
6. Customer-owned KMS: who pays for and monitors key availability, and what
   does the tenant see when the key is revoked?
7. Throughput of ledger and content writes from the exposed part through the
   key part (B17); decides whether the insert-only role is needed. Needs a
   prototype.
8. Public Suffix List domain or `__Host-` cookies for SaaS hostnames.

## Unverified

- Columns of `custody.agent_sessions` (table at
  `20261128010008_custody_agent_pairing.sql:23`) and where the function
  `custody.agent_session` gets `organization_id`.
- Whether tables `console_sessions`, `console_oidc_pending`,
  `console_passkeys`, `console_webauthn_ceremonies`, `approval_registrations`,
  `a1_usage_proposals`, `content_staging` carry a tenant column.
- Which table owns each `organization_id` line cited for
  `20261128010001_custody.sql`.
- The S3 key layout used by `sinete-tasks` and whether a per-tenant bucket
  fits.
- Whether `sinete-tasks` `bundle.rs` can serve as the export format.
- The SaaS comparisons with Zitadel and HashiCorp Vault: not fetched here.
- Whether the SQL functions in the custody migrations can run under RLS without
  `SECURITY DEFINER` changes.
- Behaviour of the OIDC policy file loader for more than one issuer (`oidc.rs`
  and `oidc/settings.rs` were not read in detail).
- Whether every process refuses an incompatible schema at start (code survey).
- Throughput of the key-part-only database path (B17).
- Citations marked "from the code survey, not re-read" were not opened by this author.
