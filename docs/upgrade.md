# Upgrading Sinete

## After v0.1.0-alpha.9: self-hosted bootstrap

Apply `20261212000001` using `sinete database migrate` before starting the
new Vault. An existing organization, its policy revision, and its sessions
are unchanged by migration. Deploy the new Vault and chart together; use
the same origin, IdP policy and wrapping key. For a new installation only,
use the [bootstrap guide](self-hosted-bootstrap.md).

| Removed deployment input | Replacement |
|---|---|
| Helm `agent.organization`, Compose `SINETE_CUSTODY_PRIMARY_ORG` | Remove the input (for Helm, remove it from the values file and use `--reset-values`). The Vault resolves the organization from Postgres. |

Do not prepare a new installation while older Vaults are serving: they do
not enforce the initial identity binding. Do not roll back to them until
the first administrator has completed verification. If the previous release
activated SSO but no organization was installed, the upgraded Vault refuses
to create it until the schema owner sets the binding with
`activate-policy --expected-revision <current> --initial-admin-subject=<subject>`.

The gateway now passes the client's address to the Vault. Before, the Vault
received `127.0.0.1` for every client, so all clients shared the budgets of
the pairing routes, the native routes and the devices form. Recreate the
gateway with the files of this release; it also listens on loopback port
8445, which must be free where it runs on the host network. A custom gateway
must set `X-Sinete-Client-Address` from the client's connection on the login
routes too, not only on the machine routes, and never copy it from the
request.

## Upgrading to v0.1.0-alpha.9

## 0.1.0-alpha.8 to 0.1.0-alpha.9

1. Apply migrations `20261207300001` through `20261207300005` with the
   database owner before rolling the servers. They add native grants and the
   organization switch, grant selection, signature budgets, conversion
   provenance, and HTTP request limits. The existing A1 inventory is retained.
2. Roll the Vault, Console and gateway together. The runtime image is
   `ghcr.io/ryro-hq/sinete`. Custom gateways must forward the exact
   `POST /agent/native/certificates` and `POST /agent/native/sign` routes to
   the Vault's custody listener over mTLS using the gateway identity. Keep
   the machine-route policy from the [Custody gateway](../deploy/custody-gateway/):
   JSON up to 3 KiB, reject browser cookies, and set `X-Sinete-Client-Address`
   from the connection. The request body carries the device session and proof.
3. In **Certificados**, open an A1 certificate's usage page. An administrator
   with a current privileged session selects **Ativar uso nativo** under
   **Uso nativo na organização**. The switch starts off for every organization.
   Under **Dar uso nativo**, select a person or the whole organization, choose
   the confirmation requirement, and publish. Existing portal rules confer
   no native access. Convert them explicitly if their broader scope is
   intended. A native grant applies wherever the computer offers that
   certificate, and each computer must be released under **Computadores**.
4. On Windows x64, quit the ZIP preview if running and install
   `sinete-windows-x86_64-unsigned.msi` as an administrator. This alpha ships the
   installer and its payload unsigned while SignPath Foundation is pending.
   Expect a SmartScreen warning. Verify the download against `SHA256SUMS`
   and follow your organization's Windows policy. Open **Sinete** from
   Start under the user's account and complete pairing and release.
   macOS native certificates do not ship in alpha.9.

Check the certificate appears in Sinete and in a compatible Windows
browser's client certificate picker. After a test signature, verify a
`sinete.certificate.used_native` ledger event. Revoking the test computer
or withdrawing its grant should refuse further signatures.

| Removed in alpha.9 | Replacement |
|---|---|
| Agent's **Open portal** flow, `sinete-agent portal`, isolated browser and local proxy | Use a Windows application's client certificate picker after pairing, release and a native grant. The agent app shows the organization's certificates and the computer's state. |
| `POST /agent/portals` | The native certificate list and sign routes above. |
| Portal rules as grants for the agent | Published native grants. The Edge is dormant and disabled by default in the Custody chart. |

# Upgrading to v0.1.0-alpha.8: the agent's first run

This part is for an operator who runs a Custody installation and upgrades from
v0.1.0-alpha.7. It lists every removed or added setting and what every computer
has to do again. The guide for alpha.7 (login moves into the Vault) follows it
unchanged; read it too if you come from an older release.

The alpha.8 flow was checked in CI using loopback and test fixtures.
Sections for rules and portals that renegotiate describe that release.

## What changes

- A person types only the address of the company's Sinete. The agent reads
  `/.well-known/sinete`, makes its own device key, pairs with the public key and
  receives a 24-hour device certificate that the Vault signs. There is no
  `agent.toml`, no CA file, no device certificate and no device key to hand out.
- A paired computer is useless until one administrator releases it
  (`POST /devices`, `action=release`). Release alone lets nobody use a
  certificate: a published usage rule still names the person.
- The Vault no longer tells the agent which portals the person may open
  (`POST /agent/portals` is removed, plan 0006): the agent opens no portal.
- The Edge records metadata only, never a body or a query string.
- One administrator publishes or withdraws a usage rule at once, with no second
  approver ("Publicar agora" on the certificate's page). A rule can name every
  person admitted to the organization ("Todos os usuarios da organizacao") and
  follows certificate renewals: a renewed certificate keeps its rules. A rule
  is for the certificate, not for one version of it, and the use event still
  records the version that signed. Deleting a certificate deletes its rules and
  drafts.
- The **Computadores** page shows an administrator the computers waiting for
  release (name, system, address as seen by the server, time in UTC, who
  confirmed the code) with "Liberar", and the released ones with "Revogar". The
  confirmation page a person sees after typing a code shows the same four
  lines, escaped. A person without the administrator role keeps only their own
  list and their own revoke.
- The real e-CAC login hosts are reached through the Edge, and portals that
  renegotiate for the client certificate can be reached (the São Paulo NFS-e
  entry is a draft, enabled with `include_draft = true`; it was measured, not
  yet run with a certificate). Building the Edge now needs cmake, a C++
  compiler and libclang (AWS-LC's libssl); the published image and archives
  already carry it.

## What stops working at the upgrade

- **Every agent session.** The migration replaces `custody.agent_session`: a
  session works only for a device that has a record, is released and is not
  revoked. Sessions of earlier releases have no device record, and a pairing
  started before the migration cannot be redeemed.
- **Every computer pairs again and must be released.** The old `agent.toml`, the
  operator-issued device certificate and key and the CA files are not read. Each
  person opens the new agent, types the address, pairs with a code, and an
  administrator releases the computer on **Computadores**. A released device
  keeps its release when the same key pairs again.
- **Old agents.** The pairing start no longer takes `device_id`; an old agent is
  refused. Update agents and server together.
- **Usage rules of older certificate versions** are removed by the migration;
  open usage proposals are closed as refused. Rules of the current version stay
  and now follow renewals. The usage-rule quorum is gone: the `a1_usage` change
  kind, its review-page branch and the Vault's publication check are removed.
  The ledger records `console.a1_usage.published_by_administrator` and
  `console.a1_usage.withdrawn_by_administrator` with
  `approval = administrator_without_second_approver`. The quorum for passkey
  enrolment is unchanged.
- **The contract release** (next) drops `custody.apply_a1_usage_grant`,
  `custody.lock_a1_usage_grant`, `custody.a1_usage_proposals` and the
  `version_id` columns of the usage tables; they stay now, unused, so the
  previous release's tests pass.
- **Previously recorded content.** Rows already in `content_staging` stay
  wrapped by the old Edge audit key and nothing reads or uploads them any more;
  keep that key if you may need the old content.

## Before you start

1. Back up the database and keep the wrapping key, as in the guide below.
2. Find the key of your device CA. The Edge already trusts its certificate
   (`edgeDeviceCa`, or `edge/devices/ca.crt`); now the Vault signs with its key,
   so the key must be provisioned too. The Vault stops at start if the
   certificate is not one valid PEM certificate, the key does not parse or does
   not match it, or the CA subject uses a name type it cannot reproduce (only
   single-valued common name, country, locality, state, organization and unit,
   as PrintableString or UTF8String). An EC P-256 key in PKCS#8 is what CI uses.
3. Collect two public files: the CA certificate that signs the Edge listener's
   certificate, and the public half of the portal CA (`edgeProxyCa`). Neither
   may contain a private key; the Vault stops if one does.
4. Decide the https address of the portal an agent opens by default.

## Configuration, before and after

| Before | After |
|---|---|
| (none) | Vault table `[vault.agent]` with `edge_address` (`host:port`, the host of `public_origin`), `edge_ca`, `portal_ca`, `portal_url`, `device_ca_cert`, `device_ca_key`. Without it discovery answers 404 and pairing cannot be redeemed |
| chart: no agent values | `agent.portalUrl` (required, https), `agent.edgePort` (public TCP port of the Edge, default 443) |
| device CA key file readable by group or others | the Vault refuses to start. Use mode `0600`; `[vault.agent] device_ca_key_group_readable = true` allows `0640` only (the chart sets it, because a Secret volume with `fsGroup` is group readable) |
| chart: `edgeDeviceCa` only | add `secrets.vaultDeviceCa` (`ca.crt`, `ca.key`; only the Vault mounts it; `ca.crt` is the certificate `edgeDeviceCa` holds) and `secrets.vaultDiscovery` (`edge-ca.crt`, `portal-ca.crt`, public) |
| Compose: no agent directory | `agent/` in the state directory, mounted only on the Vault at `/run/sinete-agent`: `device-ca.crt`, `device-ca.key`, `edge-ca.crt`, `portal-ca.crt`; variables `SINETE_CUSTODY_PORTAL_URL` (required) and `SINETE_CUSTODY_EDGE_PORT` (default 443) |
| gateway template without discovery | the template of this release adds `GET /.well-known/sinete`, `POST /agent/portals`, the 3 KiB body limit on the machine routes, the `X-Sinete-Client-Address` header the gateway sets, and `notice=released` on `/devices`. Replace it with the Vault (the chart carries it; recreate the gateway in Compose). Behind a load balancer that hides the client address, that header is the balancer's |
| `[edge_services.identity].kek_file` | removed (the Edge records no content) |
| `max_request_body`, `max_recorded_response_body` in `[edge.proxy]` | removed; refused as unknown fields |
| chart `secrets.edgeAuditKey` (Secret `sinete-custody-edge-audit-key`, mounted at `/run/secrets/sinete/audit/key`) | removed; a leftover value fails the render. Compose: remove the audit key mount and `audit.key` |
| content upload task and its advisory lock class | removed |
| `agent.toml`, `Config::load*`, every key of the agent profile (`console_origin`, `console_ca`, `edge_address`, `edge_server_name`, `edge_ca`, `device_cert`, `device_key`, `portal_ca`, `portal_url`, `browser_portal_ca`, `browser`) | removed; the agent reads the Sinete's discovery document and its own folder. `agent.sample.toml` is no longer in the Windows ZIP |
| macOS launcher defaulting to the simulated UI (`--real` for the real flow) | the launcher starts the real mode by default; `--demo` (or `SINETE_PREVIEW_MODE=demo`) chooses the demonstration |
| the app's text about creating `agent.toml` | the app asks for the address of the Sinete on the first run and mentions no file |
| `sinete-agent portal --config <file>` | hidden `portal --sinete <address> [--data-dir <folder>] [--extra-ca <pem>]`; `--extra-ca` is for labs |
| `sinete-agent-ui --config <file>` | `--data-dir <folder>`; the app never reads an extra CA |
| agent `portal --browser` printing and needing a typed proxy password | no terminal, no password shown; the app protocol's `portal_opened` carries no `proxy_address`, `username` or `password` |
| `br/govbr`, `br/govbr-certificado` applications | merged into `br/ecac`; the old ids are refused in `[[edge.proxy.packs]]` and `application_ids` |
| a pack with no `renegotiates` | optional `renegotiates = true` for a portal that asks for the certificate in a TLS 1.2 renegotiation (`br/sp-nfse` is a draft entry); the removed `legacy_tls` key stays removed |
| `console.usage_approval_quorum`, `vault.approvals.required` for usage rules | they now govern passkey enrolment only; usage rules need one administrator |

## Order of operations

1. Provision the new Secrets or files (device CA key, the two public CA files)
   and set `agent.portalUrl` or `SINETE_CUSTODY_PORTAL_URL`. Remove the audit key.
2. Migrate, then roll the Vault, the Console, the Edge and the gateway
   together, as in the guide below. New migrations (all expand only):
   `20261207000001` and `20261207000002` (devices, and `custody.agent_session`
   with `custody.agent_session_refusal`), and the usage-rule migrations
   `20261207200001` to `20261207200003`.
3. Reissue the portal CA if you use `br/ecac` (next section), then restart the
   Vault so it serves the new `portal-ca.crt`.
4. Give people the new agent. Each pairs and an administrator releases it.

## Check after

- `curl https://<host>/.well-known/sinete` answers 200 with six fields, no
  private key, `Cache-Control: max-age=300`.
- Pair a test computer with the alpha.8 agent, see it wait ("Waiting for an
  administrator"), and release it on **Computadores**.
  `console.device.released` is in the ledger.
- Revoke the computer: the next connection is refused as an invalid session.

## Portals with several hosts (portal CA reissue)

This applies only if you use the `br-icp` pack's `br/ecac` application, which
now lists the gov.br login hosts and the hCaptcha hosts next to
`cav.receita.fazenda.gov.br`, and replaces the former `br/govbr` and
`br/govbr-certificado` applications. If you enabled either old id in
`[[edge.proxy.packs]]` or in `application_ids`, replace it with `br/ecac`
(the old ids are refused as unknown). Policies and published usage rules that
named the old ids must be republished for `br/ecac`; nothing migrates them.
`br/ecac` is also the only application that holds the gov.br hosts, so
`br/esocial` alone reaches `login.esocial.gov.br` but not the gov.br step of
its login.

The tenant portal CA must be allowed to issue for every host of the
application. The name constraint lives in the operator's CA certificate, not
in the Edge. Reissue it with the same key, so the SPKI pin the agents hold
stays valid and no agent pairs again:

1. Build a new CA certificate for the existing key with `pathLen` 0 and a
   name constraint that permits exactly the DNS subtrees of the hosts in the
   application's `hosts` and `passthrough_hosts` (for `br/ecac`:
   `cav.receita.fazenda.gov.br`, `sso.acesso.gov.br`,
   `certificado.sso.acesso.gov.br` and the seven `hcaptcha.com` hosts of the
   pack, as the pack lists them). Keep the same subject. Do not widen it past
   those hosts.
2. Check `openssl x509 -noout -ext nameConstraints,basicConstraints` shows the
   subtrees and `pathlen:0`, and that `openssl x509 -pubkey -noout` gives the
   same key as before.
3. Replace `ca.crt` in the `edgeProxyCa` Secret with the new certificate and
   restart the Edge. The key stays as it was.
4. Put the same certificate in `portal-ca.crt` (chart `vaultDiscovery`, Compose
   `agent/`) and restart the Vault. Agents that already paired keep the stored
   copy and need nothing: the browser pins the SPKI of the key, which did not
   change. A computer that pairs after this serves the new certificate.

Without this, minting for a new host fails at the Edge (a bad gateway on
`CONNECT`) or Chrome rejects the leaf. Whether Chrome enforces the name
constraint when the chain is accepted through the SPKI list is unproven
(`docs/threat-model-v2.md`), so treat the constraint as the operator's own
limit on the key, not as something the browser guarantees.

If a portal fails TLS verification because it does not send its intermediate
CA, add that certificate to the pack's `[upstream_trust] intermediates` (see
`docs/packs.md`); the chain must still end at the configured roots.


## Rollback of alpha.8

Migrations are forward only. Installing the previous binaries leaves
`custody.agent_session` as this release defines it: a session works only for a
released device, and alpha.7 creates no device record, so no agent session
validates until you restore the database backup or ship a forward migration.
This follows from the migration and was not run. The previous release's tests
run on these migrations in the `upgrade` job.

---

# Upgrading to v0.1.0-alpha.7: login moves into the Vault

This document is for an operator who runs a Custody installation (the Helm
chart in `deploy/helm/sinete-custody` or the Compose files in
`deploy/custody-gateway`) and upgrades from the previous release to the first
release that carries `v2`. It is the one place that lists every removed or
renamed key. The READMEs of the chart, the gateway, the Vault and the lab keep
short tables of their own entries and point here.

It describes what the code on `v2` does, plus what nobody has verified outside
CI. Where a step has not been run on a real installation it says so.

## What changes

- The Vault serves sign-in, the OIDC callback, step-up, sign-out, user
  disabling, passkey registration and device pairing. The gateway sends those
  routes to the Vault. The Console has no handler for them.
- The Console reads who the person is from the Vault, over the private mTLS
  channel it already uses for deletion. It no longer reads the OIDC policy file
  and has no network path to the identity provider.
- The OIDC policy file, its CA and its client secret are mounted on the Vault
  only (and on the policy Job).
- A passkey registered through a session no longer counts toward a quorum until
  the existing quorum approves it, or the operator marks it with
  `sinete quorum-member`.
- The configuration files, the chart values and the internal and agent wire
  names changed shape, with no compatibility path (decision record parts P8 and
  P9). An old key is refused as an unknown key. The table below lists them.
- The database changes are additive. The Console's database role keeps every
  grant it had. The revokes that make the Console unable to write login tables
  ship in the following release.

## Before you start

1. Take a protected database backup, keep the wrapping key and its UUID, and
   rehearse on an isolated restore. This is the requirement of the existing
   install procedure (chart README, "Install or upgrade").
2. Read the active policy revision with `sinete policy-status` (Console database
   URL and CA files), or `SELECT revision FROM custody.sso_policy WHERE singleton;`.
   It must be 1 or higher. Revision 0 means no policy was ever activated: this
   release has no sign-in at revision 0 (`custody_sso::binding` finds no active
   fingerprint, `crates/sinete-db/src/custody_sso.rs:59-72`), and the only way
   out is `activate-policy`, which revokes every session.
3. Convert the OIDC policy file to the one format: `[oidc]`, `[admission]`,
   `[roles]`, `[assurance]`, `client_secret_file` for a confidential client, and
   no `version` line. A file in the old static `[provider]` format, or one that
   still has the `version` line, is refused. The registration fingerprint of the
   same policy content is unchanged
   (golden vectors in `crates/sinete-vault/src/login/oidc.rs`), so an active
   registration should stay valid. The way to know is step 3 of the order below.
4. Rewrite every configuration file and values file with the table below. The
   processes refuse to start on a key they do not know, so a leftover shows up at
   the first start.
5. Use one public origin. Two-hostname mode (`console.vault_origin`) is gone: the
   `__Host-` session cookie belongs to one host, and the Vault now answers the
   login routes on that host through the gateway. The origin must be a lowercase
   DNS name with a dot, with no port in the chart and Compose profiles.
6. Plan to update the agents. The agent token prefix and the TLS ALPN name
   changed. Agents built before this release do not reach the Edge, and every
   issued agent token stops validating.
7. Make the Vault able to reach the identity provider: in the chart set
   `networkPolicy.oidcEgress` (it now applies to the Vault and the policy Job,
   not the Console). The policy file Secrets are `secrets.oidcPolicy`,
   `secrets.oidcCa`, `secrets.oidcClientSecret` (renamed, the Secrets
   themselves are unchanged). In Compose the Vault mounts the policy file.
8. With an identity provider on a private or loopback address, set
   `[unsafe] private_idp_addresses = true` (chart: `unsafe.privateIdpAddresses`).
   Link-local addresses stay refused (`crates/sinete-vault/src/login/fetch.rs:118-125`).

## Order of operations

The Vault, the Console, the Edge and the gateway are released together. The
gateway template of the previous release sends the login routes to the Console,
which no longer has handlers for them, so an old gateway with a new Vault gets
`404` on sign-in. The chart carries the gateway template in the same release; in
Compose, recreate the gateway container.

1. Stop old writers and drain in-flight uploads (existing requirement).
2. Migrate: the chart's `stage=migration` release, or the Compose `migrate`
   service. It runs `sinete database migrate` with the schema-owner login. Three
   migrations are new, all expand steps:
   `20261206000001_vault_login_grants.sql` (grants to `sinete_vault`),
   `20261206000008_vault_passkey_functions.sql` (two functions executable by the
   Vault only, and a table no application role can touch) and
   `20261206000010_passkey_counts.sql` (the `counts` column and its backfill).
   The backfill marks only passkeys that counted before: an enabled user of the
   organization who is a local member of one of its admin groups. Passkeys of
   former administrators, disabled users and non-members start as not counting.
3. Check the policy before starting the runtime. With the new image, run
   `check-policy` with the Vault's own database login
   (`--database-url-file`, `--database-ca-file`; the command connects as the
   Vault role, `crates/sinete/src/admin.rs:258`). It validates the file,
   contacts the provider, prints the active revision when the mounted file is
   the active one, and fails otherwise. If it succeeds, there is nothing to
   activate. If it fails, or `policy-status` reported 0, run `activate-policy`
   (chart `stage=policy`, Compose command in the gateway README) with the
   revision `policy-status` reported. Activation revokes all sessions, their A1
   grants and pending logins. People sign in again.
4. Start the runtime: the chart's `stage=runtime` release, or `docker compose up -d`
   (recreate the gateway too). The Console's `/readyz` answers `200` only after
   the Vault's `GET /internal/login/ready` does, so a new Console stays unready
   until a Vault pod carries the login routes. During the chart's rolling update an
   old Vault pod can still answer a login request, and the old Vault has no such
   route: sign-in is reliable once every Vault pod is new.
5. After any later `activate-policy`, restart the Vault (chart: change
   `vault.secretRevision`). The Vault binds the active registration when it
   builds its OIDC client and keeps it. Until restarted its login routes and
   the session endpoint answer `503`.

## Check after

- `sinete policy-status` reports 1 or higher. `check-policy` with the Vault's
  database login succeeds.
- `GET /readyz` of the Console answers `200`. Through the public hostname, sign
  in, reauthenticate as an administrator with fresh MFA, sign out, and open
  `/admin/sso`: it shows the active policy as the Vault reports it.
- `sinete ledger verify` passes.
- Pair a device from `/devices` and run the agent against an approved portal with
  a synthetic A1. The agent tokens are new: expect one new pairing per device.
- Run `sinete quorum-member` for each administrator (see "Quorum members" below)
  and confirm in the output which passkeys count.
- `POST /a1/delete`, `GET /readyz` and unknown routes return `404` through the
  public hostname.

## What stops working at the upgrade

- **Agent tokens.** The Vault stores the SHA-256 of the whole token, prefix
  included, and accepts only the new prefix. Every agent pairs again. A session
  lasts 8 hours at most.
- **The agent's TLS ALPN name.** An agent that offers the old name is not routed
  to the Edge. Update agents and server together.
- **Sign-ins in flight.** The pending-login sealing label and associated data
  changed, so a login begun before the restart cannot be completed. The person
  starts again. This is intended (decision record part P8).
- **The previous gateway template.** See above. It must be replaced together
  with the Vault.
- **Any configuration file or values file that still has an old key.** The
  process refuses to start, or the chart refuses to render.
- **Passkeys that did not count before.** They still do not count. A passkey
  registered after the upgrade does not count until the quorum approves it or
  `sinete quorum-member` marks it.
- **Rolling upgrade of the Vault.** The `counts` protection holds only once every
  Vault replica runs this release. An older Vault replica's quorum query ignores
  the mark, so while one serves, a passkey registered through a session counts at
  once.
- **Rate limits.** Login budgets are in each Vault process's memory. With two
  Vault replicas a client that spreads its requests gets up to twice the budget
  the code states. Moving the budgets to the database (plan 0003, slice L12) is
  not part of this release.
- **Database pool.** The Vault's custody pool is 10 connections by default
  (`[vault.custody] database_max_connections`, chart `vault.databaseMaxConnections`,
  1 to 100) and serves every Console page lookup. 10 is not measured.

## Quorum members

`sinete quorum-member` marks nothing unless told which passkeys. First member:
grant the membership, the person registers a passkey at `/account`, run the
command again with `--passkey <credential id>` copied from the previous output
(or `--all-passkeys`), after checking the fingerprint with the person. With
`--revoke` it removes the membership and clears the mark on every passkey of the
account. Later passkeys of a current member count when the existing quorum
approves them at `/approvals`. With one required approval and a single
administrator the quorum cannot enrol that person's second passkey: use the
command.

## Configuration, before and after

A key, variable or value in the "Was" column that is still in your files fails as
an unknown key or value, with no hint of what replaced it.

| Was | Now |
|---|---|
| `console.origin`, `vault.custody.console_origin`, `vault.custody.public_origin` | top-level `public_origin` (the chart writes it from `publicHost`, Compose from `SINETE_CUSTODY_HOST`) |
| `console.vault_origin` and the two-hostname mode | removed; the Vault is served on `public_origin` |
| `vault.approvals.rp_id`, `vault.approvals.origins` | removed; the relying party id is the host of `public_origin`, its only origin is `public_origin` |
| `vault.custody.oidc_config_file`, `vault.custody.oidc_ca_file` | top-level `[login]` `policy_file`, `ca_file` |
| env `SINETE_VAULT_OIDC_CONFIG`, `SINETE_VAULT_OIDC_CA_FILE` | removed; use `[login]` |
| env `SINETE_CONSOLE_OIDC_CONFIG`, `SINETE_CONSOLE_OIDC_CA_FILE` | `[login]` of the Vault's configuration; the Console no longer reads or mounts them |
| `vault.custody.allow_private_addresses`, chart value `vault.oidcAllowPrivateAddresses` | `[unsafe] private_idp_addresses`, chart value `unsafe.privateIdpAddresses` |
| `database.disable_tls_for_local_dev`, `vault.database.disable_tls_for_local_dev`, `vault.custody.disable_database_tls_for_local_dev` | `[unsafe] database_tls_disabled` (the `--disable-tls-for-local-dev` option of the owner commands stays) |
| env `SINETE_VAULT_CUSTODY_DB_DISABLE_TLS_FOR_LOCAL_DEV` | `[unsafe] database_tls_disabled` |
| `console.allow_insecure_loopback` | removed; the console serves only HTTPS |
| env `SINETE_RELEASE_CACHE_DIR` | `console.release_cache_dir` (an absolute path to an existing directory; the chart writes it with `console.releaseCacheClaim`; Compose sets `/run/sinete/releases`, create `console/releases/` in its state directory) |
| env `SINETE_DATABASE_URL_FILE` | removed; pass `--database-url-file` |
| `vault.custody.gateway_client_ca` (optional) | required: the custody listener serves the one origin behind the gateway and requires mTLS |
| `console.custody_gateway.session_url` (optional) | required; it must end in `/internal/login/session` |
| `console_services.kek_file` | removed; the console has no audit key |
| `edge.proxy.apps[].legacy_tls` | removed; a portal that asks for the certificate in a TLS 1.2 renegotiation is marked `renegotiates = true` in the pack (`br/sp-nfse`, draft: needs `include_draft = true`), and the Edge reaches it with its libssl connector: TLS 1.2 only, one renegotiation per connection, the certificate and the signature only when the portal asks |
| the hidden `sinete init` command | removed |
| OIDC policy file `version = 1` | removed; delete the line (the fingerprint of the same content is unchanged) |
| OIDC `[provider]` file (static endpoints, `trusted_acr`, inline `client_secret`) | removed; use `[oidc]`, `[admission]`, `[roles]` and `[assurance]`, with `client_secret_file` for a confidential client |
| sample `oidc-v1.toml` | `oidc.toml` |
| `console.sso_only`, `console.session_source` | removed |
| chart value `console.sessionSource`, chart value `gateway.loginUpstream`, gateway variable `LOGIN_UPSTREAM`, Compose variable `SINETE_CUSTODY_LOGIN_UPSTREAM` (and `SINETE_LOCAL_SSO_LOGIN_UPSTREAM` in the lab) | removed; the gateway always sends the login, passkey, user-disable and pairing routes to the Vault, and the chart refuses to render if you set them |
| chart `secrets.consoleOidc`, `secrets.consoleOidcCa`, `secrets.consoleOidcClientSecret` | `secrets.oidcPolicy`, `secrets.oidcCa`, `secrets.oidcClientSecret` (the Secrets themselves are unchanged) |
| `/internal/login/v1/session`, `/internal/login/v1/ready`, `/internal/login/v1/approval`, `/internal/login/v1/devices` | `/internal/login/session`, `/internal/login/ready`, `/internal/login/approval`, `/internal/login/devices`. Internal between the Console and the Vault, which are released together |
| gRPC package `sinete.v1` (`/sinete.v1.Vault/Sign` and the other service paths) | package `sinete` (`/sinete.Vault/Sign`). Internal between the Edge, the Console and the Vault |
| TLS ALPN `sinete-edge/1` (agent, Edge, gateway stream routing in `agent-routing.conf.template`) | `sinete-edge`; the chart and the Compose files ship the template |
| agent token prefix `sat1.` | `sat.`; every token issued before the upgrade stops validating and its agent pairs again |
| `SINETE_LOG_FORMAT` other than `text` or `json` | refused at start |
| `--config` or `SINETE_CONFIG` naming a missing file | refused at start (it used to mean defaults) |
| a `public_origin` that is not a lowercase DNS name with a dot (an IP address, `localhost`, a single label, uppercase letters) | refused at start; `*.localhost` names still pass |
| `vault.approvals.required` or `console.usage_approval_quorum` above 10, or the two different when one file holds both (the Vault's default, 2, counts when its table does not set it) | refused at start |
| `vault.database.max_connections` or `vault.custody.database_max_connections` of 0 or above 100 | refused at start |
| `application_ids` (console or Vault) that names an application the pack does not have, or repeats one | refused at start |
| `console.release_cache_dir` that is relative or names a directory that does not exist | refused at start |
| `publicHost` (chart) with a port, uppercase letters, an address or a single label | fails the render, also by `values.schema.json` (`additionalProperties: false` at every level, so a misspelled value fails too) |
| an installation whose active policy revision is 0 | has no sign-in until `activate-policy` runs; there is no configuration that works at revision 0 |

The server crates read three environment variables: `RUST_LOG`,
`SINETE_CONFIG` and `SINETE_LOG_FORMAT`. None carries a path or switches a
behaviour (`crates/sinete/tests/boundaries.rs` enforces the list).

## Rollback

Migrations are forward only. There is no down migration.

- **Binaries and files.** Rolling back means installing the previous release: its
  binaries, its configuration files, its values and its gateway template. The
  database stays migrated, and the active policy revision stays where it is. The
  previous release's site and database tests run against these migrations in the
  CI job `upgrade`, which is what supports this; nobody has done it on a real
  installation.
- **What a rollback costs.** Sign-ins in flight start again. Agent tokens issued
  by this release have the new prefix and are not accepted by the previous
  release, so agents pair again. The previous release's Vault ignores `counts`:
  while it serves, a passkey registered through a session counts at once.
- **Expand then contract (decision D5).** This release carries only expand
  migrations. The following release carries the contract migrations that revoke
  the Console database role's writes on the login tables, the registry and the
  Workspace identity tables, and later its `SELECT` on tables it no longer reads
  (plan 0003, K1 to K3). Rolling a contract step back means shipping a forward
  migration that re-grants, then rolling the Console. Rolling back from the
  contract release to this release's binaries is safe only because this release's
  Console does not write those tables. Rolling back to the previous release after
  a contract step needs the re-grant first, because the previous Console writes
  them.
- **Until the contract release.** The Console's database role keeps every grant it
  had. A compromise of that credential can still edit group membership, set
  `enabled` on users, and insert sessions, links and pairings at the SQL level.
  It cannot set `counts` on a passkey (`docs/threat-model-v2.md`, T-sso-3).
- **After an activation.** An ordinary rollback leaves the revision in place. If
  the previous release's file computes another fingerprint, activate again with
  the revision `policy-status` reports. That revokes sessions.
