# Bootstrap a self-hosted installation

This guide takes one Custody installation from an empty PostgreSQL 18 database
to the first paired device. Use the same pinned Sinete image (with `sinete
bootstrap`) for all steps. For an existing installation, follow the
[upgrade guide](upgrade.md) instead. Hosted provisioning and SSO outage
recovery are not part of bootstrap.

## 1. Provision PostgreSQL, TLS and SSO

Use a private PostgreSQL endpoint with verified TLS. Create a database owner
for maintenance and one separate runtime login per process. On a new dedicated
PostgreSQL cluster you can use the following PostgreSQL client commands as the
cluster administrator. Set `PGHOST`, `PGPORT`, `PGUSER`, `PGSSLMODE=verify-full`
and the server CA (`PGSSLROOTCERT` if needed) first. `--pwprompt` reads new
passwords interactively.
On managed PostgreSQL use the equivalent role and database settings. Retain
existing process roles if they already exist and are correctly scoped.

```sh
createuser --pwprompt sinete_install
createuser --no-login sinete_vault
createuser --no-login sinete_console
createuser --no-login sinete_edge
createuser --pwprompt --member-of=sinete_vault sinete_vault_app
createuser --pwprompt --member-of=sinete_console sinete_console_app
createuser --pwprompt --member-of=sinete_edge sinete_edge_app
createdb --owner=sinete_install sinete
```

Each runtime login needs `CONNECT` (the default on a new database); it must not
own database objects, have administrative attributes, or inherit other process
roles. Use distinct generated credentials. Write the full URLs to the
documented files or Secrets, not shell arguments. Mount the owner's URL only
in operator Jobs or one-off commands. Bootstrap never changes DB roles.

Provision the external TLS, internal mTLS and protected wrapping key described
in the [Compose reference](../deploy/custody-gateway/README.md#compose-on-a-vps)
or [Helm reference](../deploy/helm/sinete-custody/README.md). Keep the wrapping
key and its UUID stable and back them up independently of the database.

Register the OIDC client with the exact callback
`https://<public-host>/auth/oidc/callback`, and configure the
[OIDC policy](../deploy/custody-gateway/README.md#configure-oidc). Obtain the
initial administrator's exact `sub` for **this client** from the IdP
administrator, not an email address, username or an access token. The issuer
comes from the validated policy. Make sure that account is explicitly admitted
and has the signed administrator claim. If the policy requires verified MFA,
that account must also satisfy its configured `acr` and fresh `auth_time`.
Do not broaden the claims or lower assurance to get through setup.

## 2. Migrate, prepare, and start the runtime

Migration sets up the schema; `bootstrap` checks provider discovery and records
the first SSO policy and designated identity. It does **not** create the
organization or any accounts yet. Repeat with the exact same inputs if either
step is interrupted. Bootstrap never replaces a different active policy or
pending identity.

### Compose

Prepare the files and environment from the
[Compose reference](../deploy/custody-gateway/README.md#compose-on-a-vps).
Replace the illustrative `admin-subject` and `alice-ops` values:

```sh
docker compose -f deploy/custody-gateway/compose.yaml run --rm migrate
docker compose -f deploy/custody-gateway/compose.yaml run --rm --no-deps \
  --volume "$SINETE_CUSTODY_STATE/migration:/run/sinete-operator:ro" vault \
  --config /etc/sinete/vault.toml bootstrap \
  --database-url-file /run/sinete-operator/db-url \
  --database-ca-file /run/sinete-operator/postgres-ca.crt \
  --operator alice-ops --initial-admin-subject=admin-subject
```

Provision the [agent overlay files and settings](../deploy/custody-gateway/README.md#enable-certificate-use-from-the-agent),
then start the runtime with both Compose files. You can instead start with the
base file alone, and add the overlay later at the same origin.

```sh
docker compose -f deploy/custody-gateway/compose.yaml \
  -f deploy/custody-gateway/agent.compose.yaml up -d
```

### Helm

Prepare `my-values.yaml`, the namespace and the pre-existing Secrets as in the
[chart reference](../deploy/helm/sinete-custody/README.md#install-or-upgrade).
Set `agent.enabled=true` and provision the
[agent inputs](../deploy/helm/sinete-custody/README.md#enable-certificate-use-from-the-agent)
to pair a device. You can also enable the agent later at the same origin.

```sh
helm upgrade --install sinete-schema deploy/helm/sinete-custody \
  --namespace custody --reset-values --values my-values.yaml --set stage=migration \
  --wait --wait-for-jobs --timeout 22m
helm upgrade --install sinete-bootstrap deploy/helm/sinete-custody \
  --namespace custody --reset-values --values my-values.yaml --set stage=bootstrap \
  --set-string policy.operator=alice-ops --set-string policy.initialAdminSubject=admin-subject \
  --wait --wait-for-jobs --timeout 22m
helm upgrade --install sinete deploy/helm/sinete-custody \
  --namespace custody --reset-values --values my-values.yaml --set stage=runtime \
  --wait --timeout 10m
```

The migration and bootstrap Jobs must complete before the runtime rollout.
Neither the Compose agent overlay nor the Helm runtime needs an organization
ID. The Vault resolves the installed organization from Postgres.

## 3. Verify the first administrator and pair a device

1. Open the public Console and sign in with the designated SSO account. No
   other account can complete a prepared installation, even with an admin
   claim. The Vault verifies the login before it creates the organization
   and first account. Confirm that the administrator can open `/admin/sso`
   and see the intended policy. A ready Pod or successful `check-policy`
   alone is not proof that the administrator can sign in.
2. Install a current agent on a managed PC and enter only the public HTTPS
   origin. Continue to the browser, sign in and approve the code on `/devices`.
   Check that the device appears in the Console. The paired device starts
   unreleased; release only the expected device from the administrator's
   device page. Pairing and release do not grant access to a certificate.
3. Before publishing rules, enroll the required administrators. In the
   current native Windows flow, publishing requires a privileged SSO
   administrator with local approval membership; it does not require a second
   passkey approval. Where a change requires a quorum, the proposer does not
   count; the default is two **other** administrators. The operator runs
   `sinete quorum-member` with the owner URL/CA flags, the exact `--issuer`
   and `--subject`, and `--operator`. Where passkey approval is required, each
   administrator registers their passkey at `/account`. Use the command's
   reported fingerprint to verify
   it with the administrator, then rerun with `--passkey <credential-id>`
   to mark that specific key. An SSO role or a newly registered passkey
   alone does not count. Thereafter use the quorum workflow in `/approvals`.

A1 import and signing are not available before the first verified login.
Signing also requires a live authorized session, a released device and the
appropriate approved use rule. Do not introduce production A1 material until
the administrator, device and approval checks above have passed.

## Diagnose preparation errors

- For missing or invalid SSO inputs, correct `public_origin`, the mounted
  `[login]` policy and CA, or the provider's discovery and client registration.
  Use `sinete --config … check-policy` in the same configuration as the Vault;
  when given the Vault's runtime URL/CA it also checks the active revision.
  Do not print database URLs, ID tokens or client secrets in logs.
- If bootstrap refuses a different active revision, restore the prepared
  file and exact subject. If you deliberately need a correction **before**
  first sign-in, read `sinete policy-status` with a Console or owner URL/CA,
  then run `activate-policy --expected-revision <current> --initial-admin-subject=<subject>`
  with the corrected mounted file, owner URL/CA and an operator label. On
  Helm, use `stage=policy` with `policy.expectedRevision`,
  `policy.initialAdminSubject` and `policy.operator`. Restart all Vaults so
  they bind the new revision. For an installed organization use normal
  [policy maintenance](../deploy/helm/sinete-custody/README.md#roll-back-an-active-policy),
  not an initial identity replacement.
- If discovery works but the first login fails, compare the account's exact
  subject and the provider's admission, role and assurance mapping. An
  incorrect callback, client secret or claim mapping may only show up on a
  real sign-in. Fix the provider first; do not manually add a user or edit
  the database. Start a new browser sign-in after correction.
