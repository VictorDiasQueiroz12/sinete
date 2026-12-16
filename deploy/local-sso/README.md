# Local Keycloak SSO lab

From the repository root, with Docker Compose, Bash, Python 3.9+ and OpenSSL:

```sh
bash deploy/local-sso/lab.sh prepare
docker build --target runtime -t sinete:local-sso .
bash deploy/local-sso/lab.sh compose run --rm bootstrap
bash deploy/local-sso/lab.sh compose up -d
```

The `bootstrap` job starts Keycloak and runs the database migration if needed,
then activates `oidc.toml` and binds the first sign-in to the `sinete-admin`
user's subject in the supplied realm. It is safe to retry with the same inputs.
If you use an older or customized realm with a different user ID, set
`SINETE_LOCAL_SSO_INITIAL_ADMIN_SUBJECT` to the exact `sub` issued by Keycloak
for that account and the `sinete` client, not the username.

After the organization is installed, use `policy` for changes to `oidc.toml`.
Set `SINETE_LOCAL_SSO_POLICY_REVISION` to the revision that
`lab.sh compose run --rm --no-deps console policy-status --disable-tls-for-local-dev --database-url-file /run/secrets/console_db_url`
prints, run `lab.sh compose run --rm policy`, and restart the Vault. For an
already active policy without an installed organization, use the explicit
[pre-verification correction](../../docs/self-hosted-bootstrap.md#diagnose-preparation-errors)
instead.

`prepare` asks you to choose the three passwords. Use `prepare --generate-passwords`
to generate disposable lab passwords instead. A second invocation keeps the
existing state. `SINETE_LOCAL_SSO_STATE` can select a different absolute state
directory outside the repository. `SINETE_LOCAL_SSO_IMAGE` can select an existing
Sinete image. Keep the state directory with the Compose volumes between runs.

Open [the local login](http://127.0.0.1:7453/login) or go directly to the
[HTTPS login](https://console.localhost:7443/login). The HTTP entry redirects
to the registered console origin, where the user chooses **Entrar com SSO**.
The authenticated console also has a **Baixar cliente** page.

The lab pulls desktop packages from published GitHub Releases in
`ryro-hq/sinete` when you run `lab.sh compose up`. The host needs the GitHub
CLI with read access to the repository. Sinete users download the packages
after SSO. To pick up a new release while the lab is running, run:

```sh
bash deploy/local-sso/lab.sh sync-releases
```

On macOS, `bash deploy/local-sso/lab.sh schedule-releases` installs the
per-user launch agent `com.ryro.sinete.release-sync`. It syncs at login and
every 15 minutes while the user is logged in. Errors go to `release-sync.log`
in the lab state directory. Remove the schedule with `lab.sh unschedule-releases`.

The console reads the updated catalog on each page visit. The host verifies
the SHA-256 and size reported by GitHub before exposing an asset. A failed sync
preserves the last completed catalog. When no client has been released for a
platform, the page displays its availability.

Name client assets `sinete-agent-<platform>.<extension>`. The supported
platforms are `macos-arm64`, `macos-x86_64`, `windows-x86_64` and
`windows-arm64`. macOS accepts PKG, DMG and ZIP. Windows accepts MSI, EXE
and ZIP. Each platform uses the most recent stable release that ships its
client, falling back to a published prerelease. The demonstration archives
`sinete-macos-arm64-preview.zip` and `sinete-windows-x86_64-preview.zip` are
recognized only on a prerelease. The Windows x64 release MSI
(`sinete-windows-x86_64.msi`) takes precedence over the preview ZIP from the
same release. `sinete-windows-x86_64-unsigned.msi` is accepted only on a
published GitHub prerelease with a `v*-*` tag, after the signed MSI and before
the preview ZIP. The Console warns that it is unsigned; see the
[code signing policy](../../docs/code-signing-policy.md) for verification.

The lab uses the same-origin layout of [the custody gateway](../custody-gateway/README.md):
an NGINX gateway serves [Sinete](https://console.localhost:7443) and forwards the
sign-in routes (`/auth/oidc/login`, `/auth/oidc/callback`, `/auth/oidc/reauth`,
`/auth/logout`) and the A1 upload to the Vault, which has no public port of its
own. The [Keycloak admin console](https://localhost:7444/admin/) stays on its
own port. The registered redirect URI is unchanged. The Console has no
login handler and no OIDC input: the identity provider is configured on the
Vault only. A lab state carried over from an earlier release is not read; see
Upgrading below. This lab is not run by CI; the same layout (gateway, Vault, Console
and Edge on one origin) is run end to end by the smoke test of CI, which does not use
Keycloak (see `docs/ci.md`).

The lab's origin, `https://console.localhost:7443`, is written once as
`public_origin` in `console.toml` and in the Vault's generated
`custody-gateway/vault.toml`; the gateway's `PUBLIC_HOST` and
`PUBLIC_AUTHORITY` in `compose.yaml` are that origin's host and authority. The
two `[unsafe]` switches the lab needs, `database_tls_disabled` and
`private_idp_addresses`, are in `vault.toml`, and `database_tls_disabled` is in
`console.toml`; the Vault logs a warning for each at start. On macOS with Chrome,
open the dedicated browser profile with:

```sh
bash deploy/local-sso/lab.sh browser
```

The command pins the gateway's and Keycloak's public keys in the dedicated profile.
For another browser, trust `ca.pem` and `custody-gateway/public-ca.crt` from the
lab state directory in a dedicated browser profile.
`lab.sh path` shows the state directory. These addresses are bound to IPv4
loopback on the Docker host.

1. Select **Entrar com SSO** in Sinete. Sign in to Keycloak as `sinete-admin`
   first. This account has the `sinete-user` and `sinete-admin` client roles
   and can initialize the organization and administer its console.
2. In a separate browser session, sign in as `sinete-viewer`. This account has
   the `sinete-user` client role and receives console access after the
   organization is initialized.
3. Use `keycloak-admin` in the Keycloak admin console to change the account's
   client role in the `sinete-local` realm. Select **Confirmar acesso** in the
   Sinete workspace to observe the updated role after fresh authentication.

The `sinete-auditor` client role grants history access. The `sinete-user` role
is what the policy's admission rule requires. For an existing realm, create
`sinete-user` (and `sinete-auditor`) on the `sinete` client and assign
`sinete-user` to every account before signing in: Keycloak keeps the existing
realm when the lab starts with a persisted volume, so the new role in
`realm.json` is not imported.

The Sinete session has an eight-hour absolute lifetime. SSO administrator
and auditor privileges need fresh authentication and last up to five minutes.
Confirming access rotates the session and invalidates grants for the previous
session. Complete or close an A1 upload before confirming. Sign-out ends the
Sinete session on that browser. The provider controls its own SSO session.

When upgrading from a build with a single session deadline, stop all previous
console instances before running the migration and starting the updated
console. Sign in again after the upgrade. The new session registration differs
from the previous build, so an older console rejects sessions with separate
privilege deadlines.

## Upgrade a v8 custody installation

Use PostgreSQL 18. Stop console and vault writers and finish open uploads.
Keep a protected database backup and the existing vault wrapping key and
TLS identity. A restore needs those original materials. Restore the database
backup into an isolated instance and run the new image's migration there first.

The migration runs as the installation owner. It checks the eight legacy
migration checksums, moves custody records in place, verifies the old audit
chain and continues it in the primary ledger. A conflicting identity or a
damaged chain fails the transaction. An imported A1 keeps its envelope,
version and release status. Existing sessions keep their expiry times.

With the new image and the original state directory selected, run
`bash deploy/local-sso/lab.sh compose run --rm migrate` before restarting
the services. Check the installed ledger with the runtime reader:

```sh
bash deploy/local-sso/lab.sh compose run --rm --no-deps console ledger verify \
  --disable-tls-for-local-dev --database-url-file /run/secrets/console_db_url
```

On failure, keep writers stopped until the original
schema is confirmed or the backup is restored. After a committed upgrade,
running an old binary against the upgraded database is unsupported.

## Upgrading the lab

The lab follows the configuration of the release it ships with.
[docs/upgrade.md](../../docs/upgrade.md) holds the one table of every removed or
renamed key. The lab's own entries:

| Was | Now |
|---|---|
| `oidc.toml` in the old `[provider]` format (static endpoints, `trusted_acr`) | the one policy format; the realm needs the `sinete-user` role |
| `SINETE_LOCAL_SSO_LOGIN_UPSTREAM`, `/internal/login/v1/...` in a hand-written `session_url` | removed; `/internal/login/session` (`console.toml` of the lab is updated) |
| `vault/config.toml` in the lab state | `vault/kek-id`; a lab state that still has `vault/config.toml` is not migrated, start from a new state directory |

Run `lab.sh prepare` again after pulling this release: it keeps the Vault state and
rewrites the Vault's configuration. Then activate the policy as above. A state
directory from before this release is not migrated: start from a new one.

## Certificates and history

Run `lab.sh prepare` again when upgrading the lab to create the vault's local
identity and wrapping key and the gateway files. Keep the generated vault state
with the database volume. The encrypted A1 material requires the original wrapping key.

The admin console opens the vault's dedicated upload page. Enter the synthetic
`.pfx` or `.p12` and its password there. The page obtains a one-time grant
from the console and sends the upload to the vault through the gateway. Imported and
replaced A1 entries are pending release. The console can also register a
public reference to an A3 token, card or provider. History shows scoped ledger
entries for administrators and auditors.

For generated passwords, each account's password file has its username as the
basename. Copy the value directly from the local file with your password manager
or, on macOS, with `tr -d '\n' < "$(bash deploy/local-sso/lab.sh path)/sinete-admin.password" | pbcopy`.

```sh
lab_state=$(bash deploy/local-sso/lab.sh path)
curl --noproxy '*' --fail --silent --show-error --cacert "$lab_state/ca.pem" \
  --resolve console.localhost:7443:127.0.0.1 https://console.localhost:7443/readyz
curl --noproxy '*' --fail --silent --show-error --cacert "$lab_state/ca.pem" \
  https://localhost:7444/realms/sinete-local/.well-known/openid-configuration
bash deploy/local-sso/lab.sh compose down
```

The lab uses Keycloak's development database and single-factor password
authentication so the SSO flow can be exercised locally. Sinete runs schema
migrations once with the installation database account before the console starts
with distinct runtime accounts for console and vault.
