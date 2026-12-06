# 6. Single sign-on for console access

Status: accepted

Note, 2026-12-06: the policy file is named by `[login] policy_file` in
`sinete.toml` (the environment variable and the `[vault.custody]` key that
named it are gone), it has one format with no `version` key, and the static
provider format of alpha.2 no longer exists. The text below is corrected to
match.

## Decision

Users enter the Console through their organization's OpenID Connect provider.
Sinete uses Authorization Code with PKCE S256 and validates the signed ID
token. Accounts are linked by exact issuer and subject. Access recovery
belongs to the identity provider.

Workspace administrators register a Sinete passkey after sign-in. The Vault
verifies the Workspace passkey quorum for changes that require approval.

### Custody OIDC policy in 0.1.0-alpha.3

Custody uses one issuer and one client per installation. The Vault reads
the policy file named by `policy_file` in the top-level `[login]` table of
`sinete.toml`; the Console does not read it. The file has one format and no
version key. It defaults to a public client and uses verified HTTPS discovery. The discovery issuer
must exactly match the configured issuer. The authorization, token and JWKS
endpoints must share the issuer's HTTPS origin.

Admission and roles are separate mappings of top-level string arrays in
the signed ID token. A match in `[admission].any_of` is required to enter.
The `[roles]` mapping identifies administrators and auditors. An ordinary
login can accept an existing provider session or require verified MFA.
With `privileged = "verified_mfa"`, bootstrap requires an admitted
administrator, an accepted MFA `acr` and recent `auth_time`. A protected
role requires the same evidence and must remain bound to the signed-in
subject during reauthentication. The proof lasts at most
`[assurance].max_age_seconds` (1 to 300).

Starting with alpha.4, an operator can explicitly select
`privileged = "provider_session"`. An admitted account with the signed
administrator role can bootstrap. Admitted administrators and auditors
keep their authorized roles for the current Sinete session. The provider
must issue the admission and role claims from its authoritative membership
data. With this setting, the provider session is the authentication
evidence for administrative operations. Passkey quorum still protects
the publication of certificate-use rules.

Certificate use has its own assurance setting. A rule for an admitted user,
a certificate version and a portal defaults to the current authenticated
session (`provider_session`). The administrator can select `verified_mfa`
for that scope. The user confirms with the same identity at the IdP.
The Console stores the expiry of verified MFA separately from administrative
privileges. A provider session alone never satisfies a rule that requires
verified MFA. An installation without configured MFA classes cannot satisfy
such a rule. Custody stages each rule as a draft. The proposer submits the exact
user, certificate version, portal, assurance and expected revision. Distinct
enrolled administrators approve the signed change with their passkeys. The
private Vault applies it transactionally. Members pair a device at
`/devices` with their existing SSO session. Each new TLS signature checks
the device identity, admission, live session, current certificate version,
portal and published grant. Only a rule set to `verified_mfa` needs recent
MFA from the member. Revocation takes effect on subsequent authorizations
after commit. A remote portal controls the lifetime of sessions it issued.

## Consequences

The configured Custody provider is trusted to issue the admission and role
claims and to reserve accepted ACRs for real MFA. The operator activates
the policy with `sinete --config … activate-policy`. Activation records a
new revision in the ledger and revokes prior Custody sessions and in-flight
OIDC logins in the same transaction. `doctor` is read-only.

Until the operator activates a policy the active revision is zero and
nobody can sign in. After activation, the active revision lives in Postgres. Restore
a previous policy by activating it at a higher revision so the earlier
sessions stay revoked. For deployment steps and the shared configuration,
see the [Custody gateway guide](../../deploy/custody-gateway/README.md#configure-oidc).

With no IdP logout or change notification, the Console learns of a role or
admission change when it next verifies a token for that identity. A Custody
session has an eight-hour absolute lifetime. Operator policy activation and
local account disablement can revoke it earlier.
