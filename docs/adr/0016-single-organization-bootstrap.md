# 16. Bootstrap the current self-hosted installation

Status: proposed

## Decision

Use the existing schema owner connection and OIDC policy, not a public setup
endpoint or a second login mechanism. The operator runs database migration, then
`sinete bootstrap` with the exact initial administrator's OIDC subject for the
configured client. The issuer comes from the policy. The operator obtains the
subject from the IdP and controls its admission and administrator claims there.
Neither email nor a display name binds this identity.

The current single-organization schema represents three states:

1. **Unconfigured:** policy revision zero. No sign-in or A1 authorization.
2. **Prepared:** a validated policy is recorded, but there is no installed
   organization. Preparation binds the initial issuer and subject and records
   the initial activation in the same audited transaction. It creates no user,
   membership, passkey, session or organization. Repeat with the same inputs
   to recover from an interrupted run; a different policy or pending identity
   is refused without changing anything.
3. **Verified:** the Vault processes a valid OIDC login for the bound account
   with the signed admission and admin claims and the configured privileged
   assurance. In one transaction it creates the organization, projects the
   identity, records the bootstrap event and issues the session. The singleton
   lock serializes competing callbacks. From then on the normal SSO policy
   applies; the binding is not a standing privilege.

The Vault serves setup sign-in before an organization exists. That is not
permission to import or use an A1. A1 operations still need an active
registration and the existing session and operation-specific authorization.
Pairing uses a verified installation and a live SSO session; pairing does not
release a device or authorize certificate use. Passkeys count only through
the existing explicit enrollment and quorum procedures; preparation does not
mark any. The agent deployment resolves the installed organization from
Postgres and does not take a copied ID.

Existing installed organizations and policies are not backfilled or
re-activated. The explicit, revision-checked `activate-policy` command remains
the operator path for policy changes. Before the first verified login it may
explicitly correct the binding. It requires an explicit subject if no binding
exists or the policy changes; it cannot replace the binding on an installed
organization. The new Vault refuses to install an organization without a
binding, including with a policy activated by an older release. During the
additive upgrade window older Vaults do not enforce the binding. Stop them
before preparing a new installation.

This decision is for the current self-hosted profile. It does not implement
the hosted lifecycle or emergency access proposed in ADR 0014.
