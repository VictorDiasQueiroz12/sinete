# 6. Own login, SSO, or both

Status: accepted

## Decision

Each organization chooses own login, OIDC SSO, or both.

- Own login: passkey, or password (Argon2id) plus a second factor. Never a
  password alone.
- SSO: OIDC with PKCE. If `amr`/`acr` do not prove a second factor, Sinete
  asks for its own passkey. SAML is out of scope for launch.
- Administrators always register a Sinete passkey, even with SSO. Only that
  passkey can sign changes that the vault accepts.
- A break-glass local account requires two people and raises an alert.

## Consequences

A compromised identity provider grants console access but cannot change
rules or release certificates.
