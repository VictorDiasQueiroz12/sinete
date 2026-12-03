# 6. Single sign-on for console access

Status: accepted

## Decision

Users enter the console through their organization's OpenID Connect provider.
Sinete uses Authorization Code with PKCE and verifies the identity token and
its MFA evidence. Administrators register a Sinete passkey after sign-in to
approve sensitive changes. Recovery of access belongs to the identity provider.

## Consequences

The identity provider controls console authentication. The vault verifies
the administrator's signed approval before applying a sensitive change.
