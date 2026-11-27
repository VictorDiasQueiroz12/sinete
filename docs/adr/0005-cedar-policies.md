# 5. Policies in Cedar

Status: accepted

## Decision

Usage rules are Cedar policies, deny by default. The request context exposes
the application, local time in the organization's time zone, the login
(`auth.method`, `auth.mfa`, `auth.age_minutes`), the device and, in token
mode, the calling program.

## Consequences

- Formal analysis can answer "can group X ever use certificate Y?" before a
  rule takes effect.
- The console shows rules as a table and validates them with the same engine
  as the vault.
