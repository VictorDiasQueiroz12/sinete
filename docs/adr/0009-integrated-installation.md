# 9. Integrated installation and key custody

Status: proposed

## Context

An organization can host Sinete and its OpenID Connect provider on its own
infrastructure. ADR 0006 governs console access. Sinete stores certificate
policy and audit records.

## Decision

- Offer an operator-controlled software key provider for self-hosted
  installations. The vault alone receives the wrapping key through protected
  deployment secret material. The database and its backups contain encrypted
  signing keys and wrapped data keys. Store and back up the wrapping key
  independently. A restart without access to that key leaves signing disabled.
  This profile protects a database or backup copy. The vault host and its
  operators remain inside the trust boundary. HSM/KMS providers remain valid
  profiles for organizations with hardware or independent custody requirements.
- Ship a deployment that provisions storage and launches vault, edge, and
  console with distinct credentials. Use a reference browser flow on macOS and
  Windows with an organization-controlled mTLS test portal before validating a
  specific government service.

The SSO custody profile and workspace services use one PostgreSQL database.
The custody schema retains the authorization and envelope versioning rules of
the original vault. Both schemas append to the primary ledger. The migration
identifies SSO accounts by their exact issuer and subject. Privileged SSO
session claims remain time-bound. Pending inventory entries require a separate
authorized release before any device may use them.

## Consequences

- Loss of the wrapping key can make encrypted signing keys unrecoverable.
  Exercise backup, restore, and wrapping key rotation before onboarding real
  certificates. The console's login and repair procedures have independent
  recovery requirements.
- Support for use in a given public service depends on the service's
  authentication and representation requirements.
