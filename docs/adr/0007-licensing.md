# 7. Licensing

Status: accepted

## Decision

AGPL-3.0-only for the server crates (`sinete`, `sinete-vault`, `sinete-edge`,
`sinete-console`). Apache-2.0 for `sinete-core` and the PC-side crates
(`sinete-agent`, `sinete-agent-ui`, `sinete-ksp`, `sinete-pkcs11`).

## Consequences

- Anyone offering a modified server as a service must publish the changes.
- `sinete-core` is Apache-2.0 so the agent can share its types without
  becoming AGPL.
