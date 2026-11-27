# 8. Dev environment with Docker only

Status: accepted

## Decision

- The development environment is a Docker image (`Dockerfile` target `dev`)
  with the pinned Rust toolchain, `just` and `cargo-deny`, driven by the
  root `compose.yaml`, plus a Postgres service.
- The runtime image comes from the same `Dockerfile` (target `runtime`):
  distroless, non-root, base images pinned by digest.
- No Nix. Moving the dev environment to a Syrox `Shell` can be revisited
  once its catalog has the Rust toolchain and Postgres.

## Consequences

- Contributors need only Docker. A host toolchain via rustup still works.
- Build output and cargo cache live in Docker volumes, not in the source tree.
