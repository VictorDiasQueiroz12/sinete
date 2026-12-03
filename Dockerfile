# Sinete images. Base images are pinned by digest; Dependabot bumps them.
#
#   docker build -t sinete:dev .                 runtime image (default target)
#   docker compose run --rm dev just check       dev toolbox (target "dev")

FROM docker.io/library/rust:1.100.0-slim-trixie@sha256:3b199fd6db7d709274df56565b8f4003f9e30d7bfcff9d53148c86053b7855e2 AS base
# aws-lc-sys builds its C code with the system compiler.
RUN apt-get update \
 && apt-get install -y --no-install-recommends cmake perl \
 && rm -rf /var/lib/apt/lists/*
RUN rustup component add rustfmt clippy

# Dev toolbox: the source is mounted at /src by compose.yaml.
FROM base AS dev
# Same tool versions as CI (.github/workflows/ci.yml), so `just ci` matches.
RUN cargo install --locked just@1.59.0 cargo-deny@0.22.1 cargo-nextest@0.9.151 \
    typos-cli@1.52.2 \
 && rm -rf /usr/local/cargo/registry
WORKDIR /src

FROM base AS build
# cargo-auditable embeds the dependency list in the binary, so Trivy and Syft
# can scan the Rust crates inside the runtime image.
RUN cargo install --locked cargo-auditable@0.7.7 \
 && rm -rf /usr/local/cargo/registry
# The build never talks to a database: sqlx uses the committed `.sqlx/` data.
ARG CARGO_BUILD_JOBS
ENV SQLX_OFFLINE=true
WORKDIR /src
COPY . .
# A shared target directory can contain objects newer than source files from
# another checkout. Keep the registry cache and let the COPY layer key the build.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo auditable build --release --locked -p sinete \
 && cp target/release/sinete /sinete \
 && rm -rf target

# Runtime: one image for both modes, `sinete all` (single container) or one
# process per pod on Kubernetes.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:29ee70762214fe8190cea04ef1c0a84a8365879e047ce8f911ae5a5ab2355fa2 AS runtime
COPY --from=build /sinete /usr/local/bin/sinete
COPY LICENSES/ /usr/share/licenses/sinete/
ENV SINETE_LOG_FORMAT=json
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/sinete"]
CMD ["all"]
