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
RUN cargo install --locked just@1.59.0 cargo-deny@0.22.1 \
 && rm -rf /usr/local/cargo/registry
WORKDIR /src

FROM base AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p sinete \
 && cp target/release/sinete /sinete

# Runtime: one image for both modes, `sinete all` (single container) or one
# process per pod on Kubernetes.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:29ee70762214fe8190cea04ef1c0a84a8365879e047ce8f911ae5a5ab2355fa2 AS runtime
COPY --from=build /sinete /usr/local/bin/sinete
ENV SINETE_LOG_FORMAT=json
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/sinete"]
CMD ["all"]
