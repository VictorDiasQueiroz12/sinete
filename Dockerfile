# Sinete images. Base images are pinned by digest; Dependabot bumps them.
#
#   docker build -t sinete:dev .                 runtime image (default target)
#   docker compose run --rm dev just check       dev toolbox (target "dev")

FROM docker.io/library/rust:1.100.0-slim-trixie@sha256:24516ae4487ab804e3db145c93f7240e58e225587ab9b7c62ea31a218727bf67 AS base
# aws-lc-sys builds AWS-LC (libcrypto and, for the Edge's renegotiating
# connector, libssl) with the system compiler and CMake, and generates the
# libssl bindings with bindgen, which needs libclang and clang's own headers
# (stddef.h).
RUN apt-get update \
 && apt-get install -y --no-install-recommends cmake make perl g++ clang libclang-dev \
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
ARG TARGETARCH
RUN apt-get update \
 && apt-get install -y --no-install-recommends musl-tools \
 && rm -rf /var/lib/apt/lists/*
# cargo-auditable embeds the dependency list in the binary, so Trivy and Syft
# can scan the Rust crates inside the runtime image.
RUN cargo install --locked cargo-auditable@0.7.7 \
 && rm -rf /usr/local/cargo/registry
# The build never talks to a database: sqlx uses the committed `.sqlx/` data.
ARG CARGO_BUILD_JOBS
ENV SQLX_OFFLINE=true
# AWS-LC's libssl is C++ and musl-tools has no C++ compiler. The host g++
# compiles it (libssl needs no C++ runtime: no exceptions, no RTTI, no STL
# objects), without glibc's fortified libc calls, which musl does not have.
ENV CXX_x86_64_unknown_linux_musl=g++ \
    CXX_aarch64_unknown_linux_musl=g++ \
    CXXFLAGS_x86_64_unknown_linux_musl=-U_FORTIFY_SOURCE \
    CXXFLAGS_aarch64_unknown_linux_musl=-U_FORTIFY_SOURCE
WORKDIR /src
COPY . .
# A shared target directory can contain objects newer than source files from
# another checkout. Keep the registry cache and let the COPY layer key the build.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    case "$TARGETARCH" in \
      amd64) rust_target=x86_64-unknown-linux-musl ;; \
      arm64) rust_target=aarch64-unknown-linux-musl ;; \
      *) echo "Unsupported runtime architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac \
 && rustup target add "$rust_target" \
 && cargo auditable build --release --locked --target "$rust_target" -p sinete \
 && cp "target/$rust_target/release/sinete" /sinete \
 && rm -rf target

# Runtime: one image for both modes, `sinete all` (single container) or one
# process per pod on Kubernetes.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS runtime
COPY --from=build /sinete /usr/local/bin/sinete
COPY LICENSES/ /usr/share/licenses/sinete/
ENV SINETE_LOG_FORMAT=json
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/sinete"]
CMD ["all"]
