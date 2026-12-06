# Server crates are the workspace `default-members`; the PC-side crates are
# built with the `pc-*` recipes (they need desktop system libraries).
pc_crates := "-p sinete-agent -p sinete-agent-ui -p sinete-agent-testkit -p sinete-agent-fake-browser -p sinete-ksp -p sinete-pkcs11"
image_name := "sinete:dev"

export SQLX_OFFLINE := "true"

# List recipes
default:
    @just --list

# Format, lint, test and check dependencies (quick loop)
check: fmt-check clippy test deny

# Everything the `ci` workflow runs for the server crates (needs DATABASE_URL for DB tests)
ci: fmt-check clippy nextest doctest docs msrv deny typos

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all --check

clippy:
    cargo clippy --locked --all-targets -- -D warnings

test:
    cargo test --locked

# Tests as CI runs them (cargo-nextest)
nextest:
    cargo nextest run --locked --no-fail-fast --no-tests=warn

doctest:
    cargo test --locked --doc

# API docs, warnings are errors
docs:
    RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --document-private-items

# `cargo check` on the workspace rust-version (installs it with rustup)
msrv:
    #!/usr/bin/env sh
    set -eu
    msrv=$(sed -n 's/^rust-version = "\([0-9.]*\)"$/\1/p' Cargo.toml)
    case "$msrv" in *.*.*) ;; *) msrv="$msrv.0" ;; esac
    rustup toolchain install "$msrv" --profile minimal
    RUSTUP_TOOLCHAIN="$msrv" cargo check --locked --all-targets

deny:
    cargo deny --locked check

typos:
    typos

# PC-side crates: clippy, tests and docs (Linux needs the iced/GTK libraries, see docs/ci.md)
pc:
    cargo clippy --locked {{ pc_crates }} --all-targets -- -D warnings
    cargo test --locked {{ pc_crates }}
    RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps {{ pc_crates }}

# Security lint of the GitHub workflows (needs zizmor on the host)
zizmor:
    zizmor --persona pedantic .github/

# Build the runtime image (Dockerfile target `runtime`)
image:
    docker build --target runtime -t {{ image_name }} .

# Scan the runtime image like the `image` workflow (needs trivy on the host)
image-scan: image
    trivy image --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 {{ image_name }}

# Run vault and edge locally (the console starts only if `[console]` is configured)
run:
    cargo run -p sinete -- all

# Build the release binary (release.yml uses `cargo auditable build`)
build:
    cargo build --release --locked -p sinete
