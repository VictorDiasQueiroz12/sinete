# List recipes
default:
    @just --list

# Format, lint, test and check dependencies
check: fmt-check clippy test deny

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all --check

clippy:
    cargo clippy --workspace --all-targets -- -D warnings

test:
    cargo test --workspace

deny:
    cargo deny check

# Run vault, edge and console locally
run:
    cargo run -p sinete -- all

# Build the release binary
build:
    cargo build --release -p sinete
