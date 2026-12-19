# List available recipes
default:
    @just --list

# Install development tools
setup:
    cargo install taplo-cli cargo-edit cargo-outdated release-plz
    rustup component add rustfmt clippy

# Run all CI checks
ci:
    cargo check --all-targets
    cargo fmt -- --check
    taplo fmt --check
    cargo clippy --all-targets --all-features -- -D warnings
    cargo clippy --all-targets --features session -- -D warnings
    just clippy-no-sqlite
    cargo test --all-targets --all-features
    RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features

# Run check
check:
    cargo check --all-targets

# Run tests
test *ARGS:
    cargo test --all-targets --all-features {{ ARGS }}

# Run clippy
clippy:
    cargo clippy --all-targets --all-features -- -D warnings

# Clippy without the default sqlite feature so cfg-only mut cannot hide
clippy-no-sqlite:
    #!/usr/bin/env bash
    set -euo pipefail
    feats=$(python3 -c "import pathlib,tomllib; data=tomllib.loads(pathlib.Path('Cargo.toml').read_text()); print(','.join(f for f in data['features']['default'] if f != 'sqlite'))")
    cargo clippy --all-targets --no-default-features --features "$feats" -- -D warnings

# Format code
fmt:
    cargo fmt
    taplo fmt

# Check formatting
fmt-check:
    cargo fmt -- --check
    taplo fmt --check

# Build documentation
doc:
    RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features

# Show outdated dependencies
outdated:
    cargo outdated

# Update dependency versions in Cargo.toml
upgrade:
    cargo upgrade

# Update Cargo.lock
update:
    cargo update

# Run benchmarks
bench *ARGS:
    cargo bench {{ ARGS }}

# Preview the release-plz release PR without making any changes
release-dry-run:
    release-plz update --dry-run
