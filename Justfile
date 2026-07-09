# wsexec — Wayland Security Context Executor via Systemd

# Default to build
default: build

# Build debug binary
build:
    cargo build

# Build with full debug info (custom dbg profile)
build-dbg:
    cargo build --profile dbg

# Build optimized release binary
build-release:
    cargo build --release

# Fast type-check, skip codegen
check:
    cargo check

# Run all tests
test:
    cargo test

# Run clippy with strict project lints
lint:
    cargo clippy --all-targets

# Format source code
fmt:
    cargo fmt

# Check formatting (CI mode, no changes)
fmt-check:
    cargo fmt --check

# Build documentation
doc:
    cargo doc --no-deps

# Clean all build artifacts
clean:
    cargo clean

# Run binary (extra args after --, e.g. `just run -- <args>`)
run *args:
    cargo run -- {{args}}

# CI gate: release build + check + test + lint
ci: build-release check test lint
