set shell := ["bash", "-euo", "pipefail", "-c"]

default:
    @just --list

# Run static checks in parallel: Rust clippy + fmt + shell syntax (and shellcheck if installed)
lint:
    @cargo clippy --all-targets -- -D warnings & p1=$!; \
    cargo fmt --all -- --check & p2=$!; \
    bash -n scripts/*.sh & p3=$!; \
    wait $p1 && wait $p2 && wait $p3
    @if command -v shellcheck >/dev/null 2>&1; then shellcheck -s bash -x scripts/*.sh; fi

# Format Rust sources
fmt:
    cargo fmt --all

# Run Rust + C11 bridge unit tests (links libgoodix521d-native.so)
test *args:
    cargo test {{args}}

# Build optimized release binary
build:
    cargo build --release

# Build and install the unmodified Milan Type-17 native library from pinned upstream source
build-native:
    ./scripts/build-milan17-native.sh

# Download and SHA-256-verify official ASUS APP 10034 firmware locally (never committed)
extract-firmware:
    sudo ./scripts/extract-firmware.sh

# Install release binary and reversible fprintd.service drop-in (does not touch PAM/sudo)
install: build
    sudo ./scripts/install.sh

# Revert fprintd.service drop-in and remove installed binaries (pass --purge-state to wipe /var/lib/fprint/goodix521d)
uninstall *args:
    sudo ./scripts/uninstall.sh {{args}}

# Inspect live sensor firmware, pairing key state, FPN base, and flat-field status
status:
    sudo /usr/local/bin/goodix521d status

# Non-biometric empty-sensor hardware check (verifies OTP, TLS-PSK, and Tx45 linear FPN)
session-check:
    sudo /usr/local/bin/goodix521d session-check

# Pre-push gate
pre-push: lint test

# Validate and push main
push: pre-push
    git push origin main
