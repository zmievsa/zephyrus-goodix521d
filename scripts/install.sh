#!/usr/bin/env bash
# Install /usr/local/bin/goodix521d and a reversible systemd drop-in so
# fprintd.service serves Goodix 27c6:521d over net.reactivated.Fprint.
# Does not touch stock libfprint, fprintd packages, or /etc/pam.d/*.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN_SRC="${1:-$ROOT/target/release/goodix521d}"
BIN_DEST="/usr/local/bin/goodix521d"
NATIVE_LIB="${G521D_NATIVE_LIBDIR:-/usr/local/lib/goodix521d}/libgoodix521d-native.so"
DROPIN_DIR="/etc/systemd/system/fprintd.service.d"
DROPIN_SRC="$ROOT/packaging/systemd/99-goodix521d.conf"
DROPIN_DEST="$DROPIN_DIR/99-goodix521d.conf"

if [[ $EUID -ne 0 ]]; then
    echo "Run as root (sudo $0 [BIN_PATH])" >&2
    exit 1
fi
if [[ ! -x "$BIN_SRC" ]]; then
    echo "Missing binary at $BIN_SRC (run 'cargo build --release' first)" >&2
    exit 1
fi
if [[ ! -f "$NATIVE_LIB" ]]; then
    echo "Missing native engine at $NATIVE_LIB (run './scripts/build-milan17-native.sh' first)" >&2
    exit 1
fi

systemctl stop fprintd.service 2>/dev/null || true
install -m 0755 "$BIN_SRC" "$BIN_DEST"
install -d -m 0755 "$DROPIN_DIR"
install -m 0644 "$DROPIN_SRC" "$DROPIN_DEST"
systemctl daemon-reload
systemctl restart fprintd.service

echo "Installed $BIN_DEST and $DROPIN_DEST."
echo "PAM and sudo configs were not modified."
