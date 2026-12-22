#!/usr/bin/env bash
# Cleanly revert the reversible goodix521d fprintd drop-in and installed artifacts.
# Does not touch system packages (fprintd, libfprint) or PAM/sudo configs.
set -euo pipefail

DROPIN_DIR="/etc/systemd/system/fprintd.service.d"
DROPIN_FILE="$DROPIN_DIR/99-goodix521d.conf"

if [[ $EUID -ne 0 ]]; then
    echo "Run as root (sudo $0 [--purge-state])" >&2
    exit 1
fi

systemctl stop fprintd.service 2>/dev/null || true
rm -f "$DROPIN_FILE"
rmdir "$DROPIN_DIR" 2>/dev/null || true
rm -f /usr/local/bin/goodix521d
rm -rf /usr/local/lib/goodix521d
rm -rf /usr/local/share/goodix521d

if [[ "${1:-}" == "--purge-state" ]]; then
    rm -rf /var/lib/fprint/goodix521d
    echo "Purged /var/lib/fprint/goodix521d (PSK, FPN base, flat-field map, enrolled templates)."
else
    echo "Kept /var/lib/fprint/goodix521d (pass --purge-state to delete PSK and templates)."
fi

systemctl daemon-reload
echo "Reverted fprintd.service to stock fprintd."
