#!/usr/bin/env bash
# Download the official ASUS ROG Goodix driver installer and extract firmware
# GFUSB_GM168SEC_APP_10034.bin locally with SHA-256 verification at every stage.
# The proprietary ASUS firmware is never stored in or redistributed by this repo.
set -euo pipefail

ASUS_EXE="FingerprintWBFUSB_ROG_Goodix_Z_V3.0.21.290_28602_2.exe"
ASUS_URL="https://dlcdnets.asus.com/pub/ASUS/GamingNB/Image/Driver/BiometricAuthentication/28602/${ASUS_EXE}"
ASUS_SHA256="bd62ba4b631bb5060fa1fefbe000242646ed7378ff3beddde26f056a37c6e5fb"
WBDI_SHA256="a6357a78c14fe1b82e4bad495fdf39d9fbe4af93193a14ee23a250e3f544553d"
FW_SHA256="0bec6b5292e0a64029cb0f624ae3bfc2a6e6e4ec642e50fd3bd4b60cf574312e"
DEST="${1:-/usr/local/share/goodix521d/GFUSB_GM168SEC_APP_10034.bin}"

if [[ $EUID -ne 0 ]]; then
    echo "Run as root (sudo $0 [DEST])" >&2
    exit 1
fi

for cmd in curl bsdtar sha256sum dd; do
    command -v "$cmd" >/dev/null 2>&1 || { echo "missing required tool: $cmd" >&2; exit 1; }
done

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

echo "Downloading official ASUS driver package..."
curl -fsSL -o "$work/$ASUS_EXE" "$ASUS_URL"
echo "${ASUS_SHA256}  $work/$ASUS_EXE" | sha256sum -c -

tail -c +$((0x415cc8 + 1)) "$work/$ASUS_EXE" > "$work/payload.7z"
mkdir -p "$work/asus"
bsdtar -xf "$work/payload.7z" -C "$work/asus" Wbdi.dll
echo "${WBDI_SHA256}  $work/asus/Wbdi.dll" | sha256sum -c -

dd if="$work/asus/Wbdi.dll" of="$work/GFUSB_GM168SEC_APP_10034.bin" \
    bs=1 skip=$((0xe7d70)) count=26049 status=none
echo "${FW_SHA256}  $work/GFUSB_GM168SEC_APP_10034.bin" | sha256sum -c -

install -d -m 0755 "$(dirname "$DEST")"
install -m 0644 "$work/GFUSB_GM168SEC_APP_10034.bin" "$DEST"
echo "Installed verified firmware to $DEST"
