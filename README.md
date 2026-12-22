# zephyrus-goodix521d

[![License: LGPL-2.1-or-later](https://img.shields.io/badge/license-LGPL--2.1--or--later-blue)](LICENSE)

Linux fingerprint driver and drop-in `fprintd` D-Bus daemon for the **Goodix `27c6:521d`** (GF5298 / Milan HUHV) power-button sensor found in **ASUS ROG Zephyrus** laptops (developed and tested on a **Zephyrus G15 GA503QS**).

It combines three existing open-source Goodix 521d projects into a single private-key daemon and adds **Tx45 silicon flat-field + bezel-dome calibration** to solve the sensor's severe static capacitive PRNU and edge sensitivity rolloff on Linux.

## What makes this different

1. **Private TLS 1.2 PSK pairing** (`PSK-AES128-CBC-SHA256`, random 32-byte key in `/var/lib/fprint/goodix521d/psk.bin`, `0600`) instead of the public all-zero key.
2. **Unmodified Goodix Milan Algorithm Type 17 engine** (`libgoodix521d-native.so`, LGPL-2.1-or-later, built from pinned [FreshHomie/goodix521d-fprintd](https://github.com/FreshHomie/goodix521d-fprintd)) — no Windows DLL, no Wine, and no weakened matching thresholds.
3. **Tx45 capture (`0x45/05`, 10 V HV) + per-pixel silicon flat-field calibration**:
   - Raw `(base - live)` images from the `27c6:521d` contain a strong finger-independent static capacitive PRNU and bezel dome attenuation that only appears under finger contact (`r > 0.92` across unrelated fingers). Calling stateless preprocessing discards per-pixel gain calibration on every frame.
   - Subtracting a per-pixel touch flat-field map (`milan_ff_tx45.bin`), applying frame-centered smooth dome gain recovery (`sigma = 4.0`, clamped `[0.4, 2.0]`), and scaling by `0.30×` unlocks Tx45's ~6× higher ridge SNR over PR81 while keeping 100% of clean frames at Milan Type-17 classification `tag == 0` and staying invariant to cross-session baseline temperature drift.
4. **Defense-in-depth verification**:
   - Zero-touch `Tx45 + 0x28` empty-sensor baseline refresh on every session start.
   - Streaming `>= 3 / 10` multi-frame voting with fresh per-frame `gx_worker_load` state.
   - Post-decision append-only adaptive study (`flags = 2`: runs at most once per touch, strictly *after* an independent `>= 3`-vote match, on the single best `q >= 25, cov >= 65` frame, appending up to 50 views without overwriting original enrolled anchors, validated with `milan_template_valid` before atomic `0600` save).
   - Volatile RAM zeroization of raw biometric frames, bursts, and PSK buffers on drop.

> **Read before pairing.** `goodix521d pair` **erases and reflashes the sensor app firmware** (`GFUSB_GM168SEC_APP_10034`) and **replaces the sensor's factory key** with a random local private key. If you dual-boot Windows, Windows Hello will require re-pairing. The IAP bootloader is never written, so an interrupted pairing run can be resumed. Use at your own risk.

## Architecture

| Component | Source / Role |
|---|---|
| `src/usb.rs`, `src/pair.rs`, `src/daemon.rs`, `src/store.rs` | Adapted from [MThariqAzz/goodix521d](https://github.com/MThariqAzz/goodix521d): USB framing, private-key firmware pairing/signing, root-only `0600` storage, `net.reactivated.Fprint` D-Bus service |
| `milan/goodix_otp.{c,h}`, `milan/goodix_dac.{c,h}`, `milan/goodix_types.h` | Adapted from [AfshinJalili/goodix-521d-linux](https://github.com/AfshinJalili/goodix-521d-linux): GF5298 factory OTP parser, 256-byte register config builder, dynamic DAC controller (with GA503QS positive-HV polarity fix) |
| `libgoodix521d-native.so` (`scripts/build-milan17-native.sh`) | Unmodified clean-room Milan Type-17 native library from pinned [FreshHomie/goodix521d-fprintd](https://github.com/FreshHomie/goodix521d-fprintd) (`3d1bc623`) |
| `milan/milan_bridge.c`, `src/milan.rs`, `src/session.rs`, `src/guide.rs` | C11/Rust Milan Type-17 bridge, zero-touch `Tx45+0x28` baseline calibration, per-pixel PRNU flat-field + frame-centered dome gain, 2-pass RAM enrollment calibration, streaming `3/10` verify + post-match study |

## Prerequisites

- Linux x86_64 with `fprintd`, `libusb`, `openssl`, `glib2`, `libdeflate`, `pkg-config`, `libarchive` (`bsdtar`), `curl`, C11 compiler (`gcc`/`clang`), and Rust (`cargo`).
- Optional: `just` and `uv` (scripts fall back to `python3` if `uv` is absent).

On Arch Linux:
```sh
sudo pacman -S --needed fprintd libusb openssl glib2 libdeflate pkgconf libarchive curl base-devel rust
```

## Build & Install

### 1. Build and install the unmodified Milan Type-17 native library
```sh
./scripts/build-milan17-native.sh
```
This clones pinned commit `3d1bc623` of `FreshHomie/goodix521d-fprintd`, builds `libgoodix521d-native.so`, and installs it to `/usr/local/lib/goodix521d/libgoodix521d-native.so`.

### 2. Build and test the Rust driver
```sh
cargo test
cargo build --release
```
*(With `just`: `just pre-push && just build`.)*

### 3. Extract the official ASUS firmware (only needed once for pairing)
Proprietary ASUS firmware is **never** committed to or redistributed by this repository. Download and SHA-256-verify it locally from ASUS:
```sh
sudo ./scripts/extract-firmware.sh
```
This installs `/usr/local/share/goodix521d/GFUSB_GM168SEC_APP_10034.bin`.

### 4. Install the binary and reversible `fprintd.service` drop-in
```sh
sudo ./scripts/install.sh
```
This installs `/usr/local/bin/goodix521d` and `/etc/systemd/system/fprintd.service.d/99-goodix521d.conf` and restarts `fprintd.service`. It does **not** modify stock `libfprint`, `fprintd`, `/etc/pam.d/*`, or `sudo`.

To revert cleanly at any time:
```sh
sudo ./scripts/uninstall.sh          # keeps /var/lib/fprint/goodix521d
# or:
sudo ./scripts/uninstall.sh --purge-state
```

## Pairing, Enrollment & Testing

Stop `fprintd.service` before running direct CLI commands that open the USB device:

```sh
sudo systemctl stop fprintd.service

# Inspect firmware and key state
sudo goodix521d status

# Once per machine: pair sensor with a fresh private PSK (ERASES & reflashes app)
sudo goodix521d pair

# Non-biometric empty-sensor check (keep finger off sensor): OTP, TLS-PSK, Tx45 baseline
sudo goodix521d session-check

# Guided 24-touch enrollment (automatically computes silicon flat-field on first run) + verify test
sudo goodix521d setup "$USER" right-index-finger

sudo systemctl start fprintd.service
```

Once `fprintd.service` is running, test through standard D-Bus clients:
```sh
fprintd-list "$USER"
fprintd-verify
journalctl -u fprintd.service -n 50 -f
```

### Omarchy: animated enrollment panel
On [Omarchy](https://omarchy.org), once the sensor is paired and `fprintd.service` is running this driver, enroll from the full-screen fingerprint panel instead of the terminal:
```sh
omarchy setup security fingerprint
```
Each run registers the next free finger (right index first, then left index, thumbs, and so on) and leaves enrolled fingers alone. It takes 24 touches plus one verifying touch, and `Esc` cancels. The first finger ever enrolled also computes the flat-field map.

The daemon reports what the panel draws: stage count, accepted touches, off-center and lift hints, and a finger that is already enrolled under another name (three matching touches, the same count a verification needs). A finger still resting from the authorization prompt or from the previous step is asked to lift first, so it never becomes a sample of the new finger.

Unlike `scripts/install.sh`, the panel **does** configure PAM for `sudo`, polkit and the lock screen, and it replaces stock `libfprint` with Omarchy's `libfprint-git`. Neither affects this driver, which does not use `libfprint`.

### Optional PAM setup (manual)
`scripts/install.sh` intentionally does not touch PAM. If you want fingerprint auth after testing `fprintd-verify`, configure `pam_fprintd.so` manually in `/etc/pam.d/` (for example, `auth sufficient pam_fprintd.so` for `sudo` or your desktop polkit/lock-screen stack), always keeping password fallback enabled.

## Evaluation Summary & Limitations

Evaluated offline on a Zephyrus G15 GA503QS (`27c6:521d`) across 24 enrollment, 20 genuine (`10` DEV / `10` untouched held-out), and 20 impostor touches using unmodified `libgoodix521d-native.so` and `>= 3`-frame voting:

| Metric | PR81 baseline (`repl4_y`, 18en) | Tx45 flat-field (`sigma=4`, `0.30×`, 24en) |
|---|---|---|
| Untouched `HOLD-10` genuine | `7/10` (`50/100` frames) | **`8/10`** (`40/50` frames; `8/9` non-lifted) |
| Combined genuine (`12/12` natural presses) | `13/20` | **`17/20`** (`17/19` non-lifted, `12/12` natural) |
| Flipped `REV-18` (enroll genuine -> test enroll) | `9/24` (`46/120` frames) | **`18/24`** (`89/120` frames) |
| `IMP-20` impostor false accepts | `0/20` (`0/200`) | **`0/20`** (`0/100`) |
| `XIMP-44` disjoint-finger cross-check | `0/88` (`0/640`) | **`0/88`** (`0/440`) |
| Zero-leak `IMP-CAL` (flat-field fit on impostors only) | n/a | **`16/20`** genuine, **`0/20`** impostor |
| Synthetic flat/static/drift adversarial frames | `0/40` | **`0/40`** |
| Cross-session live baseline reload (`-13.9` ADC real drift) | `10/20` | **`17/20`** (`84/100` frames), **`0/20`** impostor |

**Limitations:**
- Tested on a single laptop model (**ASUS ROG Zephyrus G15 GA503QS**) and single-subject offline corpus; real-world false-accept security relies on unmodified Goodix Milan Type-17 thresholds plus `>= 3/10` multi-frame voting.
- Extreme off-center placements outside the enrolled area will miss until re-enrolled or gradually learned by post-match adaptive study.
- The systemd drop-in replaces `fprintd.service` for all readers on the host; install only on machines using this sensor.

## Credits & Upstream Projects

This project stands on the reverse engineering and open-source work of:

- [MThariqAzz/goodix521d](https://github.com/MThariqAzz/goodix521d) (LGPL-2.1-or-later): Rust USB/TLS-PSK transport, pairing/firmware signing, root-only state storage, and `fprintd` D-Bus daemon
- [FreshHomie/goodix521d-fprintd](https://github.com/FreshHomie/goodix521d-fprintd) (LGPL-2.1-or-later): clean-room Goodix Milan Algorithm Type 17 native engine
- [AfshinJalili/goodix-521d-linux](https://github.com/AfshinJalili/goodix-521d-linux) (LGPL-2.1-or-later): GF5298 OTP parser, 256-byte chip config builder, and dynamic DAC adjustment
- [Iverik/goodix-521d-linux](https://github.com/Iverik/goodix-521d-linux) (LGPL-2.1-or-later): white-box key wrapping, firmware HMAC, and 10034 flash framing
- [goodix-fp-linux-dev/goodix-fp-dump](https://github.com/goodix-fp-linux-dev/goodix-fp-dump) (MIT): Goodix 5xxx USB protocol research
- [fprintd](https://gitlab.freedesktop.org/libfprint/fprintd): `net.reactivated.Fprint` D-Bus specification

## License

`LGPL-2.1-or-later` — see [LICENSE](LICENSE). The proprietary ASUS/Goodix sensor firmware is not included in this repository.
