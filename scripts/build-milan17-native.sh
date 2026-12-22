#!/usr/bin/env bash
# Reproducibly build and install the unmodified LGPL-2.1-or-later Goodix Milan
# Algorithm Type 17 native library (libgoodix521d-native.so) from pinned
# FreshHomie/goodix521d-fprintd source.
set -euo pipefail

COMMIT="3d1bc6234f3d0f106244b62920af95231c30ea2e"
SRC_DIR="${1:-/tmp/goodix-freshhomie}"
BUILD_DIR="${2:-/tmp/milan17-build}"
DEST="${G521D_NATIVE_LIBDIR:-/usr/local/lib/goodix521d}/libgoodix521d-native.so"

if [[ ! -d "$SRC_DIR/.git" ]]; then
    git clone --depth 1 https://github.com/FreshHomie/goodix521d-fprintd.git "$SRC_DIR"
fi
actual="$(git -C "$SRC_DIR" rev-parse HEAD)"
if [[ "$actual" != "$COMMIT" ]]; then
    echo "error: $SRC_DIR is at $actual (required pinned commit: $COMMIT)" >&2
    exit 1
fi

run_py() {
    if command -v uv >/dev/null 2>&1; then
        uv run python "$@"
    else
        python3 "$@"
    fi
}

run_py - "$SRC_DIR" "$BUILD_DIR" <<'PY'
import concurrent.futures, json, pathlib, subprocess, sys

root = pathlib.Path(sys.argv[1]).resolve()
out_dir = pathlib.Path(sys.argv[2]).resolve()
stub_dir = out_dir / "stub"
stub_dir.mkdir(parents=True, exist_ok=True)
(stub_dir / "drivers_api.h").write_text("#pragma once\n#include <glib.h>\n#define fp_dbg(...) g_debug(__VA_ARGS__)\n")
(stub_dir / "driver-private.h").write_text("#pragma once\n")

recipe = json.loads((root / "package/native-engine/recipe.json").read_text())
glib_cflags = subprocess.check_output(["pkg-config", "--cflags", "glib-2.0"], text=True).split()
glib_libs = subprocess.check_output(["pkg-config", "--libs", "glib-2.0", "libdeflate"], text=True).split()

compile_cmds, objs = [], []
for cmd in recipe["commands"]:
    if "-c" not in cmd:
        continue
    new, skip = [], False
    for i, tok in enumerate(cmd):
        if skip:
            skip = False
            continue
        if tok == "-I" and i + 1 < len(cmd):
            nxt = cmd[i + 1].replace("@ROOT@", str(root))
            if any(p in nxt for p in ("/libfprint", "/usr/include/", "/usr/lib64/")):
                skip = True
                continue
            new.extend(["-I", nxt])
            skip = True
            continue
        if tok.startswith("-I/usr/") or tok in ("-DWITH_GZFILEOP", "-pthread"):
            continue
        if tok == "-o":
            obj = out_dir / pathlib.Path(cmd[i + 1]).name
            objs.append(str(obj))
            new.extend(["-o", str(obj)])
            skip = True
            continue
        new.append(tok.replace("@ROOT@", str(root)))
    new[1:1] = ["-I", str(stub_dir)] + glib_cflags
    compile_cmds.append(new)

def run_one(c):
    res = subprocess.run(c, capture_output=True, text=True)
    return None if res.returncode == 0 else (c, res.stderr)

with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    errs = [e for e in ex.map(run_one, compile_cmds) if e is not None]
if errs:
    for c, se in errs[:3]:
        print("FAILED:", " ".join(c), "\n", se, file=sys.stderr)
    raise SystemExit(1)

so_path = out_dir / "libgoodix521d-native.so"
subprocess.run(
    ["cc", "-shared", "-Wl,-z,defs", "-Wl,-z,relro,-z,now", "-Wl,--as-needed"]
    + objs + glib_libs + ["-lm", "-o", str(so_path)],
    check=True,
)
print(f"Built {so_path} ({len(objs)} objects, {so_path.stat().st_size} bytes)")
PY

dest_dir="$(dirname "$DEST")"
if [[ $EUID -eq 0 ]]; then
    install -d -m 0755 "$dest_dir"
    install -m 0644 "$BUILD_DIR/libgoodix521d-native.so" "$DEST"
else
    sudo install -d -m 0755 "$dest_dir"
    sudo install -m 0644 "$BUILD_DIR/libgoodix521d-native.so" "$DEST"
fi
echo "Installed $DEST"
