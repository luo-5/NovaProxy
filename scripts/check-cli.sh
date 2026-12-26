#!/usr/bin/env bash
# Run on the Ubuntu 22.04 build host, before uploading Linux artifacts.
set -euo pipefail
export LC_ALL=C
binary=${1:-src-tauri/target/release/novaproxy-cli}
needed=$(readelf -d "$binary")
linked=$(ldd "$binary")
printf '%s\n%s\n' "$needed" "$linked"
if grep -Eiq 'lib(webkit|gtk|gdk|glib|gio|pango|cairo|X11|wayland|([a-z]+-)?appindicator)|not found' <<<"$needed $linked"; then
    echo "Unexpected GUI or missing library in $binary" >&2
    exit 1
fi
python3 - "$binary" <<'PY'
import re, subprocess, sys
out = subprocess.check_output(["readelf", "-V", sys.argv[1]], text=True)
versions = {tuple(map(int, v.split("."))) for v in re.findall(r"GLIBC_(\d+\.\d+)", out)}
if not versions or max(versions) > (2, 35):
    sys.exit(f"GLIBC <= 2.35 gate failed for {sys.argv[1]} ({sorted(versions)})")
print("Maximum required GLIBC", ".".join(map(str, max(versions))))
PY
