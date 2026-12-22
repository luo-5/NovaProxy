#!/usr/bin/env bash
# Reproducible source-level trimmed Go core builder (zero UPX, full security intact).
# Builds sing-box with only proxy/TUN/routing tags (dropping tailscale/cloudflared/usbip/openvpn/openconnect/acme/dhcp/ccm/ocm)
# and Xray-core with -trimpath -ldflags="-s -w -buildid=".
set -euo pipefail

OUT_DIR="${1:-./trimmed-cores}"
BUILD_ROOT="${BUILD_ROOT:-/tmp/novaproxy-core-builds}"
LOCK_FILE="${LOCK_FILE:-"${PROJECT_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}/cores.lock.json"}"

# Keep trimmed builds aligned with the pinned versions in cores.lock.json.
read_lock_version() {
  python3 - "${LOCK_FILE}" "$1" "$2" <<'PYEOF' 2>/dev/null || printf '%s' "$2"
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8-sig") as f:
        ver = (json.load(f).get(sys.argv[2]) or {}).get("version", "").strip()
    if not ver:
        sys.exit(1)
    print("v" + ver.lstrip("v"))
except Exception:
    sys.exit(1)
PYEOF
}

SINGBOX_VERSION="${SINGBOX_VERSION:-$(read_lock_version sing-box v1.14.10)}"
SINGBOX_TAGS_DESKTOP="with_gvisor,with_quic,with_utls,with_wireguard,with_clash_api"
# Android uses VpnService + hev-socks5-tunnel into mixed-in, so gVisor TUN stack is not needed
SINGBOX_TAGS_ANDROID="with_quic,with_utls,with_wireguard,with_clash_api"
XRAY_VERSION="${XRAY_VERSION:-$(read_lock_version xray v26.11.9)}"

mkdir -p "$OUT_DIR" "$BUILD_ROOT"

ensure_repo_tag() {
  local dir="$1" repo_url="$2" tag="$3"
  if [ ! -d "$dir/.git" ]; then
    git clone --depth 1 --branch "$tag" "$repo_url" "$dir"
  else
    git -C "$dir" fetch --depth 1 origin "refs/tags/${tag}:refs/tags/${tag}"
    git -C "$dir" checkout -f "tags/${tag}"
  fi
}

ensure_repo_tag "$BUILD_ROOT/sing-box" "https://github.com/SagerNet/sing-box.git" "$SINGBOX_VERSION"
ensure_repo_tag "$BUILD_ROOT/Xray-core" "https://github.com/XTLS/Xray-core.git" "$XRAY_VERSION"

SB_VER="${SINGBOX_VERSION#v}"
SB_LD="-s -w -buildid= -X github.com/sagernet/sing-box/constant.Version=${SB_VER}"
XR_LD="-s -w -buildid= -checklinkname=0"

build_singbox() {
  local goos="$1" goarch="$2" tags="$3" out="$4"
  echo "Building trimmed sing-box ($goos/$goarch, tags=$tags) -> $out"
  (cd "$BUILD_ROOT/sing-box" && CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build -trimpath -tags "$tags" -ldflags "$SB_LD" -o "$out" ./cmd/sing-box)
}

build_xray() {
  local goos="$1" goarch="$2" out="$3"
  echo "Building trimmed xray ($goos/$goarch) -> $out"
  (cd "$BUILD_ROOT/Xray-core" && CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build -trimpath -ldflags "$XR_LD" -o "$out" ./main)
}

build_singbox windows amd64 "$SINGBOX_TAGS_DESKTOP" "$OUT_DIR/sing-box-windows-amd64.exe"
build_singbox android arm64 "$SINGBOX_TAGS_ANDROID" "$OUT_DIR/libsingbox-android-arm64.so"
build_singbox linux   arm64 "$SINGBOX_TAGS_DESKTOP" "$OUT_DIR/sing-box-linux-arm64"

build_xray    windows amd64 "$OUT_DIR/xray-windows-amd64.exe"
build_xray    android arm64 "$OUT_DIR/libxray-android-arm64.so"
build_xray    linux   arm64 "$OUT_DIR/xray-linux-arm64"

ls -lh "$OUT_DIR"
