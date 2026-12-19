#!/usr/bin/env bash
# Reproducible source-level trimmed Go core builder (zero UPX, full security intact).
# Builds sing-box with only proxy/TUN/routing tags (dropping tailscale/cloudflared/usbip/openvpn/openconnect/acme/dhcp/ccm/ocm)
# and Xray-core with -trimpath -ldflags="-s -w -buildid=".
set -euo pipefail

OUT_DIR="${1:-./trimmed-cores}"
BUILD_ROOT="${BUILD_ROOT:-/tmp/novaproxy-core-builds}"
SINGBOX_VERSION="${SINGBOX_VERSION:-v1.14.4}"
SINGBOX_TAGS_DESKTOP="with_gvisor,with_quic,with_utls,with_wireguard,with_clash_api"
# Android uses VpnService + hev-socks5-tunnel into mixed-in, so gVisor TUN stack is not needed
SINGBOX_TAGS_ANDROID="with_quic,with_utls,with_wireguard,with_clash_api"
XRAY_VERSION="${XRAY_VERSION:-v26.10.31}"

mkdir -p "$OUT_DIR" "$BUILD_ROOT"

if [ ! -d "$BUILD_ROOT/sing-box/.git" ]; then
  git clone --depth 1 --branch "$SINGBOX_VERSION" https://github.com/SagerNet/sing-box.git "$BUILD_ROOT/sing-box"
fi
if [ ! -d "$BUILD_ROOT/Xray-core/.git" ]; then
  git clone --depth 1 --branch "$XRAY_VERSION" https://github.com/XTLS/Xray-core.git "$BUILD_ROOT/Xray-core"
fi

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
