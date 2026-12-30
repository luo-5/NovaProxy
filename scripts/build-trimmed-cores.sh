#!/usr/bin/env bash
# Reproducible source-level trimmed Go core builder (zero UPX, full security intact).
# - Android mode (`--android-singbox`): compiles trimmed sing-box directly into
#   Android jniLibs/<abi>/libsingbox.so using NDK r28 clang with 16 KB ELF page alignment
#   (`-Wl,-z,max-page-size=16384`), dropping Cronet/Naive, Tailscale, Cloudflared, ACME,
#   DHCP, USBIP, OpenVPN and OpenConnect while preserving WireGuard (via gVisor stack),
#   QUIC (Hysteria/Hy2/TUIC), uTLS/REALITY, ECH and Clash API.
# - Default standalone mode: builds trimmed desktop + Android sample cores into OUT_DIR.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="${PROJECT_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
LOCK_FILE="${LOCK_FILE:-${PROJECT_ROOT}/cores.lock.json}"
BUILD_ROOT="${BUILD_ROOT:-/tmp/novaproxy-core-builds}"

ANDROID_SINGBOX_MODE="false"
ANDROID_ARCHES="arm64,arm,amd64"
JNI_DIR="${PROJECT_ROOT}/src-tauri/gen/android/app/src/main/jniLibs"
IOS_LIBBOX_MODE="false"
IOS_TARGETS="ios"
IOS_OUT_DIR="${PROJECT_ROOT}/src-tauri/ios-extension/Frameworks"
OUT_DIR="./trimmed-cores"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --android-singbox) ANDROID_SINGBOX_MODE="true"; shift ;;
    --arches) ANDROID_ARCHES="$2"; shift 2 ;;
    --jni-dir) JNI_DIR="$2"; shift 2 ;;
    --ios-libbox) IOS_LIBBOX_MODE="true"; shift ;;
    --ios-targets) IOS_TARGETS="$2"; shift 2 ;;
    --ios-out) IOS_OUT_DIR="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    -*) echo "Unknown option: $1" >&2; exit 1 ;;
    *) OUT_DIR="$1"; shift ;;
  esac
done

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
XRAY_VERSION="${XRAY_VERSION:-$(read_lock_version xray v26.11.9)}"

# Shared trimmed sing-box build tags:
# Keeps gVisor (required for userspace WireGuard endpoints on Android & desktop TUN),
# QUIC (Hysteria/Hysteria2/TUIC/DoQ/DoH3), WireGuard, uTLS/REALITY, Clash API, and Go 1.26 linkname tags.
# Strips Cronet/Naive (~35 MB), Tailscale (~10 MB), Cloudflared, ACME, DHCP, USBIP, OpenVPN, OpenConnect.
SINGBOX_TAGS_TRIMMED="with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api,http2legacy,badlinkname,tfogo_checklinkname0"
SINGBOX_LDFLAGS_SHARED="-X runtime.godebugDefault=multipathtcp=0,tlssha1=1 -checklinkname=0"

mkdir -p "$BUILD_ROOT"

ensure_repo_tag() {
  local dir="$1" repo_url="$2" tag="$3"
  if [ ! -d "$dir/.git" ]; then
    git clone --depth 1 --branch "$tag" "$repo_url" "$dir"
  else
    git -C "$dir" fetch --depth 1 origin "refs/tags/${tag}:refs/tags/${tag}"
    git -C "$dir" checkout -f "tags/${tag}"
  fi
  local actual_tag
  actual_tag="$(git -C "$dir" describe --tags --exact-match 2>/dev/null || true)"
  if [ "$actual_tag" != "$tag" ]; then
    echo "ERROR: Expected checked-out tag '${tag}' in ${dir}, got '${actual_tag}'" >&2
    exit 1
  fi
}

detect_ndk_llvm_bin() {
  local ndk_root="${NDK_HOME:-${ANDROID_NDK_HOME:-}}"
  if [ -z "$ndk_root" ]; then
    echo "ERROR: NDK_HOME / ANDROID_NDK_HOME is required for Android CGO sing-box builds" >&2
    exit 1
  fi
  local host_tag
  case "$(uname -s | tr '[:upper:]' '[:lower:]')" in
    linux) host_tag="linux-x86_64" ;;
    darwin) host_tag="darwin-x86_64" ;;
    *) host_tag="linux-x86_64" ;;
  esac
  local bin_dir="${ndk_root}/toolchains/llvm/prebuilt/${host_tag}/bin"
  if [ ! -d "$bin_dir" ]; then
    echo "ERROR: NDK LLVM bin directory not found at ${bin_dir}" >&2
    exit 1
  fi
  printf '%s' "$bin_dir"
}

SB_VER="${SINGBOX_VERSION#v}"
SB_LD_BASE="-s -w -buildid= -X github.com/sagernet/sing-box/constant.Version=${SB_VER} ${SINGBOX_LDFLAGS_SHARED}"
XR_LD="-s -w -buildid= -checklinkname=0"

build_singbox_android() {
  local arch="$1"
  local out_file="$2"
  local llvm_bin="$3"
  local cc_bin="" goarch="" goarm="" ext_ldflags=""

  case "$arch" in
    arm64)
      goarch="arm64"
      cc_bin="${CC_aarch64_linux_android:-${llvm_bin}/aarch64-linux-android24-clang}"
      ext_ldflags="-Wl,-z,max-page-size=16384"
      ;;
    arm)
      goarch="arm"
      goarm="7"
      cc_bin="${CC_armv7_linux_androideabi:-${llvm_bin}/armv7a-linux-androideabi24-clang}"
      ext_ldflags=""
      ;;
    amd64)
      goarch="amd64"
      cc_bin="${CC_x86_64_linux_android:-${llvm_bin}/x86_64-linux-android24-clang}"
      ext_ldflags="-Wl,-z,max-page-size=16384"
      ;;
    *)
      echo "ERROR: Unsupported Android arch '${arch}' (expected arm64, arm, amd64)" >&2
      exit 1
      ;;
  esac

  if [ ! -x "$cc_bin" ]; then
    echo "ERROR: Android NDK clang not executable: ${cc_bin}" >&2
    exit 1
  fi

  mkdir -p "$(dirname "$out_file")"
  local ldflags="${SB_LD_BASE}"
  if [ -n "$ext_ldflags" ]; then
    ldflags="${ldflags} -extldflags=${ext_ldflags}"
  fi

  echo "Building trimmed Android sing-box ${SINGBOX_VERSION} (arch=${arch}, tags=${SINGBOX_TAGS_TRIMMED}) -> ${out_file}"
  (
    cd "$BUILD_ROOT/sing-box"
    export CGO_ENABLED=1
    export GOOS=android
    export GOARCH="$goarch"
    export CC="$cc_bin"
    export CXX="${cc_bin}++"
    if [ -n "$goarm" ]; then
      export GOARM="$goarm"
    else
      unset GOARM || true
    fi
    if [ -n "$ext_ldflags" ]; then
      export CGO_LDFLAGS="$ext_ldflags"
    else
      unset CGO_LDFLAGS || true
    fi
    go build -trimpath -tags "$SINGBOX_TAGS_TRIMMED" -ldflags "$ldflags" -o "$out_file" ./cmd/sing-box
  )
  chmod 755 "$out_file"
  ls -lh "$out_file"

  if [ -x "${llvm_bin}/llvm-readelf" ]; then
    echo "  PT_LOAD alignment (${arch}):"
    "${llvm_bin}/llvm-readelf" -W -l "$out_file" | awk '$1 == "LOAD" {print "    " $0}'
  fi
}

build_singbox_desktop() {
  local goos="$1" goarch="$2" out="$3"
  echo "Building trimmed desktop sing-box ${SINGBOX_VERSION} ($goos/$goarch) -> $out"
  (
    cd "$BUILD_ROOT/sing-box"
    CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
      go build -trimpath -tags "$SINGBOX_TAGS_TRIMMED" -ldflags "$SB_LD_BASE" -o "$out" ./cmd/sing-box
  )
}

build_xray() {
  local goos="$1" goarch="$2" out="$3"
  echo "Building trimmed xray ${XRAY_VERSION} ($goos/$goarch) -> $out"
  (
    cd "$BUILD_ROOT/Xray-core"
    CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
      go build -trimpath -ldflags "$XR_LD" -o "$out" ./main
  )
}

build_libbox_ios() {
  local targets="$1"
  local out_dir="$2"
  if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "ERROR: Building Libbox.xcframework for iOS requires macOS with Xcode" >&2
    exit 1
  fi
  local gopath_bin
  gopath_bin="$(go env GOPATH)/bin"
  export PATH="${gopath_bin}:${PATH}"

  local gomobile_ver
  gomobile_ver="$(awk '$1 == "github.com/sagernet/gomobile" { print $2; exit }' "$BUILD_ROOT/sing-box/go.mod")"
  gomobile_ver="${gomobile_ver:-v0.1.12}"

  if [ ! -x "${gopath_bin}/gomobile" ] || [ ! -x "${gopath_bin}/gobind" ]; then
    echo "Installing sagernet gomobile/gobind ${gomobile_ver}..."
    go install "github.com/sagernet/gomobile/cmd/gomobile@${gomobile_ver}"
    go install "github.com/sagernet/gomobile/cmd/gobind@${gomobile_ver}"
  fi

  local ios_tags="${SINGBOX_TAGS_TRIMMED},with_low_memory,grpcnotrace"
  local xc_out="${out_dir}/Libbox.xcframework"
  mkdir -p "$out_dir"
  rm -rf "$xc_out"

  echo "Building trimmed iOS Libbox.xcframework ${SINGBOX_VERSION} (targets=${targets}, tags=${ios_tags}) -> ${xc_out}"
  (
    cd "$BUILD_ROOT/sing-box"
    "${gopath_bin}/gomobile" bind \
      -v \
      -o "$xc_out" \
      -target "$targets" \
      -libname=box \
      -iosversion=15.0 \
      -trimpath \
      -buildvcs=false \
      -ldflags "$SB_LD_BASE" \
      -tags "$ios_tags" \
      ./experimental/libbox
  )

  if [ ! -f "${xc_out}/Info.plist" ]; then
    echo "ERROR: Expected Libbox.xcframework Info.plist missing at ${xc_out}" >&2
    exit 1
  fi
  ls -lh "$xc_out"
}

ensure_repo_tag "$BUILD_ROOT/sing-box" "https://github.com/SagerNet/sing-box.git" "$SINGBOX_VERSION"

if [[ "$IOS_LIBBOX_MODE" == "true" ]]; then
  build_libbox_ios "$IOS_TARGETS" "$IOS_OUT_DIR"
  echo "=== Completed trimmed iOS Libbox.xcframework build (${IOS_TARGETS}) ==="
  exit 0
fi

if [[ "$ANDROID_SINGBOX_MODE" == "true" ]]; then
  LLVM_BIN="$(detect_ndk_llvm_bin)"
  IFS=',' read -r -a ARCH_LIST <<< "$ANDROID_ARCHES"
  for arch in "${ARCH_LIST[@]}"; do
    arch="$(echo "$arch" | tr -d '[:space:]')"
    [ -z "$arch" ] && continue
    case "$arch" in
      arm64) abi="arm64-v8a" ;;
      arm)   abi="armeabi-v7a" ;;
      amd64) abi="x86_64" ;;
      *) echo "ERROR: Unsupported arch '${arch}'" >&2; exit 1 ;;
    esac
    build_singbox_android "$arch" "${JNI_DIR}/${abi}/libsingbox.so" "$LLVM_BIN"
  done
  echo "=== Completed trimmed Android sing-box builds (${ANDROID_ARCHES}) ==="
  exit 0
fi

mkdir -p "$OUT_DIR"
ensure_repo_tag "$BUILD_ROOT/Xray-core" "https://github.com/XTLS/Xray-core.git" "$XRAY_VERSION"

build_singbox_desktop windows amd64 "$OUT_DIR/sing-box-windows-amd64.exe"
build_singbox_desktop linux   arm64 "$OUT_DIR/sing-box-linux-arm64"
if [ -n "${NDK_HOME:-${ANDROID_NDK_HOME:-}}" ]; then
  LLVM_BIN="$(detect_ndk_llvm_bin)"
  build_singbox_android arm64 "$OUT_DIR/libsingbox-android-arm64.so" "$LLVM_BIN"
fi

build_xray windows amd64 "$OUT_DIR/xray-windows-amd64.exe"
build_xray android arm64 "$OUT_DIR/libxray-android-arm64.so"
build_xray linux   arm64 "$OUT_DIR/xray-linux-arm64"

ls -lh "$OUT_DIR"
