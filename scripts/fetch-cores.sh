#!/usr/bin/env bash
set -euo pipefail

# Cross-platform core fetcher for NovaProxy (Linux, macOS, Android)
# Usage: ./scripts/fetch-cores.sh [--platform linux|macos|android] [--arch amd64|arm64|arm] [--target-dir <dir>] [--core-mode lite|full] [--lock-file <path>]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

OS_UNAME="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH_UNAME="$(uname -m)"

PLATFORM=""
case "${OS_UNAME}" in
  darwin) PLATFORM="macos" ;;
  linux) PLATFORM="linux" ;;
  *) PLATFORM="linux" ;;
esac

ARCH=""
case "${ARCH_UNAME}" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *) ARCH="amd64" ;;
esac

TARGET_DIR=""
CORE_MODE="lite"
SKIP_SINGBOX="false"
LOCK_FILE="${PROJECT_ROOT}/cores.lock.json"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --platform) PLATFORM="$2"; shift 2 ;;
    --arch) ARCH="$2"; shift 2 ;;
    --target-dir) TARGET_DIR="$2"; shift 2 ;;
    --core-mode) CORE_MODE="$2"; shift 2 ;;
    --lock-file) LOCK_FILE="$2"; shift 2 ;;
    --skip-singbox) SKIP_SINGBOX="true"; shift ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "${TARGET_DIR}" ]]; then
  if [[ "${PLATFORM}" == "android" ]]; then
    case "${ARCH}" in
      arm64) ABI="arm64-v8a" ;;
      arm)   ABI="armeabi-v7a" ;;
      *)     ABI="x86_64" ;;
    esac
    TARGET_DIR="${PROJECT_ROOT}/src-tauri/gen/android/app/src/main/jniLibs/${ABI}"
  else
    TARGET_DIR="${PROJECT_ROOT}/src-tauri/resources/cores"
  fi
fi

mkdir -p "${TARGET_DIR}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

read_pinned_version() {
  local core_key="$1"
  if [[ -f "${LOCK_FILE}" ]]; then
    python3 - "${LOCK_FILE}" "${core_key}" <<'PYEOF'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8-sig") as f:
        data = json.load(f)
    ver = (data.get(sys.argv[2]) or {}).get("version", "").strip()
    if ver:
        print(ver)
except Exception:
    pass
PYEOF
  fi
}

fetch_release_json() {
  local repo="$1"
  local out_file="$2"
  local pinned_tag="${3:-}"
  local url="https://api.github.com/repos/${repo}/releases/latest"
  if [[ -n "${pinned_tag}" ]]; then
    url="https://api.github.com/repos/${repo}/releases/tags/${pinned_tag}"
  fi
  if [[ -n "${GITHUB_TOKEN:-}" ]]; then
    curl -fsSL -H "User-Agent: NovaProxy-CoreFetcher" -H "Authorization: Bearer ${GITHUB_TOKEN}" -o "${out_file}" "${url}"
  else
    curl -fsSL -H "User-Agent: NovaProxy-CoreFetcher" -o "${out_file}" "${url}"
  fi
}

pick_asset_info() {
  local json_file="$1"
  shift
  python3 - "$json_file" "$@" <<'PYEOF'
import json, re, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
patterns = sys.argv[2:]
assets = data.get("assets", [])
for pat in patterns:
    rx = re.compile(pat)
    for asset in assets:
        name = asset.get("name", "")
        if rx.match(name):
            print(name)
            print(asset["browser_download_url"])
            sys.exit(0)
sys.exit(1)
PYEOF
}

pick_checksum_url() {
  local json_file="$1"
  local target_name="$2"
  python3 - "$json_file" "$target_name" <<'PYEOF'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
target_lower = sys.argv[2].lower()
assets = data.get("assets", [])
excluded = (".sig", ".asc", ".minisig", ".pem", ".pub", ".sbom", ".json", ".zst", ".gz", ".zip", ".exe", ".deb", ".rpm")
for suffix in (".dgst", ".sha256", ".sha256sum", ".sha256.txt"):
    exact = target_lower + suffix
    for a in assets:
        if a.get("name", "").lower() == exact:
            print(a["browser_download_url"])
            sys.exit(0)
for a in assets:
    lower = a.get("name", "").lower()
    if any(lower.endswith(e) for e in excluded):
        continue
    if lower in ("checksums.txt", "checksums", "sha256sums", "sha256sums.txt", "sha256sum.txt", "sha256.txt") or (
        ("sha256" in lower or "checksum" in lower)
        and not any(tok in lower for tok in (".tar.", ".zip", ".gz", ".deb", ".rpm", "amd64", "arm64", "386", "windows", "linux", "darwin"))
    ):
        print(a["browser_download_url"])
        sys.exit(0)
sys.exit(1)
PYEOF
}

assert_safe_asset_name() {
  local name="$1"
  if [[ -z "${name}" ]]; then
    echo "ERROR: Unsafe GitHub Release asset name: empty value" >&2
    exit 1
  fi
  case "${name}" in
    */*|*\\*|*..*|*$'\r'*|*$'\n'*|*$'\t'*|*" "*)
      echo "ERROR: Unsafe GitHub Release asset name rejected: ${name}" >&2
      exit 1
      ;;
  esac
  if [[ "${name}" =~ [[:cntrl:]] ]]; then
    echo "ERROR: Unsafe GitHub Release asset name containing control characters rejected: ${name}" >&2
    exit 1
  fi
}

verify_archive_sha256() {
  local json_file="$1"
  local asset_name="$2"
  local archive_path="$3"
  assert_safe_asset_name "${asset_name}"
  local cs_url=""
  local expected_override=""
  if cs_url="$(pick_checksum_url "${json_file}" "${asset_name}")"; then
    local cs_file="${TMP_DIR}/${asset_name}.checksum.txt"
    download_file "${cs_url}" "${cs_file}"
    python3 - "${cs_file}" "${asset_name}" "${archive_path}" <<'PYEOF'
import hashlib, sys
cs_file, asset_name, archive_path = sys.argv[1:4]
target = asset_name.strip().replace("\\", "/").lower()
expected = None
saw_filename_entry = False
dgst_candidate = None
with open(cs_file, "r", encoding="utf-8", errors="replace") as f:
    for raw in f:
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) == 2 and len(parts[0]) == 64 and all(c in "0123456789abcdefABCDEF" for c in parts[0]):
            fname = parts[1].strip().lstrip("*").replace("\\", "/").lower()
            if fname:
                saw_filename_entry = True
                if fname == target or fname.endswith("/" + target):
                    expected = parts[0].upper()
                    break
                continue
        if dgst_candidate is None and "=" in line:
            lhs, rhs = line.split("=", 1)
            if lhs.strip().upper() in ("SHA2-256", "SHA256"):
                cand = rhs.strip()
                if len(cand) == 64 and all(c in "0123456789abcdefABCDEF" for c in cand):
                    dgst_candidate = cand.upper()
if not expected and not saw_filename_entry:
    expected = dgst_candidate
if not expected:
    print(f"ERROR: No matching SHA-256 entry for {asset_name} in checksum asset", file=sys.stderr)
    sys.exit(1)
digest = hashlib.sha256()
with open(archive_path, "rb") as f:
    for chunk in iter(lambda: f.read(65536), b""):
        digest.update(chunk)
actual = digest.hexdigest().upper()
if actual != expected:
    print(f"ERROR: SHA-256 mismatch for {asset_name}: expected {expected}, got {actual}", file=sys.stderr)
    sys.exit(1)
print(f"  -> Verified SHA-256 ({asset_name}): {actual}")
PYEOF
    return
  fi

  # Fallback: use GitHub Releases API immutable asset digest ("sha256:<64 hex>")
  expected_override="$(python3 - "${json_file}" "${asset_name}" <<'PYEOF'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
target = sys.argv[2].strip().lower()
for a in data.get("assets", []):
    if a.get("name", "").strip().lower() == target:
        d = (a.get("digest") or "").strip()
        if d.lower().startswith("sha256:"):
            h = d.split(":", 1)[1].strip()
            if len(h) == 64 and all(c in "0123456789abcdefABCDEF" for c in h):
                print(h.upper())
                sys.exit(0)
sys.exit(1)
PYEOF
)" || {
    echo "ERROR: Official SHA-256 checksum asset and API digest missing for ${asset_name} (fail-closed)" >&2
    exit 1
  }

  python3 - "${expected_override}" "${asset_name}" "${archive_path}" <<'PYEOF'
import hashlib, sys
expected, asset_name, archive_path = sys.argv[1:4]
digest = hashlib.sha256()
with open(archive_path, "rb") as f:
    for chunk in iter(lambda: f.read(65536), b""):
        digest.update(chunk)
actual = digest.hexdigest().upper()
if actual != expected:
    print(f"ERROR: SHA-256 mismatch (API digest) for {asset_name}: expected {expected}, got {actual}", file=sys.stderr)
    sys.exit(1)
print(f"  -> Verified SHA-256 via GitHub API digest ({asset_name}): {actual}")
PYEOF
}

download_file() {
  local url="$1"
  local dest="$2"
  curl -fsSL -H "User-Agent: NovaProxy-CoreFetcher" -o "${dest}" "${url}"
}

out_name() {
  local base="$1"
  if [[ "${PLATFORM}" == "android" ]]; then
    case "${base}" in
      sing-box) echo "libsingbox.so" ;;
      mihomo) echo "libmihomo.so" ;;
      xray) echo "libxray.so" ;;
    esac
  else
    echo "${base}"
  fi
}

echo "=== Fetching NovaProxy Cores (platform=${PLATFORM}, arch=${ARCH}) -> ${TARGET_DIR} ==="

# 1. sing-box
if [[ "${SKIP_SINGBOX}" != "true" ]]; then
SB_PAT=""
case "${PLATFORM}:${ARCH}" in
  macos:arm64) SB_PAT="^sing-box-.*-darwin-arm64\.tar\.gz$" ;;
  macos:amd64) SB_PAT="^sing-box-.*-darwin-amd64\.tar\.gz$" ;;
  linux:amd64) SB_PAT="^sing-box-.*-linux-amd64\.tar\.gz$" ;;
  linux:arm64) SB_PAT="^sing-box-.*-linux-arm64\.tar\.gz$" ;;
  android:arm64) SB_PAT="^sing-box-.*-android-arm64\.tar\.gz$" ;;
  android:arm)   SB_PAT="^sing-box-.*-android-arm\.tar\.gz$" ;;
  android:amd64) SB_PAT="^sing-box-.*-android-amd64\.tar\.gz$" ;;
  *) echo "Unsupported sing-box target ${PLATFORM}:${ARCH}" >&2; exit 1 ;;
esac

SB_PIN="$(read_pinned_version "sing-box")"
SB_JSON_FILE="${TMP_DIR}/singbox_release.json"
fetch_release_json "SagerNet/sing-box" "${SB_JSON_FILE}" "${SB_PIN}"
SB_RAW="$(pick_asset_info "${SB_JSON_FILE}" "${SB_PAT}")"
SB_NAME="$(printf '%s\n' "${SB_RAW}" | sed -n '1p')"
assert_safe_asset_name "${SB_NAME}"
SB_URL="$(printf '%s\n' "${SB_RAW}" | sed -n '2p')"
echo "[1/3] Downloading sing-box: ${SB_URL}"
download_file "${SB_URL}" "${TMP_DIR}/singbox.tar.gz"
verify_archive_sha256 "${SB_JSON_FILE}" "${SB_NAME}" "${TMP_DIR}/singbox.tar.gz"
mkdir -p "${TMP_DIR}/sb_ext"
tar -xzf "${TMP_DIR}/singbox.tar.gz" -C "${TMP_DIR}/sb_ext"
SB_BIN="$(find "${TMP_DIR}/sb_ext" -type f -name 'sing-box' | head -n1)"
cp -f "${SB_BIN}" "${TARGET_DIR}/$(out_name sing-box)"
chmod 755 "${TARGET_DIR}/$(out_name sing-box)"
else
  echo "[1/3] Skipping sing-box (--skip-singbox requested; provided by trimmed source build)."
fi

# 2. mihomo
if [[ "${CORE_MODE}" == "full" ]]; then
MI_PATS=()
case "${PLATFORM}:${ARCH}" in
  macos:arm64) MI_PATS=("^mihomo-darwin-arm64-v.*\.gz$" "^mihomo-darwin-arm64-.*\.gz$") ;;
  macos:amd64) MI_PATS=("^mihomo-darwin-amd64-compatible-.*\.gz$" "^mihomo-darwin-amd64-.*\.gz$") ;;
  linux:amd64) MI_PATS=("^mihomo-linux-amd64-compatible-.*\.gz$" "^mihomo-linux-amd64-v[0-9]+\..*\.gz$" "^mihomo-linux-amd64-v1-v.*\.gz$") ;;
  linux:arm64) MI_PATS=("^mihomo-linux-arm64-v.*\.gz$" "^mihomo-linux-arm64-.*\.gz$") ;;
  android:arm64) MI_PATS=("^mihomo-android-arm64-v8-.*\.gz$") ;;
  android:arm)   MI_PATS=("^mihomo-android-armv7-.*\.gz$") ;;
  android:amd64) MI_PATS=("^mihomo-android-amd64-.*\.gz$") ;;
  *) echo "Unsupported mihomo target ${PLATFORM}:${ARCH}" >&2; exit 1 ;;
esac

MI_PIN="$(read_pinned_version "mihomo")"
MI_JSON_FILE="${TMP_DIR}/mihomo_release.json"
fetch_release_json "MetaCubeX/mihomo" "${MI_JSON_FILE}" "${MI_PIN}"
MI_RAW="$(pick_asset_info "${MI_JSON_FILE}" "${MI_PATS[@]}")"
MI_NAME="$(printf '%s\n' "${MI_RAW}" | sed -n '1p')"
assert_safe_asset_name "${MI_NAME}"
MI_URL="$(printf '%s\n' "${MI_RAW}" | sed -n '2p')"
echo "[2/3] Downloading mihomo: ${MI_URL}"
download_file "${MI_URL}" "${TMP_DIR}/mihomo.gz"
verify_archive_sha256 "${MI_JSON_FILE}" "${MI_NAME}" "${TMP_DIR}/mihomo.gz"
gzip -dc "${TMP_DIR}/mihomo.gz" > "${TARGET_DIR}/$(out_name mihomo)"
chmod 755 "${TARGET_DIR}/$(out_name mihomo)"
else
  echo "[2/3] Skipping mihomo in lite mode (optional on-demand download)."
fi

# 3. xray
if [[ "${CORE_MODE}" == "full" || "${PLATFORM}" == "android" ]]; then
XR_PAT=""
case "${PLATFORM}:${ARCH}" in
  macos:arm64) XR_PAT="^Xray-macos-arm64-v8a\.zip$" ;;
  macos:amd64) XR_PAT="^Xray-macos-64\.zip$" ;;
  linux:amd64) XR_PAT="^Xray-linux-64\.zip$" ;;
  linux:arm64) XR_PAT="^Xray-linux-arm64-v8a\.zip$" ;;
  android:arm64) XR_PAT="^Xray-android-arm64-v8a\.zip$" ;;
  android:arm)   XR_PAT="^Xray-android-arm\.zip$" ;;
  android:amd64) XR_PAT="^Xray-android-amd64\.zip$" ;;
  *) echo "Unsupported xray target ${PLATFORM}:${ARCH}" >&2; exit 1 ;;
esac

XR_PIN="$(read_pinned_version "xray")"
XR_JSON_FILE="${TMP_DIR}/xray_release.json"
fetch_release_json "XTLS/Xray-core" "${XR_JSON_FILE}" "${XR_PIN}"
if XR_RAW="$(pick_asset_info "${XR_JSON_FILE}" "${XR_PAT}")"; then
  XR_NAME="$(printf '%s\n' "${XR_RAW}" | sed -n '1p')"
  assert_safe_asset_name "${XR_NAME}"
  XR_URL="$(printf '%s\n' "${XR_RAW}" | sed -n '2p')"
  echo "[3/3] Downloading Xray-core: ${XR_URL}"
  download_file "${XR_URL}" "${TMP_DIR}/xray.zip"
  verify_archive_sha256 "${XR_JSON_FILE}" "${XR_NAME}" "${TMP_DIR}/xray.zip"
  mkdir -p "${TMP_DIR}/xr_ext"
  unzip -qo "${TMP_DIR}/xray.zip" -d "${TMP_DIR}/xr_ext"
  XR_BIN="$(find "${TMP_DIR}/xr_ext" -type f -name 'xray' | head -n1)"
  cp -f "${XR_BIN}" "${TARGET_DIR}/$(out_name xray)"
  chmod 755 "${TARGET_DIR}/$(out_name xray)"
else
  if [[ "${PLATFORM}:${ARCH}" == "android:arm" ]]; then
    echo "[3/3] Warning: No Xray-core asset found for ${PLATFORM}:${ARCH}; skipping." >&2
  else
    echo "Failed to find Xray-core asset for ${PLATFORM}:${ARCH} (${XR_PAT})" >&2
    exit 1
  fi
fi
else
  echo "[3/3] Skipping Xray-core in desktop lite mode (auto-downloads on demand with SHA-256 check)."
fi

echo "=== Completed core downloads cleanly ==="
ls -lh "${TARGET_DIR}"
