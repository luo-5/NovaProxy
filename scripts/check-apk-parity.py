"""Validate the native payload shared by standard ABI splits and universal APK."""
import hashlib
import sys
import zipfile


def native_hashes(apk, abi):
    prefix = f"lib/{abi}/"
    result = {}
    for entry in apk.infolist():
        if entry.filename.startswith(prefix) and entry.filename.endswith(".so"):
            name = entry.filename[len(prefix):]
            if not entry.file_size or name in result:
                raise SystemExit(f"{apk.filename}: empty or duplicate {entry.filename}")
            digest = hashlib.sha256()
            with apk.open(entry) as source:
                for chunk in iter(lambda: source.read(1024 * 1024), b""):
                    digest.update(chunk)
            result[name] = digest.hexdigest()
    required = {"libnovaproxy_lib.so", "libsingbox.so", "libhev-socks5-tunnel.so"}
    if abi in ("arm64-v8a", "x86_64"):
        required.add("libxray.so")
    missing = required - result.keys()
    if missing:
        raise SystemExit(f"{apk.filename}: missing {abi} libraries {sorted(missing)}")
    return result


if __name__ == "__main__":
    if len(sys.argv) < 3:
        raise SystemExit("usage: check-apk-parity.py universal.apk ABI:split.apk ...")
    with zipfile.ZipFile(sys.argv[1]) as universal:
        for spec in sys.argv[2:]:
            abi, path = spec.split(":", 1)
            expected = native_hashes(universal, abi)
            with zipfile.ZipFile(path) as split:
                actual = native_hashes(split, abi)
            for name in sorted(expected.keys() | actual.keys()):
                if expected.get(name) != actual.get(name):
                    raise SystemExit(f"MISMATCH lib/{abi}/{name} between universal and {path}")
                print(f"VERIFIED_PARITY lib/{abi}/{name} sha256={expected[name][:16]}...")
