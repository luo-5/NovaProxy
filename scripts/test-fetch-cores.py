"""Offline release integrity tests for both fetchers. Run with Python 3, Bash and pwsh."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile

SCRIPTS = Path(__file__).resolve().parent
NAME = "sing-box-1.0.0-linux-amd64.tar.gz"


def fixtures(root):
    (root / "sing-box").write_bytes(b"fixture")
    with tarfile.open(root / "archive", "w:gz") as tar:
        tar.add(root / "sing-box", arcname="sing-box")
    sha = hashlib.sha256((root / "archive").read_bytes()).hexdigest()
    (root / "curl").write_text("""#!/bin/bash
set -eu
while [[ "$1" != "-o" ]]; do shift; done
case "$3" in
    https://api.github.com/repos/SagerNet/sing-box/releases/*) cp release "$2" ;;
    archive|checksum) cp "$3" "$2" ;;
    *) exit 1 ;;
esac
""")
    (root / "curl").chmod(0o700)
    (root / "fetch.ps1").write_text("""
$ErrorActionPreference = "Stop"
function Invoke-RestMethod { Get-Content -Raw release | ConvertFrom-Json }
function Invoke-WebRequest { param($Uri, $OutFile) Copy-Item $Uri $OutFile }
& $args[0] -Platform linux -Arch amd64 -TargetDir $args[1]
""")
    return [
        ("digest", f"sha256:{sha.upper()}", None, True),
        ("checksum", None, f"{sha}  {NAME}", True),
        ("both", f"sha256:{sha}", f"SHA2-256= {sha}", True),
        ("absent", None, None, False),
        ("whitespace", f"sha256: {sha}", None, False),
        ("trailing-newline", f"sha256:{sha}\n", None, False),
        ("algorithm", f"SHA256:{sha}", None, False),
        ("nonhex", f"sha256:x{sha[1:]}", None, False),
        ("wrong-size", f"sha256:{sha[:-1]}", None, False),
        ("mismatch", "sha256:" + "0" * 64, None, False),
        ("disagreement", "sha256:" + "0" * 64, f"{sha}  {NAME}", False),
        ("other-file", f"sha256:{sha}", f"{sha}  other.tar.gz", False),
    ]


def main():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        env = dict(os.environ, PATH=tmp + os.pathsep + os.environ["PATH"], TEMP=tmp, TMPDIR=tmp)
        env.pop("GITHUB_TOKEN", None)
        cases = fixtures(root)
        for name, digest, checksum, valid in cases:
            assets = [{"name": NAME, "browser_download_url": "archive", "digest": digest}]
            if checksum:
                (root / "checksum").write_text(checksum)
                assets.append({"name": NAME + ".dgst", "browser_download_url": "checksum"})
            (root / "release").write_text(json.dumps({"assets": assets, "tag_name": "v1.0.0"}))
            for command in [
                ["bash", SCRIPTS / "fetch-cores.sh", "--platform", "linux", "--arch", "amd64", "--target-dir"],
                ["pwsh", "-NoProfile", "-File", "fetch.ps1", SCRIPTS / "fetch-cores.ps1"],
            ]:
                dest = root / (command[0] + "-" + name)
                proc = subprocess.run([*command, dest], cwd=root, env=env, capture_output=True, text=True)
                output = proc.stdout + proc.stderr
                installed = dest / "sing-box"
                if (proc.returncode == 0) != valid or installed.exists() != valid:
                    raise AssertionError(f"{command[0]}/{name}: {output}")
                if valid and installed.read_bytes() != b"fixture":
                    raise AssertionError(f"{command[0]}/{name}: wrong executable")
        print(f"{len(cases)} integrity cases passed per fetcher")


if __name__ == "__main__":
    main()
