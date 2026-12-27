"""Offline release checks. All build inputs are synthetic, without signing material."""
import os
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
TARGET = "mock-target"
WINDOWS = sys.platform == "win32"
POWERSHELL = shutil.which("pwsh") or (shutil.which("powershell.exe") if WINDOWS else None)
BASH = shutil.which("bash")


class Contracts(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        # Exercise checkout names with whitespace and a PowerShell quote.
        self.scripts = self.root / "reviewer's checkout" / "scripts"
        self.scripts.mkdir(parents=True)
        for name in ("build.ps1", "sign-windows.ps1"):
            shutil.copyfile(ROOT / "scripts" / name, self.scripts / name)
        self.release = self.root / "src-tauri/target" / TARGET / "release"

    def check_command(self, args, success):
        env = {k: v for k, v in os.environ.items() if not k.startswith("WINDOWS_SIGN_")}
        env.update(NVP_TEST_SCRIPTS=str(self.scripts), LOCALAPPDATA=str(self.root), USERPROFILE=str(self.root),
                   REQUIRE_DESKTOP_SIGNING="false")
        run = subprocess.run(args, cwd=self.root, env=env, capture_output=True, text=True, errors="replace")
        self.assertEqual(run.returncode == 0, success, run.stdout + run.stderr)
        return run.stdout

    def powershell(self, script, success):
        self.assertIsNotNone(POWERSHELL, "需要安装 pwsh，Windows 也可使用 powershell.exe")
        # Windows PowerShell may default to Restricted. Only allow local test copies in this process.
        policy = ["-ExecutionPolicy", "RemoteSigned"] if WINDOWS else []
        return self.check_command([POWERSHELL, "-NoProfile", "-NonInteractive", *policy, "-Command",
                                   "$ErrorActionPreference = 'Stop'\n" + script], success)

    def test_build_stops_on_native_errors(self):
        for fail, calls in [(1, 1), (2, 2), (0, 2)]:
            output = self.powershell("""
                $global:count = 0
                function pnpm {
                    $global:count++
                    Write-Host 'mock call'
                    $global:LASTEXITCODE = [int]($global:count -eq %d)
                }
                & (Join-Path $env:NVP_TEST_SCRIPTS 'build.ps1') -Release
            """ % fail, not fail)
            self.assertEqual(output.count("mock call"), calls)
            self.assertEqual("Build Completed" in output, not fail)

    def test_windows_signing_order(self):
        steps = ["tauri build --target ${{ matrix.rust_target }} --no-bundle",
                 "sign-windows.ps1 -RustTarget", "tauri bundle --target",
                 "sign-windows.ps1 -Installer", "Package Release Artifacts"]
        indices = [WORKFLOW.index(step) for step in steps]
        self.assertEqual(indices, sorted(indices))

    def test_unsigned_windows_still_requires_complete_inputs(self):
        script = f"& (Join-Path $env:NVP_TEST_SCRIPTS 'sign-windows.ps1') -RustTarget {TARGET}"
        cores = self.root / "src-tauri/resources/cores"
        inputs = [self.release / "novaproxy.exe", self.release / "novaproxy-helper.exe",
                  cores / "novaproxy-helper.exe", cores / "wintun.dll", cores / "sing-box.exe"]
        for path in inputs:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"mock")
        self.powershell(script, True)
        self.powershell("$env:REQUIRE_DESKTOP_SIGNING = 'true'\n" + script, False)
        for path in inputs:
            path.write_bytes(b"")
            self.powershell(script, False)
            path.write_bytes(b"mock")
        nsis = self.release / "bundle/nsis"
        nsis.mkdir(parents=True)
        self.powershell(script + " -Installer", False)
        (nsis / "a.exe").write_bytes(b"mock")
        self.powershell(script + " -Installer", True)
        (nsis / "b.exe").write_bytes(b"mock")
        self.powershell(script + " -Installer", False)

    @unittest.skipUnless(not WINDOWS or BASH, "Windows 未找到 bash，仅跳过 macOS 打包目录检查")
    def test_mac_bundle_layout_even_without_signing(self):
        self.assertIsNotNone(BASH, "检查 macOS 打包目录需要 bash")
        step = WORKFLOW.split("- name: Verify macOS bundle contents\n")[1].split("- name:")[0]
        verify = textwrap.dedent(step.split("run: |\n")[1]).replace("${{ matrix.rust_target }}", TARGET)
        cores = self.release / "bundle/macos/NovaProxy.app/Contents/Resources/resources/cores"
        cores.mkdir(parents=True)
        dmg = self.release / "bundle/dmg"
        dmg.mkdir()
        (dmg / "release.dmg").write_bytes(b"mock")
        executable = b"#!/bin/sh\nexit 0\n"
        for name in ("sing-box", "novaproxy-helper"):
            file = cores / name
            # Git Bash recognizes a shebang, but Windows chmod cannot set Unix execute bits.
            file.write_bytes(executable)
            file.chmod(0o755)
        command = [BASH, "-c", verify]
        self.check_command(command, True)
        helper = cores / "novaproxy-helper"
        if not WINDOWS:
            helper.chmod(0o644)
            self.check_command(command, False)
            helper.chmod(0o755)
        helper.write_bytes(b"")
        self.check_command(command, False)
        helper.write_bytes(executable)
        helper.rename(cores.parent / helper.name)
        self.check_command(command, False)

    def test_standard_apk_parity_and_optional_32_bit_xray(self):
        for abi in ("arm64-v8a", "armeabi-v7a", "x86_64"):
            command = [sys.executable, ROOT / "scripts/check-apk-parity.py",
                       "universal.apk", abi + ":split.apk"]
            for xray in (False, True):
                for change in (False, True):
                    for path in ("universal.apk", "split.apk"):
                        with zipfile.ZipFile(self.root / path, "w") as apk:
                            for name in ["novaproxy_lib", "hev-socks5-tunnel", "singbox", "xray"]:
                                if not xray and name == "xray":
                                    continue
                                different = change and name == "singbox" and path == "split.apk"
                                apk.writestr(f"lib/{abi}/lib{name}.so", b"old" if different else b"mock")
                    self.check_command(command, (xray or abi == "armeabi-v7a") and not change)


if __name__ == "__main__":
    unittest.main(verbosity=2)
