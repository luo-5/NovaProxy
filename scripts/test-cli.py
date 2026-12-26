#!/usr/bin/env python3
"""Linux CLI smoke and regression suite. Requires the lite core, no system proxy or TUN."""
import concurrent.futures
import contextlib
import fcntl
import json
import os
from pathlib import Path
import pty
import select
import signal
import socket
import struct
import subprocess as sp
import sys
import tempfile
import termios
import time

binary = Path(sys.argv[1]).resolve()
env = {k: v for k, v in os.environ.items()
       if not k.startswith("NOVAPROXY_") and k not in ("DBUS_SESSION_BUS_ADDRESS", "CREDENTIALS_DIRECTORY")}
env["NO_COLOR"] = "1"
secret = "nvp-Test-Secret-721"
uuid = "12012265-957f-4258-9797-5c771d9ca748"


def wait_for(check):
    for _ in range(120):
        if check():
            return
        time.sleep(.05)
    raise AssertionError("timeout")


def free_port(port=0):
    with socket.socket() as s:
        s.bind(("127.0.0.1", port))
        return s.getsockname()[1]


def cli(*args, data="", code=0, more=None, directory=None, raw=False):
    cmd = [binary, "--data-dir", directory or root, *args]
    p = sp.run(cmd, env=env | (more or {}), input=data, text=True, capture_output=True, timeout=90)
    for part in (p.stdout, p.stderr):
        assert secret not in part and uuid not in part and "\x1b" not in part, "unsafe output"
    assert p.returncode == code, (args[:2], p.returncode, p.stderr[:300], p.stdout[:300])
    if "--json" in args and not raw:
        return json.loads(p.stdout)
    return p.stdout


def terminal():
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    before = termios.tcgetattr(slave)
    p = sp.Popen([binary, "-d", root, "tui"], stdin=slave, stdout=slave, stderr=slave, env=env)
    try:
        screen = b""
        for _ in range(20):
            if select.select([master], [], [], .5)[0]:
                screen += os.read(master, 16384)
                if b"NovaProxy" in screen:
                    break
        assert b"NovaProxy" in screen
        os.write(master, b"q")
        assert p.wait(timeout=8) == 0 and before == termios.tcgetattr(slave)
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
        os.close(slave)
        os.close(master)


def rpc(method):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(5)
        s.connect(str(root / "cli.sock"))
        s.sendall((json.dumps(dict(id=7, method=method, params={})) + "\n").encode())
        return json.loads(s.makefile().readline())


def credentials():
    key = root / "cli-master.key"
    assert key.stat().st_mode & 0o777 == 0o600
    key.chmod(0o644)
    cli("status", code=4)
    key.chmod(0o600)
    link = root / "link"
    link.symlink_to(key)
    cli("--key-file", link, "status", code=4)
    cred = root / "novaproxy-master-key"
    for content in (key.read_bytes(), key.read_bytes().hex().encode()):
        cred.write_bytes(content)
        cred.chmod(0o600)
        assert cli("config", "path", "--json", more={"CREDENTIALS_DIRECTORY": root})["key_mode"] == "systemd"
    private = root / "encrypted"
    phrase = {"NOVAPROXY_PASSPHRASE": secret}
    cli("init", "--key-mode", "passphrase", more=phrase, directory=private)
    cli("status", directory=private, more=phrase)
    cli("status", directory=private, more={"NOVAPROXY_PASSPHRASE": "incorrect"}, code=4)
    cli("status", directory=private, code=4)
    print("OK key permissions, symlink, raw/hex credentials, passphrase")


def exercise():
    port = free_port(int(os.environ.get("NVP_TEST_PORT", "0")))
    api = free_port()
    assert cli("--json", "status", code=4)["code"] == 4
    cli("init", "--key-mode", "file")
    cli("config", "set", "clash-api-port", str(api))
    cli("config", "set", "clash-api-secret", secret)
    cli("config", "set", "allow-lan-password", secret)
    cli("node", "add", "invalid" + secret, code=2)
    cli("node", "add", f"trojan://{secret}@127.0.0.1:19991#香港甲", "--use")
    cli("node", "import", "-", data=f"vless://{uuid}@127.0.0.1:19992#香港乙\n")
    assert len(cli("node", "ls", "--json")) == 2
    cli("use", "香港", code=2)
    cli("node", "show", "1")
    cli("node", "show", "2", "--json")
    assert "█" in cli("node", "export", "1", "--qr")
    cli("sub", "add", f"https://example.org/{secret}?token={secret}", "--no-refresh")
    cli("sub", "ls", "--json")
    cli("sub", "add", "https://127.0.0.1/test", "--no-refresh", code=2)
    cli("node", "test", "1", "--mode", "tcp")
    cli("node", "test", "--all", "-m", "tcp")
    cli("config", "show")
    cli("config", "preview")
    print("OK offline CRUD, selectors, redaction, QR, latency")
    with socket.socket(socket.AF_UNIX) as stale:
        stale.bind(str(root / "cli.sock"))
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        statuses = list(pool.map(lambda _: cli("up", "--port", str(port), "--json"), range(3)))
    state = statuses[0]
    assert state["running"] and not state["system_proxy"] and not state["tun"]
    assert state["port"] == port and len({s["pid"] for s in statuses}) == 1
    assert root.stat().st_mode & 0o777 == 0o700
    assert (root / "cli.sock").stat().st_mode & 0o777 == 0o600
    assert rpc("ping")["result"] == "pong"
    assert rpc("core.status")["result"]["running"]
    assert len(rpc("node.list")["result"]) == 2
    assert rpc("logs.follow")["event"] == "log"
    cli("daemon", code=5)
    cli("status")
    cli("status", "--json")
    assert str(port) in cli("env")
    cli("run", "--", "sh", "-c", f'test "$HTTP_PROXY" = "http://127.0.0.1:{port}"')
    cli("run", "--", "sh", "-c", "exit 17", code=17)
    switched = cli("use", "香港乙", "--json")
    assert switched["node"] == "香港乙" and switched["pid"] == state["pid"], switched
    print("OK concurrent start, peer IPC, status, env, run, hot switch")
    cli("mode", "global")
    cli("mode", "rule")
    cli("rule", "add", "domain", "example.org", "block")
    assert cli("rule", "test", "example.org", "--json")["final_action"] == "block"
    cli("scene", "ls")
    cli("conn", "ls")
    cli("logs", "-n", "20")
    cli("traffic")
    cli("config", "show", "--json")
    cli("config", "preview")
    assert cli("doctor", "--json")["integrity"]
    cli("tun", "grant", "--print-only")
    terminal()
    state = cli("status", "--json")
    assert state["running"]
    cli("down")
    wait_for(lambda: not (root / "cli.sock").exists() and not Path(f"/proc/{state['pid']}").exists())
    assert not (root / "daemon.json").exists()
    cli("logs", "--file")
    print("OK mode, rules, telemetry, diagnostics, 80x24 TUI, clean shutdown")
    credentials()
    for sig in (signal.SIGTERM, signal.SIGINT):
        p = sp.Popen([binary, "-d", root, "daemon"], env=env)
        try:
            wait_for(lambda: (root / "daemon.json").exists())
            cli("up")
            p.send_signal(sig)
            assert p.wait(timeout=15) in (0, 130)
            assert not (root / "cli.sock").exists()
        finally:
            if p.poll() is None:
                p.terminate()
                p.wait()
    print("OK SIGINT, SIGTERM")


with contextlib.ExitStack() as stack:
    if len(sys.argv) > 2:
        root = Path(sys.argv[2])
        root.mkdir(mode=0o700)
    else:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
    try:
        exercise()
    finally:
        if (root / "daemon.json").exists():
            with contextlib.suppress(OSError, ValueError):
                rpc("shutdown")
                wait_for(lambda: not (root / "cli.sock").exists())
