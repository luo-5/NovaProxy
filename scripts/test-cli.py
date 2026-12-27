#!/usr/bin/env python3
"""Linux CLI smoke and regression suite. Requires the lite core, no system proxy or TUN."""
import concurrent.futures
import contextlib
import fcntl
import json
import os
from pathlib import Path
import pty
import re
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
# Under unshare -r the host sudo user is unmapped. Keep the fixture's
# cache owned by the test process instead of asking sing-box to chown it.
for variable in ("SUDO_USER", "SUDO_UID", "SUDO_GID"):
    env.pop(variable, None)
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


leaf_paths = set()
exercised = set()


def cli(*args, data="", code=0, more=None, directory=None, raw=False):
    cmd = [binary, "--data-dir", directory or root, *args]
    p = sp.run(cmd, env=env | (more or {}), input=data, text=True, capture_output=True, timeout=90)
    for part in (p.stdout, p.stderr):
        assert secret not in part and uuid not in part and "\x1b" not in part, "unsafe output"
    assert p.returncode == code, (args[:2], p.returncode, p.stderr[:300], p.stdout[:300])
    if "--help" not in args:
        words = tuple(word for word in args if word != "--json")
        for path in leaf_paths:
            if words[:len(path)] == path:
                exercised.add(path)
    if "--json" in args and not raw:
        return json.loads(p.stdout)
    return p.stdout


def container_health(healthy):
    script = Path(__file__).with_name("docker-entrypoint.sh")
    probe = sp.run(["bash", script, "--healthcheck"], timeout=10, capture_output=True,
                   env=env | {"PATH": f"{binary.parent}:{env['PATH']}", "NOVAPROXY_DATA_DIR": str(root)})
    assert probe.returncode == (0 if healthy else 1) and not probe.stdout and not probe.stderr


def terminal(offline=False, terminate=None):
    master, slave = pty.openpty()

    def resize(width, height):
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", height, width, 0, 0))

    def expect(text):
        screen = b""
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if select.select([master], [], [], .5)[0]:
                screen += os.read(master, 16384)
                # Ratatui may move the cursor between adjacent wide glyphs.
                visible = re.sub(rb"\x1b\[[0-9;?]*[A-Za-z]", b"", screen)
                assert secret.encode() not in visible and uuid.encode() not in visible
                if text.encode() in visible:
                    return visible
        raise AssertionError(f"缺少终端输出 {text}")

    resize(80, 24)
    before = termios.tcgetattr(slave)
    exercised.add(("tui",))
    p = sp.Popen([binary, "-d", root, "tui"], stdin=slave, stdout=slave, stderr=slave, env=env)
    try:
        assert "场景".encode() not in expect("策略组")
        resize(45, 12)
        expect("终端过小")
        if terminate is not None:
            p.send_signal(terminate)
            assert p.wait(timeout=8) == 130
        else:
            resize(80, 24)
            expect("NovaProxy")
            os.write(master, b"i")
            assert "已隐藏".encode() in expect("前置代理")
            if offline:
                # A change in sort order must keep the selected node by ID.
                os.write(master, b"iooi")
                assert b"19991" in expect("前置代理")
                # The selected node disappears between refreshes. No action may
                # fall through to the row that now occupies the old index.
                os.write(master, b"iki")
                expect("19992")
                os.write(master, b"i")
                cli("node", "rm", "2", "-y")
                expect("重新选择")
                os.write(master, b"i6")
                expect("演示分组")
                cli("scene", "enable")
                expect("场景")
                os.write(master, b"5")
                expect("切换")
                os.write(master, b"g")
                expect("应用到场景")
                os.write(master, b"\r")
                expect("已保存")
                assert cli("scene", "ls", "--json")[0]["group"] == "演示分组"
                os.write(master, b"e")
                wait_for(lambda: not cli("status", "--json")["scene_routing_enabled"])
                # The same TUI must survive both service restarts, including a missing socket.
                for _ in range(2):
                    daemon = sp.Popen([binary, "-d", root, "daemon"], env=env)
                    try:
                        wait_for(lambda: (root / "daemon.json").exists())
                        # Ratatui keeps the prefix “守护进程已” unchanged across reconnects.
                        expect("连接")
                    finally:
                        daemon.terminate()
                        assert daemon.wait(timeout=8) == 0
                    expect("等待重连")
            else:
                os.write(master, b"i")
            os.write(master, b"q")
            assert p.wait(timeout=8) == 0
        assert before == termios.tcgetattr(slave)
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
        os.close(slave)
        os.close(master)


def terminal_offline():
    cli("init", "--key-mode", "file")
    cli("node", "add", f"trojan://{secret}@127.0.0.1:19991#香港甲", "--use")
    cli("node", "add", f"vless://{uuid}@127.0.0.1:19992#A")
    cli("group", "add", "演示分组", "--type", "selector", "--nodes", "1")
    terminal(offline=True)
    # A once-populated policy may be emptied by edits or subscription refresh.
    cli("scene", "enable")
    cli("group", "edit", "演示分组", "--exclude", "香港")
    report = cli("diagnose", "api.openai.com", "--json")
    assert report["route"]["group_index"] == 1 and report["route"]["group_members"] == 0
    assert report["route"]["reason"] == "empty_scene_group"
    assert not report["engines"]["plan_available"]
    assert "演示分组" not in json.dumps(report, ensure_ascii=False)
    cli("scene", "disable")
    cache = root / "runtime" / "rulesets"
    cache.mkdir(parents=True, exist_ok=True)
    bad = cache / "sing-geosite-ads.srs"
    bad.write_bytes(b"wrong")
    inventory = cli("doctor", "--json")["rulesets"]
    assert inventory["corrupt"] == ["sing-geosite-ads"] and "sing-geoip-cn" in inventory["missing"]
    assert bad.read_bytes() == b"wrong"
    assert "损坏 1" in cli("doctor")
    cli("config", "preview")
    assert cli("doctor", "--json")["rulesets"] == inventory
    assert bad.read_bytes() == b"wrong"
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        terminal(offline=True, terminate=sig)
    print("OK PTY resize, privacy, policy groups, opt-in scenes, daemon restarts and signal cleanup")


def rpc(method, **params):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(5)
        s.connect(str(root / "cli.sock"))
        s.sendall((json.dumps(dict(id=7, method=method, params=params)) + "\n").encode())
        stream = s.makefile()
        result = json.loads(stream.readline())
        if method == "node.test_stream":
            assert result["event"] == "latency" and result["id"] == 7
            assert json.loads(stream.readline())["done"]
        return result


def follow():
    p = sp.Popen([binary, "-d", root, "--json", "logs", "-f", "-n", "1"],
                 env=env, stdout=sp.PIPE)
    try:
        assert select.select([p.stdout], [], [], 5)[0]
        line = p.stdout.readline().decode()
        assert json.loads(line)["event"] == "log" and secret not in line and uuid not in line
    finally:
        p.terminate()
        p.wait(timeout=5)


def service_template():
    # Exercise rendering and unit placement without touching the system manager.
    stub = root / "systemctl"
    stub.write_text('#!/bin/sh\ntest "$1" = --user && test "$2" = daemon-reload\n')
    stub.chmod(0o700)
    settings = {"PATH": f"{root}:{env['PATH']}", "XDG_CONFIG_HOME": str(root)}
    text = cli("service", "install", "--user", "--json", more=settings)
    unit = root / "systemd/user/novaproxy.service"
    assert unit.read_text() == text and str(root / "cli.sock") in text and "UMask=0077" in text
    sp.run(["systemd-analyze", "verify", unit], check=True, env=env)
    stub.unlink()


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
    cli("config", "set", "clash-api-port", str(free_port()), directory=private, more=phrase)
    cli("node", "add", f"trojan://{secret}@127.0.0.1:19991#pass", "--use",
        directory=private, more=phrase)
    cli("up", "--port", str(free_port()), directory=private, more=phrase)
    assert cli("status", "--json", directory=private)["running"]
    cli("down", directory=private)
    wait_for(lambda: not (private / "cli.sock").exists())
    print("OK key permissions, symlink, raw/hex credentials, passphrase")


def migration():
    # Simulate Secret Service only in this private directory. Never touch a user's keyring.
    key = root / "cli-master.key"
    expected = key.read_bytes().hex()
    helper = root / "secret-tool"
    helper.write_text("""#!/bin/sh
case "$1" in
    lookup) test -f "$HOME/store" || exit 1
            cat "$HOME/store" ;;
    store) umask 077
           cat >"$HOME/store" ;;
    *) exit 2;;
esac
""")
    helper.chmod(0o700)
    desktop = {"HOME": root, "PATH": f"{root}:{env['PATH']}",
               "DBUS_SESSION_BUS_ADDRESS": f"unix:path={root}/fakebus"}
    store = root / "store"
    store.write_text(os.urandom(32).hex())
    store.chmod(0o600)
    cli("--key-file", store, "status", code=4)
    cli("init", "--migrate-to-keyring", more=desktop, code=4)
    assert key.exists() and key.read_bytes().hex() == expected
    store.unlink()
    result = cli("init", "--migrate-to-keyring", "--json", more=desktop)
    assert result["key_mode"] == "keyring" and store.read_text().strip() == expected
    assert not key.exists() and len(cli("node", "ls", "--json", more=desktop)) == 2
    p = sp.Popen([binary, "-d", root, "daemon"], env=env | desktop)
    try:
        wait_for(lambda: (root / "daemon.json").exists())
        assert rpc("shutdown")["ok"]
        assert p.wait(timeout=8) == 0 and not (root / "cli.sock").exists()
    finally:
        if p.poll() is None:
            p.terminate()
            p.wait(timeout=8)
    print("OK wrong key refused, simulated Secret Service migration, IPC shutdown")


def roadmap():
    sub = cli("sub", "ls", "--json")[0]
    cli("sub", "edit", "1", "--name", "测试", "--interval", "10", "--proxy", "true", "--disable")
    edited = cli("sub", "ls", "--json")[0]
    assert edited["id"] == sub["id"] and edited["interval"] == 10 and not edited["enabled"]
    assert edited["name"] == "测试" and edited["proxy"]
    cli("sub", "edit", "1", "--interval", "9", code=2)
    cli("sub", "edit", "1", "--interval", "0", "--enable", "--proxy", "false")
    cli("node", "rename", "1", "  ", code=2)
    cli("node", "rename", "1", "香港一")
    cli("node", "chain", "香港一", "--via", "1", code=2)
    cli("node", "chain", "1", "--via", "2")
    assert cli("node", "show", "1", "--json")["dialer_chain"] == ["香港乙"]
    cli("node", "chain", "2", "--via", "1", code=2)
    cli("node", "chain", "1", "--clear")
    cli("node", "rename", "1", "香港甲")
    cli("node", "speed", "1", "--url", "https://127.0.0.1/", code=2)
    cli("node", "speed", "--bytes", "50000001", code=2)
    cli("self-update", "--check", "--proxy", "--json", code=5)
    cache = root / "runtime" / "rulesets"
    cache.mkdir(parents=True, exist_ok=True)
    bad = cache / "sing-geoip-cn.srs"
    bad.write_bytes(b"wrong")
    rows = cli("ruleset", "ls", "--json")
    assert any(row["key"] == "sing-geoip-cn" and row["status"] == "corrupt" for row in rows)
    cli("ruleset", "update", "../bad", code=2)
    cli("ruleset", "clear", code=2)
    cli("ruleset", "clear", "-y")
    assert not bad.exists()
    bad.symlink_to(root / "cli-master.key")
    cli("ruleset", "clear", "-y", code=2)
    bad.unlink()
    cli("group", "add", "test", "--type", "urltest", "--filter", "[", code=2)
    cli("group", "add", "pool", "--type", "fallback", "--filter", "香港")
    assert cli("groups", "ls", "--json")[0]["nodes"] == 2
    cli("group", "edit", "pool", "--exclude", "乙")
    assert cli("group", "show", "pool", "--json")["members"] == ["香港甲"]
    scene = cli("scene", "set", "scene-ai", "auto", "--group", "pool", "--json")
    assert not scene["hot_switched"] and not scene["requires_restart"]
    assert cli("config", "get", "scene-routing", "--json") is False
    cli("group", "rm", "pool", "-y", code=2)
    cli("scene", "set", "scene-ai", "auto")
    out_dir = root / "exports"
    out_dir.mkdir(mode=0o700)
    backup = out_dir / "a.nvpbackup"
    opts = {"NOVAPROXY_BACKUP_PASSPHRASE": secret}
    cli("backup", "export", backup, code=4)
    cli("backup", "export", backup, more=opts)
    assert backup.stat().st_mode & 0o777 == 0o600
    assert not any(part in backup.read_text() for part in (secret, uuid, "香港甲"))
    cli("backup", "inspect", backup, more={"NOVAPROXY_BACKUP_PASSPHRASE":"wrong_key"}, code=4)
    assert cli("backup", "inspect", backup, "--json", more=opts)["nodes"] == 2
    cli("backup", "import", backup, "--mode", "replace", more=opts, code=2)
    dest = root / "restored"
    cli("init", "--key-mode", "file", directory=dest)
    for mode in ("replace", "merge"):
        cli("backup", "import", backup, "--mode", mode, "-y", more=opts, directory=dest)
        assert len(cli("node", "ls", "--json", directory=dest)) == 2
        assert len(cli("group", "ls", "--json", directory=dest)) == 1
    damaged = out_dir / "damaged.nvpbackup"
    before = cli("node", "ls", "--json", directory=dest)
    for mode in ("replace", "merge"):
        for body in (backup.read_bytes()[:-12], b"{}", b"not-json"):
            damaged.write_bytes(body)
            damaged.chmod(0o600)
            result = cli("backup", "import", damaged, "--mode", mode, "-y", "--json",
                         more=opts, directory=dest, code=4)
            assert not result["ok"] and result["code"] == 4
            assert cli("node", "ls", "--json", directory=dest) == before
            assert cli("doctor", "--json", directory=dest)["integrity"]
    cli("group", "rm", "pool", "-y")
    print("OK edit, chain, speed limits, ruleset cache, update proxy refusal, groups and encrypted migration")


def check_json_help_tree():
    paths = [()]
    for path in paths:
        help_text = cli("--json", *path, "--help")
        assert isinstance(help_text, str) and "novaproxy-cli" in help_text, path
        in_commands = False
        for line in help_text.splitlines():
            if line in ("Commands:", "命令:", "子命令:", "命令：", "子命令："):
                in_commands = True
            elif in_commands and line and not line.startswith(" "):
                break
            elif in_commands:
                match = re.match(r"^  ([a-z][-a-z0-9]*)(?:  |$)", line)
                if match and match[1] != "help":
                    paths.append((*path, match[1]))
    leaf_paths.update(set(paths) - {path[:-1] for path in paths if path})
    assert len(paths) >= 88 and len(paths) == len(set(paths)), len(paths)
    print(f"OK {len(paths)} JSON help paths")


def check_stopped(status):
    doctor = cli("doctor", "--json")
    assert not status["running"] and not status["pid"]
    for info in (status, doctor, doctor["rulesets"]):
        assert info["ruleset_requires_restart"] is False
        assert not {"ruleset_warning", "ruleset_phase", "ruleset_degraded_items",
                    "instance_id", "startup_timing", "selection_notice", "selection_reason"}.intersection(info)


def empty_inventory():
    for command in ("node", "sub", "group", "rule"):
        assert cli(command, "ls", "--json") == []
    assert cli("sub", "update", "--all", "--json") == []
    assert cli("rule", "preset", "ls", "--json")
    assert len(cli("core", "ls", "--json")) == 3
    status = cli("status", "--json")
    check_stopped(status)
    assert {"daemon", "node", "port", "scene_routing_enabled", "core"} <= status.keys()
    assert {"days", "direct", "proxy", "today"} <= cli("traffic", "--json").keys()
    assert {"route", "dns", "target", "engines"} <= cli("diagnose", "example.org", "--json").keys()
    assert Path(cli("config", "path", "--json")["data"]).resolve() == root.resolve()
    assert "novaproxy-cli" in cli("completion", "bash", "--json")
    for code, commands in (
        (2, ["node use 1", "node show 1", "node check 1", "node test --all", "node rm 1 -y",
             "sub rm 1 -y", "rule rm 1", "restart", "service status --user --system"]),
        (5, ["logs", "conn ls", "conn close unknown", "core update --all --proxy"]),
    ):
        for command in commands:
            error = cli(*command.split(), "--json", code=code)
            assert error["ok"] is False and error["code"] == code and error["error"], command

    # Never call the host service manager. Verify its argv and sanitised output.
    shim = root / "systemctl"
    shim.write_text("""#!/bin/sh
[ "$*" = "--user status novaproxy.service --no-pager" ] || exit 1
echo "fixture https://example.org/sub?token=$NVP_TEST_MARKER"
""")
    shim.chmod(0o700)
    report = cli("service", "status", "--user", "--json",
                 more={"PATH": str(root.resolve()), "NVP_TEST_MARKER": secret})
    assert "fixture" in report
    # With the core stopped, these only inspect readiness or edit the private DB.
    ready = cli("tun", "status", "--json")["ready"]
    if ready:
        assert cli("tun", "on", "--json") == {"tun": True}
    else:
        assert cli("tun", "on", "--json", code=3)["code"] == 3
    assert cli("tun", "off", "--json") == {"tun": False}
    assert not cli("status", "--json")["running"]
    print("OK empty inventory, strict JSON, offline TUN settings and service shim")


def routing_examples():
    def expect(*args, code=0):
        return cli("rule", "expect", *args, "--json", code=code)

    assert expect("ls") == []
    assert expect("check")["total"] == 0
    for args in [
        ("add", "https://example.org/a", "proxy"),
        ("add", "example.org", "proxy", "--port", "0"),
        ("add", "example.org", "bad"), ("check", "--core", "bad"), ("rm", "0"),
    ]:
        assert expect(*args, code=2)["code"] == 2
    first = expect("add", "Fixture.Example.", "direct", "--port", "443", "--proto", "tcp", "--note", "work")
    assert (first["target"], first["port"], first["proto"], first["note"]) == ("fixture.example", 443, "tcp", "work")
    second = expect("add", "192.168.1.10", "proxy", "--group", "Office")
    last = expect("add", "unresolved.invalid", "proxy")
    assert expect("ls") == [first, second, last] and second["expected_target_group"] == "Office"
    for core in ("sing-box", "mihomo"):
        report = expect("check", "--core", core)
        assert report["offline_only"] and report["total"] == 3
        verdicts = ["matched", "changed", "indeterminate"]
        assert all(report[v] == 1 for v in verdicts)
        rows = report["results"]
        assert [r["verdict"] for r in rows] == verdicts
        assert [r["actual_action"] for r in rows] == ["direct", "direct", None]
        assert all(r["offline_only"] and r["reason"] and r["actual_source"] and "actual_group" in r for r in rows)
    assert expect("check", "--core", "xray")["results"][0]["verdict"] == "matched"
    assert "离线模拟" in cli("rule", "expect", "check")
    expect("rm", "1")
    expect("rm", last["id"])
    assert expect("ls") == [second]
    expect("rm", second["id"])
    assert expect("ls") == [] and cli("config", "get", "rule-simulator", "--json") is False
    print("OK offline routing expectations, three verdicts, explicit cores and stable IDs")


def exercise():
    port = free_port(int(os.environ.get("NVP_TEST_PORT", "0")))
    api = free_port()
    for args in [
        ("logs", "--clear", "--follow"), ("up", "--port", "0"),
        ("rule", "test", "example.org", "--port", "0"),
        ("restart", "-p", "0"), ("conn", "close"), ("sub", "update"),
        ("sub", "update", "--preview"), ("sub", "update", "--all", "--preview"),
    ]:
        assert cli("--json", *args, code=2)["code"] == 2
    assert cli("--json", "status", code=4)["code"] == 4
    cli("init", "--key-mode", "file")
    empty_inventory()
    cli("config", "set", "clash-api-port", str(api))
    cli("config", "set", "clash-api-secret", "-", data=secret + "\n")
    cli("config", "set", "allow-lan-password", "-", data=secret + "\nextra", code=2)
    cli("config", "set", "allow-lan-password", "-", data=secret)
    cli("node", "add", "invalid" + secret, code=2)
    cli("config", "set", "mixed-port", "0", code=2)
    cli("node", "import", "-", data="x" * (10 * 1024 * 1024 + 1), code=2)
    link = root / "input.yaml"
    link.symlink_to(root / "cli-master.key")
    cli("node", "import", link, code=2)
    cli("conn", "close", "--all", code=5)
    cli("up", code=2)
    wait_for(lambda: not (root / "cli.sock").exists())
    service_template()
    with socket.socket() as endpoint:
        endpoint.bind(("127.0.0.1", 0))
        endpoint.listen()
        host_port = endpoint.getsockname()[1]
        cli("node", "add", f"trojan://{secret}@127.0.0.1:{host_port}#香港甲", "--use")
        assert cli("node", "test", "1", "--mode", "tcp", "--json")[0]["latency"] is not None
    cli("node", "import", "-", data=f"vless://{uuid}@127.0.0.1:19992#香港乙\n")
    assert len(cli("node", "ls", "--json")) == 2
    cli("use", "香港", code=2)
    assert cli("node", "use", "1", "--json")["node"] == "香港甲"
    cli("rule", "add", "domain", "fixture.example", "direct")
    routing_examples()
    cli("rule", "rm", "1")
    assert not cli("rule", "ls", "--json")
    cli("sub", "add", "https://example.org/unused", "--no-refresh")
    cli("sub", "rm", "1", "-y")
    assert not cli("sub", "ls", "--json")
    cli("node", "show", "1")
    cli("node", "show", "2", "--json")
    for option in ("scene-routing", "exit-check", "rule-simulator"):
        assert cli("config", "get", option, "--json") is False
    assert cli("node", "check", "1", "--json", code=2)["code"] == 2
    assert cli("config", "get", "exit-check", "--json") is False
    assert cli("node", "export", "1", "--json", code=2)["code"] == 2
    assert "█" in cli("node", "export", "1", "--qr")
    cli("sub", "add", f"https://example.org/{secret}?token={secret}", "--no-refresh")
    cli("sub", "ls", "--json")
    roadmap()
    cli("sub", "add", "https://127.0.0.1/test", "--no-refresh", code=2)
    cli("node", "test")
    cli("node", "test", "--all", "-m", "tcp")
    cli("config", "show")
    cli("config", "preview")
    print("OK offline CRUD, selectors, redaction, QR, latency")
    with socket.socket(socket.AF_UNIX) as stale:
        stale.bind(str(root / "cli.sock"))
    container_health(False)
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        statuses = list(pool.map(lambda _: cli("up", "--port", str(port), "--json"), range(3)))
    state = statuses[0]
    assert state["running"] and not state["system_proxy"] and not state["tun"]
    assert state["port"] == port and len({s["pid"] for s in statuses}) == 1
    assert state["instance_id"] > 0 and all(s["instance_id"] == state["instance_id"] for s in statuses)
    assert root.stat().st_mode & 0o777 == 0o700
    assert (root / "cli.sock").stat().st_mode & 0o777 == 0o600
    container_health(True)
    assert rpc("ping")["result"] == "pong"
    peer = rpc("core.status")["result"]
    assert peer["running"] and peer["instance_id"] == state["instance_id"]
    assert peer["startup_timing"] == state["startup_timing"]
    assert len(rpc("node.list")["result"]) == 2
    assert rpc("logs.follow")["event"] == "log"
    assert rpc("core.start", invalid=True)["code"] == 2
    rpc("node.test_stream", mode="tcp", node="1")
    follow()
    cli("daemon", code=5)
    cli("status")
    cli("status", "--json")
    assert str(port) in cli("env")
    cli("run", "--", "sh", "-c", f'test "$HTTP_PROXY" = "http://127.0.0.1:{port}"')
    cli("run", "--", "sh", "-c", "exit 17", code=17)
    switched = cli("use", "香港乙", "--json")
    assert switched["node"] == "香港乙" and switched["pid"] == state["pid"], switched
    assert switched["instance_id"] == state["instance_id"]
    print("OK concurrent start, peer IPC, status, env, run, hot switch")
    cli("mode", "global")
    live = cli("status", "--json")
    doctor = cli("doctor", "--json")
    assert live["instance_id"] == doctor["instance_id"] and live["startup_timing"] == doctor["startup_timing"]
    for info in (live, doctor, doctor["rulesets"]):
        assert info["ruleset_phase"] == "complete" and info["ruleset_requires_restart"] is False
        assert "ruleset_warning" not in info and "ruleset_degraded_items" not in info
    cli("mode", "rule")
    cli("rule", "add", "domain", "example.org", "block")
    assert cli("rule", "test", "example.org", "--json")["final_action"] == "block"
    example = cli("rule", "expect", "add", "example.org", "block", "--json")
    result = cli("rule", "expect", "check", "--json")["results"][0]
    assert result["id"] == example["id"] and result["verdict"] == "matched"
    cli("rule", "expect", "rm", example["id"])
    assert cli("config", "get", "rule-simulator", "--json") is False
    # Route through the live daemon without making any external network requests.
    before_pid = cli("status", "--json")["pid"]
    assert before_pid
    report = cli("diagnose", "example.org", "--proto", "udp", "--port", "53", "--json")
    assert report["engines"]["running"] and report["online"] is None
    assert report["route"]["action"] == "block" and report["route"]["source"] == "custom_rule"
    assert (report["proto"], report["port"]) == ("udp", 53)
    before = cli("rule", "ls", "--json")
    preview = cli("rule", "preset", "preview", "dev", "--json")
    assert preview == cli("rule", "preset", "apply", "dev", "--dry-run", "--json")
    assert before == cli("rule", "ls", "--json")
    for count in (8, 0):
        assert cli("rule", "preset", "apply", "dev", "--json")["added"] == count
    assert cli("diagnose", "api.github.com", "--json")["route"]["source"] == "custom_rule"
    assert cli("status", "--json")["pid"] == before_pid
    print("OK live diagnosis, preview and idempotent preset merge without implicit restart")
    for action in ("enable", "disable"):
        toggle = cli("scene", action, "--json")
        assert toggle == {"enabled": action == "enable", "requires_restart": True}
        assert cli("status", "--json")["pid"] == before_pid
    cli("scene", "ls")
    cli("conn", "ls")
    cli("logs", "-n", "20")
    cli("traffic")
    cli("config", "show", "--json")
    cli("config", "preview")
    assert cli("doctor", "--json")["integrity"]
    assert "setcap" in cli("tun", "grant", "--print-only")
    terminal()
    cli("down", "--keep-daemon")
    check_stopped(rpc("core.status")["result"])
    assert cli("conn", "ls", "--json", code=5)["code"] == 5
    container_health(False)
    cli("up")
    state = cli("status", "--json")
    assert state["running"]
    cli("down")
    wait_for(lambda: not (root / "cli.sock").exists() and not Path(f"/proc/{state['pid']}").exists())
    assert not (root / "daemon.json").exists()
    cli("logs", "--file")
    print("OK mode, rules, telemetry, diagnostics, 80x24 TUI, clean shutdown")
    assert secret.encode() not in (root / "novaproxy.db").read_bytes()
    assert uuid.encode() not in (root / "novaproxy.db").read_bytes()
    credentials()
    original = cli("up", "--json")["pid"]
    os.kill(original, signal.SIGKILL)
    wait_for(lambda: cli("status", "--json")["pid"] != original)
    cli("down")
    wait_for(lambda: not (root / "cli.sock").exists())
    print("OK crash detection and cleanup")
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
    for log in (root / "logs").glob("*"):
        if log.is_file():
            assert secret.encode() not in log.read_bytes() and uuid.encode() not in log.read_bytes()
    migration()


with contextlib.ExitStack() as stack:
    tui_only = sys.argv[2:] == ["--tui-only"]
    if len(sys.argv) > 2 and not tui_only:
        root = Path(sys.argv[2])
        root.mkdir(mode=0o700)
    else:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
    try:
        if tui_only:
            terminal_offline()
        else:
            check_json_help_tree()
            exercise()
            assert leaf_paths == exercised, leaf_paths - exercised
            print(f"OK {len(exercised)} CLI leaves executed, including rejection paths")
    finally:
        if (root / "daemon.json").exists():
            with contextlib.suppress(OSError, ValueError):
                rpc("shutdown")
                wait_for(lambda: not (root / "cli.sock").exists())
