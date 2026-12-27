#!/usr/bin/env python3
"""Real cores and a closed loopback circuit. No system proxy, TUN or external test accounts.

Set NOVAPROXY_TEST_OFFLINE=1 in a loopback-only network namespace to exercise
cold starts without access to the public rule providers.
"""
import contextlib
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import socketserver
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time

CLI = Path(sys.argv[1]).resolve()
REPO = Path(__file__).resolve().parents[1]
CORES = Path(os.environ.get("NOVAPROXY_TEST_CORES_DIR", REPO / "src-tauri/resources/cores")).resolve()
HOST = "127.0.0.1"
ENV = {k: v for k, v in os.environ.items() if not k.startswith("NOVAPROXY_")
       and k not in ("DBUS_SESSION_BUS_ADDRESS", "CREDENTIALS_DIRECTORY")}
# Under unshare -r the host sudo user is unmapped. Keep the fixture's
# cache owned by the test process instead of asking sing-box to chown it.
for variable in ("SUDO_USER", "SUDO_UID", "SUDO_GID"):
    ENV.pop(variable, None)
ENV["NO_COLOR"] = "1"


def wait_for(check, timeout=12):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(.1)
    raise AssertionError("timed out waiting for local runtime state")


@contextlib.contextmanager
def xhttp_landing(proxy):
    """A real loopback Xray server, constrained by the SOCKS target allow-list."""
    listen = port()
    client = "00000000-0000-4000-8000-000000000001"
    config = {
        "inbounds": [{"listen": HOST, "port": listen, "protocol": "vless",
                      "settings": {"clients": [{"id": client}], "decryption": "none"},
                      "streamSettings": {"network": "xhttp", "xhttpSettings": {"path": "/test"}}}],
        "outbounds": [{"protocol": "socks", "settings": {
            "address": HOST, "port": proxy.server_address[1]}}],
    }
    with tempfile.TemporaryDirectory(prefix="nvp-landing-") as tmp:
        path = Path(tmp) / "landing.json"
        path.write_text(json.dumps(config))
        process = subprocess.Popen([CORES / "xray", "run", "-c", path], env=ENV,
                                   cwd=tmp, stdout=subprocess.DEVNULL)
        try:
            def ready():
                assert process.poll() is None, "Xray landing failed to start"
                with socket.socket() as probe:
                    return probe.connect_ex((HOST, listen)) == 0

            wait_for(ready)
            yield f"vless://{client}@{HOST}:{listen}?type=xhttp&security=none&path=%2Ftest#relay"
        finally:
            process.terminate()
            try:
                process.wait(timeout=4)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


class Upstream(socketserver.StreamRequestHandler):
    """A bounded SOCKS5 fixture which can only reach our HTTP target."""
    def handle(self):
        self.request.settimeout(5)
        r = self.rfile
        try:
            if r.read(1) != b"\x05":
                return
            r.read(r.read(1)[0])
            self.wfile.write(b"\x05\x00")
            if r.read(3) != b"\x05\x01\x00":
                return
            kind = r.read(1)[0]
            address = r.read({1: 4, 4: 16}[kind] if kind != 3 else r.read(1)[0])
            requested = struct.unpack("!H", r.read(2))[0]
            if requested != self.server.target:
                if requested == 443 and kind == 3:
                    self.server.rejected_https.append(address.decode("ascii"))
                    self.server.allow_rejection.wait(timeout=20)
                self.wfile.write(b"\x05\x02\x00\x01" + bytes(6))
                return
            self.wfile.write(b"\x05\x00\x00\x01" + bytes(6))
            with socket.create_connection((HOST, self.server.target), timeout=4) as dst:
                for _ in range(64):
                    line = r.readline(4096)
                    if not line:
                        return
                    dst.sendall(line)
                    if line == b"\r\n":
                        break
                self.server.hits += 1
                while chunk := dst.recv(4096):
                    self.wfile.write(chunk)
        except (OSError, IndexError, KeyError, struct.error):
            return


def serve(stack, cls, handler):
    server = stack.enter_context(cls((HOST, 0), handler))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    stack.callback(server.shutdown)
    return server


def port():
    with socket.socket() as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def owned_child(daemon, cli, pids, core):
    """Pin only the selected fixture child against PID reuse."""
    status = cli("status")
    pid = status["pid"]
    if not status["running"] or pid not in pids or pid <= 1:
        raise RuntimeError("unexpected process identity")
    fd = os.pidfd_open(pid)
    try:
        proc = Path(f"/proc/{pid}")
        parent = next(line.split()[1] for line in (proc / "status").read_text().splitlines()
                      if line.startswith("PPid:"))
        if daemon.poll() is not None or int(parent) != daemon.pid:
            raise RuntimeError("not the test daemon's child")
        if not (proc / "exe").samefile(CORES / core):
            raise RuntimeError("not the selected core executable")
        yield fd, status
    finally:
        os.close(fd)


def crash_owned_child(daemon, cli, pids, core):
    with owned_child(daemon, cli, pids, core) as (fd, status):
        signal.pidfd_send_signal(fd, signal.SIGKILL)
        return status["pid"]


def check_connection_timeout(daemon, cli, pids):
    with owned_child(daemon, cli, pids, "sing-box") as (fd, status):
        try:
            signal.pidfd_send_signal(fd, signal.SIGSTOP)
            error = cli("conn", "ls", code=5, timeout=12)
            assert error["ok"] is False and "读取连接列表超时" in error["error"], error
            assert f"sing-box，实例 {status['instance_id']}" in error["error"], error
        finally:
            signal.pidfd_send_signal(fd, signal.SIGCONT)
    assert isinstance(cli("conn", "ls"), list)
    assert cli("status")["instance_id"] == status["instance_id"]
    print("OK conn ls reports a live API timeout (exit 5) and resumes on the same instance", flush=True)


def check_runtime(cli, status, phase="complete"):
    """Compare one stable live phase across status and both doctor paths."""
    doctor = cli("doctor")
    assert status["running"] and status["instance_id"] == doctor["instance_id"] > 0
    timing = status["startup_timing"]
    assert timing == doctor["startup_timing"]
    parts = [timing[key] for key in ("config_prep_ms", "ruleset_wait_ms",
                                     "preflight_check_ms", "spawn_ready_ms")]
    assert all(type(ms) is int and ms >= 0 for ms in parts) and sum(parts) == timing["total_ms"], timing
    assert doctor.get("selection_notice") == status.get("selection_notice")
    for info in (status, doctor, doctor["rulesets"]):
        assert info["ruleset_phase"] == phase and info["ruleset_requires_restart"] is False
        if phase == "complete":
            assert "ruleset_warning" not in info and "ruleset_degraded_items" not in info
        else:
            assert "基础分流" in info["ruleset_warning"]
            assert sorted(info["ruleset_degraded_items"]) == ["ads", "cn-domain", "cn-ip"]
    return doctor["rulesets"]


def crash_cycle(daemon, cli, pids, forward, expected):
    """Kill only this fixture daemon's own child, pinned against PID reuse."""
    for attempt in range(1, 5):
        pid = crash_owned_child(daemon, cli, pids, "sing-box")
        if attempt <= 3:
            def recovered():
                state = cli("status")
                return state.get("pid") if state["running"] and state.get("pid") != pid else None

            pids.add(wait_for(recovered))
            forward(expected)
    wait_for(lambda: any("Auto-recovery suspended" in line for line in cli("logs", "-n", "200")))
    # Observe an entire longest backoff before explicitly starting a new session.
    time.sleep(4.25)
    stopped = cli("status")
    assert not stopped["running"] and stopped["pid"] is None
    restarted = cli("up")
    assert restarted["running"] and restarted["pid"] not in pids
    pids.add(restarted["pid"])
    forward(expected)
    print("OK three automatic recoveries, fourth crash suspended, manual start restored traffic",
          flush=True)


@contextlib.contextmanager
def local_daemon(root, cli, pids):
    daemon = subprocess.Popen([CLI, "-d", root, "daemon"], env=ENV)
    try:
        wait_for(lambda: (root / "cli.sock").is_socket())
        yield daemon
    finally:
        try:
            if (root / "cli.sock").exists():
                cli("down")
        finally:
            if daemon.poll() is None:
                daemon.terminate()
                daemon.wait(timeout=12)
        for _ in range(160):
            if not (root / "cli.sock").exists() and not any(Path(f"/proc/{p}").exists() for p in pids):
                break
            time.sleep(.05)
        else:
            raise AssertionError("core or daemon survived shutdown")


def check_cold_config(runtime, core, rule):
    # Check the actual preflighted file while the daemon still owns it.
    if core == "sing-box":
        config = json.loads((runtime / "runtime_sing-box.json").read_text())
        entries = config["route"].get("rule_set", [])
        assert {e["tag"] for e in entries} == ({"geosite-cn", "geoip-cn"} if rule else set())
        assert all(e["type"] == "inline" and e["rules"] for e in entries)
        assert "geosite-ads" not in json.dumps(config)
    else:
        config = (runtime / "runtime_mihomo.yaml").read_text()
        assert "geo-auto-update: false" in config and "geox-url:" not in config
        assert not any(token in config for token in ("type: http", "type: file", "ads-domain"))
        assert ("rule-providers:" in config) == rule
        assert config.count("type: inline") == (2 if rule else 0)
        assert ("rule-set:cn-domain" in config) == rule
        assert not any((runtime / f).exists() for f in ("country.mmdb", "geoip.dat", "geosite.dat"))


def cold_starts(core, root, cli, pids, forward, upstream, alternate, daemon):
    """Run only inside an explicitly offline fixture with loopback available."""
    runtime = root / "runtime"
    cache = runtime / "rulesets"
    key = "sing-geosite-cn" if core == "sing-box" else "clash-direct-txt"
    entry = json.loads((REPO / "src-tauri/resources/rulesets.lock.json").read_text())["rulesets"][key]
    domain = entry["url"].split("/")[2]
    damaged = cache / (key + Path(entry["url"]).suffix)
    # Same-length corruption forces real hash verification.
    payload = b"x" * entry["size"]
    for mode, corrupt in [("global", False), ("rule", False), ("direct", False), ("rule", True)]:
        cli("config", "set", "routing-mode", mode)
        assert not any(cache.glob("*"))
        if corrupt:
            cache.mkdir(exist_ok=True)
            damaged.write_bytes(payload)
        before = len(upstream.rejected_https)
        began = time.monotonic()
        # Allow for slower ARM hosts while still catching the old 30–90 second stall.
        # Hold the proxy's refusal until both status and doctor have observed
        # the live refill. No sleeps or races against a fast loopback failure.
        if mode == "rule":
            upstream.allow_rejection.clear()
        try:
            result = cli("up", "--core", core, "--port", str(port()), "--no-lan", timeout=20)
            elapsed = time.monotonic() - began
            pids.add(result["pid"])
            if mode == "rule":
                check_runtime(cli, cli("status"), "fallback_refilling")
        finally:
            upstream.allow_rejection.set()
        assert result["running"] and result["core"] == core and result["mode"] == mode
        check_cold_config(runtime, core, mode == "rule")
        # Rule keeps the default private-address bypass and still proxies other destinations.
        forward(upstream if mode == "global" else None)
        if mode == "rule":
            forward(upstream, "probe.invalid")
            wait_for(lambda: cli("status")["ruleset_phase"] == "fallback_failed")
            assert domain in upstream.rejected_https[before:]
            status = cli("status")
            assert status["instance_id"] == result["instance_id"]
            report = check_runtime(cli, status, "fallback_failed")
            if core == "mihomo" and not corrupt:
                # A mode PATCH alone leaves Mihomo's built-in GLOBAL on DIRECT.
                # The selected node may have changed since the original YAML.
                assert cli("use", "beta")["hot_switched"]
                forward(alternate, "probe.invalid")
                cli("mode", "global")
                switched = cli("status")
                assert switched["pid"] == result["pid"] and switched["instance_id"] == result["instance_id"]
                check_runtime(cli, switched)
                forward(alternate)
                # Recovery must not resurrect the old rule plan or refill its providers.
                old_pid = crash_owned_child(daemon, cli, pids, core)
                def restarted():
                    state = cli("status")
                    return state["pid"] if state["running"] and state["pid"] != old_pid else None

                pids.add(wait_for(restarted))
                recovered = cli("status")
                assert recovered["instance_id"] != result["instance_id"]
                check_runtime(cli, recovered)
                check_cold_config(runtime, core, False)
                forward(alternate)
                cli("use", "alpha")
                forward(upstream)
        else:
            check_runtime(cli, cli("status"))
            assert domain not in upstream.rejected_https[before:]
        cli("down")
        stopped = cli("status")
        assert not stopped["running"] and stopped["ruleset_requires_restart"] is False
        assert not {"ruleset_warning", "ruleset_phase", "ruleset_degraded_items",
                    "instance_id", "startup_timing"}.intersection(stopped)
        if corrupt:
            assert key in report["corrupt"] and damaged.read_bytes() == payload
        print(f"OK offline {core} {mode} ({'corrupt' if corrupt else 'empty'}) {elapsed:.3f}s", flush=True)


def exercise(core, a, b, target, relay=None, offline=False):
    with tempfile.TemporaryDirectory(prefix="nvp-matrix-") as tmp:
        root = Path(tmp)
        pids = set()
        password, rotated = "p%20:#?" + secrets.token_hex(16), secrets.token_hex(16)

        def cli(*args, denied=False, rejected_update=False, stdin="", timeout=90, code=0):
            p = subprocess.run([CLI, "-d", root, "--json", *args], env=ENV, text=True,
                               capture_output=True, timeout=timeout, input=stdin)
            assert password[-16:] not in p.stdout + p.stderr and rotated not in p.stdout + p.stderr
            data = json.loads(p.stdout)
            if denied:
                assert p.returncode in (22, 52, 56) and data.get("code") == p.returncode, data
                return
            if rejected_update:
                assert p.returncode == data.get("code") == 1, data
                assert "直连" not in p.stdout and "代理未启动" not in p.stdout, data
                return
            assert p.returncode == code, (args[0], data)
            if code:
                assert data["code"] == code
            return data

        def forward(expected, host=HOST):
            counts = (a.hits, b.hits)
            # Override injected NO_PROXY for this request only. The upstream counter
            # proves the response was proxied, even for a loopback destination.
            result = cli("run", "--", "curl", "-qfsS", "--noproxy", "", "--max-time", "6",
                         "-o", "/dev/null", "-w", "%{http_code}",
                         f"http://{host}:{target}/check", denied=expected == "blocked")
            if expected != "blocked":
                assert result["stdout"] == "204", result
            assert (a.hits - counts[0], b.hits - counts[1]) == (
                int(expected is a), int(expected is b)), (expected, a.hits, b.hits, counts)

        cli("init", "--key-mode", "file")
        # Cargo can leave an older resources/cores next to a reused CLI binary.
        # Exercise the verified inputs, including in the crash identity check.
        overrides = root / "cores"
        overrides.mkdir(exist_ok=True)
        for binary in available:
            (overrides / binary).symlink_to((CORES / binary).resolve(strict=True))
        api_port = port()
        api_secret = secrets.token_hex(16)
        cli("config", "set", "clash-api-port", str(api_port))
        cli("config", "set", "clash-api-secret", "-", stdin=api_secret)
        if offline:
            cli("node", "add", f"socks5://{HOST}:{a.server_address[1]}#alpha", "--use")
            cli("node", "add", f"socks5://{HOST}:{b.server_address[1]}#beta")
            with local_daemon(root, cli, pids) as daemon:
                cold_starts(core, root, cli, pids, forward, a, b, daemon)
            return
        cli("config", "set", "dns.enabled", "false")
        # Supply a local scene and disable external rule providers in this fixture DB.
        route = dict(mode="rule", private_direct=False,
                     ads_block=core == "xray", cn_direct=core == "xray",
                     scene_routing_enabled=core == "mihomo",
                     scene_groups=[dict(id="scene-local", name="Local", target_mode="direct",
                                        builtin_domains=["localhost"])])
        with contextlib.closing(sqlite3.connect(root / "novaproxy.db")) as db:
            db.execute("INSERT OR REPLACE INTO settings(key,value_json,updated_at) VALUES(?,?,0)",
                       ("routing_settings", json.dumps(route)))
            db.commit()
        if relay:
            cli("node", "add", relay, "--use")
        else:
            for proxy, name in [(a, "alpha"), (b, "beta")]:
                cli("node", "add", f"socks5://{HOST}:{proxy.server_address[1]}#{name}")
            cli("use", "alpha")
            if core in ("mihomo", "sing-box"):
                for kind in ("urltest", "fallback", "selector"):
                    cli("group", "add", kind, "--type", kind, "--filter", "alpha|beta")
        if not relay:
            cli("config", "set", "allow-lan-username", "matrix@local")
            cli("config", "set", "allow-lan-password", "-", stdin=password)
        if core == "mihomo":
            cli("rule", "add", "domain", "blocked.invalid", "block")
        with local_daemon(root, cli, pids) as daemon:
            status = cli("up", "--core", "auto" if relay else core, "--port", str(port()),
                         "--no-lan" if relay else "--lan")
            pids.update(x for x in (status["pid"], status.get("upstream_pid")) if x)
            assert status["running"] and status["core"] == core, status
            assert not status["tun"] and not status["system_proxy"]
            check_runtime(cli, cli("status"))
            if relay:
                assert status["upstream_core"] == "xray" and len(pids) == 2, status
                assert "Xray 上游中继" in status["selection_notice"]
                chain = cli("diagnose", "example.org")
                assert chain["engines"]["primary"] == "sing-box"
                assert chain["engines"]["upstream"] == "xray"
                for pid in pids:
                    assert Path(f"/proc/{pid}").exists()
                assert cli("status")["selection_notice"] == status["selection_notice"]
                forward(a)
                nonce = secrets.token_hex(16)
                before = a.hits
                result = cli("run", "--", "curl", "-qfsS", "--noproxy", "", "--max-time", "8",
                             "-w", ":%{http_code}", f"http://{HOST}:{target}/echo/{nonce}")
                assert result["stdout"] == nonce + ":200" and a.hits == before + 1
                print("OK sing-box to Xray upstream to XHTTP landing, 204 and unique 200 body", flush=True)
                return
            if core == "xray":
                # Offline predictions must agree with standalone Xray's built-in
                # domain lists. No lookup or connection to these targets.
                for query, action in [("223.5.5.5", "proxy"), ("2001:db8::1", "proxy"),
                                      ("www.qq.com", "direct"), ("ads.doubleclick.net", "block")]:
                    report = cli("diagnose", query)
                    rule = cli("rule", "test", query)
                    assert report["online"] is None and report["engines"]["primary"] == "xray"
                    assert rule["final_action"] == report["route"]["action"] == action
                    assert rule["matched_rule_source"] == report["route"]["source"]
                print("OK standalone Xray rule and diagnostic agreement", flush=True)
            forward(a)
            # Mihomo intentionally exempts the loopback prefix. The other two
            # require LAN authentication even on loopback.
            if core != "mihomo":
                before = a.hits
                scheme = "http" if core == "sing-box" else "socks5h"
                probe = subprocess.run([
                    "curl", "-qfsS", "--proxy", f"{scheme}://{HOST}:{status['mixed_port']}",
                    "--noproxy", "", "--max-time", "5", f"http://{HOST}:{target}/check"
                ], env=ENV, capture_output=True, timeout=8)
                assert probe.returncode != 0 and a.hits == before
            assert cli("node", "test", "alpha", "--mode", "tcp")[0]["latency"] is not None
            if core == "mihomo":
                # The public CLI only accepts HTTPS test URLs. Exercise the
                # authenticated delay API directly for the positive HTTP case.
                before = a.hits
                response = subprocess.run([
                    "curl", "-qfsS", "--noproxy", "*", "--max-time", "7", "-H", "@-",
                    "--get", f"http://{HOST}:{api_port}/proxies/alpha/delay",
                    "--data-urlencode", f"url=http://probe.invalid:{target}/delay",
                    "--data", "timeout=5000",
                ], env=ENV, input=f"Authorization: Bearer {api_secret}\n", text=True,
                   capture_output=True, timeout=10, check=True)
                delay = json.loads(response.stdout)["delay"]
                assert 0 < delay <= 5000 and a.hits > before
                print(f"OK authenticated Mihomo delay API {delay} ms over loopback", flush=True)
            before = len(a.rejected_https)
            failed = cli("node", "test", "alpha", "--url", "https://probe.invalid/check")
            assert failed[0]["latency"] is None, failed
            assert "probe.invalid" in a.rejected_https[before:]
            print(f"OK {core} LAN forward, TCP and failed URL probe", flush=True)
            # The upstream declines HTTPS without opening any external socket.
            # Count each actual request to distinguish daemon reuse from a direct
            # network error, including Xray's SOCKS-only local listener.
            rules = json.loads((REPO / "src-tauri/resources/rulesets.lock.json").read_text())["rulesets"]
            for command, domain in [
                (("self-update", "--check"), "api.github.com"),
                (("core", "update", "--check"), "api.github.com"),
                (("ruleset", "update", "sing-geosite-ads"),
                 rules["sing-geosite-ads"]["url"].split("/")[2]),
            ]:
                before = len(a.rejected_https)
                cli(*command, rejected_update=True)
                assert domain in a.rejected_https[before:], (core, command, a.rejected_https[before:])
            print(f"OK {core} daemon reuse for all three update commands", flush=True)
            switched = cli("use", "beta")
            pids.add(switched["pid"])
            assert switched["running"] and switched["hot_switched"] == (core != "xray"), switched
            assert (switched["instance_id"] == status["instance_id"]) == switched["hot_switched"]
            check_runtime(cli, switched)
            assert len(pids) == (2 if core == "xray" else 1)
            forward(b)
            cli("traffic")
            rows = cli("conn", "ls")
            if core == "xray":
                assert rows == [] and not status["supports_clash_api"]
            else:
                pools = cli("group", "ls")
                assert len(pools) == 3 and all(g["nodes"] == 2 and g["now"] in ("alpha", "beta")
                                               for g in pools), pools
            if core == "mihomo":
                forward("blocked", "blocked.invalid")
                forward(None, "localhost")
                for mode, expected in [("node", a), ("block", "blocked"), ("node", a), ("direct", None)]:
                    arg = ["--node", "alpha"] if mode == "node" else []
                    change = cli("scene", "set", "scene-local", mode, *arg)
                    assert change["hot_switched"] and not change["requires_restart"], change
                    forward(expected, "localhost")
                change = cli("scene", "set", "scene-local", "auto", "--group", "selector")
                assert change["hot_switched"] and not change["requires_restart"], change
                selected = next(g["now"] for g in pools if g["name"] == "selector")
                forward(a if selected == "alpha" else b, "localhost")
                forward("blocked", "blocked.invalid")
                assert cli("status")["pid"] == status["pid"]
            print(f"OK {core} real forwarding, switching and telemetry", flush=True)
            if core == "sing-box":
                if sys.platform == "linux":
                    check_connection_timeout(daemon, cli, pids)
                crash_cycle(daemon, cli, pids, forward, b)
            before = b.hits
            refreshed = cli("sub", "add", f"http://feed.invalid:{target}/subscription",
                            "--proxy", "--allow-http")
            assert refreshed["nodes"] == 1 and b.hits > before, refreshed
            saved = cli("sub", "ls")
            preview = cli("sub", "update", "1", "--preview")
            assert preview["unchanged_count"] == 1 and preview["source_revision"]
            assert preview["added_count"] == preview["updated_count"] == preview["removed_count"] == 0
            assert not preview["high_impact"] and not preview["affected_policy_groups"]
            assert "url" not in preview and saved == cli("sub", "ls")
            assert preview == cli("sub", "update", "1", "--preview")
            cli("config", "set", "allow-lan-password", "-", stdin=rotated)
            assert cli("status")["config_dirty"]
            forward(b)
            before = b.hits
            assert cli("sub", "update", "1")["nodes"] == 1 and b.hits > before
            before = len(b.rejected_https)
            cli("core", "update", "--check", rejected_update=True)
            assert "api.github.com" in b.rejected_https[before:]
            print(f"OK {core} authenticated subscription and deferred LAN changes", flush=True)
            if core == "xray":
                # A successful config check alone cannot prove that this Xray
                # version enforces the block. Repeat the same live request.
                cli("rule", "add", "port", str(target), "block")
                blocked = cli("restart", "--core", "xray")
                pids.add(blocked["pid"])
                assert blocked["running"] and blocked["core"] == "xray"
                forward("blocked")
                print("OK standalone Xray blocked the previously reachable loopback port", flush=True)


if len(sys.argv) == 2:
    # Let one Rust test own the destination for all scenarios. This keeps the
    # same complete-request reader and graceful shutdown contract as unit tests.
    manifest = REPO / "src-tauri/Cargo.toml"
    subprocess.run(["cargo", "test", "--locked", "--manifest-path", manifest,
                    "--test", "stability_test", "--", "--exact", "multicore_http_target",
                    "--nocapture"], env=dict(os.environ, NOVAPROXY_MULTICORE_CLI=str(CLI)), check=True)
    sys.exit(0)

with contextlib.ExitStack() as resources:
    endpoint = int(sys.argv[2])
    proxies = [serve(resources, socketserver.ThreadingTCPServer, Upstream) for _ in range(2)]
    for proxy_server in proxies:
        proxy_server.target = endpoint
        proxy_server.hits = 0
        proxy_server.rejected_https = []
        proxy_server.allow_rejection = threading.Event()
        proxy_server.allow_rejection.set()
    available = [c for c in ("sing-box", "mihomo", "xray") if (CORES / c).is_file()]
    assert available, "Fetch at least one core first"
    if "NOVAPROXY_REQUIRE_CORES" in os.environ or "NOVAPROXY_TEST_CORES_DIR" in os.environ:
        assert len(available) == 3, f"expected all three cores, found {available}"
    for name in available:
        if os.environ.get("NOVAPROXY_TEST_OFFLINE") == "1" and name in ("sing-box", "mihomo"):
            exercise(name, *proxies, endpoint, offline=True)
        exercise(name, *proxies, endpoint)
    if {"sing-box", "xray"}.issubset(available):
        with xhttp_landing(proxies[0]) as landing:
            exercise("sing-box", *proxies, endpoint, relay=landing)
    print("OK clean shutdown for", ", ".join(available))
