#!/usr/bin/env python3
"""Real cores and a closed loopback circuit. No system proxy, TUN or external test accounts."""
import contextlib
import http.server
import json
import os
from pathlib import Path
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
CORES = Path(__file__).resolve().parents[1] / 'src-tauri/resources/cores'
HOST = "127.0.0.1"
ENV = {k: v for k, v in os.environ.items() if not k.startswith("NOVAPROXY_")
       and k not in ("DBUS_SESSION_BUS_ADDRESS", "CREDENTIALS_DIRECTORY")}
ENV["NO_COLOR"] = "1"


class Target(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(204 if self.path == "/check" else 404)
        self.end_headers()

    def log_message(self, *_):
        pass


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


def exercise(core, a, b, target, relay=False):
    with tempfile.TemporaryDirectory(prefix="nvp-matrix-") as tmp:
        root = Path(tmp)
        pids = set()

        def cli(*args, denied=False, rejected_update=False):
            p = subprocess.run([CLI, "-d", root, "--json", *args], env=ENV, text=True,
                               capture_output=True, timeout=90)
            data = json.loads(p.stdout)
            if denied:
                assert p.returncode in (22, 52, 56) and data.get("code") == p.returncode, data
                return
            if rejected_update:
                assert p.returncode == data.get("code") == 1, data
                assert "直连" not in p.stdout and "代理未启动" not in p.stdout, data
                return
            assert not p.returncode, (args[0], data)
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
        cli("config", "set", "clash-api-port", str(port()))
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
            cli("node", "add", "vless://00000000-0000-4000-8000-000000000001@127.0.0.1:"
                f"{port()}?type=xhttp&security=none&path=%2Ftest#relay", "--use")
        else:
            for proxy, name in [(a, "alpha"), (b, "beta")]:
                cli("node", "add", f"socks5://{HOST}:{proxy.server_address[1]}#{name}")
            cli("use", "alpha")
            if core in ("mihomo", "sing-box"):
                for kind in ("urltest", "fallback", "selector"):
                    cli("group", "add", kind, "--type", kind, "--filter", "alpha|beta")
        try:
            status = cli("up", "--core", "auto" if relay else core, "--port", str(port()))
            pids.update(x for x in (status["pid"], status.get("upstream_pid")) if x)
            assert status["running"] and status["core"] == core, status
            assert not status["tun"] and not status["system_proxy"]
            if relay:
                assert status["upstream_core"] == "xray" and len(pids) == 2, status
                chain = cli("diagnose", "example.org")
                assert chain["engines"]["primary"] == "sing-box"
                assert chain["engines"]["upstream"] == "xray"
                for pid in pids:
                    assert Path(f"/proc/{pid}").exists()
                assert cli("status")["running"]
                print("OK Xray upstream + sing-box primary, both running", flush=True)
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
            # The upstream declines HTTPS without opening any external socket.
            # Count each actual request to distinguish daemon reuse from a direct
            # network error, including Xray's SOCKS-only local listener.
            rules = json.loads((CORES.parent / "rulesets.lock.json").read_text())["rulesets"]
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
            assert len(pids) == (2 if core == "xray" else 1)
            forward(b)
            cli("traffic")
            rows = cli("conn", "ls")
            if core == "xray":
                assert rows == [] and not status["supports_clash_api"]
                # A successful config check alone cannot prove that this Xray
                # version enforces the block. Repeat the same live request.
                cli("rule", "add", "port", str(target), "block")
                blocked = cli("restart", "--core", "xray")
                pids.add(blocked["pid"])
                assert blocked["running"] and blocked["core"] == "xray"
                forward("blocked")
                print("OK standalone Xray blocked the previously reachable loopback port", flush=True)
            else:
                pools = cli("group", "ls")
                assert len(pools) == 3 and all(g["nodes"] == 2 and g["now"] in ("alpha", "beta")
                                               for g in pools), pools
            if core == "mihomo":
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
                assert cli("status")["pid"] == status["pid"]
            print(f"OK {core} real forwarding, switching and telemetry", flush=True)
        finally:
            if (root / "cli.sock").exists():
                cli("down")
            for _ in range(160):
                if not (root / "cli.sock").exists() and not any(Path(f"/proc/{p}").exists() for p in pids):
                    break
                time.sleep(.05)
            else:
                raise AssertionError("core or daemon survived shutdown")


with contextlib.ExitStack() as resources:
    endpoint = serve(resources, http.server.ThreadingHTTPServer, Target).server_port
    proxies = [serve(resources, socketserver.ThreadingTCPServer, Upstream) for _ in range(2)]
    for proxy_server in proxies:
        proxy_server.target = endpoint
        proxy_server.hits = 0
        proxy_server.rejected_https = []
    available = [c for c in ("sing-box", "mihomo", "xray") if (CORES / c).is_file()]
    assert available, "Fetch at least one core first"
    for name in available:
        exercise(name, *proxies, endpoint)
    if {"sing-box", "xray"}.issubset(available):
        exercise("sing-box", *proxies, endpoint, relay=True)
    print("OK clean shutdown for", ", ".join(available))
