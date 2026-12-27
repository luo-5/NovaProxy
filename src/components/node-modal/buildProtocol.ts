import type { ProtocolConfig, ProxyNode } from "../../lib/ipc";
import type { NodeFormState } from "./types";

export function optInt(val: string, min = 0, max = 2147483647): number | null {
  const trimmed = val.trim();
  if (!trimmed || !/^\d+$/.test(trimmed)) return null;
  const n = Number(trimmed);
  if (!Number.isSafeInteger(n) || n < min || n > max) return null;
  return n;
}

function splitShellArgs(raw: string): string[] {
  const args: string[] = [];
  let cur = "";
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (quote) {
      if (ch === "\\" && quote === '"' && i + 1 < raw.length) {
        cur += raw[++i];
      } else if (ch === quote) {
        quote = null;
      } else {
        cur += ch;
      }
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (cur.length > 0) {
        args.push(cur);
        cur = "";
      }
    } else {
      cur += ch;
    }
  }
  if (cur.length > 0) args.push(cur);
  return args;
}

export type ProtocolBuildResult =
  | { ok: true; settings: ProtocolConfig }
  | { ok: false; errorKey: string };

export function buildProtocolSettingsFromForm(
  form: NodeFormState,
  editNode?: ProxyNode | null
): ProtocolBuildResult {
  // Userinfo is literal. Trim identifiers and keys, but never trim a password
  // or account just because it came through an editable text field.
  const literal = (value: string) => value.trim() ? value : "";
  const secret = ["vmess", "vless", "wireguard", "amneziawg", "masque", "tailscale", "sudoku"].includes(form.protocol)
    ? form.password.trim()
    : literal(form.password);
  const localAddrs = form.wgLocalAddress
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const effectiveAddrs = localAddrs.length > 0 ? localAddrs : ["10.0.0.2/32"];

  switch (form.protocol) {
    case "shadowsocks":
      if (!secret) return { ok: false, errorKey: "proxies.secretRequired" };
      return {
        ok: true,
        settings: {
          kind: "shadowsocks",
          method: form.ssMethod,
          password: secret,
          plugin: form.ssPlugin.trim() || null,
          plugin_opts: form.ssPluginOpts.trim() || null,
          uot: null,
        },
      };
    case "shadowsocksr":
      if (!secret) return { ok: false, errorKey: "proxies.secretRequired" };
      return {
        ok: true,
        settings: {
          kind: "shadowsocksr",
          method: form.ssMethod,
          password: secret,
          protocol: form.ssrProtocol.trim() || "origin",
          protocol_param: form.ssrProtocolParam.trim() || null,
          obfs: form.ssrObfs.trim() || "plain",
          obfs_param: form.ssrObfsParam.trim() || null,
        },
      };
    case "vless":
      if (!secret) return { ok: false, errorKey: "proxies.uuidRequired" };
      return {
        ok: true,
        settings: {
          kind: "vless",
          uuid: secret,
          flow: form.vlessFlow.trim() || null,
          encryption: "none",
          packet_encoding: null,
        },
      };
    case "vmess":
      if (!secret) return { ok: false, errorKey: "proxies.uuidRequired" };
      return {
        ok: true,
        settings: {
          kind: "vmess",
          uuid: secret,
          alter_id: optInt(form.vmessAlterId) ?? 0,
          security: form.vmessSecurity || "auto",
          global_padding: null,
          authenticated_length: null,
          packet_encoding: null,
        },
      };
    case "trojan":
      if (!secret) return { ok: false, errorKey: "proxies.secretRequired" };
      return { ok: true, settings: { kind: "trojan", password: secret } };
    case "hysteria":
      return {
        ok: true,
        settings: {
          kind: "hysteria",
          auth_str: secret || null,
          protocol: form.hyProtocol || "udp",
          up_mbps: optInt(form.upMbps) ?? 50,
          down_mbps: optInt(form.downMbps) ?? 100,
          obfs: form.hyObfs.trim() || null,
          recv_window_conn: null,
          recv_window: null,
          disable_mtu_discovery: null,
        },
      };
    case "hysteria2":
      if (!secret) return { ok: false, errorKey: "proxies.secretRequired" };
      return {
        ok: true,
        settings: {
          kind: "hysteria2",
          password: secret,
          up_mbps: optInt(form.upMbps),
          down_mbps: optInt(form.downMbps),
          obfs_type: form.hyObfs.trim() || null,
          obfs_password: literal(form.hyObfsPassword) || null,
          ports: form.hyPorts.trim() || null,
          hop_interval: optInt(form.hyHopInterval),
          disable_mtu_discovery: form.hy2DisableMtuDiscovery
            ? true
            : editNode?.settings.kind === "hysteria2" &&
                editNode.settings.disable_mtu_discovery === true
              ? false
              : null,
        },
      };
    case "tuic":
      if (!form.username.trim() || !secret) {
        return { ok: false, errorKey: "proxies.tuicAuthRequired" };
      }
      return {
        ok: true,
        settings: {
          kind: "tuic",
          uuid: form.username.trim(),
          password: secret,
          congestion_control: form.tuicCongestion || "bbr",
          udp_relay_mode: form.tuicUdpMode || "native",
          zero_rtt_handshake: form.tuicZeroRtt,
          heartbeat: null,
        },
      };
    case "wireguard":
      if (!secret || !form.wgPublicKey.trim()) {
        return { ok: false, errorKey: "proxies.wgKeyRequired" };
      }
      return {
        ok: true,
        settings: {
          kind: "wireguard",
          private_key: secret,
          public_key: form.wgPublicKey.trim(),
          preshared_key: form.wgPresharedKey.trim() || null,
          local_address: effectiveAddrs,
          reserved: null,
          mtu: optInt(form.wgMtu) ?? 1420,
          workers: null,
          persistent_keepalive: null,
        },
      };
    case "amneziawg":
      if (!secret || !form.wgPublicKey.trim()) {
        return { ok: false, errorKey: "proxies.wgKeyRequired" };
      }
      return {
        ok: true,
        settings: {
          kind: "amneziawg",
          private_key: secret,
          public_key: form.wgPublicKey.trim(),
          preshared_key: form.wgPresharedKey.trim() || null,
          local_address: effectiveAddrs,
          reserved: null,
          mtu: optInt(form.wgMtu) ?? 1420,
          persistent_keepalive: null,
          jc: optInt(form.awgJc),
          jmin: optInt(form.awgJmin),
          jmax: optInt(form.awgJmax),
          s1: optInt(form.awgS1),
          s2: optInt(form.awgS2),
          h1: optInt(form.awgH1),
          h2: optInt(form.awgH2),
          h3: optInt(form.awgH3),
          h4: optInt(form.awgH4),
        },
      };
    case "anytls":
      if (!secret) return { ok: false, errorKey: "proxies.secretRequired" };
      return {
        ok: true,
        settings: {
          kind: "anytls",
          password: secret,
          idle_session_check_interval: form.anytlsCheckInterval.trim() || null,
          idle_session_timeout: form.anytlsTimeout.trim() || null,
          min_idle_session: optInt(form.anytlsMinIdle),
        },
      };
    case "shadowtls":
      if (!secret) return { ok: false, errorKey: "proxies.secretRequired" };
      return {
        ok: true,
        settings: {
          kind: "shadowtls",
          version: optInt(form.shadowtlsVersion) ?? 3,
          password: secret,
          inner_protocol: form.shadowtlsInnerProto.trim() || null,
          inner_method: form.shadowtlsInnerMethod.trim() || null,
          inner_password: literal(form.shadowtlsInnerPass) || null,
        },
      };
    case "naive":
      if (!form.username.trim() || !secret) {
        return { ok: false, errorKey: "proxies.secretRequired" };
      }
      return {
        ok: true,
        settings: {
          kind: "naive",
          username: literal(form.username),
          password: secret,
          extra_headers: {},
          insecure_concurrency: null,
          quic: form.naiveQuic,
        },
      };
    case "snell":
      if (!secret) return { ok: false, errorKey: "proxies.secretRequired" };
      return {
        ok: true,
        settings: {
          kind: "snell",
          psk: secret,
          version: optInt(form.snellVersion) ?? 4,
          obfs_mode: form.snellObfsMode.trim() || null,
          obfs_host: form.snellObfsHost.trim() || null,
        },
      };
    case "mieru":
      if (!form.username.trim() || !secret) {
        return { ok: false, errorKey: "proxies.secretRequired" };
      }
      return {
        ok: true,
        settings: {
          kind: "mieru",
          username: literal(form.username),
          password: secret,
          transport: form.mieruTransport || "TCP",
          port_range: form.mieruPortRange.trim() || null,
          multiplexing: form.mieruMux.trim() || null,
        },
      };
    case "ssh":
      if (!form.username.trim()) {
        return { ok: false, errorKey: "proxies.secretRequired" };
      }
      return {
        ok: true,
        settings: {
          kind: "ssh",
          user: literal(form.username),
          password: secret || null,
          private_key: form.sshPrivateKey.trim() || null,
          private_key_passphrase: literal(form.sshPassphrase) || null,
          host_key: [],
          host_key_algorithms: [],
          client_version: null,
        },
      };
    case "socks5":
      return {
        ok: true,
        settings: {
          kind: "socks5",
          username: literal(form.username) || null,
          password: secret || null,
          udp: true,
        },
      };
    case "http":
      return {
        ok: true,
        settings: {
          kind: "http",
          username: literal(form.username) || null,
          password: secret || null,
          headers: {},
        },
      };
    case "trusttunnel":
      return {
        ok: true,
        settings: {
          kind: "trusttunnel",
          username: literal(form.username),
          password: secret,
          quic: form.trustQuic,
          health_check: form.trustHealthCheck,
        },
      };
    case "masque":
      if (!secret || !form.wgPublicKey.trim()) {
        return { ok: false, errorKey: "proxies.wgKeyRequired" };
      }
      return {
        ok: true,
        settings: {
          kind: "masque",
          private_key: secret,
          public_key: form.wgPublicKey.trim(),
          local_address: effectiveAddrs,
          mtu: optInt(form.wgMtu) ?? 1280,
          congestion_control: form.masqueCongestion.trim() || null,
        },
      };
    case "tailscale":
      return {
        ok: true,
        settings: {
          kind: "tailscale",
          auth_key: secret || null,
          control_url: form.tsControlUrl.trim() || null,
          ephemeral: form.tsEphemeral,
          exit_node: form.tsExitNode.trim() || null,
          accept_routes: form.tsAcceptRoutes,
        },
      };
    case "tor":
      return {
        ok: true,
        settings: {
          kind: "tor",
          executable_path: form.torExecPath.trim() || null,
          extra_args: splitShellArgs(form.torExtraArgs),
          torrc: {},
        },
      };
    case "sudoku":
      if (!secret) return { ok: false, errorKey: "proxies.secretRequired" };
      return {
        ok: true,
        settings: {
          kind: "sudoku",
          key: secret,
          aead_method: form.sudokuAead.trim() || null,
          padding_min: optInt(form.sudokuPadMin, 0, 255),
          padding_max: optInt(form.sudokuPadMax, 0, 255),
          table_type: form.sudokuTableType.trim() || null,
        },
      };
    default:
      return { ok: false, errorKey: "proxies.invalidServerPort" };
  }
}
