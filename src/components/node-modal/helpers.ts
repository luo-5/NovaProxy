import type {
  MultiplexConfig,
  ProtocolConfig,
  ProxyNode,
  TlsConfig,
  TransportConfig,
} from "../../lib/ipc";
import { TLS_FORCED_PROTOCOLS, TLS_UNSUPPORTED_PROTOCOLS } from "./constants";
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

function joinShellArgs(args: string[]): string {
  return args
    .map((a) => (/\s|["']/.test(a) ? `"${a.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"` : a))
    .join(" ");
}

export function createDefaultFormState(): NodeFormState {
  return {
    name: "",
    protocol: "shadowsocks",
    server: "",
    port: "8388",
    password: "",
    username: "",
    ssMethod: "chacha20-ietf-poly1305",
    ssPlugin: "",
    ssPluginOpts: "",
    ssrProtocol: "origin",
    ssrProtocolParam: "",
    ssrObfs: "plain",
    ssrObfsParam: "",
    vmessAlterId: "0",
    vmessSecurity: "auto",
    vlessFlow: "",
    hyProtocol: "udp",
    upMbps: "",
    downMbps: "",
    hyObfs: "",
    hyObfsPassword: "",
    hyPorts: "",
    hyHopInterval: "",
    hy2DisableMtuDiscovery: false,
    tuicCongestion: "bbr",
    tuicUdpMode: "native",
    tuicZeroRtt: false,
    wgPublicKey: "",
    wgPresharedKey: "",
    wgLocalAddress: "10.0.0.2/32",
    wgMtu: "1420",
    awgJc: "",
    awgJmin: "",
    awgJmax: "",
    awgS1: "",
    awgS2: "",
    awgH1: "",
    awgH2: "",
    awgH3: "",
    awgH4: "",
    masqueCongestion: "",
    anytlsCheckInterval: "",
    anytlsTimeout: "",
    anytlsMinIdle: "",
    shadowtlsVersion: "3",
    shadowtlsInnerProto: "shadowsocks",
    shadowtlsInnerMethod: "aes-256-gcm",
    shadowtlsInnerPass: "",
    naiveQuic: false,
    snellVersion: "4",
    snellObfsMode: "",
    snellObfsHost: "",
    mieruTransport: "TCP",
    mieruPortRange: "",
    mieruMux: "MULTIPLEXING_LOW",
    sshPrivateKey: "",
    sshPassphrase: "",
    trustQuic: true,
    trustHealthCheck: true,
    tsControlUrl: "",
    tsExitNode: "",
    tsEphemeral: false,
    tsAcceptRoutes: true,
    torExecPath: "",
    torExtraArgs: "",
    sudokuAead: "chacha20-poly1305",
    sudokuPadMin: "",
    sudokuPadMax: "",
    sudokuTableType: "",
    enableTls: false,
    sni: "",
    tlsFingerprint: "",
    tlsInsecure: false,
    tlsFragment: false,
    realityPubKey: "",
    realityShortId: "",
    realitySupportPq: false,
    ipv4OnlyEgress: false,
    transportType: "none",
    transHost: "",
    transPath: "",
    transServiceName: "",
    xhttpMode: "auto",
    mkcpSeed: "",
    mkcpHeader: "none",
    muxEnabled: false,
    muxProtocol: "h2mux",
    muxPadding: false,
    dialerProxy: "",
  };
}

export function hydrateFormFromNode(editNode: ProxyNode): NodeFormState {
  const form = createDefaultFormState();
  form.name = editNode.name;
  form.protocol = editNode.protocol;
  form.server = editNode.server;
  form.port = String(editNode.port);
  form.dialerProxy = editNode.dialer_proxy ?? "";
  form.ipv4OnlyEgress = Boolean(editNode.ipv4_only_egress);

  const s = editNode.settings;
  switch (s.kind) {
    case "shadowsocks":
      form.ssMethod = s.method;
      form.password = s.password;
      form.ssPlugin = s.plugin ?? "";
      form.ssPluginOpts = s.plugin_opts ?? "";
      break;
    case "shadowsocksr":
      form.ssMethod = s.method;
      form.password = s.password;
      form.ssrProtocol = s.protocol;
      form.ssrProtocolParam = s.protocol_param ?? "";
      form.ssrObfs = s.obfs;
      form.ssrObfsParam = s.obfs_param ?? "";
      break;
    case "vmess":
      form.password = s.uuid;
      form.vmessAlterId = String(s.alter_id);
      form.vmessSecurity = s.security;
      break;
    case "vless":
      form.password = s.uuid;
      form.vlessFlow = s.flow ?? "";
      break;
    case "trojan":
      form.password = s.password;
      break;
    case "hysteria":
      form.password = s.auth_str ?? "";
      form.hyProtocol = s.protocol ?? "udp";
      form.upMbps = String(s.up_mbps);
      form.downMbps = String(s.down_mbps);
      form.hyObfs = s.obfs ?? "";
      break;
    case "hysteria2":
      form.password = s.password;
      form.upMbps = s.up_mbps != null ? String(s.up_mbps) : "";
      form.downMbps = s.down_mbps != null ? String(s.down_mbps) : "";
      form.hyObfs = s.obfs_type ?? "";
      form.hyObfsPassword = s.obfs_password ?? "";
      form.hyPorts = s.ports ?? "";
      form.hyHopInterval = s.hop_interval != null ? String(s.hop_interval) : "";
      form.hy2DisableMtuDiscovery = Boolean(s.disable_mtu_discovery);
      break;
    case "tuic":
      form.username = s.uuid;
      form.password = s.password;
      form.tuicCongestion = s.congestion_control ?? "bbr";
      form.tuicUdpMode = s.udp_relay_mode ?? "native";
      form.tuicZeroRtt = Boolean(s.zero_rtt_handshake);
      break;
    case "wireguard":
      form.password = s.private_key;
      form.wgPublicKey = s.public_key;
      form.wgPresharedKey = s.preshared_key ?? "";
      form.wgLocalAddress = s.local_address.join(", ");
      form.wgMtu = s.mtu != null ? String(s.mtu) : "1420";
      break;
    case "amneziawg":
      form.password = s.private_key;
      form.wgPublicKey = s.public_key;
      form.wgPresharedKey = s.preshared_key ?? "";
      form.wgLocalAddress = s.local_address.join(", ");
      form.wgMtu = s.mtu != null ? String(s.mtu) : "1420";
      form.awgJc = s.jc != null ? String(s.jc) : "";
      form.awgJmin = s.jmin != null ? String(s.jmin) : "";
      form.awgJmax = s.jmax != null ? String(s.jmax) : "";
      form.awgS1 = s.s1 != null ? String(s.s1) : "";
      form.awgS2 = s.s2 != null ? String(s.s2) : "";
      form.awgH1 = s.h1 != null ? String(s.h1) : "";
      form.awgH2 = s.h2 != null ? String(s.h2) : "";
      form.awgH3 = s.h3 != null ? String(s.h3) : "";
      form.awgH4 = s.h4 != null ? String(s.h4) : "";
      break;
    case "anytls":
      form.password = s.password;
      form.anytlsCheckInterval = s.idle_session_check_interval ?? "";
      form.anytlsTimeout = s.idle_session_timeout ?? "";
      form.anytlsMinIdle = s.min_idle_session != null ? String(s.min_idle_session) : "";
      break;
    case "shadowtls":
      form.shadowtlsVersion = String(s.version);
      form.password = s.password;
      form.shadowtlsInnerProto = s.inner_protocol ?? "shadowsocks";
      form.shadowtlsInnerMethod = s.inner_method ?? "aes-256-gcm";
      form.shadowtlsInnerPass = s.inner_password ?? "";
      break;
    case "naive":
      form.username = s.username;
      form.password = s.password;
      form.naiveQuic = s.quic;
      break;
    case "snell":
      form.password = s.psk;
      form.snellVersion = String(s.version);
      form.snellObfsMode = s.obfs_mode ?? "";
      form.snellObfsHost = s.obfs_host ?? "";
      break;
    case "mieru":
      form.username = s.username;
      form.password = s.password;
      form.mieruTransport = s.transport || "TCP";
      form.mieruPortRange = s.port_range ?? "";
      form.mieruMux = s.multiplexing ?? "MULTIPLEXING_LOW";
      break;
    case "ssh":
      form.username = s.user;
      form.password = s.password ?? "";
      form.sshPrivateKey = s.private_key ?? "";
      form.sshPassphrase = s.private_key_passphrase ?? "";
      break;
    case "socks5":
      form.username = s.username ?? "";
      form.password = s.password ?? "";
      break;
    case "http":
      form.username = s.username ?? "";
      form.password = s.password ?? "";
      break;
    case "trusttunnel":
      form.username = s.username;
      form.password = s.password;
      form.trustQuic = s.quic;
      form.trustHealthCheck = s.health_check ?? true;
      break;
    case "masque":
      form.password = s.private_key;
      form.wgPublicKey = s.public_key;
      form.wgLocalAddress = s.local_address.join(", ");
      form.wgMtu = s.mtu != null ? String(s.mtu) : "1280";
      form.masqueCongestion = s.congestion_control ?? "";
      break;
    case "tailscale":
      form.password = s.auth_key ?? "";
      form.tsControlUrl = s.control_url ?? "";
      form.tsEphemeral = s.ephemeral;
      form.tsExitNode = s.exit_node ?? "";
      form.tsAcceptRoutes = s.accept_routes;
      break;
    case "tor":
      form.torExecPath = s.executable_path ?? "";
      form.torExtraArgs = joinShellArgs(s.extra_args);
      break;
    case "sudoku":
      form.password = s.key;
      form.sudokuAead = s.aead_method ?? "chacha20-poly1305";
      form.sudokuPadMin = s.padding_min != null ? String(s.padding_min) : "";
      form.sudokuPadMax = s.padding_max != null ? String(s.padding_max) : "";
      form.sudokuTableType = s.table_type ?? "";
      break;
  }

  // TLS
  const tls = editNode.tls;
  form.enableTls = Boolean(tls?.enabled);
  form.sni = tls?.server_name ?? "";
  form.tlsFingerprint = tls?.fingerprint ?? "";
  form.tlsInsecure = Boolean(tls?.insecure);
  form.tlsFragment = Boolean(tls?.fragment);
  form.realityPubKey = tls?.reality?.public_key ?? "";
  form.realityShortId = tls?.reality?.short_id ?? "";
  form.realitySupportPq = Boolean(tls?.reality?.support_x25519mlkem768);

  // Transport
  const tr = editNode.transport;
  if (tr) {
    form.transportType = tr.type;
    switch (tr.type) {
      case "tcp":
        form.transHost = tr.http_host.join(", ");
        form.transPath = tr.http_path ?? "";
        break;
      case "ws":
        form.transPath = tr.path;
        form.transHost = tr.host ?? "";
        break;
      case "grpc":
        form.transServiceName = tr.service_name;
        form.transHost = tr.authority ?? "";
        break;
      case "http":
        form.transHost = tr.host.join(", ");
        form.transPath = tr.path;
        break;
      case "httpupgrade":
        form.transHost = tr.host ?? "";
        form.transPath = tr.path;
        break;
      case "xhttp":
        form.transHost = tr.host ?? "";
        form.transPath = tr.path;
        form.xhttpMode = tr.mode ?? "auto";
        break;
      case "mkcp":
        form.mkcpSeed = tr.seed ?? "";
        form.mkcpHeader = tr.header_type ?? "none";
        break;
      case "quic":
        break;
    }
  }

  // Multiplex
  const mux = editNode.multiplex;
  form.muxEnabled = Boolean(mux?.enabled);
  form.muxProtocol = mux?.protocol || "h2mux";
  form.muxPadding = Boolean(mux?.padding);

  return form;
}

export type ProtocolBuildResult =
  | { ok: true; settings: ProtocolConfig }
  | { ok: false; errorKey: string };

export function buildProtocolSettingsFromForm(
  form: NodeFormState,
  editNode?: ProxyNode | null
): ProtocolBuildResult {
  const secret = form.password.trim();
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
          obfs_password: form.hyObfsPassword.trim() || null,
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
          inner_password: form.shadowtlsInnerPass.trim() || null,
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
          username: form.username.trim(),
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
          username: form.username.trim(),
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
          user: form.username.trim(),
          password: secret || null,
          private_key: form.sshPrivateKey.trim() || null,
          private_key_passphrase: form.sshPassphrase.trim() || null,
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
          username: form.username.trim() || null,
          password: secret || null,
          udp: true,
        },
      };
    case "http":
      return {
        ok: true,
        settings: {
          kind: "http",
          username: form.username.trim() || null,
          password: secret || null,
          headers: {},
        },
      };
    case "trusttunnel":
      return {
        ok: true,
        settings: {
          kind: "trusttunnel",
          username: form.username.trim(),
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

export function buildTransportFromForm(form: NodeFormState): TransportConfig | null {
  if (form.transportType === "none") return null;
  const hosts = form.transHost
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  switch (form.transportType) {
    case "tcp":
      return {
        type: "tcp",
        header_type: hosts.length > 0 || form.transPath.trim() ? "http" : null,
        http_host: hosts,
        http_path: form.transPath.trim() || null,
      };
    case "ws":
      return {
        type: "ws",
        path: form.transPath.trim() || "/",
        host: form.transHost.trim() || null,
        headers: {},
        max_early_data: null,
        early_data_header_name: null,
      };
    case "grpc":
      return {
        type: "grpc",
        service_name: form.transServiceName.trim() || "GunService",
        multi_mode: false,
        authority: form.transHost.trim() || null,
      };
    case "http":
      return {
        type: "http",
        host: hosts,
        path: form.transPath.trim() || "/",
        method: null,
        headers: {},
      };
    case "httpupgrade":
      return {
        type: "httpupgrade",
        host: form.transHost.trim() || null,
        path: form.transPath.trim() || "/",
        headers: {},
      };
    case "xhttp":
      return {
        type: "xhttp",
        host: form.transHost.trim() || null,
        path: form.transPath.trim() || "/",
        mode: form.xhttpMode.trim() || "auto",
        extra: null,
      };
    case "mkcp":
      return {
        type: "mkcp",
        seed: form.mkcpSeed.trim() || null,
        header_type: form.mkcpHeader.trim() || null,
        mtu: null,
        tti: null,
        uplink_capacity: null,
        downlink_capacity: null,
        congestion: false,
      };
    case "quic":
      return {
        type: "quic",
        security: null,
        key: null,
        header_type: null,
      };
    default:
      return null;
  }
}

export function buildTlsFromForm(
  form: NodeFormState,
  cleanServer: string,
  editNode?: ProxyNode | null
): TlsConfig | null {
  if (TLS_UNSUPPORTED_PROTOCOLS.has(form.protocol)) return null;
  const forced = TLS_FORCED_PROTOCOLS.has(form.protocol);
  if (!forced && !form.enableTls) return null;

  const hasReality = Boolean(form.realityPubKey.trim());
  return {
    enabled: true,
    server_name: form.sni.trim() || cleanServer || null,
    insecure: form.tlsInsecure,
    alpn: [],
    fingerprint: form.tlsFingerprint.trim() || null,
    reality: hasReality
      ? {
          public_key: form.realityPubKey.trim(),
          short_id: form.realityShortId.trim(),
          spider_x: null,
          support_x25519mlkem768: form.realitySupportPq
            ? true
            : editNode?.tls?.reality?.support_x25519mlkem768 === true
              ? false
              : null,
        }
      : null,
    ech_config: null,
    fragment: form.tlsFragment ? true : null,
  };
}

export function mergeEditedProtocolSettings(
  prev: ProtocolConfig | null | undefined,
  next: ProtocolConfig
): ProtocolConfig {
  if (!prev || prev.kind !== next.kind) return next;
  switch (next.kind) {
    case "shadowsocks": {
      const p = prev as Extract<ProtocolConfig, { kind: "shadowsocks" }>;
      return { ...p, ...next, uot: p.uot };
    }
    case "vless": {
      const p = prev as Extract<ProtocolConfig, { kind: "vless" }>;
      return {
        ...p,
        ...next,
        encryption: p.encryption || next.encryption,
        packet_encoding: p.packet_encoding,
      };
    }
    case "vmess": {
      const p = prev as Extract<ProtocolConfig, { kind: "vmess" }>;
      return {
        ...p,
        ...next,
        global_padding: p.global_padding,
        authenticated_length: p.authenticated_length,
        packet_encoding: p.packet_encoding,
      };
    }
    case "hysteria": {
      const p = prev as Extract<ProtocolConfig, { kind: "hysteria" }>;
      return {
        ...p,
        ...next,
        recv_window_conn: p.recv_window_conn,
        recv_window: p.recv_window,
        disable_mtu_discovery: p.disable_mtu_discovery,
      };
    }
    case "hysteria2": {
      const p = prev as Extract<ProtocolConfig, { kind: "hysteria2" }>;
      return {
        ...p,
        ...next,
        disable_mtu_discovery: next.disable_mtu_discovery ?? p.disable_mtu_discovery,
      };
    }
    case "tuic": {
      const p = prev as Extract<ProtocolConfig, { kind: "tuic" }>;
      return { ...p, ...next, heartbeat: p.heartbeat };
    }
    case "wireguard": {
      const p = prev as Extract<ProtocolConfig, { kind: "wireguard" }>;
      return {
        ...p,
        ...next,
        reserved: p.reserved,
        workers: p.workers,
        persistent_keepalive: p.persistent_keepalive,
      };
    }
    case "amneziawg": {
      const p = prev as Extract<ProtocolConfig, { kind: "amneziawg" }>;
      return {
        ...p,
        ...next,
        reserved: p.reserved,
        persistent_keepalive: p.persistent_keepalive,
      };
    }
    case "naive": {
      const p = prev as Extract<ProtocolConfig, { kind: "naive" }>;
      return {
        ...p,
        ...next,
        extra_headers: p.extra_headers,
        insecure_concurrency: p.insecure_concurrency,
      };
    }
    case "ssh": {
      const p = prev as Extract<ProtocolConfig, { kind: "ssh" }>;
      return {
        ...p,
        ...next,
        host_key: p.host_key,
        host_key_algorithms: p.host_key_algorithms,
        client_version: p.client_version,
      };
    }
    case "socks5": {
      const p = prev as Extract<ProtocolConfig, { kind: "socks5" }>;
      return { ...p, ...next, udp: p.udp };
    }
    case "http": {
      const p = prev as Extract<ProtocolConfig, { kind: "http" }>;
      return { ...p, ...next, headers: p.headers };
    }
    case "tor": {
      const p = prev as Extract<ProtocolConfig, { kind: "tor" }>;
      return { ...p, ...next, torrc: p.torrc };
    }
    default:
      return { ...prev, ...next } as ProtocolConfig;
  }
}

export function mergeEditedTransport(
  prev: TransportConfig | null | undefined,
  next: TransportConfig | null
): TransportConfig | null {
  if (!next || !prev || prev.type !== next.type) return next;
  switch (next.type) {
    case "ws": {
      const p = prev as Extract<TransportConfig, { type: "ws" }>;
      return {
        ...p,
        ...next,
        headers: p.headers,
        max_early_data: p.max_early_data,
        early_data_header_name: p.early_data_header_name,
      };
    }
    case "grpc": {
      const p = prev as Extract<TransportConfig, { type: "grpc" }>;
      return { ...p, ...next, multi_mode: p.multi_mode };
    }
    case "http": {
      const p = prev as Extract<TransportConfig, { type: "http" }>;
      return { ...p, ...next, method: p.method, headers: p.headers };
    }
    case "httpupgrade": {
      const p = prev as Extract<TransportConfig, { type: "httpupgrade" }>;
      return { ...p, ...next, headers: p.headers };
    }
    case "xhttp": {
      const p = prev as Extract<TransportConfig, { type: "xhttp" }>;
      return { ...p, ...next, extra: p.extra };
    }
    case "mkcp": {
      const p = prev as Extract<TransportConfig, { type: "mkcp" }>;
      return {
        ...p,
        ...next,
        mtu: p.mtu,
        tti: p.tti,
        uplink_capacity: p.uplink_capacity,
        downlink_capacity: p.downlink_capacity,
        congestion: p.congestion,
      };
    }
    case "quic": {
      const p = prev as Extract<TransportConfig, { type: "quic" }>;
      return { ...p, ...next, security: p.security, key: p.key, header_type: p.header_type };
    }
    case "tcp": {
      const p = prev as Extract<TransportConfig, { type: "tcp" }>;
      return {
        ...p,
        ...next,
        header_type: next.header_type ?? p.header_type,
        http_host: next.http_host.length > 0 ? next.http_host : p.http_host,
        http_path: next.http_path ?? p.http_path,
      };
    }
    default:
      return next;
  }
}

export function mergeEditedTls(
  prev: TlsConfig | null | undefined,
  next: TlsConfig | null
): TlsConfig | null {
  if (!next || !prev) return next;
  return {
    ...prev,
    ...next,
    alpn: prev.alpn,
    ech_config: prev.ech_config,
    reality: next.reality
      ? {
          ...next.reality,
          spider_x: prev.reality?.spider_x ?? next.reality.spider_x,
          support_x25519mlkem768:
            next.reality.support_x25519mlkem768 ??
            prev.reality?.support_x25519mlkem768 ??
            null,
        }
      : null,
  };
}

export function mergeEditedMultiplex(
  prev: MultiplexConfig | null | undefined,
  next: MultiplexConfig | null
): MultiplexConfig | null {
  if (!next || !prev) return next;
  return {
    ...prev,
    ...next,
    max_connections: prev.max_connections,
    min_streams: prev.min_streams,
    brutal_up_mbps: prev.brutal_up_mbps,
    brutal_down_mbps: prev.brutal_down_mbps,
  };
}
