import type { ProxyNode } from "../../lib/ipc";
import type { NodeFormState } from "./types";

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
