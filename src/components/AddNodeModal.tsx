import React, { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  Sparkles,
  Plus,
  AlertCircle,
  ChevronDown,
  ChevronRight,
  Pencil,
} from "lucide-react";
import { MobileSheet } from "./MobileSheet";
import {
  parseLink,
  upsertNode,
  type MultiplexConfig,
  type ProtocolConfig,
  type ProtocolType,
  type ProxyNode,
  type TlsConfig,
  type TransportConfig,
  type TransportKind,
} from "../lib/ipc";

interface AddNodeModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSuccess: (node: ProxyNode) => void;
  editNode?: ProxyNode | null;
  existingNodes?: ProxyNode[];
}

export const ALL_PROTOCOLS: { value: ProtocolType; label: string }[] = [
  { value: "shadowsocks", label: "Shadowsocks" },
  { value: "shadowsocksr", label: "ShadowsocksR" },
  { value: "vmess", label: "VMess" },
  { value: "vless", label: "VLESS" },
  { value: "trojan", label: "Trojan" },
  { value: "hysteria", label: "Hysteria v1" },
  { value: "hysteria2", label: "Hysteria 2" },
  { value: "tuic", label: "TUIC" },
  { value: "wireguard", label: "WireGuard" },
  { value: "amneziawg", label: "AmneziaWG" },
  { value: "anytls", label: "AnyTLS" },
  { value: "shadowtls", label: "ShadowTLS" },
  { value: "naive", label: "NaiveProxy" },
  { value: "snell", label: "Snell" },
  { value: "mieru", label: "Mieru" },
  { value: "trusttunnel", label: "TrustTunnel" },
  { value: "masque", label: "MASQUE" },
  { value: "tailscale", label: "Tailscale" },
  { value: "tor", label: "Tor" },
  { value: "sudoku", label: "Sudoku" },
  { value: "ssh", label: "SSH" },
  { value: "socks5", label: "SOCKS5" },
  { value: "http", label: "HTTP" },
];

const DEFAULT_PORTS: Record<ProtocolType, number> = {
  shadowsocks: 8388,
  shadowsocksr: 8388,
  vmess: 443,
  vless: 443,
  trojan: 443,
  hysteria: 443,
  hysteria2: 443,
  tuic: 443,
  wireguard: 51820,
  amneziawg: 51820,
  anytls: 443,
  shadowtls: 443,
  naive: 443,
  snell: 443,
  mieru: 443,
  trusttunnel: 443,
  masque: 443,
  tailscale: 443,
  tor: 9050,
  sudoku: 443,
  ssh: 22,
  socks5: 1080,
  http: 8080,
};

const PROTOCOLS_WITH_DEFAULT_TLS = new Set<ProtocolType>([
  "vless",
  "trojan",
  "hysteria",
  "hysteria2",
  "tuic",
  "anytls",
  "shadowtls",
  "naive",
  "trusttunnel",
]);

const TLS_FORCED_PROTOCOLS = new Set<ProtocolType>([
  "trojan",
  "hysteria",
  "hysteria2",
  "tuic",
  "anytls",
  "shadowtls",
  "naive",
]);

const TLS_UNSUPPORTED_PROTOCOLS = new Set<ProtocolType>([
  "shadowsocks",
  "shadowsocksr",
  "wireguard",
  "amneziawg",
  "masque",
  "tailscale",
  "tor",
  "ssh",
  "snell",
  "mieru",
  "sudoku",
]);

function optInt(val: string): number | null {
  const trimmed = val.trim();
  if (!trimmed) return null;
  const n = Number(trimmed);
  return Number.isFinite(n) ? Math.trunc(n) : null;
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

export const AddNodeModal: React.FC<AddNodeModalProps> = ({
  isOpen,
  onClose,
  onSuccess,
  editNode,
  existingNodes = [],
}) => {
  const { t } = useTranslation();
  const isEditing = Boolean(editNode);

  const [tab, setTab] = useState<"quick" | "manual">("quick");
  const [shareUri, setShareUri] = useState<string>("");
  const [loading, setLoading] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [showAdvanced, setShowAdvanced] = useState<boolean>(false);

  // Core Node Fields
  const [name, setName] = useState<string>("");
  const [protocol, setProtocol] = useState<ProtocolType>("shadowsocks");
  const [server, setServer] = useState<string>("");
  const [port, setPort] = useState<string>("8388");

  // Common Auth / Secret Fields
  const [password, setPassword] = useState<string>("");
  const [username, setUsername] = useState<string>("");

  // Shadowsocks / SSR
  const [ssMethod, setSsMethod] = useState<string>("chacha20-ietf-poly1305");
  const [ssPlugin, setSsPlugin] = useState<string>("");
  const [ssPluginOpts, setSsPluginOpts] = useState<string>("");
  const [ssrProtocol, setSsrProtocol] = useState<string>("origin");
  const [ssrProtocolParam, setSsrProtocolParam] = useState<string>("");
  const [ssrObfs, setSsrObfs] = useState<string>("plain");
  const [ssrObfsParam, setSsrObfsParam] = useState<string>("");

  // VMess / VLESS
  const [vmessAlterId, setVmessAlterId] = useState<string>("0");
  const [vmessSecurity, setVmessSecurity] = useState<string>("auto");
  const [vlessFlow, setVlessFlow] = useState<string>("");

  // Hysteria v1 & v2
  const [hyProtocol, setHyProtocol] = useState<string>("udp");
  const [upMbps, setUpMbps] = useState<string>("");
  const [downMbps, setDownMbps] = useState<string>("");
  const [hyObfs, setHyObfs] = useState<string>("");
  const [hyObfsPassword, setHyObfsPassword] = useState<string>("");
  const [hyPorts, setHyPorts] = useState<string>("");
  const [hyHopInterval, setHyHopInterval] = useState<string>("");

  // TUIC
  const [tuicCongestion, setTuicCongestion] = useState<string>("bbr");
  const [tuicUdpMode, setTuicUdpMode] = useState<string>("native");
  const [tuicZeroRtt, setTuicZeroRtt] = useState<boolean>(false);

  // WireGuard / AmneziaWG / MASQUE
  const [wgPublicKey, setWgPublicKey] = useState<string>("");
  const [wgPresharedKey, setWgPresharedKey] = useState<string>("");
  const [wgLocalAddress, setWgLocalAddress] = useState<string>("10.0.0.2/32");
  const [wgMtu, setWgMtu] = useState<string>("1420");
  const [awgJc, setAwgJc] = useState<string>("");
  const [awgJmin, setAwgJmin] = useState<string>("");
  const [awgJmax, setAwgJmax] = useState<string>("");
  const [awgS1, setAwgS1] = useState<string>("");
  const [awgS2, setAwgS2] = useState<string>("");
  const [awgH1, setAwgH1] = useState<string>("");
  const [awgH2, setAwgH2] = useState<string>("");
  const [awgH3, setAwgH3] = useState<string>("");
  const [awgH4, setAwgH4] = useState<string>("");
  const [masqueCongestion, setMasqueCongestion] = useState<string>("");

  // AnyTLS / ShadowTLS / Naive / Snell / Mieru / SSH
  const [anytlsCheckInterval, setAnytlsCheckInterval] = useState<string>("");
  const [anytlsTimeout, setAnytlsTimeout] = useState<string>("");
  const [anytlsMinIdle, setAnytlsMinIdle] = useState<string>("");
  const [shadowtlsVersion, setShadowtlsVersion] = useState<string>("3");
  const [shadowtlsInnerProto, setShadowtlsInnerProto] = useState<string>("shadowsocks");
  const [shadowtlsInnerMethod, setShadowtlsInnerMethod] = useState<string>("aes-256-gcm");
  const [shadowtlsInnerPass, setShadowtlsInnerPass] = useState<string>("");
  const [naiveQuic, setNaiveQuic] = useState<boolean>(false);
  const [snellVersion, setSnellVersion] = useState<string>("4");
  const [snellObfsMode, setSnellObfsMode] = useState<string>("");
  const [snellObfsHost, setSnellObfsHost] = useState<string>("");
  const [mieruTransport, setMieruTransport] = useState<string>("TCP");
  const [mieruPortRange, setMieruPortRange] = useState<string>("");
  const [mieruMux, setMieruMux] = useState<string>("MULTIPLEXING_LOW");
  const [sshPrivateKey, setSshPrivateKey] = useState<string>("");
  const [sshPassphrase, setSshPassphrase] = useState<string>("");

  // TrustTunnel / Tailscale / Tor / Sudoku
  const [trustQuic, setTrustQuic] = useState<boolean>(true);
  const [trustHealthCheck, setTrustHealthCheck] = useState<boolean>(true);
  const [tsControlUrl, setTsControlUrl] = useState<string>("");
  const [tsExitNode, setTsExitNode] = useState<string>("");
  const [tsEphemeral, setTsEphemeral] = useState<boolean>(false);
  const [tsAcceptRoutes, setTsAcceptRoutes] = useState<boolean>(true);
  const [torExecPath, setTorExecPath] = useState<string>("");
  const [torExtraArgs, setTorExtraArgs] = useState<string>("");
  const [sudokuAead, setSudokuAead] = useState<string>("chacha20-poly1305");
  const [sudokuPadMin, setSudokuPadMin] = useState<string>("");
  const [sudokuPadMax, setSudokuPadMax] = useState<string>("");
  const [sudokuTableType, setSudokuTableType] = useState<string>("");

  // Advanced: TLS / REALITY / Fragment
  const [enableTls, setEnableTls] = useState<boolean>(false);
  const [sni, setSni] = useState<string>("");
  const [tlsFingerprint, setTlsFingerprint] = useState<string>("");
  const [tlsInsecure, setTlsInsecure] = useState<boolean>(false);
  const [tlsFragment, setTlsFragment] = useState<boolean>(false);
  const [realityPubKey, setRealityPubKey] = useState<string>("");
  const [realityShortId, setRealityShortId] = useState<string>("");
  const [realitySupportPq, setRealitySupportPq] = useState<boolean>(false);
  const [hy2DisableMtuDiscovery, setHy2DisableMtuDiscovery] = useState<boolean>(false);
  const [ipv4OnlyEgress, setIpv4OnlyEgress] = useState<boolean>(false);

  // Advanced: Transport
  const [transportType, setTransportType] = useState<"none" | TransportKind>("none");
  const [transHost, setTransHost] = useState<string>("");
  const [transPath, setTransPath] = useState<string>("");
  const [transServiceName, setTransServiceName] = useState<string>("");
  const [xhttpMode, setXhttpMode] = useState<string>("auto");
  const [mkcpSeed, setMkcpSeed] = useState<string>("");
  const [mkcpHeader, setMkcpHeader] = useState<string>("none");

  // Advanced: Multiplex & Chain
  const [muxEnabled, setMuxEnabled] = useState<boolean>(false);
  const [muxProtocol, setMuxProtocol] = useState<string>("h2mux");
  const [muxPadding, setMuxPadding] = useState<boolean>(false);
  const [dialerProxy, setDialerProxy] = useState<string>("");

  useEffect(() => {
    if (!isOpen) return;
    setErrorMsg(null);

    // Always reset all form fields before either creating a new node or editing a different node (F-01)
    setShareUri("");
    setShowAdvanced(false);
    setName("");
    setProtocol("shadowsocks");
    setServer("");
    setPort("8388");
    setPassword("");
    setUsername("");
    setSsMethod("chacha20-ietf-poly1305");
    setSsPlugin("");
    setSsPluginOpts("");
    setSsrProtocol("origin");
    setSsrProtocolParam("");
    setSsrObfs("plain");
    setSsrObfsParam("");
    setVmessAlterId("0");
    setVmessSecurity("auto");
    setVlessFlow("");
    setHyProtocol("udp");
    setUpMbps("");
    setDownMbps("");
    setHyObfs("");
    setHyObfsPassword("");
    setHyPorts("");
    setHyHopInterval("");
    setHy2DisableMtuDiscovery(false);
    setTuicCongestion("bbr");
    setTuicUdpMode("native");
    setTuicZeroRtt(false);
    setWgPublicKey("");
    setWgPresharedKey("");
    setWgLocalAddress("10.0.0.2/32");
    setWgMtu("1420");
    setAwgJc("");
    setAwgJmin("");
    setAwgJmax("");
    setAwgS1("");
    setAwgS2("");
    setAwgH1("");
    setAwgH2("");
    setAwgH3("");
    setAwgH4("");
    setMasqueCongestion("");
    setAnytlsCheckInterval("");
    setAnytlsTimeout("");
    setAnytlsMinIdle("");
    setShadowtlsVersion("3");
    setShadowtlsInnerProto("shadowsocks");
    setShadowtlsInnerMethod("aes-256-gcm");
    setShadowtlsInnerPass("");
    setNaiveQuic(false);
    setSnellVersion("4");
    setSnellObfsMode("");
    setSnellObfsHost("");
    setMieruTransport("TCP");
    setMieruPortRange("");
    setMieruMux("MULTIPLEXING_LOW");
    setSshPrivateKey("");
    setSshPassphrase("");
    setTrustQuic(true);
    setTrustHealthCheck(true);
    setTsControlUrl("");
    setTsExitNode("");
    setTsEphemeral(false);
    setTsAcceptRoutes(true);
    setTorExecPath("");
    setTorExtraArgs("");
    setSudokuAead("chacha20-poly1305");
    setSudokuPadMin("");
    setSudokuPadMax("");
    setSudokuTableType("");
    setEnableTls(false);
    setSni("");
    setTlsFingerprint("");
    setTlsInsecure(false);
    setTlsFragment(false);
    setRealityPubKey("");
    setRealityShortId("");
    setRealitySupportPq(false);
    setIpv4OnlyEgress(false);
    setTransportType("none");
    setTransHost("");
    setTransPath("");
    setTransServiceName("");
    setXhttpMode("auto");
    setMkcpSeed("");
    setMkcpHeader("none");
    setMuxEnabled(false);
    setMuxProtocol("h2mux");
    setMuxPadding(false);
    setDialerProxy("");

    if (!editNode) {
      setTab("quick");
      return;
    }

    // Prefill from editNode
    setTab("manual");
    setName(editNode.name);
    setProtocol(editNode.protocol);
    setServer(editNode.server);
    setPort(String(editNode.port));
    setDialerProxy(editNode.dialer_proxy ?? "");
    setIpv4OnlyEgress(Boolean(editNode.ipv4_only_egress));

    const s = editNode.settings;
    setPassword("");
    setUsername("");
    switch (s.kind) {
      case "shadowsocks":
        setSsMethod(s.method);
        setPassword(s.password);
        setSsPlugin(s.plugin ?? "");
        setSsPluginOpts(s.plugin_opts ?? "");
        break;
      case "shadowsocksr":
        setSsMethod(s.method);
        setPassword(s.password);
        setSsrProtocol(s.protocol);
        setSsrProtocolParam(s.protocol_param ?? "");
        setSsrObfs(s.obfs);
        setSsrObfsParam(s.obfs_param ?? "");
        break;
      case "vmess":
        setPassword(s.uuid);
        setVmessAlterId(String(s.alter_id));
        setVmessSecurity(s.security);
        break;
      case "vless":
        setPassword(s.uuid);
        setVlessFlow(s.flow ?? "");
        break;
      case "trojan":
        setPassword(s.password);
        break;
      case "hysteria":
        setPassword(s.auth_str ?? "");
        setHyProtocol(s.protocol ?? "udp");
        setUpMbps(String(s.up_mbps));
        setDownMbps(String(s.down_mbps));
        setHyObfs(s.obfs ?? "");
        break;
      case "hysteria2":
        setPassword(s.password);
        setUpMbps(s.up_mbps !== null ? String(s.up_mbps) : "");
        setDownMbps(s.down_mbps !== null ? String(s.down_mbps) : "");
        setHyObfs(s.obfs_type ?? "");
        setHyObfsPassword(s.obfs_password ?? "");
        setHyPorts(s.ports ?? "");
        setHyHopInterval(s.hop_interval !== null ? String(s.hop_interval) : "");
        setHy2DisableMtuDiscovery(Boolean(s.disable_mtu_discovery));
        break;
      case "tuic":
        setUsername(s.uuid);
        setPassword(s.password);
        setTuicCongestion(s.congestion_control ?? "bbr");
        setTuicUdpMode(s.udp_relay_mode ?? "native");
        setTuicZeroRtt(Boolean(s.zero_rtt_handshake));
        break;
      case "wireguard":
        setPassword(s.private_key);
        setWgPublicKey(s.public_key);
        setWgPresharedKey(s.preshared_key ?? "");
        setWgLocalAddress(s.local_address.join(", "));
        setWgMtu(s.mtu !== null ? String(s.mtu) : "1420");
        break;
      case "amneziawg":
        setPassword(s.private_key);
        setWgPublicKey(s.public_key);
        setWgPresharedKey(s.preshared_key ?? "");
        setWgLocalAddress(s.local_address.join(", "));
        setWgMtu(s.mtu !== null ? String(s.mtu) : "1420");
        setAwgJc(s.jc !== null ? String(s.jc) : "");
        setAwgJmin(s.jmin !== null ? String(s.jmin) : "");
        setAwgJmax(s.jmax !== null ? String(s.jmax) : "");
        setAwgS1(s.s1 !== null ? String(s.s1) : "");
        setAwgS2(s.s2 !== null ? String(s.s2) : "");
        setAwgH1(s.h1 !== null ? String(s.h1) : "");
        setAwgH2(s.h2 !== null ? String(s.h2) : "");
        setAwgH3(s.h3 !== null ? String(s.h3) : "");
        setAwgH4(s.h4 !== null ? String(s.h4) : "");
        break;
      case "anytls":
        setPassword(s.password);
        setAnytlsCheckInterval(s.idle_session_check_interval ?? "");
        setAnytlsTimeout(s.idle_session_timeout ?? "");
        setAnytlsMinIdle(s.min_idle_session !== null ? String(s.min_idle_session) : "");
        break;
      case "shadowtls":
        setShadowtlsVersion(String(s.version));
        setPassword(s.password);
        setShadowtlsInnerProto(s.inner_protocol ?? "shadowsocks");
        setShadowtlsInnerMethod(s.inner_method ?? "aes-256-gcm");
        setShadowtlsInnerPass(s.inner_password ?? "");
        break;
      case "naive":
        setUsername(s.username);
        setPassword(s.password);
        setNaiveQuic(s.quic);
        break;
      case "snell":
        setPassword(s.psk);
        setSnellVersion(String(s.version));
        setSnellObfsMode(s.obfs_mode ?? "");
        setSnellObfsHost(s.obfs_host ?? "");
        break;
      case "mieru":
        setUsername(s.username);
        setPassword(s.password);
        setMieruTransport(s.transport || "TCP");
        setMieruPortRange(s.port_range ?? "");
        setMieruMux(s.multiplexing ?? "MULTIPLEXING_LOW");
        break;
      case "ssh":
        setUsername(s.user);
        setPassword(s.password ?? "");
        setSshPrivateKey(s.private_key ?? "");
        setSshPassphrase(s.private_key_passphrase ?? "");
        break;
      case "socks5":
        setUsername(s.username ?? "");
        setPassword(s.password ?? "");
        break;
      case "http":
        setUsername(s.username ?? "");
        setPassword(s.password ?? "");
        break;
      case "trusttunnel":
        setUsername(s.username);
        setPassword(s.password);
        setTrustQuic(s.quic);
        setTrustHealthCheck(s.health_check ?? true);
        break;
      case "masque":
        setPassword(s.private_key);
        setWgPublicKey(s.public_key);
        setWgLocalAddress(s.local_address.join(", "));
        setWgMtu(s.mtu !== null ? String(s.mtu) : "1280");
        setMasqueCongestion(s.congestion_control ?? "");
        break;
      case "tailscale":
        setPassword(s.auth_key ?? "");
        setTsControlUrl(s.control_url ?? "");
        setTsEphemeral(s.ephemeral);
        setTsExitNode(s.exit_node ?? "");
        setTsAcceptRoutes(s.accept_routes);
        break;
      case "tor":
        setTorExecPath(s.executable_path ?? "");
        setTorExtraArgs(s.extra_args.join(" "));
        break;
      case "sudoku":
        setPassword(s.key);
        setSudokuAead(s.aead_method ?? "chacha20-poly1305");
        setSudokuPadMin(s.padding_min !== null ? String(s.padding_min) : "");
        setSudokuPadMax(s.padding_max !== null ? String(s.padding_max) : "");
        setSudokuTableType(s.table_type ?? "");
        break;
    }

    // TLS
    const tls = editNode.tls;
    setEnableTls(Boolean(tls?.enabled));
    setSni(tls?.server_name ?? "");
    setTlsFingerprint(tls?.fingerprint ?? "");
    setTlsInsecure(Boolean(tls?.insecure));
    setTlsFragment(Boolean(tls?.fragment));
    setRealityPubKey(tls?.reality?.public_key ?? "");
    setRealityShortId(tls?.reality?.short_id ?? "");
    setRealitySupportPq(Boolean(tls?.reality?.support_x25519mlkem768));

    // Transport
    const tr = editNode.transport;
    if (!tr) {
      setTransportType("none");
      setTransHost("");
      setTransPath("");
      setTransServiceName("");
      setXhttpMode("auto");
      setMkcpSeed("");
      setMkcpHeader("none");
    } else {
      setTransportType(tr.type);
      switch (tr.type) {
        case "tcp":
          setTransHost(tr.http_host.join(", "));
          setTransPath(tr.http_path ?? "");
          break;
        case "ws":
          setTransPath(tr.path);
          setTransHost(tr.host ?? "");
          break;
        case "grpc":
          setTransServiceName(tr.service_name);
          setTransHost(tr.authority ?? "");
          break;
        case "http":
          setTransHost(tr.host.join(", "));
          setTransPath(tr.path);
          break;
        case "httpupgrade":
          setTransHost(tr.host ?? "");
          setTransPath(tr.path);
          break;
        case "xhttp":
          setTransHost(tr.host ?? "");
          setTransPath(tr.path);
          setXhttpMode(tr.mode ?? "auto");
          break;
        case "mkcp":
          setMkcpSeed(tr.seed ?? "");
          setMkcpHeader(tr.header_type ?? "none");
          break;
        case "quic":
          break;
      }
    }

    // Multiplex
    const mux = editNode.multiplex;
    setMuxEnabled(Boolean(mux?.enabled));
    setMuxProtocol(mux?.protocol || "h2mux");
    setMuxPadding(Boolean(mux?.padding));

    setShowAdvanced(Boolean(editNode.transport || editNode.multiplex || editNode.dialer_proxy || editNode.tls?.reality));
  }, [isOpen, editNode]);

  if (!isOpen) return null;

  const handleProtocolChange = (nextProto: ProtocolType) => {
    setProtocol(nextProto);
    if (!isEditing) {
      setPort(String(DEFAULT_PORTS[nextProto] ?? 443));
      if (nextProto === "tor" && !server) setServer("127.0.0.1");
      if (nextProto === "tailscale" && !server) setServer("controlplane.tailscale.com");
    }
    setEnableTls(PROTOCOLS_WITH_DEFAULT_TLS.has(nextProto));
    setErrorMsg(null);
  };

  const handleQuickImport = async () => {
    const trimmed = shareUri.trim();
    if (!trimmed) return;
    setLoading(true);
    setErrorMsg(null);
    try {
      const parsed = await parseLink(trimmed);
      const saved = await upsertNode(parsed);
      onSuccess(saved);
      onClose();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setLoading(false);
    }
  };

  const buildProtocolSettings = (secret: string): ProtocolConfig | null => {
    const localAddrs = wgLocalAddress
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const effectiveAddrs = localAddrs.length > 0 ? localAddrs : ["10.0.0.2/32"];

    switch (protocol) {
      case "shadowsocks":
        if (!secret) {
          setErrorMsg(t("proxies.secretRequired"));
          return null;
        }
        return {
          kind: "shadowsocks",
          method: ssMethod,
          password: secret,
          plugin: ssPlugin.trim() || null,
          plugin_opts: ssPluginOpts.trim() || null,
          uot: null,
        };
      case "shadowsocksr":
        if (!secret) {
          setErrorMsg(t("proxies.secretRequired"));
          return null;
        }
        return {
          kind: "shadowsocksr",
          method: ssMethod,
          password: secret,
          protocol: ssrProtocol.trim() || "origin",
          protocol_param: ssrProtocolParam.trim() || null,
          obfs: ssrObfs.trim() || "plain",
          obfs_param: ssrObfsParam.trim() || null,
        };
      case "vless":
        if (!secret) {
          setErrorMsg(t("proxies.uuidRequired"));
          return null;
        }
        return {
          kind: "vless",
          uuid: secret,
          flow: vlessFlow.trim() || null,
          encryption: "none",
          packet_encoding: null,
        };
      case "vmess":
        if (!secret) {
          setErrorMsg(t("proxies.uuidRequired"));
          return null;
        }
        return {
          kind: "vmess",
          uuid: secret,
          alter_id: optInt(vmessAlterId) ?? 0,
          security: vmessSecurity || "auto",
          global_padding: null,
          authenticated_length: null,
          packet_encoding: null,
        };
      case "trojan":
        if (!secret) {
          setErrorMsg(t("proxies.secretRequired"));
          return null;
        }
        return { kind: "trojan", password: secret };
      case "hysteria":
        return {
          kind: "hysteria",
          auth_str: secret || null,
          protocol: hyProtocol || "udp",
          up_mbps: optInt(upMbps) ?? 50,
          down_mbps: optInt(downMbps) ?? 100,
          obfs: hyObfs.trim() || null,
          recv_window_conn: null,
          recv_window: null,
          disable_mtu_discovery: null,
        };
      case "hysteria2":
        if (!secret) {
          setErrorMsg(t("proxies.secretRequired"));
          return null;
        }
        return {
          kind: "hysteria2",
          password: secret,
          up_mbps: optInt(upMbps),
          down_mbps: optInt(downMbps),
          obfs_type: hyObfs.trim() || null,
          obfs_password: hyObfsPassword.trim() || null,
          ports: hyPorts.trim() || null,
          hop_interval: optInt(hyHopInterval),
          disable_mtu_discovery: hy2DisableMtuDiscovery
            ? true
            : editNode?.settings.kind === "hysteria2" &&
                editNode.settings.disable_mtu_discovery === true
              ? false
              : null,
        };
      case "tuic":
        if (!username.trim() || !secret) {
          setErrorMsg(t("proxies.tuicAuthRequired"));
          return null;
        }
        return {
          kind: "tuic",
          uuid: username.trim(),
          password: secret,
          congestion_control: tuicCongestion || "bbr",
          udp_relay_mode: tuicUdpMode || "native",
          zero_rtt_handshake: tuicZeroRtt,
          heartbeat: null,
        };
      case "wireguard":
        if (!secret || !wgPublicKey.trim()) {
          setErrorMsg(t("proxies.wgKeyRequired"));
          return null;
        }
        return {
          kind: "wireguard",
          private_key: secret,
          public_key: wgPublicKey.trim(),
          preshared_key: wgPresharedKey.trim() || null,
          local_address: effectiveAddrs,
          reserved: null,
          mtu: optInt(wgMtu) ?? 1420,
          workers: null,
          persistent_keepalive: null,
        };
      case "amneziawg":
        if (!secret || !wgPublicKey.trim()) {
          setErrorMsg(t("proxies.wgKeyRequired"));
          return null;
        }
        return {
          kind: "amneziawg",
          private_key: secret,
          public_key: wgPublicKey.trim(),
          preshared_key: wgPresharedKey.trim() || null,
          local_address: effectiveAddrs,
          reserved: null,
          mtu: optInt(wgMtu) ?? 1420,
          persistent_keepalive: null,
          jc: optInt(awgJc),
          jmin: optInt(awgJmin),
          jmax: optInt(awgJmax),
          s1: optInt(awgS1),
          s2: optInt(awgS2),
          h1: optInt(awgH1),
          h2: optInt(awgH2),
          h3: optInt(awgH3),
          h4: optInt(awgH4),
        };
      case "anytls":
        if (!secret) {
          setErrorMsg(t("proxies.secretRequired"));
          return null;
        }
        return {
          kind: "anytls",
          password: secret,
          idle_session_check_interval: anytlsCheckInterval.trim() || null,
          idle_session_timeout: anytlsTimeout.trim() || null,
          min_idle_session: optInt(anytlsMinIdle),
        };
      case "shadowtls":
        if (!secret) {
          setErrorMsg(t("proxies.secretRequired"));
          return null;
        }
        return {
          kind: "shadowtls",
          version: optInt(shadowtlsVersion) ?? 3,
          password: secret,
          inner_protocol: shadowtlsInnerProto.trim() || null,
          inner_method: shadowtlsInnerMethod.trim() || null,
          inner_password: shadowtlsInnerPass.trim() || null,
        };
      case "naive":
        if (!username.trim() || !secret) {
          setErrorMsg(t("proxies.secretRequired"));
          return null;
        }
        return {
          kind: "naive",
          username: username.trim(),
          password: secret,
          extra_headers: {},
          insecure_concurrency: null,
          quic: naiveQuic,
        };
      case "snell":
        if (!secret) {
          setErrorMsg(t("proxies.secretRequired"));
          return null;
        }
        return {
          kind: "snell",
          psk: secret,
          version: optInt(snellVersion) ?? 4,
          obfs_mode: snellObfsMode.trim() || null,
          obfs_host: snellObfsHost.trim() || null,
        };
      case "mieru":
        if (!username.trim() || !secret) {
          setErrorMsg(t("proxies.secretRequired"));
          return null;
        }
        return {
          kind: "mieru",
          username: username.trim(),
          password: secret,
          transport: mieruTransport || "TCP",
          port_range: mieruPortRange.trim() || null,
          multiplexing: mieruMux.trim() || null,
        };
      case "ssh":
        if (!username.trim()) {
          setErrorMsg(t("proxies.secretRequired"));
          return null;
        }
        return {
          kind: "ssh",
          user: username.trim(),
          password: secret || null,
          private_key: sshPrivateKey.trim() || null,
          private_key_passphrase: sshPassphrase.trim() || null,
          host_key: [],
          host_key_algorithms: [],
          client_version: null,
        };
      case "socks5":
        return {
          kind: "socks5",
          username: username.trim() || null,
          password: secret || null,
          udp: true,
        };
      case "http":
        return {
          kind: "http",
          username: username.trim() || null,
          password: secret || null,
          headers: {},
        };
      case "trusttunnel":
        return {
          kind: "trusttunnel",
          username: username.trim(),
          password: secret,
          quic: trustQuic,
          health_check: trustHealthCheck,
        };
      case "masque":
        if (!secret || !wgPublicKey.trim()) {
          setErrorMsg(t("proxies.wgKeyRequired"));
          return null;
        }
        return {
          kind: "masque",
          private_key: secret,
          public_key: wgPublicKey.trim(),
          local_address: effectiveAddrs,
          mtu: optInt(wgMtu) ?? 1280,
          congestion_control: masqueCongestion.trim() || null,
        };
      case "tailscale":
        return {
          kind: "tailscale",
          auth_key: secret || null,
          control_url: tsControlUrl.trim() || null,
          ephemeral: tsEphemeral,
          exit_node: tsExitNode.trim() || null,
          accept_routes: tsAcceptRoutes,
        };
      case "tor":
        return {
          kind: "tor",
          executable_path: torExecPath.trim() || null,
          extra_args: torExtraArgs
            .split(/\s+/)
            .map((a) => a.trim())
            .filter(Boolean),
          torrc: {},
        };
      case "sudoku":
        if (!secret) {
          setErrorMsg(t("proxies.secretRequired"));
          return null;
        }
        return {
          kind: "sudoku",
          key: secret,
          aead_method: sudokuAead.trim() || null,
          padding_min: optInt(sudokuPadMin),
          padding_max: optInt(sudokuPadMax),
          table_type: sudokuTableType.trim() || null,
        };
    }
  };

  const buildTransport = (): TransportConfig | null => {
    if (transportType === "none") return null;
    const hosts = transHost
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    switch (transportType) {
      case "tcp":
        return {
          type: "tcp",
          header_type: hosts.length > 0 || transPath.trim() ? "http" : null,
          http_host: hosts,
          http_path: transPath.trim() || null,
        };
      case "ws":
        return {
          type: "ws",
          path: transPath.trim() || "/",
          host: transHost.trim() || null,
          headers: {},
          max_early_data: null,
          early_data_header_name: null,
        };
      case "grpc":
        return {
          type: "grpc",
          service_name: transServiceName.trim() || "GunService",
          multi_mode: false,
          authority: transHost.trim() || null,
        };
      case "http":
        return {
          type: "http",
          host: hosts,
          path: transPath.trim() || "/",
          method: null,
          headers: {},
        };
      case "httpupgrade":
        return {
          type: "httpupgrade",
          host: transHost.trim() || null,
          path: transPath.trim() || "/",
          headers: {},
        };
      case "xhttp":
        return {
          type: "xhttp",
          host: transHost.trim() || null,
          path: transPath.trim() || "/",
          mode: xhttpMode.trim() || "auto",
          extra: null,
        };
      case "mkcp":
        return {
          type: "mkcp",
          seed: mkcpSeed.trim() || null,
          header_type: mkcpHeader.trim() || null,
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
    }
  };

  const buildTls = (cleanServer: string): TlsConfig | null => {
    if (TLS_UNSUPPORTED_PROTOCOLS.has(protocol)) return null;
    const forced = TLS_FORCED_PROTOCOLS.has(protocol);
    if (!forced && !enableTls) return null;

    const hasReality = Boolean(realityPubKey.trim());
    return {
      enabled: true,
      server_name: sni.trim() || cleanServer || null,
      insecure: tlsInsecure,
      alpn: [],
      fingerprint: tlsFingerprint.trim() || null,
      reality: hasReality
        ? {
            public_key: realityPubKey.trim(),
            short_id: realityShortId.trim(),
            spider_x: null,
            support_x25519mlkem768: realitySupportPq
              ? true
              : editNode?.tls?.reality?.support_x25519mlkem768 === true
                ? false
                : null,
          }
        : null,
      ech_config: null,
      fragment: tlsFragment ? true : null,
    };
  };

  const handleManualSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanServer = server.trim();
    const parsedPort = Number(port);
    if (
      !cleanServer ||
      !Number.isInteger(parsedPort) ||
      parsedPort < 1 ||
      parsedPort > 65535
    ) {
      setErrorMsg(t("proxies.invalidServerPort"));
      return;
    }
    const builtSettings = buildProtocolSettings(password.trim());
    if (!builtSettings) return;
    const settings = mergeEditedProtocolSettings(editNode?.settings, builtSettings);

    const resolvedTls = mergeEditedTls(editNode?.tls, buildTls(cleanServer));
    const resolvedTransport = mergeEditedTransport(editNode?.transport, buildTransport());
    const resolvedMux: MultiplexConfig | null = mergeEditedMultiplex(
      editNode?.multiplex,
      muxEnabled
        ? {
            enabled: true,
            protocol: muxProtocol || "h2mux",
            max_connections: null,
            min_streams: null,
            padding: muxPadding,
            brutal_up_mbps: null,
            brutal_down_mbps: null,
          }
        : null
    );

    setLoading(true);
    setErrorMsg(null);
    try {
      const node: ProxyNode = {
        id: editNode?.id ?? `node-${Date.now()}`,
        name: name.trim() || `${protocol.toUpperCase()}-${cleanServer}`,
        server: cleanServer,
        port: parsedPort,
        protocol,
        settings,
        tls: resolvedTls,
        transport: resolvedTransport,
        multiplex: resolvedMux,
        subscription_id: editNode?.subscription_id ?? null,
        group_id: editNode?.group_id ?? null,
        latency: editNode?.latency ?? null,
        dialer_proxy: dialerProxy.trim() || null,
        preferred_core: editNode?.preferred_core ?? null,
        sort_order: editNode?.sort_order ?? 0,
        ipv4_only_egress: ipv4OnlyEgress ? true : null,
      };
      const saved = await upsertNode(node);
      onSuccess(saved);
      onClose();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setLoading(false);
    }
  };

  const showUsername =
    protocol === "tuic" ||
    protocol === "socks5" ||
    protocol === "http" ||
    protocol === "naive" ||
    protocol === "mieru" ||
    protocol === "ssh" ||
    protocol === "trusttunnel";

  const showSecret = protocol !== "tor";

  const secretLabel = (() => {
    if (protocol === "vless" || protocol === "vmess") return "UUID";
    if (protocol === "wireguard" || protocol === "amneziawg" || protocol === "masque") {
      return t("proxies.privateKey");
    }
    if (protocol === "snell") return "PSK";
    if (protocol === "sudoku") return "Sudoku Key";
    if (protocol === "tailscale") return "Auth Key (Optional)";
    if (protocol === "socks5" || protocol === "http" || protocol === "ssh" || protocol === "hysteria") {
      return t("proxies.passwordOptional");
    }
    return t("proxies.passwordLabel");
  })();

  const chainCandidates = existingNodes.filter((n) => n.id !== editNode?.id);

  const isQuickMode = !isEditing && tab === "quick";

  return (
    <MobileSheet
      isOpen={isOpen}
      onClose={onClose}
      title={isEditing ? t("proxies.editNode") : t("proxies.addNode")}
      icon={
        isEditing ? (
          <Pencil className="w-4 h-4 text-primary" aria-hidden="true" />
        ) : undefined
      }
      size="lg"
      fullHeightOnMobile
      bodyClassName="p-0"
      footer={
        <div className="flex items-center justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="min-h-[44px] md:min-h-[36px] px-4 py-2 rounded-xl text-xs font-medium text-muted-foreground hover:text-foreground hover:bg-secondary transition-colors"
          >
            {t("common.cancel")}
          </button>
          {isQuickMode ? (
            <button
              type="button"
              disabled={loading || !shareUri.trim()}
              onClick={handleQuickImport}
              className="min-h-[44px] md:min-h-[36px] px-4 py-2 rounded-xl text-xs font-medium bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50 transition-colors"
            >
              {loading ? t("common.loading") : t("common.add")}
            </button>
          ) : (
            <button
              type="submit"
              form="add-node-manual-form"
              disabled={loading}
              className="min-h-[44px] md:min-h-[36px] px-4 py-2 rounded-xl text-xs font-medium bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50 transition-colors"
            >
              {loading
                ? t("common.loading")
                : isEditing
                ? t("common.save")
                : t("common.add")}
            </button>
          )}
        </div>
      }
    >
      {/* Sticky Tab Switcher (hidden when editing existing node) */}
      {!isEditing && (
        <div className="sticky top-0 z-10 flex border-b border-border bg-card px-4 md:px-6 pt-1.5">
          <button
            type="button"
            onClick={() => {
              setTab("quick");
              setErrorMsg(null);
            }}
            className={`min-h-[40px] pb-2 pt-1.5 px-3 text-xs font-medium border-b-2 transition-all flex items-center gap-1.5 ${
              tab === "quick"
                ? "border-primary text-foreground"
                : "border-transparent text-muted-foreground hover:text-foreground"
            }`}
          >
            <Sparkles className="w-3.5 h-3.5 text-primary" />
            <span>Quick URI Import</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setTab("manual");
              setErrorMsg(null);
            }}
            className={`min-h-[40px] pb-2 pt-1.5 px-3 text-xs font-medium border-b-2 transition-all flex items-center gap-1.5 ${
              tab === "manual"
                ? "border-primary text-foreground"
                : "border-transparent text-muted-foreground hover:text-foreground"
            }`}
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Manual Entry</span>
          </button>
        </div>
      )}

      <div className="p-4 md:p-6">
        {errorMsg && (
          <div className="mb-4 p-3 rounded-xl bg-destructive/10 border border-destructive/20 text-destructive text-xs flex items-start gap-2">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <span className="break-all">{errorMsg}</span>
          </div>
        )}

        {isQuickMode ? (
          <div className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-muted-foreground mb-1.5">
                {t("proxies.manualImportTitle")}
              </label>
              <textarea
                rows={5}
                value={shareUri}
                onChange={(e) => setShareUri(e.target.value)}
                placeholder="vless://... or vmess://... or ss://..."
                className="w-full rounded-xl bg-secondary/50 border border-border p-3 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
              />
              <p className="text-[11px] text-muted-foreground mt-1.5">
                {t("proxies.manualImportHint")}
              </p>
            </div>
          </div>
        ) : (
          <form
            id="add-node-manual-form"
            onSubmit={handleManualSubmit}
            className="space-y-3.5"
          >
              <div>
                <label className="block text-xs font-medium text-muted-foreground mb-1">
                  Node Name
                </label>
                <input
                  type="text"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="e.g. Hong Kong 01"
                  className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs focus:outline-none focus:ring-1 focus:ring-primary"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-muted-foreground mb-1">
                    {t("proxies.protocol")}
                  </label>
                  <select
                    value={protocol}
                    onChange={(e) => handleProtocolChange(e.target.value as ProtocolType)}
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs focus:outline-none focus:ring-1 focus:ring-primary"
                  >
                    {ALL_PROTOCOLS.map((p) => (
                      <option key={p.value} value={p.value}>
                        {p.label}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-muted-foreground mb-1">
                    {t("proxies.port")}
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    value={port}
                    onChange={(e) => setPort(e.target.value)}
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-muted-foreground mb-1">
                  {t("proxies.server")}
                </label>
                <input
                  type="text"
                  required
                  value={server}
                  onChange={(e) => setServer(e.target.value)}
                  placeholder="domain or IP address"
                  className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs focus:outline-none focus:ring-1 focus:ring-primary"
                />
              </div>

              {/* Shadowsocks / SSR Cipher */}
              {(protocol === "shadowsocks" || protocol === "shadowsocksr") && (
                <div>
                  <label className="block text-xs font-medium text-muted-foreground mb-1">
                    {t("proxies.cipherMethod")}
                  </label>
                  <select
                    value={ssMethod}
                    onChange={(e) => setSsMethod(e.target.value)}
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs focus:outline-none focus:ring-1 focus:ring-primary"
                  >
                    <option value="chacha20-ietf-poly1305">chacha20-ietf-poly1305</option>
                    <option value="aes-256-gcm">aes-256-gcm</option>
                    <option value="aes-128-gcm">aes-128-gcm</option>
                    <option value="2022-blake3-aes-128-gcm">2022-blake3-aes-128-gcm</option>
                    <option value="2022-blake3-aes-256-gcm">2022-blake3-aes-256-gcm</option>
                    {![
                      "chacha20-ietf-poly1305",
                      "aes-256-gcm",
                      "aes-128-gcm",
                      "2022-blake3-aes-128-gcm",
                      "2022-blake3-aes-256-gcm",
                      "aes-256-cfb",
                      "rc4-md5",
                    ].includes(ssMethod) &&
                      ssMethod && <option value={ssMethod}>{ssMethod}</option>}
                    {protocol === "shadowsocksr" && (
                      <>
                        <option value="aes-256-cfb">aes-256-cfb</option>
                        <option value="rc4-md5">rc4-md5</option>
                      </>
                    )}
                  </select>
                </div>
              )}

              {protocol === "shadowsocks" && (
                <div className="grid grid-cols-2 gap-3">
                  <input
                    type="text"
                    value={ssPlugin}
                    onChange={(e) => setSsPlugin(e.target.value)}
                    placeholder="Plugin (e.g. obfs-local)"
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                  <input
                    type="text"
                    value={ssPluginOpts}
                    onChange={(e) => setSsPluginOpts(e.target.value)}
                    placeholder="Plugin opts"
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                </div>
              )}

              {protocol === "shadowsocksr" && (
                <div className="grid grid-cols-2 gap-3">
                  <input
                    type="text"
                    value={ssrProtocol}
                    onChange={(e) => setSsrProtocol(e.target.value)}
                    placeholder="SSR protocol (origin)"
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                  <input
                    type="text"
                    value={ssrProtocolParam}
                    onChange={(e) => setSsrProtocolParam(e.target.value)}
                    placeholder="Protocol param"
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                  <input
                    type="text"
                    value={ssrObfs}
                    onChange={(e) => setSsrObfs(e.target.value)}
                    placeholder="Obfs (plain)"
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                  <input
                    type="text"
                    value={ssrObfsParam}
                    onChange={(e) => setSsrObfsParam(e.target.value)}
                    placeholder="Obfs param"
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                </div>
              )}

              {showUsername && (
                <div>
                  <label className="block text-xs font-medium text-muted-foreground mb-1">
                    {protocol === "tuic"
                      ? "UUID"
                      : protocol === "socks5" || protocol === "http"
                      ? t("proxies.usernameOptional")
                      : "Username"}
                  </label>
                  <input
                    type="text"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder={
                      protocol === "tuic" ? "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" : ""
                    }
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                </div>
              )}

              {showSecret && (
                <div>
                  <label className="block text-xs font-medium text-muted-foreground mb-1">
                    {secretLabel}
                  </label>
                  <input
                    type="text"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={
                      protocol === "vless" || protocol === "vmess"
                        ? "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                        : "Enter secret or key"
                    }
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                </div>
              )}

              {/* VLESS Flow */}
              {protocol === "vless" && (
                <div>
                  <label className="block text-xs font-medium text-muted-foreground mb-1">
                    Flow (e.g. xtls-rprx-vision)
                  </label>
                  <input
                    type="text"
                    value={vlessFlow}
                    onChange={(e) => setVlessFlow(e.target.value)}
                    placeholder="xtls-rprx-vision (optional)"
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                </div>
              )}

              {/* VMess */}
              {protocol === "vmess" && (
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs font-medium text-muted-foreground mb-1">
                      Alter ID
                    </label>
                    <input
                      type="number"
                      value={vmessAlterId}
                      onChange={(e) => setVmessAlterId(e.target.value)}
                      className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-muted-foreground mb-1">
                      Security
                    </label>
                    <select
                      value={vmessSecurity}
                      onChange={(e) => setVmessSecurity(e.target.value)}
                      className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs focus:outline-none focus:ring-1 focus:ring-primary"
                    >
                      <option value="auto">auto</option>
                      <option value="aes-128-gcm">aes-128-gcm</option>
                      <option value="chacha20-poly1305">chacha20-poly1305</option>
                      <option value="none">none</option>
                    </select>
                  </div>
                </div>
              )}

              {/* Hysteria v1 */}
              {protocol === "hysteria" && (
                <div className="grid grid-cols-2 gap-3">
                  <select
                    value={hyProtocol}
                    onChange={(e) => setHyProtocol(e.target.value)}
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs focus:outline-none focus:ring-1 focus:ring-primary"
                  >
                    <option value="udp">udp</option>
                    <option value="wechat-video">wechat-video</option>
                    <option value="faketcp">faketcp</option>
                  </select>
                  <input
                    type="text"
                    value={hyObfs}
                    onChange={(e) => setHyObfs(e.target.value)}
                    placeholder="Obfs (optional)"
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                  <input
                    type="number"
                    value={upMbps}
                    onChange={(e) => setUpMbps(e.target.value)}
                    placeholder="Up Mbps (50)"
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                  <input
                    type="number"
                    value={downMbps}
                    onChange={(e) => setDownMbps(e.target.value)}
                    placeholder="Down Mbps (100)"
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                </div>
              )}

              {/* Hysteria 2 */}
              {protocol === "hysteria2" && (
                <div className="grid grid-cols-2 gap-3">
                  <input
                    type="text"
                    value={hyPorts}
                    onChange={(e) => setHyPorts(e.target.value)}
                    placeholder="Port hop (e.g. 20000-30000)"
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                  <input
                    type="number"
                    value={hyHopInterval}
                    onChange={(e) => setHyHopInterval(e.target.value)}
                    placeholder="Hop interval (s)"
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                  <input
                    type="text"
                    value={hyObfs}
                    onChange={(e) => setHyObfs(e.target.value)}
                    placeholder="Obfs type (salamander)"
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                  <input
                    type="text"
                    value={hyObfsPassword}
                    onChange={(e) => setHyObfsPassword(e.target.value)}
                    placeholder="Obfs password"
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                  <input
                    type="number"
                    value={upMbps}
                    onChange={(e) => setUpMbps(e.target.value)}
                    placeholder="Up Mbps (optional)"
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                  <input
                    type="number"
                    value={downMbps}
                    onChange={(e) => setDownMbps(e.target.value)}
                    placeholder="Down Mbps (optional)"
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                  <label className="col-span-2 flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={hy2DisableMtuDiscovery}
                      onChange={(e) => setHy2DisableMtuDiscovery(e.target.checked)}
                      className="rounded border-border text-primary focus:ring-0"
                    />
                    <span>Disable MTU Discovery (disable-mtu-discovery)</span>
                  </label>
                </div>
              )}

              {/* TUIC */}
              {protocol === "tuic" && (
                <div className="grid grid-cols-2 gap-3 items-center">
                  <select
                    value={tuicCongestion}
                    onChange={(e) => setTuicCongestion(e.target.value)}
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs focus:outline-none focus:ring-1 focus:ring-primary"
                  >
                    <option value="bbr">bbr</option>
                    <option value="cubic">cubic</option>
                    <option value="new_reno">new_reno</option>
                  </select>
                  <select
                    value={tuicUdpMode}
                    onChange={(e) => setTuicUdpMode(e.target.value)}
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs focus:outline-none focus:ring-1 focus:ring-primary"
                  >
                    <option value="native">native</option>
                    <option value="quic">quic</option>
                  </select>
                  <label className="col-span-2 flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={tuicZeroRtt}
                      onChange={(e) => setTuicZeroRtt(e.target.checked)}
                      className="rounded border-border text-primary focus:ring-0"
                    />
                    <span>0-RTT Handshake</span>
                  </label>
                </div>
              )}

              {/* WireGuard / AmneziaWG / MASQUE shared keys */}
              {(protocol === "wireguard" ||
                protocol === "amneziawg" ||
                protocol === "masque") && (
                <div className="space-y-3">
                  <div>
                    <label className="block text-xs font-medium text-muted-foreground mb-1">
                      {t("proxies.publicKey")}
                    </label>
                    <input
                      type="text"
                      value={wgPublicKey}
                      onChange={(e) => setWgPublicKey(e.target.value)}
                      placeholder="Base64 public key"
                      className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                    />
                  </div>
                  <div className="grid grid-cols-2 gap-3">
                    <input
                      type="text"
                      value={wgLocalAddress}
                      onChange={(e) => setWgLocalAddress(e.target.value)}
                      placeholder="Local CIDR (10.0.0.2/32)"
                      className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                    />
                    <input
                      type="number"
                      value={wgMtu}
                      onChange={(e) => setWgMtu(e.target.value)}
                      placeholder="MTU (1420)"
                      className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                    />
                  </div>
                  {protocol !== "masque" && (
                    <input
                      type="text"
                      value={wgPresharedKey}
                      onChange={(e) => setWgPresharedKey(e.target.value)}
                      placeholder="Preshared Key (optional)"
                      className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                    />
                  )}
                  {protocol === "masque" && (
                    <input
                      type="text"
                      value={masqueCongestion}
                      onChange={(e) => setMasqueCongestion(e.target.value)}
                      placeholder="Congestion control (optional)"
                      className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                    />
                  )}
                </div>
              )}

              {/* AmneziaWG obfuscation parameters */}
              {protocol === "amneziawg" && (
                <div className="p-3 rounded-xl bg-secondary/30 border border-border space-y-2">
                  <p className="text-[11px] font-semibold text-muted-foreground">
                    AmneziaWG Obfuscation (Jc / Jmin / Jmax / S1-S2 / H1-H4)
                  </p>
                  <div className="grid grid-cols-3 gap-2">
                    <input
                      type="number"
                      value={awgJc}
                      onChange={(e) => setAwgJc(e.target.value)}
                      placeholder="Jc"
                      className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                    />
                    <input
                      type="number"
                      value={awgJmin}
                      onChange={(e) => setAwgJmin(e.target.value)}
                      placeholder="Jmin"
                      className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                    />
                    <input
                      type="number"
                      value={awgJmax}
                      onChange={(e) => setAwgJmax(e.target.value)}
                      placeholder="Jmax"
                      className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                    />
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <input
                      type="number"
                      value={awgS1}
                      onChange={(e) => setAwgS1(e.target.value)}
                      placeholder="S1"
                      className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                    />
                    <input
                      type="number"
                      value={awgS2}
                      onChange={(e) => setAwgS2(e.target.value)}
                      placeholder="S2"
                      className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                    />
                  </div>
                  <div className="grid grid-cols-4 gap-2">
                    <input
                      type="number"
                      value={awgH1}
                      onChange={(e) => setAwgH1(e.target.value)}
                      placeholder="H1"
                      className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                    />
                    <input
                      type="number"
                      value={awgH2}
                      onChange={(e) => setAwgH2(e.target.value)}
                      placeholder="H2"
                      className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                    />
                    <input
                      type="number"
                      value={awgH3}
                      onChange={(e) => setAwgH3(e.target.value)}
                      placeholder="H3"
                      className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                    />
                    <input
                      type="number"
                      value={awgH4}
                      onChange={(e) => setAwgH4(e.target.value)}
                      placeholder="H4"
                      className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                    />
                  </div>
                </div>
              )}

              {/* AnyTLS */}
              {protocol === "anytls" && (
                <div className="grid grid-cols-3 gap-2">
                  <input
                    type="text"
                    value={anytlsCheckInterval}
                    onChange={(e) => setAnytlsCheckInterval(e.target.value)}
                    placeholder="Check (30s)"
                    className="rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono"
                  />
                  <input
                    type="text"
                    value={anytlsTimeout}
                    onChange={(e) => setAnytlsTimeout(e.target.value)}
                    placeholder="Timeout (30s)"
                    className="rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono"
                  />
                  <input
                    type="number"
                    value={anytlsMinIdle}
                    onChange={(e) => setAnytlsMinIdle(e.target.value)}
                    placeholder="Min idle"
                    className="rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono"
                  />
                </div>
              )}

              {/* ShadowTLS */}
              {protocol === "shadowtls" && (
                <div className="grid grid-cols-2 gap-3">
                  <select
                    value={shadowtlsVersion}
                    onChange={(e) => setShadowtlsVersion(e.target.value)}
                    className="rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs"
                  >
                    <option value="3">Version 3</option>
                    <option value="2">Version 2</option>
                    <option value="1">Version 1</option>
                  </select>
                  <input
                    type="text"
                    value={shadowtlsInnerProto}
                    onChange={(e) => setShadowtlsInnerProto(e.target.value)}
                    placeholder="Inner proto (shadowsocks)"
                    className="rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono"
                  />
                  <input
                    type="text"
                    value={shadowtlsInnerMethod}
                    onChange={(e) => setShadowtlsInnerMethod(e.target.value)}
                    placeholder="Inner method"
                    className="rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono"
                  />
                  <input
                    type="text"
                    value={shadowtlsInnerPass}
                    onChange={(e) => setShadowtlsInnerPass(e.target.value)}
                    placeholder="Inner password"
                    className="rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono"
                  />
                </div>
              )}

              {/* Naive */}
              {protocol === "naive" && (
                <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={naiveQuic}
                    onChange={(e) => setNaiveQuic(e.target.checked)}
                    className="rounded border-border text-primary focus:ring-0"
                  />
                  <span>Enable QUIC (HTTP/3)</span>
                </label>
              )}

              {/* Snell */}
              {protocol === "snell" && (
                <div className="grid grid-cols-3 gap-2">
                  <select
                    value={snellVersion}
                    onChange={(e) => setSnellVersion(e.target.value)}
                    className="rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs"
                  >
                    <option value="4">v4</option>
                    <option value="5">v5</option>
                    <option value="3">v3</option>
                  </select>
                  <input
                    type="text"
                    value={snellObfsMode}
                    onChange={(e) => setSnellObfsMode(e.target.value)}
                    placeholder="Obfs (http/tls)"
                    className="rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono"
                  />
                  <input
                    type="text"
                    value={snellObfsHost}
                    onChange={(e) => setSnellObfsHost(e.target.value)}
                    placeholder="Obfs host"
                    className="rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono"
                  />
                </div>
              )}

              {/* Mieru */}
              {protocol === "mieru" && (
                <div className="grid grid-cols-3 gap-2">
                  <select
                    value={mieruTransport}
                    onChange={(e) => setMieruTransport(e.target.value)}
                    className="rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs"
                  >
                    <option value="TCP">TCP</option>
                    <option value="UDP">UDP</option>
                  </select>
                  <input
                    type="text"
                    value={mieruPortRange}
                    onChange={(e) => setMieruPortRange(e.target.value)}
                    placeholder="Port range"
                    className="rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono"
                  />
                  <input
                    type="text"
                    value={mieruMux}
                    onChange={(e) => setMieruMux(e.target.value)}
                    placeholder="Multiplexing"
                    className="rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono"
                  />
                </div>
              )}

              {/* SSH */}
              {protocol === "ssh" && (
                <div className="space-y-2">
                  <textarea
                    rows={2}
                    value={sshPrivateKey}
                    onChange={(e) => setSshPrivateKey(e.target.value)}
                    placeholder="SSH Private Key (optional)"
                    className="w-full rounded-xl bg-secondary/50 border border-border p-2.5 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                  <input
                    type="text"
                    value={sshPassphrase}
                    onChange={(e) => setSshPassphrase(e.target.value)}
                    placeholder="Private Key Passphrase (optional)"
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                </div>
              )}

              {/* TrustTunnel */}
              {protocol === "trusttunnel" && (
                <div className="flex items-center gap-4">
                  <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={trustQuic}
                      onChange={(e) => setTrustQuic(e.target.checked)}
                      className="rounded border-border text-primary focus:ring-0"
                    />
                    <span>QUIC</span>
                  </label>
                  <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={trustHealthCheck}
                      onChange={(e) => setTrustHealthCheck(e.target.checked)}
                      className="rounded border-border text-primary focus:ring-0"
                    />
                    <span>Health Check</span>
                  </label>
                </div>
              )}

              {/* Tailscale */}
              {protocol === "tailscale" && (
                <div className="space-y-2.5">
                  <input
                    type="text"
                    value={tsControlUrl}
                    onChange={(e) => setTsControlUrl(e.target.value)}
                    placeholder="Headscale / Control URL (optional)"
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                  <input
                    type="text"
                    value={tsExitNode}
                    onChange={(e) => setTsExitNode(e.target.value)}
                    placeholder="Exit Node IP or Name (optional)"
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                  <div className="flex items-center gap-4">
                    <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
                      <input
                        type="checkbox"
                        checked={tsAcceptRoutes}
                        onChange={(e) => setTsAcceptRoutes(e.target.checked)}
                        className="rounded border-border text-primary focus:ring-0"
                      />
                      <span>Accept Routes</span>
                    </label>
                    <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
                      <input
                        type="checkbox"
                        checked={tsEphemeral}
                        onChange={(e) => setTsEphemeral(e.target.checked)}
                        className="rounded border-border text-primary focus:ring-0"
                      />
                      <span>Ephemeral</span>
                    </label>
                  </div>
                </div>
              )}

              {/* Tor */}
              {protocol === "tor" && (
                <div className="space-y-2.5">
                  <input
                    type="text"
                    value={torExecPath}
                    onChange={(e) => setTorExecPath(e.target.value)}
                    placeholder="Tor executable path (optional)"
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                  <input
                    type="text"
                    value={torExtraArgs}
                    onChange={(e) => setTorExtraArgs(e.target.value)}
                    placeholder="Extra args (space-separated)"
                    className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                </div>
              )}

              {/* Sudoku */}
              {protocol === "sudoku" && (
                <div className="grid grid-cols-2 gap-2.5">
                  <input
                    type="text"
                    value={sudokuAead}
                    onChange={(e) => setSudokuAead(e.target.value)}
                    placeholder="AEAD method (chacha20-poly1305)"
                    className="rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono"
                  />
                  <input
                    type="text"
                    value={sudokuTableType}
                    onChange={(e) => setSudokuTableType(e.target.value)}
                    placeholder="Table type (optional)"
                    className="rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono"
                  />
                  <input
                    type="number"
                    value={sudokuPadMin}
                    onChange={(e) => setSudokuPadMin(e.target.value)}
                    placeholder="Padding min"
                    className="rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono"
                  />
                  <input
                    type="number"
                    value={sudokuPadMax}
                    onChange={(e) => setSudokuPadMax(e.target.value)}
                    placeholder="Padding max"
                    className="rounded-xl bg-secondary/50 border border-border px-3 py-2 text-xs font-mono"
                  />
                </div>
              )}

              {/* Quick TLS row when supported */}
              {!TLS_UNSUPPORTED_PROTOCOLS.has(protocol) && (
                <div className="grid grid-cols-2 gap-3 items-center">
                  <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={TLS_FORCED_PROTOCOLS.has(protocol) ? true : enableTls}
                      disabled={TLS_FORCED_PROTOCOLS.has(protocol)}
                      onChange={(e) => setEnableTls(e.target.checked)}
                      className="rounded border-border text-primary focus:ring-0"
                    />
                    <span>TLS</span>
                  </label>
                  {(enableTls || TLS_FORCED_PROTOCOLS.has(protocol)) && (
                    <input
                      type="text"
                      value={sni}
                      onChange={(e) => setSni(e.target.value)}
                      placeholder="SNI (optional)"
                      className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-1.5 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-primary"
                    />
                  )}
                </div>
              )}

              {/* Collapsible Advanced Transport / TLS / Multiplex / Chain */}
              <div className="border border-border rounded-xl overflow-hidden">
                <button
                  type="button"
                  onClick={() => setShowAdvanced((v) => !v)}
                  className="w-full px-3.5 py-2.5 bg-secondary/30 hover:bg-secondary/50 flex items-center justify-between text-xs font-medium transition-colors"
                >
                  <span>{t("proxies.advancedSection")}</span>
                  {showAdvanced ? (
                    <ChevronDown className="w-4 h-4 text-muted-foreground" />
                  ) : (
                    <ChevronRight className="w-4 h-4 text-muted-foreground" />
                  )}
                </button>

                {showAdvanced && (
                  <div className="p-3.5 space-y-3 border-t border-border bg-secondary/10">
                    {/* Transport */}
                    <div className="space-y-2">
                      <label className="block text-[11px] font-medium text-muted-foreground">
                        {t("proxies.transportType")}
                      </label>
                      <select
                        value={transportType}
                        onChange={(e) =>
                          setTransportType(e.target.value as "none" | TransportKind)
                        }
                        className="w-full rounded-xl bg-secondary/50 border border-border px-3 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-primary"
                      >
                        <option value="none">None (Raw)</option>
                        <option value="tcp">TCP</option>
                        <option value="ws">WebSocket (ws)</option>
                        <option value="grpc">gRPC</option>
                        <option value="http">HTTP/2 (h2)</option>
                        <option value="httpupgrade">HTTPUpgrade</option>
                        <option value="xhttp">XHTTP (SplitHTTP)</option>
                        <option value="mkcp">mKCP</option>
                        <option value="quic">QUIC</option>
                      </select>

                      {(transportType === "tcp" ||
                        transportType === "ws" ||
                        transportType === "http" ||
                        transportType === "httpupgrade" ||
                        transportType === "xhttp") && (
                        <div className="grid grid-cols-2 gap-2">
                          <input
                            type="text"
                            value={transHost}
                            onChange={(e) => setTransHost(e.target.value)}
                            placeholder="Host (optional)"
                            className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                          />
                          <input
                            type="text"
                            value={transPath}
                            onChange={(e) => setTransPath(e.target.value)}
                            placeholder="Path (/)"
                            className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                          />
                        </div>
                      )}

                      {transportType === "xhttp" && (
                        <input
                          type="text"
                          value={xhttpMode}
                          onChange={(e) => setXhttpMode(e.target.value)}
                          placeholder="XHTTP mode (auto)"
                          className="w-full rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                        />
                      )}

                      {transportType === "grpc" && (
                        <div className="grid grid-cols-2 gap-2">
                          <input
                            type="text"
                            value={transServiceName}
                            onChange={(e) => setTransServiceName(e.target.value)}
                            placeholder="gRPC serviceName"
                            className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                          />
                          <input
                            type="text"
                            value={transHost}
                            onChange={(e) => setTransHost(e.target.value)}
                            placeholder="Authority (optional)"
                            className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                          />
                        </div>
                      )}

                      {transportType === "mkcp" && (
                        <div className="grid grid-cols-2 gap-2">
                          <input
                            type="text"
                            value={mkcpSeed}
                            onChange={(e) => setMkcpSeed(e.target.value)}
                            placeholder="mKCP Seed"
                            className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                          />
                          <input
                            type="text"
                            value={mkcpHeader}
                            onChange={(e) => setMkcpHeader(e.target.value)}
                            placeholder="Header type (none)"
                            className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                          />
                        </div>
                      )}
                    </div>

                    {/* Advanced TLS / REALITY */}
                    {!TLS_UNSUPPORTED_PROTOCOLS.has(protocol) &&
                      (enableTls || TLS_FORCED_PROTOCOLS.has(protocol)) && (
                        <div className="space-y-2 pt-2 border-t border-border/60">
                          <div className="grid grid-cols-2 gap-2 items-center">
                            <select
                              value={tlsFingerprint}
                              onChange={(e) => setTlsFingerprint(e.target.value)}
                              className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                            >
                              <option value="">uTLS: None (Default)</option>
                              <option value="chrome">uTLS: chrome</option>
                              <option value="firefox">uTLS: firefox</option>
                              <option value="safari">uTLS: safari</option>
                              <option value="ios">uTLS: ios</option>
                              <option value="android">uTLS: android</option>
                              <option value="edge">uTLS: edge</option>
                              <option value="random">uTLS: random</option>
                            </select>
                            <div className="flex items-center gap-3">
                              <label className="flex items-center gap-1.5 text-[11px] text-muted-foreground cursor-pointer">
                                <input
                                  type="checkbox"
                                  checked={tlsInsecure}
                                  onChange={(e) => setTlsInsecure(e.target.checked)}
                                  className="rounded border-border text-primary focus:ring-0"
                                />
                                <span>Insecure</span>
                              </label>
                              <label className="flex items-center gap-1.5 text-[11px] text-muted-foreground cursor-pointer">
                                <input
                                  type="checkbox"
                                  checked={tlsFragment}
                                  onChange={(e) => setTlsFragment(e.target.checked)}
                                  className="rounded border-border text-primary focus:ring-0"
                                />
                                <span>Fragment</span>
                              </label>
                            </div>
                          </div>
                          <div className="grid grid-cols-2 gap-2">
                            <input
                              type="text"
                              value={realityPubKey}
                              onChange={(e) => setRealityPubKey(e.target.value)}
                              placeholder="REALITY Public Key"
                              className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                            />
                            <input
                              type="text"
                              value={realityShortId}
                              onChange={(e) => setRealityShortId(e.target.value)}
                              placeholder="REALITY Short ID"
                              className="rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                            />
                          </div>
                          {realityPubKey.trim() && (
                            <label className="flex items-center gap-2 text-[11px] text-muted-foreground cursor-pointer select-none">
                              <input
                                type="checkbox"
                                checked={realitySupportPq}
                                onChange={(e) => setRealitySupportPq(e.target.checked)}
                                className="rounded border-border text-primary focus:ring-0"
                              />
                              <span>X25519MLKEM768 (Mihomo Post-Quantum REALITY)</span>
                            </label>
                          )}
                        </div>
                      )}

                    {/* Multiplex */}
                    <div className="space-y-2 pt-2 border-t border-border/60">
                      <div className="flex items-center justify-between gap-2">
                        <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
                          <input
                            type="checkbox"
                            checked={muxEnabled}
                            onChange={(e) => setMuxEnabled(e.target.checked)}
                            className="rounded border-border text-primary focus:ring-0"
                          />
                          <span>{t("proxies.multiplexEnabled")}</span>
                        </label>
                        {muxEnabled && (
                          <div className="flex items-center gap-2">
                            <select
                              value={muxProtocol}
                              onChange={(e) => setMuxProtocol(e.target.value)}
                              className="rounded-lg bg-secondary/50 border border-border px-2 py-1 text-xs font-mono"
                            >
                              <option value="h2mux">h2mux</option>
                              <option value="smux">smux</option>
                              <option value="yamux">yamux</option>
                            </select>
                            <label className="flex items-center gap-1 text-[11px] text-muted-foreground cursor-pointer">
                              <input
                                type="checkbox"
                                checked={muxPadding}
                                onChange={(e) => setMuxPadding(e.target.checked)}
                                className="rounded border-border text-primary focus:ring-0"
                              />
                              <span>Padding</span>
                            </label>
                          </div>
                        )}
                      </div>
                    </div>

                    {/* IPv4-Only Egress Flag */}
                    <div className="pt-2 border-t border-border/60">
                      <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
                        <input
                          type="checkbox"
                          checked={ipv4OnlyEgress}
                          onChange={(e) => setIpv4OnlyEgress(e.target.checked)}
                          className="rounded border-border text-primary focus:ring-0"
                        />
                        <span>{t("rules.ipv4OnlyEgress")}</span>
                      </label>
                    </div>

                    {/* Proxy Chain (dialer_proxy) */}
                    <div className="pt-2 border-t border-border/60">
                      <label className="block text-[11px] font-medium text-muted-foreground mb-1">
                        {t("proxies.dialerProxy")}
                      </label>
                      <input
                        type="text"
                        list="novaproxy-dialer-candidates"
                        value={dialerProxy}
                        onChange={(e) => setDialerProxy(e.target.value)}
                        placeholder="Upstream proxy name/tag (optional)"
                        className="w-full rounded-lg bg-secondary/50 border border-border px-2.5 py-1.5 text-xs font-mono"
                      />
                      <datalist id="novaproxy-dialer-candidates">
                        {chainCandidates.map((n) => (
                          <option key={n.id} value={n.name} />
                        ))}
                      </datalist>
                    </div>
                  </div>
                )}
              </div>
            </form>
          )}
      </div>
    </MobileSheet>
  );
};
