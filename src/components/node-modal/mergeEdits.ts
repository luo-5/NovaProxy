import type {
  MultiplexConfig, ProtocolConfig, TlsConfig, TransportConfig,
} from "../../lib/ipc";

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
