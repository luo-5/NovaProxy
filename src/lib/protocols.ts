import type { ProtocolType, ProxyNode } from "./ipc";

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

/**
 * Counts nodes per normalized lowercase protocol in a single O(N) pass,
 * avoiding repeated O(P * N) array scans when rendering protocol filter pills.
 */
export function countNodesByProtocol(
  nodes: readonly Pick<ProxyNode, "protocol">[]
): Map<string, number> {
  const counts = new Map<string, number>();
  for (const node of nodes) {
    const key = node.protocol.toLowerCase();
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return counts;
}
