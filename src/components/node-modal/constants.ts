import type { ProtocolType } from "../../lib/ipc";

export const DEFAULT_PORTS: Record<ProtocolType, number> = {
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

export const PROTOCOLS_WITH_DEFAULT_TLS = new Set<ProtocolType>([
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

export const TLS_FORCED_PROTOCOLS = new Set<ProtocolType>([
  "trojan",
  "hysteria",
  "hysteria2",
  "tuic",
  "anytls",
  "shadowtls",
  "naive",
]);

export const TLS_UNSUPPORTED_PROTOCOLS = new Set<ProtocolType>([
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
