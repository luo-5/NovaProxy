/// Default data-driven capability matrix JSON (can be hot-reloaded at runtime)
pub const DEFAULT_CAPABILITIES_JSON: &str = r#"{
  "version": "2026.12.24",
  "rules": [
    {
      "id": "vless-xhttp-transport",
      "protocol": "vless",
      "transports": ["xhttp"],
      "default_core": "xray",
      "supported_cores": ["xray", "mihomo"],
      "notes": "VLESS over XHTTP: Xray-core preferred, mihomo supports xhttp as well"
    },
    {
      "id": "vless-xray-exclusive-transports",
      "protocol": "vless",
      "transports": ["mkcp"],
      "default_core": "xray",
      "supported_cores": ["xray"],
      "notes": "VLESS over mKCP requires Xray-core"
    },
    {
      "id": "vmess-xhttp-transport",
      "protocol": "vmess",
      "transports": ["xhttp"],
      "default_core": "xray",
      "supported_cores": ["xray", "mihomo"],
      "notes": "VMess over XHTTP: Xray-core preferred, mihomo supports xhttp as well"
    },
    {
      "id": "vmess-xray-exclusive-transports",
      "protocol": "vmess",
      "transports": ["mkcp"],
      "default_core": "xray",
      "supported_cores": ["xray"],
      "notes": "VMess over mKCP requires Xray-core"
    },
    {
      "id": "trojan-xhttp-transport",
      "protocol": "trojan",
      "transports": ["xhttp"],
      "default_core": "xray",
      "supported_cores": ["xray", "mihomo"],
      "notes": "Trojan over XHTTP: Xray-core preferred, mihomo supports xhttp as well"
    },
    {
      "id": "trojan-xray-exclusive-transports",
      "protocol": "trojan",
      "transports": ["mkcp"],
      "default_core": "xray",
      "supported_cores": ["xray"],
      "notes": "Trojan over mKCP requires Xray-core"
    },
    {
      "id": "vless-http-transport",
      "protocol": "vless",
      "transports": ["http"],
      "default_core": "sing-box",
      "supported_cores": ["sing-box", "mihomo"],
      "notes": "HTTP/H2 transport removed in Xray 26.x"
    },
    {
      "id": "vless-quic-transport",
      "protocol": "vless",
      "transports": ["quic"],
      "default_core": "sing-box",
      "supported_cores": ["sing-box"],
      "notes": "V2Ray QUIC transport supported by sing-box only"
    },
    {
      "id": "vmess-http-transport",
      "protocol": "vmess",
      "transports": ["http"],
      "default_core": "sing-box",
      "supported_cores": ["sing-box", "mihomo"],
      "notes": "HTTP/H2 transport removed in Xray 26.x"
    },
    {
      "id": "vmess-quic-transport",
      "protocol": "vmess",
      "transports": ["quic"],
      "default_core": "sing-box",
      "supported_cores": ["sing-box"],
      "notes": "V2Ray QUIC transport supported by sing-box only"
    },
    {
      "id": "trojan-http-transport",
      "protocol": "trojan",
      "transports": ["http"],
      "default_core": "sing-box",
      "supported_cores": ["sing-box", "mihomo"],
      "notes": "HTTP/H2 transport removed in Xray 26.x"
    },
    {
      "id": "trojan-quic-transport",
      "protocol": "trojan",
      "transports": ["quic"],
      "default_core": "sing-box",
      "supported_cores": ["sing-box"],
      "notes": "V2Ray QUIC transport supported by sing-box only"
    },
    {
      "id": "shadowsocks-general",
      "protocol": "shadowsocks",
      "transports": [],
      "default_core": "sing-box",
      "supported_cores": ["sing-box", "mihomo", "xray"],
      "notes": "Shadowsocks including 2022 ciphers and obfs/v2ray-plugin"
    },
    {
      "id": "shadowsocksr-general",
      "protocol": "shadowsocksr",
      "transports": [],
      "default_core": "mihomo",
      "supported_cores": ["mihomo"],
      "notes": "ShadowsocksR is supported by mihomo"
    },
    {
      "id": "vmess-general",
      "protocol": "vmess",
      "transports": [],
      "default_core": "sing-box",
      "supported_cores": ["sing-box", "mihomo", "xray"],
      "notes": "VMess over TCP/WS/gRPC/HTTP/H2/QUIC"
    },
    {
      "id": "vless-general",
      "protocol": "vless",
      "transports": [],
      "default_core": "sing-box",
      "supported_cores": ["sing-box", "mihomo", "xray"],
      "notes": "VLESS with TLS, REALITY, or XTLS-Vision"
    },
    {
      "id": "trojan-general",
      "protocol": "trojan",
      "transports": [],
      "default_core": "sing-box",
      "supported_cores": ["sing-box", "mihomo", "xray"],
      "notes": "Trojan over TCP/WS/gRPC"
    },
    {
      "id": "hysteria-v1",
      "protocol": "hysteria",
      "transports": [],
      "default_core": "sing-box",
      "supported_cores": ["sing-box", "mihomo"],
      "notes": "Hysteria v1 QUIC protocol"
    },
    {
      "id": "hysteria2-general",
      "protocol": "hysteria2",
      "transports": [],
      "default_core": "sing-box",
      "supported_cores": ["sing-box", "mihomo", "xray"],
      "notes": "Hysteria2 QUIC protocol"
    },
    {
      "id": "tuic-v5",
      "protocol": "tuic",
      "transports": [],
      "default_core": "sing-box",
      "supported_cores": ["sing-box", "mihomo"],
      "notes": "TUIC v5 protocol"
    },
    {
      "id": "wireguard-general",
      "protocol": "wireguard",
      "transports": [],
      "default_core": "sing-box",
      "supported_cores": ["sing-box", "mihomo", "xray"],
      "notes": "WireGuard tunnel outbound"
    },
    {
      "id": "anytls-general",
      "protocol": "anytls",
      "transports": [],
      "default_core": "sing-box",
      "supported_cores": ["sing-box", "mihomo"],
      "notes": "AnyTLS protocol"
    },
    {
      "id": "shadowtls-v3",
      "protocol": "shadowtls",
      "transports": [],
      "default_core": "sing-box",
      "supported_cores": ["sing-box", "mihomo"],
      "notes": "ShadowTLS v3"
    },
    {
      "id": "naiveproxy-general",
      "protocol": "naive",
      "transports": [],
      "default_core": "sing-box",
      "supported_cores": ["sing-box"],
      "notes": "DEGRADED: generators emit an HTTP CONNECT + TLS/uTLS fallback outbound (type: http), not the NaiveProxy/Cronet protocol, on every platform. Official desktop sing-box 1.14.10 is built with with_naive_outbound but this client never emits a naive outbound; the Android trimmed sing-box build strips Cronet/Naive."
    },
    {
      "id": "snell-general",
      "protocol": "snell",
      "transports": [],
      "default_core": "mihomo",
      "supported_cores": ["mihomo"],
      "notes": "Snell v3/v4/v5/v6 supported by mihomo"
    },
    {
      "id": "mieru-general",
      "protocol": "mieru",
      "transports": [],
      "default_core": "mihomo",
      "supported_cores": ["mihomo"],
      "notes": "mieru supported by mihomo"
    },
    {
      "id": "ssh-general",
      "protocol": "ssh",
      "transports": [],
      "default_core": "sing-box",
      "supported_cores": ["sing-box", "mihomo"],
      "notes": "SSH tunnel outbound"
    },
    {
      "id": "socks5-general",
      "protocol": "socks5",
      "transports": [],
      "default_core": "sing-box",
      "supported_cores": ["sing-box", "mihomo", "xray"],
      "notes": "SOCKS5 outbound"
    },
    {
      "id": "http-general",
      "protocol": "http",
      "transports": [],
      "default_core": "sing-box",
      "supported_cores": ["sing-box", "mihomo", "xray"],
      "notes": "HTTP/HTTPS proxy outbound"
    },
    {
      "id": "amneziawg-general",
      "protocol": "amneziawg",
      "transports": [],
      "default_core": "mihomo",
      "supported_cores": ["mihomo"],
      "notes": "AmneziaWG obfuscated WireGuard supported by mihomo"
    },
    {
      "id": "trusttunnel-general",
      "protocol": "trusttunnel",
      "transports": [],
      "default_core": "mihomo",
      "supported_cores": ["mihomo"],
      "notes": "TrustTunnel supported by mihomo"
    },
    {
      "id": "masque-general",
      "protocol": "masque",
      "transports": [],
      "default_core": "mihomo",
      "supported_cores": ["mihomo"],
      "notes": "MASQUE (HTTP/3 CONNECT-IP) supported by mihomo"
    },
    {
      "id": "sudoku-general",
      "protocol": "sudoku",
      "transports": [],
      "default_core": "mihomo",
      "supported_cores": ["mihomo"],
      "notes": "Sudoku protocol supported by mihomo"
    },
    {
      "id": "tailscale-general",
      "protocol": "tailscale",
      "transports": [],
      "default_core": "sing-box",
      "supported_cores": ["sing-box"],
      "notes": "Tailscale endpoint supported by official desktop sing-box 1.14.10 (built with with_tailscale). The Android trimmed sing-box build strips Tailscale, so Tailscale nodes cannot be used on Android."
    },
    {
      "id": "tor-general",
      "protocol": "tor",
      "transports": [],
      "default_core": "sing-box",
      "supported_cores": ["sing-box"],
      "notes": "Tor outbound needs an external local tor executable: official desktop sing-box 1.14.10 is NOT built with with_embedded_tor and no tor binary is bundled. The Android trimmed sing-box build strips Tor, so Tor is unavailable on Android."
    }
  ]
}"#;
