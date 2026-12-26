use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
#[cfg(test)]
use ts_rs::TS;

/// Supported proxy core engines
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub enum CoreType {
    #[serde(rename = "sing-box")]
    SingBox,
    #[serde(rename = "mihomo")]
    Mihomo,
    #[serde(rename = "xray")]
    Xray,
}

impl CoreType {
    pub fn as_str(&self) -> &'static str {
        match self {
            CoreType::SingBox => "sing-box",
            CoreType::Mihomo => "mihomo",
            CoreType::Xray => "xray",
        }
    }

    pub fn binary_name(&self) -> &'static str {
        match self {
            #[cfg(target_os = "windows")]
            CoreType::SingBox => "sing-box.exe",
            #[cfg(target_os = "android")]
            CoreType::SingBox => "libsingbox.so",
            #[cfg(all(not(target_os = "windows"), not(target_os = "android")))]
            CoreType::SingBox => "sing-box",

            #[cfg(target_os = "windows")]
            CoreType::Mihomo => "mihomo.exe",
            #[cfg(target_os = "android")]
            CoreType::Mihomo => "libmihomo.so",
            #[cfg(all(not(target_os = "windows"), not(target_os = "android")))]
            CoreType::Mihomo => "mihomo",

            #[cfg(target_os = "windows")]
            CoreType::Xray => "xray.exe",
            #[cfg(target_os = "android")]
            CoreType::Xray => "libxray.so",
            #[cfg(all(not(target_os = "windows"), not(target_os = "android")))]
            CoreType::Xray => "xray",
        }
    }
}

impl std::fmt::Display for CoreType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// Supported proxy protocols
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
#[serde(rename_all = "lowercase")]
pub enum ProtocolType {
    Shadowsocks,
    ShadowsocksR,
    Vmess,
    Vless,
    Trojan,
    Hysteria,
    Hysteria2,
    Tuic,
    WireGuard,
    AnyTls,
    ShadowTls,
    Naive,
    Snell,
    Mieru,
    Ssh,
    Socks5,
    Http,
    AmneziaWg,
    TrustTunnel,
    Masque,
    Tailscale,
    Tor,
    Sudoku,
}

impl ProtocolType {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProtocolType::Shadowsocks => "shadowsocks",
            ProtocolType::ShadowsocksR => "shadowsocksr",
            ProtocolType::Vmess => "vmess",
            ProtocolType::Vless => "vless",
            ProtocolType::Trojan => "trojan",
            ProtocolType::Hysteria => "hysteria",
            ProtocolType::Hysteria2 => "hysteria2",
            ProtocolType::Tuic => "tuic",
            ProtocolType::WireGuard => "wireguard",
            ProtocolType::AnyTls => "anytls",
            ProtocolType::ShadowTls => "shadowtls",
            ProtocolType::Naive => "naive",
            ProtocolType::Snell => "snell",
            ProtocolType::Mieru => "mieru",
            ProtocolType::Ssh => "ssh",
            ProtocolType::Socks5 => "socks5",
            ProtocolType::Http => "http",
            ProtocolType::AmneziaWg => "amneziawg",
            ProtocolType::TrustTunnel => "trusttunnel",
            ProtocolType::Masque => "masque",
            ProtocolType::Tailscale => "tailscale",
            ProtocolType::Tor => "tor",
            ProtocolType::Sudoku => "sudoku",
        }
    }
}

impl std::fmt::Display for ProtocolType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// Transport layer kind for capability matching
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
#[serde(rename_all = "lowercase")]
pub enum TransportKind {
    Tcp,
    Ws,
    Grpc,
    Http,
    HttpUpgrade,
    Xhttp,
    Mkcp,
    Quic,
}

/// Transport layer configuration
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum TransportConfig {
    Tcp {
        #[serde(default)]
        header_type: Option<String>,
        #[serde(default)]
        http_host: Vec<String>,
        #[serde(default)]
        http_path: Option<String>,
    },
    Ws {
        path: String,
        #[serde(default)]
        host: Option<String>,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default)]
        max_early_data: Option<u32>,
        #[serde(default)]
        early_data_header_name: Option<String>,
    },
    Grpc {
        service_name: String,
        #[serde(default)]
        multi_mode: bool,
        #[serde(default)]
        authority: Option<String>,
    },
    Http {
        #[serde(default)]
        host: Vec<String>,
        path: String,
        #[serde(default)]
        method: Option<String>,
        #[serde(default)]
        headers: BTreeMap<String, String>,
    },
    HttpUpgrade {
        #[serde(default)]
        host: Option<String>,
        path: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
    },
    Xhttp {
        #[serde(default)]
        host: Option<String>,
        path: String,
        #[serde(default)]
        mode: Option<String>,
        #[serde(default)]
        extra: Option<String>,
    },
    Mkcp {
        #[serde(default)]
        seed: Option<String>,
        #[serde(default)]
        header_type: Option<String>,
        #[serde(default)]
        mtu: Option<u16>,
        #[serde(default)]
        tti: Option<u16>,
        #[serde(default)]
        uplink_capacity: Option<u16>,
        #[serde(default)]
        downlink_capacity: Option<u16>,
        #[serde(default)]
        congestion: bool,
    },
    Quic {
        #[serde(default)]
        security: Option<String>,
        #[serde(default)]
        key: Option<String>,
        #[serde(default)]
        header_type: Option<String>,
    },
}

impl TransportConfig {
    pub fn kind(&self) -> TransportKind {
        match self {
            TransportConfig::Tcp { .. } => TransportKind::Tcp,
            TransportConfig::Ws { .. } => TransportKind::Ws,
            TransportConfig::Grpc { .. } => TransportKind::Grpc,
            TransportConfig::Http { .. } => TransportKind::Http,
            TransportConfig::HttpUpgrade { .. } => TransportKind::HttpUpgrade,
            TransportConfig::Xhttp { .. } => TransportKind::Xhttp,
            TransportConfig::Mkcp { .. } => TransportKind::Mkcp,
            TransportConfig::Quic { .. } => TransportKind::Quic,
        }
    }
}

/// REALITY TLS configuration
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct RealityConfig {
    pub public_key: String,
    #[serde(default)]
    pub short_id: String,
    #[serde(default)]
    pub spider_x: Option<String>,
    #[serde(default)]
    pub support_x25519mlkem768: Option<bool>,
}

/// TLS / REALITY security configuration
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct TlsConfig {
    pub enabled: bool,
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub reality: Option<RealityConfig>,
    #[serde(default)]
    pub ech_config: Option<String>,
    #[serde(default)]
    pub fragment: Option<bool>,
}

mod protocols;
pub use protocols::{
    AmneziaWgConfig, AnyTlsConfig, HttpConfig, Hysteria2Config, HysteriaConfig, MasqueConfig,
    MieruConfig, MultiplexConfig, NaiveConfig, ProtocolConfig, ShadowTlsConfig, ShadowsocksConfig,
    ShadowsocksRConfig, SnellConfig, Socks5Config, SshConfig, SudokuConfig, TailscaleConfig,
    TorConfig, TrojanConfig, TrustTunnelConfig, TuicConfig, VlessConfig, VmessConfig,
    WireGuardConfig,
};
mod proxy;
pub use proxy::ProxyNode;
