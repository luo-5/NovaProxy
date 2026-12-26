use super::*;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct ShadowsocksConfig {
    pub method: String,
    pub password: String,
    #[serde(default)]
    pub plugin: Option<String>,
    #[serde(default)]
    pub plugin_opts: Option<String>,
    #[serde(default)]
    pub uot: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct ShadowsocksRConfig {
    pub method: String,
    pub password: String,
    pub protocol: String,
    #[serde(default)]
    pub protocol_param: Option<String>,
    pub obfs: String,
    #[serde(default)]
    pub obfs_param: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct VmessConfig {
    pub uuid: String,
    #[serde(default)]
    pub alter_id: u16,
    #[serde(default = "default_vmess_security")]
    pub security: String,
    #[serde(default)]
    pub global_padding: Option<bool>,
    #[serde(default)]
    pub authenticated_length: Option<bool>,
    #[serde(default)]
    pub packet_encoding: Option<String>,
}

fn default_vmess_security() -> String {
    "auto".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct VlessConfig {
    pub uuid: String,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default = "default_vless_encryption")]
    pub encryption: String,
    #[serde(default)]
    pub packet_encoding: Option<String>,
}

fn default_vless_encryption() -> String {
    "none".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct TrojanConfig {
    pub password: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct HysteriaConfig {
    #[serde(default)]
    pub auth_str: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    pub up_mbps: u32,
    pub down_mbps: u32,
    #[serde(default)]
    pub obfs: Option<String>,
    #[serde(default)]
    #[cfg_attr(test, ts(type = "number | null"))]
    pub recv_window_conn: Option<u64>,
    #[serde(default)]
    #[cfg_attr(test, ts(type = "number | null"))]
    pub recv_window: Option<u64>,
    #[serde(default)]
    pub disable_mtu_discovery: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct Hysteria2Config {
    pub password: String,
    #[serde(default)]
    pub up_mbps: Option<u32>,
    #[serde(default)]
    pub down_mbps: Option<u32>,
    #[serde(default)]
    pub obfs_type: Option<String>,
    #[serde(default)]
    pub obfs_password: Option<String>,
    #[serde(default)]
    pub ports: Option<String>,
    #[serde(default)]
    pub hop_interval: Option<u32>,
    #[serde(default)]
    pub disable_mtu_discovery: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct TuicConfig {
    pub uuid: String,
    pub password: String,
    #[serde(default)]
    pub congestion_control: Option<String>,
    #[serde(default)]
    pub udp_relay_mode: Option<String>,
    #[serde(default)]
    pub zero_rtt_handshake: Option<bool>,
    #[serde(default)]
    pub heartbeat: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct WireGuardConfig {
    pub private_key: String,
    pub public_key: String,
    #[serde(default)]
    pub preshared_key: Option<String>,
    pub local_address: Vec<String>,
    #[serde(default)]
    pub reserved: Option<[u8; 3]>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub workers: Option<u8>,
    #[serde(default)]
    pub persistent_keepalive: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct AnyTlsConfig {
    pub password: String,
    #[serde(default)]
    pub idle_session_check_interval: Option<String>,
    #[serde(default)]
    pub idle_session_timeout: Option<String>,
    #[serde(default)]
    pub min_idle_session: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct ShadowTlsConfig {
    #[serde(default = "default_shadowtls_version")]
    pub version: u8,
    pub password: String,
    #[serde(default)]
    pub inner_protocol: Option<String>,
    #[serde(default)]
    pub inner_method: Option<String>,
    #[serde(default)]
    pub inner_password: Option<String>,
}

fn default_shadowtls_version() -> u8 {
    3
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct NaiveConfig {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub extra_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub insecure_concurrency: Option<u8>,
    #[serde(default)]
    pub quic: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct SnellConfig {
    pub psk: String,
    #[serde(default = "default_snell_version")]
    pub version: u8,
    #[serde(default)]
    pub obfs_mode: Option<String>,
    #[serde(default)]
    pub obfs_host: Option<String>,
}

fn default_snell_version() -> u8 {
    4
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct MieruConfig {
    pub username: String,
    pub password: String,
    #[serde(default = "default_mieru_transport")]
    pub transport: String,
    #[serde(default)]
    pub port_range: Option<String>,
    #[serde(default)]
    pub multiplexing: Option<String>,
}

fn default_mieru_transport() -> String {
    "TCP".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct SshConfig {
    pub user: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub private_key_passphrase: Option<String>,
    #[serde(default)]
    pub host_key: Vec<String>,
    #[serde(default)]
    pub host_key_algorithms: Vec<String>,
    #[serde(default)]
    pub client_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct Socks5Config {
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default = "default_true")]
    pub udp: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct HttpConfig {
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct AmneziaWgConfig {
    pub private_key: String,
    pub public_key: String,
    #[serde(default)]
    pub preshared_key: Option<String>,
    pub local_address: Vec<String>,
    #[serde(default)]
    pub reserved: Option<[u8; 3]>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub persistent_keepalive: Option<u16>,
    #[serde(default)]
    pub jc: Option<u16>,
    #[serde(default)]
    pub jmin: Option<u16>,
    #[serde(default)]
    pub jmax: Option<u16>,
    #[serde(default)]
    pub s1: Option<u16>,
    #[serde(default)]
    pub s2: Option<u16>,
    #[serde(default)]
    pub h1: Option<u32>,
    #[serde(default)]
    pub h2: Option<u32>,
    #[serde(default)]
    pub h3: Option<u32>,
    #[serde(default)]
    pub h4: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct TrustTunnelConfig {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub quic: bool,
    #[serde(default)]
    pub health_check: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct MasqueConfig {
    pub private_key: String,
    pub public_key: String,
    pub local_address: Vec<String>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub congestion_control: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct TailscaleConfig {
    #[serde(default)]
    pub auth_key: Option<String>,
    #[serde(default)]
    pub control_url: Option<String>,
    #[serde(default)]
    pub ephemeral: bool,
    #[serde(default)]
    pub exit_node: Option<String>,
    #[serde(default)]
    pub accept_routes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct TorConfig {
    #[serde(default)]
    pub executable_path: Option<String>,
    #[serde(default)]
    pub extra_args: Vec<String>,
    #[serde(default)]
    pub torrc: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct SudokuConfig {
    pub key: String,
    #[serde(default)]
    pub aead_method: Option<String>,
    #[serde(default)]
    pub padding_min: Option<u8>,
    #[serde(default)]
    pub padding_max: Option<u8>,
    #[serde(default)]
    pub table_type: Option<String>,
}

/// Stream multiplexing (smux / yamux / h2mux) settings shared by all outbound protocols
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct MultiplexConfig {
    pub enabled: bool,
    #[serde(default = "default_mux_protocol")]
    pub protocol: String,
    #[serde(default)]
    pub max_connections: Option<u32>,
    #[serde(default)]
    pub min_streams: Option<u32>,
    #[serde(default)]
    pub padding: bool,
    #[serde(default)]
    pub brutal_up_mbps: Option<u32>,
    #[serde(default)]
    pub brutal_down_mbps: Option<u32>,
}

fn default_mux_protocol() -> String {
    "h2mux".to_string()
}

/// Protocol-specific settings payload
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ProtocolConfig {
    Shadowsocks(ShadowsocksConfig),
    ShadowsocksR(ShadowsocksRConfig),
    Vmess(VmessConfig),
    Vless(VlessConfig),
    Trojan(TrojanConfig),
    Hysteria(HysteriaConfig),
    Hysteria2(Hysteria2Config),
    Tuic(TuicConfig),
    WireGuard(WireGuardConfig),
    AnyTls(AnyTlsConfig),
    ShadowTls(ShadowTlsConfig),
    Naive(NaiveConfig),
    Snell(SnellConfig),
    Mieru(MieruConfig),
    Ssh(SshConfig),
    Socks5(Socks5Config),
    Http(HttpConfig),
    AmneziaWg(AmneziaWgConfig),
    TrustTunnel(TrustTunnelConfig),
    Masque(MasqueConfig),
    Tailscale(TailscaleConfig),
    Tor(TorConfig),
    Sudoku(SudokuConfig),
}

impl ProtocolConfig {
    pub fn credential_key(&self) -> String {
        match self {
            ProtocolConfig::Shadowsocks(c) => format!("{}:{}", c.method, c.password),
            ProtocolConfig::ShadowsocksR(c) => {
                format!("{}:{}:{}:{}", c.method, c.password, c.protocol, c.obfs)
            }
            ProtocolConfig::Vmess(c) => format!("{}:{}", c.uuid, c.alter_id),
            ProtocolConfig::Vless(c) => {
                format!("{}:{}", c.uuid, c.flow.as_deref().unwrap_or(""))
            }
            ProtocolConfig::Trojan(c) => c.password.clone(),
            ProtocolConfig::Hysteria(c) => c.auth_str.clone().unwrap_or_default(),
            ProtocolConfig::Hysteria2(c) => c.password.clone(),
            ProtocolConfig::Tuic(c) => format!("{}:{}", c.uuid, c.password),
            ProtocolConfig::WireGuard(c) => format!("{}:{}", c.private_key, c.public_key),
            ProtocolConfig::AnyTls(c) => c.password.clone(),
            ProtocolConfig::ShadowTls(c) => format!("{}:{}", c.version, c.password),
            ProtocolConfig::Naive(c) => format!("{}:{}", c.username, c.password),
            ProtocolConfig::Snell(c) => format!("{}:{}", c.version, c.psk),
            ProtocolConfig::Mieru(c) => format!("{}:{}", c.username, c.password),
            ProtocolConfig::Ssh(c) => format!(
                "{}:{}",
                c.user,
                c.password
                    .as_deref()
                    .or(c.private_key.as_deref())
                    .unwrap_or("")
            ),
            ProtocolConfig::Socks5(c) => format!(
                "{}:{}",
                c.username.as_deref().unwrap_or(""),
                c.password.as_deref().unwrap_or("")
            ),
            ProtocolConfig::Http(c) => format!(
                "{}:{}",
                c.username.as_deref().unwrap_or(""),
                c.password.as_deref().unwrap_or("")
            ),
            ProtocolConfig::AmneziaWg(c) => format!("{}:{}", c.private_key, c.public_key),
            ProtocolConfig::TrustTunnel(c) => format!("{}:{}", c.username, c.password),
            ProtocolConfig::Masque(c) => format!("{}:{}", c.private_key, c.public_key),
            ProtocolConfig::Tailscale(c) => format!(
                "{}:{}",
                c.auth_key.as_deref().unwrap_or(""),
                c.control_url.as_deref().unwrap_or("")
            ),
            ProtocolConfig::Tor(c) => c.executable_path.clone().unwrap_or_default(),
            ProtocolConfig::Sudoku(c) => c.key.clone(),
        }
    }
}
