use super::*;

/// Unified intermediate proxy node representation
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct ProxyNode {
    pub id: String,
    pub name: String,
    pub server: String,
    pub port: u16,
    pub protocol: ProtocolType,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    #[serde(default)]
    pub transport: Option<TransportConfig>,
    pub settings: ProtocolConfig,
    #[serde(default)]
    pub subscription_id: Option<String>,
    #[serde(default)]
    pub group_id: Option<String>,
    #[serde(default)]
    #[cfg_attr(test, ts(type = "number | null"))]
    pub latency: Option<i64>,
    #[serde(default)]
    pub dialer_proxy: Option<String>,
    #[serde(default)]
    pub preferred_core: Option<CoreType>,
    #[serde(default)]
    pub sort_order: i32,
    #[serde(default)]
    pub multiplex: Option<MultiplexConfig>,
    #[serde(default)]
    pub ipv4_only_egress: Option<bool>,
}

impl ProxyNode {
    /// Returns the effective transport kind (defaults to TCP when None)
    pub fn transport_kind(&self) -> TransportKind {
        self.transport
            .as_ref()
            .map(TransportConfig::kind)
            .unwrap_or(TransportKind::Tcp)
    }

    /// Computes a deterministic SHA-256 fingerprint from server + port + protocol + transport + TLS + key credentials
    pub fn compute_fingerprint(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.server.trim().to_ascii_lowercase().as_bytes());
        hasher.update(b":");
        hasher.update(self.port.to_string().as_bytes());
        hasher.update(b":");
        hasher.update(self.protocol.as_str().as_bytes());
        hasher.update(b":");
        hasher.update(format!("{:?}", self.transport_kind()).as_bytes());
        hasher.update(b":");
        hasher.update(self.settings.credential_key().as_bytes());

        match &self.settings {
            ProtocolConfig::Shadowsocks(ss) => {
                if let Some(p) = &ss.plugin {
                    hasher.update(b":plugin=");
                    hasher.update(p.trim().to_ascii_lowercase().as_bytes());
                }
                if let Some(opts) = &ss.plugin_opts {
                    hasher.update(b":popts=");
                    hasher.update(opts.trim().as_bytes());
                }
            }
            ProtocolConfig::Hysteria(hy) => {
                if let Some(obfs) = &hy.obfs {
                    hasher.update(b":obfs=");
                    hasher.update(obfs.trim().as_bytes());
                }
            }
            ProtocolConfig::Hysteria2(hy2) => {
                if let Some(ports) = &hy2.ports {
                    hasher.update(b":ports=");
                    hasher.update(ports.trim().as_bytes());
                }
                if let Some(ot) = &hy2.obfs_type {
                    hasher.update(b":obfst=");
                    hasher.update(ot.trim().to_ascii_lowercase().as_bytes());
                }
                if let Some(op) = &hy2.obfs_password {
                    hasher.update(b":obfsp=");
                    hasher.update(op.trim().as_bytes());
                }
            }
            ProtocolConfig::WireGuard(wg) => {
                if let Some(psk) = &wg.preshared_key {
                    hasher.update(b":psk=");
                    hasher.update(psk.trim().as_bytes());
                }
                if !wg.local_address.is_empty() {
                    hasher.update(b":addr=");
                    hasher.update(wg.local_address.join(",").as_bytes());
                }
                if let Some(res) = wg.reserved {
                    hasher.update(format!(":res={},{},{}", res[0], res[1], res[2]).as_bytes());
                }
            }
            ProtocolConfig::AmneziaWg(awg) => {
                if let Some(psk) = &awg.preshared_key {
                    hasher.update(b":psk=");
                    hasher.update(psk.trim().as_bytes());
                }
                if !awg.local_address.is_empty() {
                    hasher.update(b":addr=");
                    hasher.update(awg.local_address.join(",").as_bytes());
                }
                if let Some(res) = awg.reserved {
                    hasher.update(format!(":res={},{},{}", res[0], res[1], res[2]).as_bytes());
                }
            }
            ProtocolConfig::Snell(sn) => {
                if let Some(m) = &sn.obfs_mode {
                    hasher.update(b":obfsm=");
                    hasher.update(m.trim().to_ascii_lowercase().as_bytes());
                }
                if let Some(h) = &sn.obfs_host {
                    hasher.update(b":obfsh=");
                    hasher.update(h.trim().to_ascii_lowercase().as_bytes());
                }
            }
            ProtocolConfig::ShadowTls(st) => {
                hasher.update(format!(":stv={}", st.version).as_bytes());
                if let Some(im) = &st.inner_method {
                    hasher.update(b":im=");
                    hasher.update(im.trim().as_bytes());
                }
                if let Some(ip) = &st.inner_password {
                    hasher.update(b":ip=");
                    hasher.update(ip.trim().as_bytes());
                }
            }
            ProtocolConfig::Masque(mq) => {
                if !mq.local_address.is_empty() {
                    hasher.update(b":addr=");
                    hasher.update(mq.local_address.join(",").as_bytes());
                }
            }
            ProtocolConfig::Socks5(s) => {
                if let Some(u) = &s.username {
                    hasher.update(b":u=");
                    hasher.update(u.trim().as_bytes());
                }
            }
            ProtocolConfig::Http(h) => {
                if let Some(u) = &h.username {
                    hasher.update(b":u=");
                    hasher.update(u.trim().as_bytes());
                }
            }
            _ => {}
        }

        if let Some(tr) = &self.transport {
            match tr {
                TransportConfig::Ws { path, host, .. } => {
                    hasher.update(b":ws=");
                    hasher.update(path.trim().as_bytes());
                    if let Some(h) = host {
                        hasher.update(b"@");
                        hasher.update(h.trim().to_ascii_lowercase().as_bytes());
                    }
                }
                TransportConfig::Grpc {
                    service_name,
                    authority,
                    ..
                } => {
                    hasher.update(b":grpc=");
                    hasher.update(service_name.trim().as_bytes());
                    if let Some(a) = authority {
                        hasher.update(b"@");
                        hasher.update(a.trim().to_ascii_lowercase().as_bytes());
                    }
                }
                TransportConfig::Http { host, path, .. } => {
                    hasher.update(b":http=");
                    hasher.update(path.trim().as_bytes());
                    for h in host {
                        hasher.update(b"@");
                        hasher.update(h.trim().to_ascii_lowercase().as_bytes());
                    }
                }
                TransportConfig::HttpUpgrade { host, path, .. } => {
                    hasher.update(b":hu=");
                    hasher.update(path.trim().as_bytes());
                    if let Some(h) = host {
                        hasher.update(b"@");
                        hasher.update(h.trim().to_ascii_lowercase().as_bytes());
                    }
                }
                TransportConfig::Xhttp {
                    host, path, mode, ..
                } => {
                    hasher.update(b":xh=");
                    hasher.update(path.trim().as_bytes());
                    if let Some(h) = host {
                        hasher.update(b"@");
                        hasher.update(h.trim().to_ascii_lowercase().as_bytes());
                    }
                    if let Some(m) = mode {
                        hasher.update(b"#");
                        hasher.update(m.trim().as_bytes());
                    }
                }
                TransportConfig::Tcp {
                    header_type,
                    http_path,
                    ..
                } => {
                    if let Some(ht) = header_type {
                        hasher.update(b":tcp=");
                        hasher.update(ht.trim().as_bytes());
                    }
                    if let Some(p) = http_path {
                        hasher.update(b":path=");
                        hasher.update(p.trim().as_bytes());
                    }
                }
                TransportConfig::Mkcp {
                    seed, header_type, ..
                } => {
                    if let Some(s) = seed {
                        hasher.update(b":seed=");
                        hasher.update(s.trim().as_bytes());
                    }
                    if let Some(ht) = header_type {
                        hasher.update(b":ht=");
                        hasher.update(ht.trim().as_bytes());
                    }
                }
                TransportConfig::Quic { security, key, .. } => {
                    if let Some(sec) = security {
                        hasher.update(b":qsec=");
                        hasher.update(sec.trim().as_bytes());
                    }
                    if let Some(k) = key {
                        hasher.update(b":qkey=");
                        hasher.update(k.trim().as_bytes());
                    }
                }
            }
        }

        if let Some(tls) = &self.tls {
            if tls.enabled {
                hasher.update(b":tls");
                if let Some(sni) = &tls.server_name {
                    hasher.update(b":sni=");
                    hasher.update(sni.trim().to_ascii_lowercase().as_bytes());
                }
                if let Some(reality) = &tls.reality {
                    hasher.update(b":pbk=");
                    hasher.update(reality.public_key.trim().as_bytes());
                    if !reality.short_id.trim().is_empty() {
                        hasher.update(b":sid=");
                        hasher.update(reality.short_id.trim().as_bytes());
                    }
                }
                if tls.fragment == Some(true) {
                    hasher.update(b":frag");
                }
                if let Some(ech) = &tls.ech_config {
                    let ech = ech.trim();
                    if !ech.is_empty() {
                        hasher.update(b":ech=");
                        hasher.update(ech.as_bytes());
                    }
                }
            }
        }

        if let ProtocolConfig::AmneziaWg(awg) = &self.settings {
            hasher.update(
                format!(
                    ":awg={:?},{:?},{:?},{:?},{:?},{:?},{:?},{:?},{:?}",
                    awg.jc, awg.jmin, awg.jmax, awg.s1, awg.s2, awg.h1, awg.h2, awg.h3, awg.h4
                )
                .as_bytes(),
            );
        }

        if let Some(mux) = &self.multiplex {
            if mux.enabled {
                hasher.update(b":mux=");
                hasher.update(mux.protocol.trim().to_ascii_lowercase().as_bytes());
                hasher.update(
                    format!(
                        ",{:?},{:?},{},{:?},{:?}",
                        mux.max_connections,
                        mux.min_streams,
                        mux.padding,
                        mux.brutal_up_mbps,
                        mux.brutal_down_mbps
                    )
                    .as_bytes(),
                );
            }
        }

        hex::encode(hasher.finalize())
    }
}
