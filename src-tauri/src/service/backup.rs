//! Portable configuration only. The authenticated envelope never carries a device key,
//! core runtime state, local file names or latency history.
use super::{
    groups::validate_group,
    nodes::{normalize_chains, sanitize_chains_best_effort},
};
use crate::{
    core::{CoreLifecycleState, CoreManager},
    model::*,
    parser::{validate_subscription_url_with_options, LOCAL_CONFIG_URL_PREFIX},
    storage::{
        atomic::{atomic_write_private_file, replace_file_safely},
        Database,
    },
};
use aes_gcm::{aead::AeadInPlace, Aes256Gcm, KeyInit, Nonce};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, fs, io::Read, path::Path};
use zeroize::{Zeroize, Zeroizing};

pub const MAX_BYTES: usize = 16 * 1024 * 1024;
const ROUNDS: u32 = 600_000;
const FORMAT: &str = "novaproxy-backup";
const KDF: &str = "pbkdf2-hmac-sha256";
pub const INVALID: &str = "Invalid backup or incorrect passphrase";
pub const EXPORT_INVALID: &str =
    "Local configuration contains an invalid entry and cannot be exported";
pub const BUSY: &str = "Stop the core before restoring a backup";
const IO_ERROR: &str = "Backup file unavailable or too large";
const STORAGE_ERROR: &str = "Could not read or write the configuration database";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    format: String,
    version: u8,
    created_at: String,
    app_version: String,
    kdf: String,
    iterations: u32,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BackupPayload {
    // Some payloads include the local simulator key at the top level. Consume
    // just this key without importing targets/notes or relaxing the rest of
    // the schema. The authenticated envelope's size limit still applies.
    #[serde(default, rename = "routing_expectations", skip_serializing)]
    pub(crate) _local_examples: serde::de::IgnoredAny,
    pub subscriptions: Vec<Subscription>,
    pub nodes: Vec<ProxyNode>,
    pub groups: Vec<NodeGroup>,
    pub routing_settings: RoutingSettings,
    pub dns_settings: DnsSettings,
    pub app_settings: AppSettings,
}

#[derive(Debug, Serialize)]
pub struct BackupPreview {
    pub subscriptions: usize,
    pub nodes: usize,
    pub groups: usize,
    pub rules: usize,
    pub scene_routing_enabled: bool,
    pub warnings: Vec<&'static str>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BackupRestoreMode {
    Merge,
    Replace,
}

#[derive(Debug, Serialize)]
pub struct BackupRestoreSummary {
    pub subscriptions: usize,
    pub nodes: usize,
    pub groups: usize,
    pub rules: usize,
}

fn valid_text(s: &str) -> bool {
    !s.trim().is_empty() && !s.chars().any(char::is_control)
}

fn valid_server(server: &str) -> bool {
    if server.len() > 255 || !valid_text(server) || server.chars().any(char::is_whitespace) {
        return false;
    }
    if server.contains(':') {
        let address = server
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(server);
        return address.parse::<std::net::Ipv6Addr>().is_ok();
    }
    if server.contains('%') {
        return false;
    }
    match url::Host::parse(server) {
        Ok(url::Host::Ipv4(_)) => true,
        Ok(url::Host::Domain(name)) => {
            name.strip_suffix('.')
                .unwrap_or(&name)
                .split('.')
                .all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                })
        }
        _ => false,
    }
}

fn check_pass(pass: &str) -> Result<(), String> {
    if !(8..=4096).contains(&pass.len()) || pass.chars().count() < 8 {
        return Err("Use a passphrase with at least eight characters".into());
    }
    Ok(())
}

fn cipher(pass: &str, salt: &[u8]) -> Result<Aes256Gcm, String> {
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(pass.as_bytes(), salt, ROUNDS, key.as_mut());
    Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| INVALID.into())
}

impl Envelope {
    // Canonical field order for associated data. Salt and nonce are already
    // authenticated by the KDF and GCM respectively.
    fn aad(&self) -> Result<Vec<u8>, String> {
        serde_json::to_vec(&(
            &self.format,
            self.version,
            &self.created_at,
            &self.app_version,
            &self.kdf,
            self.iterations,
        ))
        .map_err(|_| INVALID.into())
    }
}

pub fn export_backup(db: &Database, passphrase: &str) -> Result<Vec<u8>, String> {
    check_pass(passphrase)?;
    let mut data = db.backup_snapshot().map_err(|_| STORAGE_ERROR)?;
    data.prepare_for_export();
    data.validate_and_clean().map_err(|_| EXPORT_INVALID)?;
    let mut buffer = Zeroizing::new(Vec::new());
    serde_json::to_writer(&mut *buffer, &data).map_err(|_| EXPORT_INVALID)?;
    drop(data);
    if buffer.len() > MAX_BYTES * 3 / 4 {
        return Err(IO_ERROR.into());
    }
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut salt).map_err(|_| EXPORT_INVALID)?;
    getrandom::getrandom(&mut nonce).map_err(|_| EXPORT_INVALID)?;
    let mut envelope = Envelope {
        format: FORMAT.into(),
        version: 1,
        created_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        app_version: env!("CARGO_PKG_VERSION").into(),
        kdf: KDF.into(),
        iterations: ROUNDS,
        salt_b64: B64.encode(salt),
        nonce_b64: B64.encode(nonce),
        ciphertext_b64: String::new(),
    };
    let aad = envelope.aad().map_err(|_| EXPORT_INVALID)?;
    cipher(passphrase, &salt)
        .map_err(|_| EXPORT_INVALID)?
        .encrypt_in_place(Nonce::from_slice(&nonce), &aad, &mut *buffer)
        .map_err(|_| EXPORT_INVALID)?;
    envelope.ciphertext_b64 = B64.encode(&*buffer);
    drop(buffer);
    let bytes = serde_json::to_vec(&envelope).map_err(|_| EXPORT_INVALID)?;
    if bytes.len() > MAX_BYTES {
        return Err(IO_ERROR.into());
    }
    Ok(bytes)
}

fn open(bytes: &[u8], passphrase: &str) -> Result<(BackupPayload, BackupPreview), String> {
    check_pass(passphrase)?;
    if bytes.len() > MAX_BYTES {
        return Err(IO_ERROR.into());
    }
    let envelope: Envelope = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    if envelope.format != FORMAT
        || envelope.version != 1
        || envelope.kdf != KDF
        || envelope.iterations != ROUNDS
        || envelope.salt_b64.len() != 24
        || envelope.nonce_b64.len() != 16
        || envelope.app_version.len() > 64
        || envelope.created_at.len() > 64
        || chrono::DateTime::parse_from_rfc3339(&envelope.created_at).is_err()
    {
        return Err(INVALID.into());
    }
    let salt = B64.decode(&envelope.salt_b64).map_err(|_| INVALID)?;
    let nonce = B64.decode(&envelope.nonce_b64).map_err(|_| INVALID)?;
    let mut buffer = Zeroizing::new(B64.decode(&envelope.ciphertext_b64).map_err(|_| INVALID)?);
    if salt.len() != 16 || nonce.len() != 12 || buffer.len() <= 16 {
        return Err(INVALID.into());
    }
    let aad = envelope.aad()?;
    drop(envelope);
    cipher(passphrase, &salt)?
        .decrypt_in_place(Nonce::from_slice(&nonce), &aad, &mut *buffer)
        .map_err(|_| INVALID)?;
    let mut data: BackupPayload = serde_json::from_slice(&buffer).map_err(|_| INVALID)?;
    drop(buffer);
    let preview = data.validate_and_clean()?;
    Ok((data, preview))
}

pub fn inspect_backup(bytes: &[u8], passphrase: &str) -> Result<BackupPreview, String> {
    Ok(open(bytes, passphrase)?.1)
}

pub fn restore_backup(
    db: &Database,
    core_manager: &CoreManager,
    bytes: &[u8],
    passphrase: &str,
    mode: BackupRestoreMode,
) -> Result<BackupRestoreSummary, String> {
    let (data, _) = open(bytes, passphrase)?;
    let _guard = core_manager.try_lock_lifecycle().ok_or(BUSY)?;
    if !matches!(core_manager.status().lifecycle, CoreLifecycleState::Stopped) {
        return Err(BUSY.into());
    }
    let summary = db.apply_backup(data, mode).map_err(|_| STORAGE_ERROR)?;
    core_manager.mark_config_dirty();
    Ok(summary)
}

fn unique_ids<'a>(ids: impl Iterator<Item = &'a String>) -> Result<HashSet<&'a str>, String> {
    let mut seen = HashSet::new();
    for id in ids {
        if id.len() > 512 || !valid_text(id) || !seen.insert(id.as_str()) {
            return Err(INVALID.into());
        }
    }
    Ok(seen)
}

impl BackupPayload {
    fn prepare_for_export(&mut self) {
        fn clean_label(raw: &str, fallback: &str) -> String {
            let mapped: String = raw
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            let trimmed = mapped.trim();
            if trimmed.is_empty() {
                fallback.to_string()
            } else {
                trimmed.to_string()
            }
        }

        for sub in &mut self.subscriptions {
            sub.name = clean_label(&sub.name, "Subscription");
            sub.url = sub.url.trim().to_string();
            if sub
                .url
                .get(..LOCAL_CONFIG_URL_PREFIX.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(LOCAL_CONFIG_URL_PREFIX))
            {
                let raw_suffix = sub.url[LOCAL_CONFIG_URL_PREFIX.len()..].trim();
                let cleaned_suffix: String = raw_suffix
                    .chars()
                    .map(|c| {
                        if c.is_control() || matches!(c, '/' | '\\') {
                            '_'
                        } else {
                            c
                        }
                    })
                    .collect();
                let final_suffix = cleaned_suffix.trim();
                sub.url = format!(
                    "{LOCAL_CONFIG_URL_PREFIX}{}",
                    if final_suffix.is_empty() {
                        "imported-config"
                    } else {
                        final_suffix
                    }
                );
                sub.allow_insecure_http = false;
            }
            if let Some(ua) = sub.user_agent.take() {
                let cleaned: String = ua.chars().filter(|c| !c.is_control()).collect();
                let trimmed = cleaned.trim();
                if !trimmed.is_empty() {
                    sub.user_agent = Some(trimmed.to_string());
                }
            }
        }

        let valid_subs: HashSet<String> = self
            .subscriptions
            .iter()
            .filter(|s| valid_text(&s.id))
            .map(|s| s.id.clone())
            .collect();

        for group in &mut self.groups {
            group.name = clean_label(&group.name, "Group");
            if group
                .subscription_id
                .as_deref()
                .is_some_and(|id| !valid_text(id))
            {
                group.subscription_id = None;
            }
            group.node_ids.retain(|id| valid_text(id));
        }

        for node in &mut self.nodes {
            if node
                .subscription_id
                .as_deref()
                .is_some_and(|id| !valid_subs.contains(id))
            {
                node.subscription_id = None;
            }
            node.server = node.server.trim().to_string();
            let fallback = format!("{}:{}", node.server, node.port);
            node.name = clean_label(&node.name, &fallback);
        }

        sanitize_chains_best_effort(&mut self.nodes);
    }

    fn validate_and_clean(&mut self) -> Result<BackupPreview, String> {
        let mut warnings = Vec::new();
        let subs = unique_ids(self.subscriptions.iter().map(|s| &s.id))?;
        for sub in &self.subscriptions {
            if !valid_text(&sub.name)
                || !valid_text(&sub.url)
                || sub
                    .user_agent
                    .as_ref()
                    .is_some_and(|s| s.chars().any(char::is_control))
            {
                return Err(INVALID.into());
            }
            if let Some(name) = sub.url.strip_prefix(LOCAL_CONFIG_URL_PREFIX) {
                if !valid_text(name) || name.contains(['/', '\\']) {
                    return Err(INVALID.into());
                }
            } else {
                // URL parsers otherwise repair inputs such as 'https:/host', raw
                // spaces and backslashes. Backups must retain an unambiguous URL.
                if sub.url.chars().any(char::is_whitespace)
                    || sub.url.contains('\\')
                    || !sub.url.split_once("://").is_some_and(|(scheme, rest)| {
                        matches!(scheme.to_ascii_lowercase().as_str(), "https" | "http")
                            && !rest.is_empty()
                            && !rest.starts_with('/')
                    })
                {
                    return Err(INVALID.into());
                }
                let parsed =
                    validate_subscription_url_with_options(&sub.url, sub.allow_insecure_http)
                        .map_err(|_| INVALID)?;
                if parsed.scheme() == "http" && !warnings.contains(&"insecure_http") {
                    warnings.push("insecure_http");
                }
            }
        }
        let groups = unique_ids(self.groups.iter().map(|g| &g.id))?;
        for node in &mut self.nodes {
            node.latency = None;
            if node
                .subscription_id
                .as_deref()
                .is_some_and(|id| !subs.contains(id))
            {
                return Err(INVALID.into());
            }
            if node
                .group_id
                .as_deref()
                .is_some_and(|id| !groups.contains(id))
            {
                node.group_id = None;
            }
            if !valid_text(&node.name) || !valid_server(&node.server) || node.port == 0 {
                return Err(INVALID.into());
            }
            check_node_config(node)?;
        }
        // Resolve names in the source namespace. Once imported, a same-name
        // destination node must never change which proxy a chain uses.
        normalize_chains(&mut self.nodes).map_err(|_| INVALID)?;
        let nodes = unique_ids(self.nodes.iter().map(|n| &n.id))?;
        for group in &self.groups {
            // Keep stale explicit IDs and scopes, just like the live resolver.
            // An empty explicit list would turn a constrained group into a
            // dynamic filter and could add unrelated nodes after migration.
            if group
                .subscription_id
                .as_ref()
                .is_some_and(|id| !valid_text(id))
                || group.node_ids.iter().any(|id| !valid_text(id))
            {
                return Err(INVALID.into());
            }
            validate_group(group).map_err(|_| INVALID)?;
        }
        let routing = &mut self.routing_settings;
        unique_ids(routing.custom_rules.iter().map(|r| &r.id))?;
        unique_ids(routing.scene_groups.iter().map(|s| &s.id))?;
        for scene in &mut routing.scene_groups {
            if scene
                .target_node_id
                .as_deref()
                .is_some_and(|id| !nodes.contains(id))
            {
                scene.target_node_id = None;
                if scene.target_mode == SceneTargetMode::Node {
                    scene.target_mode = SceneTargetMode::Auto;
                }
            }
            if scene
                .target_group_id
                .as_deref()
                .is_some_and(|id| !groups.contains(id))
            {
                scene.target_group_id = None;
            }
        }
        let app = &mut self.app_settings;
        if app.mixed_port == 0 || app.clash_api_port == 0 {
            return Err(INVALID.into());
        }
        if app.active_node_id.is_some() {
            // Older databases also store names. Pin the same ID startup
            // would select before moving the data to another device.
            let selected = super::runtime::find_target_node(&self.nodes, app, None);
            if selected.is_none() {
                warnings.push("selection_reset");
            }
            app.active_node_id = selected
                .or_else(|| self.nodes.first())
                .map(|node| node.id.clone());
        }
        // Privileged actions and private local listener settings must be explicitly
        // configured on the new device. Never export Clash or LAN secrets.
        app.clash_api_secret.zeroize();
        app.failover_failure_threshold = app.failover_failure_threshold.max(1);
        app.allow_lan = false;
        app.allow_lan_username.zeroize();
        app.allow_lan_password.zeroize();
        app.android_per_app_packages.clear();
        app.android_per_app_mode = AndroidProxyAppMode::All;
        app.android_root_mode = false;
        app.system_proxy = false;
        app.tun_mode = false;
        app.register_clash_scheme = false;
        Ok(BackupPreview {
            subscriptions: self.subscriptions.len(),
            nodes: self.nodes.len(),
            groups: self.groups.len(),
            rules: routing.custom_rules.len(),
            scene_routing_enabled: routing.scene_routing_enabled,
            warnings,
        })
    }
}

fn check_node_config(node: &mut ProxyNode) -> Result<(), String> {
    use {ProtocolConfig as C, ProtocolType as P};
    // Validate the two discriminants together, without serializing credentials
    // into a second unprotected JSON value for every node.
    let valid = match (node.protocol, &mut node.settings) {
        (P::Tor, C::Tor(tor)) => {
            tor.executable_path = None;
            tor.extra_args.clear();
            tor.torrc.clear();
            true
        }
        (P::Vless, C::Vless(c)) => valid_text(&c.uuid),
        (P::Vmess, C::Vmess(c)) => valid_text(&c.uuid),
        (P::Tuic, C::Tuic(c)) => valid_text(&c.uuid),
        (P::Shadowsocks, C::Shadowsocks(c)) => valid_text(&c.method) && !c.password.is_empty(),
        (P::ShadowsocksR, C::ShadowsocksR(c)) => valid_text(&c.method) && !c.password.is_empty(),
        (P::Trojan, C::Trojan(c)) => !c.password.is_empty(),
        (P::Hysteria2, C::Hysteria2(c)) => !c.password.is_empty(),
        (P::WireGuard, C::WireGuard(c)) => valid_text(&c.private_key) && valid_text(&c.public_key),
        (P::AmneziaWg, C::AmneziaWg(c)) => valid_text(&c.private_key) && valid_text(&c.public_key),
        (P::Masque, C::Masque(c)) => valid_text(&c.private_key) && valid_text(&c.public_key),
        (P::Ssh, C::Ssh(c)) => valid_text(&c.user),
        (P::TrustTunnel, C::TrustTunnel(c)) => !c.username.chars().any(char::is_control),
        (P::AnyTls, C::AnyTls(c)) => !c.password.is_empty(),
        (P::Snell, C::Snell(c)) => !c.psk.is_empty(),
        (P::Mieru, C::Mieru(c)) => valid_text(&c.username) && !c.password.is_empty(),
        (P::Sudoku, C::Sudoku(c)) => !c.key.is_empty(),
        (P::Http, C::Http(_))
        | (P::Socks5, C::Socks5(_))
        | (P::Hysteria, C::Hysteria(_))
        | (P::Tailscale, C::Tailscale(_))
        | (P::ShadowTls, C::ShadowTls(_))
        | (P::Naive, C::Naive(_)) => true,
        _ => false,
    };
    if !valid {
        return Err(INVALID.into());
    }
    Ok(())
}

fn check_path(path: &Path) -> Result<(), String> {
    if path.file_name().is_none() {
        return Err(IO_ERROR.into());
    }
    #[cfg(windows)]
    if path.components().any(|part| {
        matches!(part, std::path::Component::Normal(name) if name.as_encoded_bytes().contains(&b':'))
    }) {
        // Refuse NTFS alternate data streams. The drive prefix is separate.
        return Err(IO_ERROR.into());
    }
    for ancestor in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        match ancestor.symlink_metadata() {
            Ok(m) => {
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    if m.file_attributes() & 0x400 != 0 {
                        return Err(IO_ERROR.into());
                    }
                }
                if m.is_symlink() || (ancestor == path && !m.is_file()) {
                    return Err(IO_ERROR.into());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && ancestor == path => {}
            Err(_) => return Err(IO_ERROR.into()),
        }
    }
    Ok(())
}

pub fn read_backup_file(path: &Path) -> Result<Vec<u8>, String> {
    check_path(path)?;
    let mut options = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.read(true).open(path).map_err(|_| IO_ERROR)?;
    let m = file.metadata().map_err(|_| IO_ERROR)?;
    if !m.is_file() || m.len() > MAX_BYTES as u64 {
        return Err(IO_ERROR.into());
    }
    let mut bytes = Vec::new();
    file.take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| IO_ERROR)?;
    if bytes.len() > MAX_BYTES {
        return Err(IO_ERROR.into());
    }
    Ok(bytes)
}

pub fn write_backup_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if bytes.len() > MAX_BYTES {
        return Err(IO_ERROR.into());
    }
    check_path(path)?;
    // Never replace a database or key if the user selects the wrong file.
    if path.exists() && fs::metadata(path).map_err(|_| IO_ERROR)?.len() != 0 {
        let old = read_backup_file(path)?;
        if !serde_json::from_slice::<Envelope>(&old).is_ok_and(|e| e.format == FORMAT) {
            return Err(IO_ERROR.into());
        }
    }
    // The private writer restricts its parent directory, so use an isolated
    // directory on the target volume rather than changing a user's Downloads ACL.
    let stage = path.with_file_name(format!(".nvp-backup-{}", uuid::Uuid::new_v4()));
    let dir = &mut fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        dir.mode(0o700);
    }
    dir.create(&stage).map_err(|_| IO_ERROR)?;
    let temp = stage.join("backup");
    let result = (|| -> Result<(), String> {
        atomic_write_private_file(&temp, bytes).map_err(|_| IO_ERROR)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if temp.metadata().map_err(|_| IO_ERROR)?.permissions().mode() & 0o777 != 0o600 {
                return Err(IO_ERROR.into());
            }
        }
        #[cfg(windows)]
        crate::storage::atomic::enforce_private_file_acl(&temp).map_err(|_| IO_ERROR)?;
        check_path(path)?;
        replace_file_safely(&temp, path).map_err(|_| IO_ERROR.into())
    })();
    let _ = fs::remove_file(temp);
    let _ = fs::remove_dir(stage);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed() -> Database {
        let db = Database::open_in_memory().unwrap();
        let mut node =
            crate::parser::parse_share_link("trojan://backup-test-password@example.org:443#test")
                .unwrap();
        node.latency = Some(24);
        node.subscription_id = Some("source".into());
        let sub: Subscription = serde_json::from_value(serde_json::json!({
            "name":"source","id":"source","url":"https://example.org/a?token=backup-test-token"
        }))
        .unwrap();
        db.upsert_subscription(&sub).unwrap();
        db.upsert_node(&node).unwrap();
        db.save_app_settings(&AppSettings {
            clash_api_secret: Some("ephemeral".into()),
            active_node_id: Some("deleted-id".into()),
            ..Default::default()
        })
        .unwrap();
        db
    }

    #[test]
    fn authenticated_envelope_roundtrip_and_tamper_rejection() {
        let db = seed();
        let password = "long-test-password";
        assert!(export_backup(&db, "12345").is_err());
        let bytes = export_backup(&db, password).unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        for secret in [
            "backup-test-password",
            "backup-test-token",
            "ephemeral",
            password,
        ] {
            assert!(!text.contains(secret));
        }
        let mut envelope: Envelope = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(envelope.iterations, 600_000);
        assert_eq!(envelope.format, FORMAT);
        let before = serde_json::to_value(db.backup_snapshot().unwrap()).unwrap();
        let manager = CoreManager::new("unused", "unused");
        assert!(restore_backup(
            &db,
            &manager,
            &bytes,
            "wrong-passphrase",
            BackupRestoreMode::Replace
        )
        .is_err());
        assert!(restore_backup(
            &db,
            &manager,
            &bytes[..bytes.len() - 1],
            password,
            BackupRestoreMode::Merge
        )
        .is_err());
        assert!(before == serde_json::to_value(db.backup_snapshot().unwrap()).unwrap());
        envelope.app_version.push('x');
        assert!(inspect_backup(&serde_json::to_vec(&envelope).unwrap(), password).is_err());
        envelope.iterations = 1;
        assert!(inspect_backup(&serde_json::to_vec(&envelope).unwrap(), password).is_err());
        let out = Database::open_in_memory().unwrap();
        let summary =
            restore_backup(&out, &manager, &bytes, password, BackupRestoreMode::Replace).unwrap();
        assert_eq!(summary.nodes, 1);
        let app = out.get_app_settings().unwrap();
        let node = out.list_nodes().unwrap().pop().unwrap();
        assert_eq!(app.active_node_id.as_deref(), Some(node.id.as_str()));
        assert!(app.clash_api_secret.is_none() && !app.system_proxy);
        assert!(node.latency.is_none());
        assert_eq!(
            db.list_subscriptions().unwrap(),
            out.list_subscriptions().unwrap()
        );
        assert!(db.get_app_settings().unwrap().clash_api_secret.is_some());
    }

    #[test]
    fn backup_preserves_only_local_examples_in_both_restore_modes() {
        use crate::service::expectations::Edit;
        let db = seed();
        let input = serde_json::json!({
            "target":"office.invalid", "expected_action":"direct", "note":"private-example"
        });
        let local = db
            .routing_examples(
                true,
                Edit::Add(serde_json::from_value(input.clone()).unwrap()),
            )
            .unwrap();
        let portable = serde_json::to_value(db.backup_snapshot().unwrap()).unwrap();
        assert!(portable.get("routing_expectations").is_none());
        assert!(!portable.to_string().contains("private-example"));
        let mut unknown = portable.clone();
        unknown["unrecognized"] = serde_json::json!([]);
        assert!(serde_json::from_value::<BackupPayload>(unknown).is_err());
        for mode in [BackupRestoreMode::Merge, BackupRestoreMode::Replace] {
            for extra in [
                None,
                Some(serde_json::json!("invalid")),
                Some(serde_json::json!(vec![&input; 65])),
            ] {
                let mut value = portable.clone();
                if let Some(extra) = extra {
                    value["routing_expectations"] = extra;
                }
                let mut data: BackupPayload = serde_json::from_value(value).unwrap();
                data.validate_and_clean().unwrap();
                db.apply_backup(data, mode).unwrap();
                assert_eq!(db.routing_examples(true, Edit::List).unwrap(), local);
            }
        }
    }

    #[test]
    fn invalid_backups_leave_existing_snapshot_unchanged_in_both_modes() {
        let db = seed();
        let root = crate::test_support::WorkDir::new();
        let manager = CoreManager::new(&root.0, root.0.join("runtime"));
        let snapshot = || serde_json::to_value(db.backup_snapshot().unwrap()).unwrap();
        let before = snapshot();
        let oversized = vec![b' '; MAX_BYTES + 1];
        for mode in [BackupRestoreMode::Merge, BackupRestoreMode::Replace] {
            for bad in [b"{".as_slice(), b"null", b"{}", b"[]", &oversized] {
                assert!(restore_backup(&db, &manager, bad, "long-test-pass", mode).is_err());
                assert!(
                    before == snapshot(),
                    "database changed after a rejected {mode:?} restore"
                );
            }
        }
    }

    #[test]
    fn backup_resolves_legacy_active_names_like_startup_before_replacing() {
        let db = seed();
        let mut data = db.backup_snapshot().unwrap();
        let mut target =
            crate::parser::parse_share_link("socks5://example.org:1080#second").unwrap();
        target.id = "selected".into();
        data.nodes.push(target);
        for stored in [" second ", " selected "] {
            data.app_settings.active_node_id = Some(stored.into());
            let preview = data.validate_and_clean().unwrap();
            assert_eq!(
                data.app_settings.active_node_id.as_deref(),
                Some("selected")
            );
            assert!(!preview.warnings.contains(&"selection_reset"));
        }
        db.apply_backup(data, BackupRestoreMode::Replace).unwrap();
        assert_eq!(
            db.get_app_settings().unwrap().active_node_id.as_deref(),
            Some("selected")
        );
    }

    #[test]
    fn backup_pins_legacy_dialers_and_rejects_ambiguous_names() {
        let mut data = seed().backup_snapshot().unwrap();
        let upstream = data.nodes[0].id.clone();
        data.nodes[0].dialer_proxy = Some("DIRECT".into());
        let mut child = crate::parser::parse_share_link("socks5://127.0.0.1:1080#child").unwrap();
        child.dialer_proxy = Some("test".into());
        data.nodes.push(child);
        data.validate_and_clean().unwrap();
        assert_eq!(data.nodes[0].dialer_proxy, None);
        assert_eq!(data.nodes[1].dialer_proxy, Some(upstream));
        // Opening the same payload again must accept the normalized form.
        data.validate_and_clean().unwrap();
        data.nodes[1].dialer_proxy = Some("test".into());
        let mut other = data.nodes[0].clone();
        other.id = "other".into();
        data.nodes.push(other);
        assert_eq!(data.validate_and_clean().unwrap_err(), INVALID);
    }

    #[test]
    fn rejects_invalid_urls_nodes_and_cycles_before_writes() {
        for url in [
            "file:///var/config",
            "https:/example.org",
            "https://example.org/space malformed",
            "http://example.org/sub",
            "bad url",
            "https://127.0.0.1:8080",
            "local:///tmp/file",
        ] {
            let mut data = seed().backup_snapshot().unwrap();
            data.subscriptions[0].url = url.into();
            assert!(data.validate_and_clean().is_err());
        }
        let mut data = seed().backup_snapshot().unwrap();
        data.subscriptions[0].url = "http://example.org/sub".into();
        data.subscriptions[0].allow_insecure_http = true;
        assert!(data
            .validate_and_clean()
            .unwrap()
            .warnings
            .contains(&"insecure_http"));
        data.nodes[0].dialer_proxy = Some(data.nodes[0].id.clone());
        assert!(data.validate_and_clean().is_err());
        data.nodes[0].dialer_proxy = None;
        for server in [
            "file:///tmp/file",
            "[::1",
            "::1]",
            "a..example",
            "x%2fy",
            "[]",
        ] {
            data.nodes[0].server = server.into();
            assert!(data.validate_and_clean().is_err());
        }
        for server in [
            "::1",
            "[::1]",
            "example.org",
            "127.0.0.1",
            "节点.example.org",
        ] {
            data.nodes[0].server = server.into();
            data.validate_and_clean().unwrap();
        }
        data.nodes[0].protocol = ProtocolType::Http;
        assert!(data.validate_and_clean().is_err());
    }

    #[test]
    fn export_cleans_tabs_uppercase_local_dangling_chains_and_passwordless_tunnels() {
        let db = seed();
        let mut local_sub = Subscription {
            id: "sub-local".into(),
            name: "机场\t本地订阅".into(),
            url: "LOCAL://clash/profile.yaml".into(),
            enabled: true,
            user_agent: Some("ClashMeta\t/1.19".into()),
            update_interval_mins: None,
            use_proxy: false,
            updated_at: None,
            upload: None,
            download: None,
            total: None,
            expire: None,
            home_url: None,
            sort_order: 1,
            allow_insecure_http: true,
        };
        db.upsert_subscription(&local_sub).unwrap();

        let mut tuic = crate::parser::parse_share_link(
            "tuic://11111111-1111-1111-1111-111111111111@example.org:443#TUIC\t无密",
        )
        .unwrap();
        tuic.subscription_id = Some("sub-local".into());
        tuic.dialer_proxy = Some("deleted-upstream-id".into());
        db.upsert_node(&tuic).unwrap();

        let mut trust =
            crate::parser::parse_share_link("trusttunnel://user@example.org:443#Trust").unwrap();
        if let ProtocolConfig::TrustTunnel(ref mut cfg) = trust.settings {
            cfg.username.clear();
            cfg.password.clear();
        }
        trust.dialer_proxy = Some("ambiguous-name".into());
        db.upsert_node(&trust).unwrap();

        let bytes = export_backup(&db, "long-test-password").unwrap();
        let preview = inspect_backup(&bytes, "long-test-password").unwrap();
        assert_eq!(preview.subscriptions, 2);
        assert_eq!(preview.nodes, 3);

        let restored = Database::open_in_memory().unwrap();
        let manager = CoreManager::new("unused", "unused");
        restore_backup(
            &restored,
            &manager,
            &bytes,
            "long-test-password",
            BackupRestoreMode::Replace,
        )
        .unwrap();
        let subs = restored.list_subscriptions().unwrap();
        let saved_local = subs.iter().find(|s| s.id == "sub-local").unwrap();
        assert_eq!(saved_local.url, "local://clash_profile.yaml");
        assert_eq!(saved_local.name, "机场 本地订阅");
        assert_eq!(saved_local.user_agent.as_deref(), Some("ClashMeta/1.19"));
        let saved_tuic = restored.get_node(&tuic.id).unwrap().unwrap();
        assert_eq!(saved_tuic.dialer_proxy, None);
        let saved_trust = restored.get_node(&trust.id).unwrap().unwrap();
        assert_eq!(saved_trust.dialer_proxy, None);

        local_sub.url = "LOCAL://my-profile.yaml".into();
        crate::service::subscription::normalize_subscription_for_save(&mut local_sub).unwrap();
        assert_eq!(local_sub.url, "local://my-profile.yaml");
        local_sub.url = "local://nested/path.yaml".into();
        assert!(
            crate::service::subscription::normalize_subscription_for_save(&mut local_sub).is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn file_permissions_and_link_rejection() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(uuid::Uuid::new_v4().to_string());
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o750)).unwrap();
        let file = root.join("snapshot.nvpbackup");
        let alias = root.join("link");
        write_backup_file(&file, b"encrypted").unwrap();
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(root.metadata().unwrap().permissions().mode() & 0o777, 0o750);
        symlink(&file, &alias).unwrap();
        assert!(read_backup_file(&alias).is_err());
        assert!(write_backup_file(&alias, b"bad").is_err());
        let linked_dir = root.join("linked-dir");
        symlink(&root, &linked_dir).unwrap();
        assert!(read_backup_file(&linked_dir.join("snapshot.nvpbackup")).is_err());
        assert!(write_backup_file(&linked_dir.join("new"), b"bad").is_err());
        assert!(!root.join("new").exists());
        assert_eq!(read_backup_file(&file).unwrap(), b"encrypted");
        fs::remove_dir_all(root).unwrap();
    }
}
