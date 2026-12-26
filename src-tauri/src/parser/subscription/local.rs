use super::*;

pub const LOCAL_CONFIG_URL_PREFIX: &str = "local://";
const MAX_LOCAL_CONFIG_BYTES: usize = 10 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct LocalConfigImportResult {
    pub subscription: Subscription,
    pub report: SubscriptionParseReport,
    pub replaced_existing: bool,
}

fn strip_config_extension(name: &str) -> &str {
    let lower = name.to_ascii_lowercase();
    for ext in [".yaml", ".yml", ".json", ".conf", ".txt"] {
        if lower.ends_with(ext) && name.len() > ext.len() {
            return &name[..name.len() - ext.len()];
        }
    }
    name
}

/// Imports a local configuration file (Clash YAML, sing-box/SIP008 JSON, WireGuard .conf,
/// share links, or base64 links) into the database as a `local://` subscription.
pub fn import_local_config_into_db(
    db: &crate::storage::Database,
    file_name: &str,
    content: &str,
) -> Result<LocalConfigImportResult, String> {
    if content.trim().is_empty() {
        return Err("Local config content is empty".to_string());
    }
    if content.len() > MAX_LOCAL_CONFIG_BYTES {
        return Err(format!(
            "Local config exceeds maximum allowed size of {} MiB",
            MAX_LOCAL_CONFIG_BYTES / (1024 * 1024)
        ));
    }

    let clean_name = std::path::Path::new(file_name)
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("imported-config.yaml")
        .to_string();

    let report = parse_subscription_content(content).map_err(|e| e.to_string())?;
    if report.nodes.is_empty() {
        return Err("No valid proxy nodes were found in the local config".to_string());
    }

    let raw_path = std::path::Path::new(file_name);
    let local_url = match raw_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => {
            use sha2::Digest as _;
            let norm_parent = parent.to_string_lossy().replace('\\', "/");
            let hash = hex::encode(sha2::Sha256::digest(norm_parent.as_bytes()));
            format!("{LOCAL_CONFIG_URL_PREFIX}{clean_name}#{}", &hash[..12])
        }
        None => format!("{LOCAL_CONFIG_URL_PREFIX}{clean_name}"),
    };
    let display_name = strip_config_extension(&clean_name).trim();
    let display_name = if display_name.is_empty() {
        clean_name.clone()
    } else {
        display_name.to_string()
    };

    let existing_subs = db.list_subscriptions().map_err(|e| e.to_string())?;
    let existing = existing_subs.into_iter().find(|s| s.url == local_url);
    let now = Utc::now().timestamp();

    let (sub, replaced_existing) = match existing {
        Some(mut prev) => {
            prev.name = display_name;
            prev.enabled = true;
            prev.updated_at = Some(now);
            (prev, true)
        }
        None => (
            Subscription {
                id: format!("sub-local-{}", uuid::Uuid::new_v4()),
                name: display_name,
                url: local_url,
                enabled: true,
                user_agent: None,
                update_interval_mins: None,
                use_proxy: false,
                updated_at: Some(now),
                upload: None,
                download: None,
                total: None,
                expire: None,
                home_url: None,
                sort_order: 0,
                allow_insecure_http: false,
            },
            false,
        ),
    };

    let report = db
        .commit_subscription_report(&sub, None, report)
        .map_err(|e| e.to_string())?;

    let prior = db
        .get_app_settings()
        .map_err(|e| e.to_string())?
        .active_node_id;
    let exists = match prior.as_deref() {
        Some(id) => db.get_node(id).map_err(|e| e.to_string())?.is_some(),
        None => false,
    };
    if !exists {
        let next = report.nodes.first().map(|n| n.id.clone());
        db.modify_app_settings_atomic(false, false, |settings| {
            if settings.active_node_id != prior || prior == next {
                return Ok((false, ()));
            }
            settings.active_node_id = next;
            Ok((true, ()))
        })?;
    }

    Ok(LocalConfigImportResult {
        subscription: sub,
        report,
        replaced_existing,
    })
}
