use crate::model::settings::RoutingMode;
use serde::{Deserialize, Serialize};
#[cfg(test)]
use ts_rs::TS;

/// Rule matching condition type
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
#[serde(rename_all = "snake_case")]
pub enum RuleType {
    Domain,
    DomainSuffix,
    DomainKeyword,
    DomainRegex,
    IpCidr,
    ProcessName,
    Port,
    GeoSite,
    GeoIp,
}

impl RuleType {
    pub fn as_str(&self) -> &'static str {
        match self {
            RuleType::Domain => "domain",
            RuleType::DomainSuffix => "domain_suffix",
            RuleType::DomainKeyword => "domain_keyword",
            RuleType::DomainRegex => "domain_regex",
            RuleType::IpCidr => "ip_cidr",
            RuleType::ProcessName => "process_name",
            RuleType::Port => "port",
            RuleType::GeoSite => "geosite",
            RuleType::GeoIp => "geoip",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        Self::from_stored_name(s).unwrap_or(Self::DomainSuffix)
    }

    pub(crate) fn from_stored_name(s: &str) -> Option<Self> {
        Some(match s.to_ascii_lowercase().as_str() {
            "domain" | "full" => RuleType::Domain,
            "domain_suffix" | "suffix" => RuleType::DomainSuffix,
            "domain_keyword" | "keyword" => RuleType::DomainKeyword,
            "domain_regex" | "regex" => RuleType::DomainRegex,
            "ip_cidr" | "ip" | "cidr" => RuleType::IpCidr,
            "process_name" | "process" => RuleType::ProcessName,
            "port" => RuleType::Port,
            "geosite" => RuleType::GeoSite,
            "geoip" => RuleType::GeoIp,
            _ => return None,
        })
    }
}

/// Action to execute when a rule matches
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
#[serde(tag = "type", content = "target", rename_all = "lowercase")]
pub enum RuleAction {
    Proxy,
    Direct,
    Block,
    Tag(String),
}

impl RuleAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            RuleAction::Proxy => "proxy",
            RuleAction::Direct => "direct",
            RuleAction::Block => "block",
            RuleAction::Tag(_) => "tag",
        }
    }

    pub fn target_tag<'a>(&'a self, default_proxy_tag: &'a str) -> &'a str {
        match self {
            RuleAction::Proxy => default_proxy_tag,
            RuleAction::Direct => "direct",
            RuleAction::Block => "block",
            RuleAction::Tag(t) => t.as_str(),
        }
    }
}

/// Individual customizable routing rule
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct RuleItem {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub rule_type: RuleType,
    pub pattern: String,
    pub action: RuleAction,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub sort_order: i32,
}

fn default_true() -> bool {
    true
}

/// Target mode for a scene-based routing policy group.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
#[serde(rename_all = "snake_case")]
pub enum SceneTargetMode {
    #[default]
    Auto,
    Node,
    Direct,
    Block,
}

/// Independent scene-based proxy policy group (opt-in, disabled by default).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct SceneGroup {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub preset: bool,
    #[serde(default)]
    pub target_mode: SceneTargetMode,
    #[serde(default)]
    pub target_node_id: Option<String>,
    // In Auto mode, an explicit policy group overrides the global URL test.
    #[serde(default)]
    pub target_group_id: Option<String>,
    #[serde(default)]
    pub builtin_domains: Vec<String>,
}

/// Outcome of switching a single scene policy group's target node/mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct SceneSwitchResult {
    pub hot_switched: bool,
    pub requires_restart: bool,
    pub target_label: String,
}

/// Returns the default preset scene groups (AI, Streaming, General Proxy).
pub fn default_scene_groups() -> Vec<SceneGroup> {
    vec![
        SceneGroup {
            id: "scene-ai".to_string(),
            name: "AI Services".to_string(),
            enabled: true,
            preset: true,
            target_mode: SceneTargetMode::Auto,
            target_node_id: None,
            target_group_id: None,
            builtin_domains: vec![
                "openai.com".to_string(),
                "chatgpt.com".to_string(),
                "oaistatic.com".to_string(),
                "anthropic.com".to_string(),
                "claude.ai".to_string(),
                "gemini.google.com".to_string(),
                "generativelanguage.googleapis.com".to_string(),
                "aistudio.google.com".to_string(),
                "perplexity.ai".to_string(),
            ],
        },
        SceneGroup {
            id: "scene-streaming".to_string(),
            name: "Streaming".to_string(),
            enabled: true,
            preset: true,
            target_mode: SceneTargetMode::Auto,
            target_node_id: None,
            target_group_id: None,
            builtin_domains: vec![
                "youtube.com".to_string(),
                "youtu.be".to_string(),
                "googlevideo.com".to_string(),
                "netflix.com".to_string(),
                "nflxvideo.net".to_string(),
                "disneyplus.com".to_string(),
                "spotify.com".to_string(),
                "twitch.tv".to_string(),
            ],
        },
        SceneGroup {
            id: "scene-general".to_string(),
            name: "General Proxy".to_string(),
            enabled: true,
            preset: true,
            target_mode: SceneTargetMode::Auto,
            target_node_id: None,
            target_group_id: None,
            builtin_domains: vec![
                "github.com".to_string(),
                "githubusercontent.com".to_string(),
                "wikipedia.org".to_string(),
                "reddit.com".to_string(),
                "x.com".to_string(),
                "twitter.com".to_string(),
            ],
        },
    ]
}

/// Validates and canonicalizes scene group IDs (`scene-[a-z0-9_-]{1,32}`), names, and domains.
/// Caps total scene groups at 32 and deduplicates IDs and domain suffixes.
pub fn normalize_scene_groups(groups: &[SceneGroup]) -> Vec<SceneGroup> {
    let mut seen_ids = std::collections::HashSet::new();
    let mut out = Vec::new();
    for g in groups {
        if out.len() >= 32 {
            break;
        }
        let raw_id = g.id.trim().to_ascii_lowercase();
        let slug: String = raw_id
            .strip_prefix("scene-")
            .unwrap_or(raw_id.as_str())
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(32)
            .collect();
        if slug.is_empty() {
            continue;
        }
        let id = format!("scene-{slug}");
        if !seen_ids.insert(id.clone()) {
            continue;
        }
        let name = g
            .name
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(48)
            .collect::<String>();
        let clean_name = if name.is_empty() { id.clone() } else { name };

        let mut seen_domains = std::collections::BTreeSet::new();
        for d in &g.builtin_domains {
            let cleaned = d
                .trim()
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if cleaned.is_empty()
                || cleaned.len() > 253
                || cleaned
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || c == ',' || c == '/')
            {
                continue;
            }
            seen_domains.insert(cleaned);
        }

        let target_node_id = g
            .target_node_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        out.push(SceneGroup {
            id,
            name: clean_name,
            enabled: g.enabled,
            preset: g.preset,
            target_mode: g.target_mode,
            target_node_id,
            target_group_id: g
                .target_group_id
                .as_deref()
                .map(str::trim)
                .filter(|id| g.target_mode == SceneTargetMode::Auto && !id.is_empty())
                .map(str::to_string),
            builtin_domains: seen_domains.into_iter().collect(),
        });
    }
    out
}

/// Application-wide routing settings
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct RoutingSettings {
    #[serde(default)]
    pub mode: RoutingMode,
    #[serde(default = "default_true")]
    pub cn_direct: bool,
    #[serde(default = "default_true")]
    pub private_direct: bool,
    #[serde(default = "default_true")]
    pub ads_block: bool,
    #[serde(default)]
    pub custom_rules: Vec<RuleItem>,
    #[serde(default = "default_outbound_proxy")]
    pub default_outbound: String,
    #[serde(default)]
    pub ruleset_mirror_base: Option<String>,
    #[serde(default)]
    pub scene_routing_enabled: bool,
    #[serde(default)]
    pub scene_groups: Vec<SceneGroup>,
}

fn default_outbound_proxy() -> String {
    "proxy".to_string()
}

impl Default for RoutingSettings {
    fn default() -> Self {
        Self {
            mode: RoutingMode::Rule,
            cn_direct: true,
            private_direct: true,
            ads_block: true,
            custom_rules: Vec::new(),
            default_outbound: "proxy".to_string(),
            ruleset_mirror_base: None,
            scene_routing_enabled: false,
            scene_groups: Vec::new(),
        }
    }
}

/// DNS domain resolution IP preference strategy
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
#[serde(rename_all = "snake_case")]
pub enum DnsStrategy {
    #[default]
    PreferIpv4,
    PreferIpv6,
    Ipv4Only,
    Ipv6Only,
}

impl DnsStrategy {
    pub fn as_singbox_str(&self) -> &'static str {
        match self {
            DnsStrategy::PreferIpv4 => "prefer_ipv4",
            DnsStrategy::PreferIpv6 => "prefer_ipv6",
            DnsStrategy::Ipv4Only => "ipv4_only",
            DnsStrategy::Ipv6Only => "ipv6_only",
        }
    }
}

/// Global DNS configuration settings
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct DnsSettings {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub fake_ip: bool,
    #[serde(default = "default_fake_ip_range")]
    pub fake_ip_range: String,
    #[serde(default = "default_domestic_dns")]
    pub domestic_dns: Vec<String>,
    #[serde(default = "default_remote_dns")]
    pub remote_dns: Vec<String>,
    #[serde(default = "default_fallback_dns")]
    pub fallback_dns: Vec<String>,
    #[serde(default)]
    pub strategy: DnsStrategy,
    #[serde(default)]
    pub disable_ipv6: bool,
    #[serde(default = "default_true")]
    pub auto_adapt_node_dns: bool,
}

fn default_fake_ip_range() -> String {
    "198.18.0.0/15".to_string()
}

fn default_domestic_dns() -> Vec<String> {
    vec![
        "https://223.5.5.5/dns-query".to_string(),
        "223.5.5.5".to_string(),
    ]
}

fn default_remote_dns() -> Vec<String> {
    vec![
        "https://8.8.8.8/dns-query".to_string(),
        "https://1.1.1.1/dns-query".to_string(),
    ]
}

fn default_fallback_dns() -> Vec<String> {
    vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()]
}

impl Default for DnsSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            fake_ip: true,
            fake_ip_range: default_fake_ip_range(),
            domestic_dns: default_domestic_dns(),
            remote_dns: default_remote_dns(),
            fallback_dns: default_fallback_dns(),
            strategy: DnsStrategy::default(),
            disable_ipv6: false,
            auto_adapt_node_dns: true,
        }
    }
}
