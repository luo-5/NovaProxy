use serde::{Deserialize, Serialize};
#[cfg(test)]
use ts_rs::TS;

/// Subscription refresh policy sentinel values stored in `update_interval_mins`.
/// Keeping these semantics on the existing column avoids breaking SQLite schemas or IPC bindings.
pub const SUBSCRIPTION_REFRESH_MANUAL: u32 = 0;
pub const SUBSCRIPTION_REFRESH_ON_STARTUP: u32 = 1;
pub const SUBSCRIPTION_REFRESH_MIN_PERIODIC_MINS: u32 = 10;

/// Subscription source metadata and quota tracking
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub user_agent: Option<String>,
    #[serde(default)]
    pub update_interval_mins: Option<u32>,
    #[serde(default)]
    pub use_proxy: bool,
    #[serde(default)]
    #[cfg_attr(test, ts(type = "number | null"))]
    pub updated_at: Option<i64>,
    #[serde(default)]
    #[cfg_attr(test, ts(type = "number | null"))]
    pub upload: Option<u64>,
    #[serde(default)]
    #[cfg_attr(test, ts(type = "number | null"))]
    pub download: Option<u64>,
    #[serde(default)]
    #[cfg_attr(test, ts(type = "number | null"))]
    pub total: Option<u64>,
    #[serde(default)]
    #[cfg_attr(test, ts(type = "number | null"))]
    pub expire: Option<i64>,
    #[serde(default)]
    pub home_url: Option<String>,
    #[serde(default)]
    pub sort_order: i32,
    #[serde(default)]
    pub allow_insecure_http: bool,
}

fn default_enabled() -> bool {
    true
}

/// Outbound proxy group strategy
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
#[serde(rename_all = "lowercase")]
pub enum GroupType {
    #[default]
    Selector,
    UrlTest,
    Fallback,
    LoadBalance,
}

impl GroupType {
    pub fn as_str(&self) -> &'static str {
        match self {
            GroupType::Selector => "selector",
            GroupType::UrlTest => "urltest",
            GroupType::Fallback => "fallback",
            GroupType::LoadBalance => "loadbalance",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "urltest" | "url-test" => GroupType::UrlTest,
            "fallback" => GroupType::Fallback,
            "loadbalance" | "load-balance" => GroupType::LoadBalance,
            _ => GroupType::Selector,
        }
    }
}

/// User-defined or subscription-generated proxy group
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct NodeGroup {
    pub id: String,
    pub name: String,
    pub group_type: GroupType,
    #[serde(default)]
    pub node_ids: Vec<String>,
    #[serde(default)]
    pub test_url: Option<String>,
    #[serde(default)]
    pub interval_secs: Option<u32>,
    #[serde(default)]
    pub sort_order: i32,
    #[serde(default)]
    pub filter_regex: Option<String>,
    #[serde(default)]
    pub exclude_regex: Option<String>,
    #[serde(default)]
    pub subscription_id: Option<String>,
    #[serde(default)]
    pub tolerance_ms: Option<u32>,
    #[serde(default)]
    pub is_user_defined: bool,
}

/// Historical latency measurement record for a node
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct LatencyRecord {
    #[cfg_attr(test, ts(type = "number"))]
    pub id: i64,
    pub node_id: String,
    #[cfg_attr(test, ts(type = "number"))]
    pub tested_at: i64,
    #[cfg_attr(test, ts(type = "number | null"))]
    pub latency_ms: Option<i64>,
    pub test_type: String,
    #[serde(default)]
    pub error_msg: Option<String>,
}

/// Compact, display-safe effects only. No node configuration or provider URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(TS))]
pub struct SubscriptionRefreshPreview {
    pub added_count: usize,
    pub removed_count: usize,
    pub updated_count: usize,
    pub unchanged_count: usize,
    pub active_node_removed: bool,
    pub active_node_name: Option<String>,
    pub replacement_node_name: Option<String>,
    pub affected_policy_groups: Vec<String>,
    pub affected_relay_chains: usize,
    pub source_revision: String,
    pub high_impact: bool,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(TS))]
pub struct SubscriptionRefreshTicket {
    pub ticket: String,
    pub preview: SubscriptionRefreshPreview,
}
