//! Pure local, zero-network routing rule simulator matching `generator/routing.rs` priority.

use crate::generator::cn_ip::{is_cn_ip, is_non_public_ip};
use crate::model::node::ProxyNode;
use crate::model::routing::{RoutingSettings, RuleAction, RuleItem, RuleType, SceneTargetMode};
use crate::model::settings::RoutingMode;
use crate::model::subscription::NodeGroup;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
#[cfg(test)]
use ts_rs::TS;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct RuleSimulationInput {
    pub query: String,
    #[serde(default)]
    pub process_name: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct RuleEvaluationStep {
    pub stage: String,
    pub matched: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct RuleSimulationResult {
    pub normalized_host: String,
    pub detected_kind: String, // "domain" | "ipv4" | "ipv6"
    pub resolved_port: Option<u16>,
    pub final_action: String, // "proxy" | "direct" | "block" | "scene" | "tag" | "unknown"
    pub resolved_target_label: String,
    pub matched_rule_source: String,
    pub matched_rule_summary: String,
    pub matched_rule_id: Option<String>,
    pub ruleset_caveats: Vec<String>,
    pub trace: Vec<RuleEvaluationStep>,
}

mod matching;
use matching::{
    domain_suffix_matches, parse_query_host_and_port, resolve_action_outcome, resolve_node_label,
    resolve_scene_auto_label, rule_matches_locally,
};
mod evaluation;
pub(crate) use evaluation::simulate_for_core;
pub use evaluation::simulate_routing_rule;
#[cfg(test)]
mod tests;
