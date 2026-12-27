//! Local examples for the rule simulator. These are not rules or traffic records.
use serde::{Deserialize, Serialize};
#[cfg(test)]
use ts_rs::TS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
#[serde(rename_all = "snake_case")]
pub enum ExpectedAction {
    Proxy,
    Direct,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
#[serde(rename_all = "snake_case")]
pub enum ExpectationProtocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct RoutingExpectation {
    #[serde(default)]
    pub id: String,
    pub target: String,
    pub port: Option<u16>,
    pub proto: Option<ExpectationProtocol>,
    pub expected_action: ExpectedAction,
    pub expected_target_group: Option<String>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
#[serde(rename_all = "snake_case")]
pub enum ExpectationVerdict {
    Matched,
    Changed,
    Indeterminate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
#[serde(rename_all = "snake_case")]
pub enum ExpectationReason {
    Matched,
    ActionChanged,
    GroupChanged,
    NeedsDns,
    ExternalRuleset,
    MissingContext,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct RoutingExpectationResult {
    pub id: String,
    pub expectation: RoutingExpectation,
    pub verdict: ExpectationVerdict,
    pub actual_action: Option<ExpectedAction>,
    pub actual_source: String,
    pub actual_group: Option<String>,
    pub reason: ExpectationReason,
    pub offline_only: bool,
}
