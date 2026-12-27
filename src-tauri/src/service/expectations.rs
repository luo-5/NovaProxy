//! Saved, user-entered examples only. No DNS lookups, online probes or connection lists.
use super::{diagnose::normalize_target, groups, routing::Simulator, run_blocking, AppState};
use crate::generator::rule_simulator::{RuleSimulationInput, RuleSimulationResult};
use crate::model::{
    CoreType, ExpectationReason as Reason, ExpectationVerdict as Verdict, ExpectedAction as Action,
    RoutingExpectation, RoutingExpectationResult, RuleAction, RuleItem, RuleType, SceneTargetMode,
};

pub(crate) const MAX_EXPECTATIONS: usize = 64;

pub(crate) enum Edit {
    List,
    Add(RoutingExpectation),
    Remove(String),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ExpectationError {
    Full,
    Disabled,
    Missing,
    Invalid,
    Storage,
}

impl From<crate::storage::StorageError> for ExpectationError {
    fn from(_: crate::storage::StorageError) -> Self {
        Self::Storage
    }
}

impl ExpectationError {
    fn code(self) -> String {
        match self {
            Self::Full => "expect:full",
            Self::Disabled => "expect:disabled",
            Self::Missing => "expect:missing",
            Self::Invalid => "expect:invalid",
            Self::Storage => "expect:storage",
        }
        .into()
    }
}

fn clean_field(text: Option<String>, limit: usize) -> Result<Option<String>, ExpectationError> {
    let Some(text) = text else { return Ok(None) };
    if text.chars().any(char::is_control) || text.chars().count() > limit {
        return Err(ExpectationError::Invalid);
    }
    let value = text.trim();
    Ok((!value.is_empty()).then(|| value.to_owned()))
}

impl RoutingExpectation {
    pub(crate) fn normalized(mut self) -> Result<Self, ExpectationError> {
        if self.port == Some(0) || self.target.chars().any(char::is_control) {
            return Err(ExpectationError::Invalid);
        }
        self.target = normalize_target(&self.target).map_err(|_| ExpectationError::Invalid)?;
        self.expected_target_group = clean_field(self.expected_target_group, 128)?;
        self.note = clean_field(self.note, 256)?;
        self.id = uuid::Uuid::new_v4().to_string();
        Ok(self)
    }
}

pub(crate) async fn edit(
    state: &AppState,
    cli: bool,
    edit: Edit,
) -> Result<Vec<RoutingExpectation>, String> {
    let db = state.db.clone();
    run_blocking(move || {
        db.routing_examples(cli, edit)
            .map_err(ExpectationError::code)
    })
    .await
}

pub(crate) async fn check(
    state: &AppState,
    cli: bool,
    core: Option<CoreType>,
) -> Result<Vec<RoutingExpectationResult>, String> {
    let state = state.clone();
    run_blocking(move || {
        let items = state
            .db
            .routing_examples(cli, Edit::List)
            .map_err(ExpectationError::code)?;
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let simulator = Simulator::load(&state, cli, core)?;
        Ok(items
            .into_iter()
            .map(|item| evaluate(&simulator, item))
            .collect())
    })
    .await
}

// Only custom rules BEFORE the simulated winner can make that decision
// uncertain. The simulator uses a stable sort, including equal priorities.
fn unresolved(
    sim: &Simulator,
    item: &RoutingExpectation,
    result: &RuleSimulationResult,
    winner: Option<(usize, &RuleItem)>,
) -> Option<(Reason, &'static str)> {
    if matches!(
        result.matched_rule_source.as_str(),
        "mode" | "private_direct"
    ) || sim.routing.mode != crate::model::RoutingMode::Rule
    {
        return None;
    }
    let domain = result.detected_kind == "domain";
    let xray = sim.primary == Some(CoreType::Xray);
    let earlier = sim
        .routing
        .custom_rules
        .iter()
        .enumerate()
        .filter(|(idx, rule)| {
            rule.enabled
                && !rule.pattern.trim().is_empty()
                && winner.is_none_or(|(i, r)| (rule.sort_order, *idx) < (r.sort_order, i))
        })
        .filter_map(|(i, r)| {
            let reason = match r.rule_type {
                RuleType::IpCidr if domain => Reason::NeedsDns,
                RuleType::ProcessName if !xray => Reason::MissingContext,
                RuleType::Port if item.port.is_none() => Reason::MissingContext,
                _ => return None,
            };
            Some(((r.sort_order, i), reason))
        })
        .min_by_key(|(order, _)| *order);
    if let Some((_, reason)) = earlier {
        return Some((reason, "custom_rule"));
    }
    if result.final_action == "unknown" || !result.ruleset_caveats.is_empty() {
        return Some((
            Reason::ExternalRuleset,
            if winner.is_some() {
                "custom_rule_ruleset"
            } else {
                // The built-in domain lists (ads/CN) need the core. Literal
                // IPs use the local CN table and never produce this caveat.
                "geosite"
            },
        ));
    }
    None
}

// Compare stable tags/IDs or exact names, never formatted labels (which may
// contain arrows, translated text or a fallback node with a similar name).
fn group_outcome(
    sim: &Simulator,
    result: &RuleSimulationResult,
    matched: Option<&RuleItem>,
    expected: Option<&str>,
) -> (Option<String>, bool) {
    let tag = matched.and_then(|r| match &r.action {
        RuleAction::Tag(t) => Some(t.as_str()),
        _ => None,
    });
    let scene_id = if result.matched_rule_source == "scene_group" {
        result.matched_rule_id.as_deref()
    } else {
        tag
    };
    let scene = sim.routing.scene_groups.iter().find(|g| {
        sim.routing.scene_routing_enabled && g.enabled && Some(g.id.as_str()) == scene_id
    });
    let mut agrees = expected.is_none()
        || scene.is_some_and(|s| expected == Some(&s.id) || expected == Some(&s.name));
    let mut actual = scene.map(|s| s.id.clone());
    if sim.primary == Some(CoreType::Xray) {
        // Xray lowers scenes to static outbounds, not policy group selectors.
        return (actual, agrees);
    }
    let policy = match scene {
        Some(s) if s.target_mode == SceneTargetMode::Auto => s
            .target_group_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        Some(_) => None,
        None => tag,
    };
    if let Some(tag) = policy {
        if scene.is_none() {
            // Same precedence as resolve_action_outcome. A node and a group
            // can have the same identifier after an import.
            match tag.trim().to_ascii_lowercase().as_str() {
                "auto" => {
                    return (
                        Some("auto".into()),
                        expected.is_none_or(|v| v.eq_ignore_ascii_case("auto")),
                    )
                }
                "direct" | "proxy" | "block" | "reject" => return (actual, agrees),
                _ if sim.nodes.iter().any(|node| node.id == tag) => return (actual, agrees),
                _ => {}
            }
        }
        if let Some(group) = sim.groups.iter().find(|g| {
            if scene.is_some() {
                g.is_user_defined && tag == g.id
            } else {
                tag == g.id || (g.is_user_defined && tag == groups::tag(&g.id))
            }
        }) {
            // Empty user policies fall back to the active outbound. Imported
            // empty groups still exist as DIRECT-only selectors.
            if !group.is_user_defined
                || groups::runnable_member_count(
                    group,
                    &sim.nodes,
                    sim.primary,
                    sim.active_id.as_deref(),
                ) > 0
            {
                actual = Some(group.name.clone());
                agrees |= expected.is_some_and(|e| {
                    e == group.id
                        || e == group.name
                        || (group.is_user_defined && e == groups::tag(&group.id))
                });
            }
        }
    }
    (actual, agrees)
}

fn evaluate(sim: &Simulator, item: RoutingExpectation) -> RoutingExpectationResult {
    // Current rule types have no transport predicate. TCP/UDP remains part of
    // the example, just as in rule test. Never infer an omitted port from it.
    let query = RuleSimulationInput {
        query: item.target.clone(),
        port: item.port,
        process_name: None,
    };
    let mut out = RoutingExpectationResult {
        id: item.id.clone(),
        expectation: item,
        offline_only: true,
        verdict: Verdict::Indeterminate,
        actual_action: None,
        actual_group: None,
        actual_source: "unknown".into(),
        reason: Reason::Unsupported,
    };
    let Ok(result) = sim.simulate(&query) else {
        return out;
    };
    let winner = sim.routing.custom_rules.iter().enumerate().find(|(_, r)| {
        result.matched_rule_source.starts_with("custom_rule")
            && Some(&r.id) == result.matched_rule_id.as_ref()
    });
    if let Some((reason, source)) = unresolved(sim, &out.expectation, &result, winner) {
        out.actual_source = source.into();
        out.reason = reason;
        return out;
    }
    let action = match result.final_action.as_str() {
        "direct" => Action::Direct,
        "block" => Action::Block,
        "proxy" | "scene" => Action::Proxy,
        _ => return out,
    };
    let (group, agrees) = group_outcome(
        sim,
        &result,
        winner.map(|(_, r)| r),
        out.expectation.expected_target_group.as_deref(),
    );
    out.actual_action = Some(action);
    out.actual_source = result.matched_rule_source;
    out.actual_group = group;
    (out.verdict, out.reason) = if action != out.expectation.expected_action {
        (Verdict::Changed, Reason::ActionChanged)
    } else if !agrees {
        (Verdict::Changed, Reason::GroupChanged)
    } else {
        (Verdict::Matched, Reason::Matched)
    };
    out
}

#[cfg(test)]
mod tests;
