//! Resolve engine requirements against a validated, hot-reloadable capabilities table.

use crate::model::{CoreType, ProtocolType, ProxyNode, TransportKind};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;
#[cfg(test)]
use ts_rs::TS;

mod defaults;

pub use defaults::DEFAULT_CAPABILITIES_JSON;
#[cfg(test)]
mod tests;

#[derive(Debug, Error)]
pub enum CapabilityError {
    #[error("Failed to parse capabilities JSON: {0}")]
    InvalidJson(#[from] serde_json::Error),
    #[error("Failed to read capabilities file: {0}")]
    Io(#[from] std::io::Error),
    #[error("Capability rule '{0}' has an empty supported_cores list")]
    EmptySupportedCores(String),
    #[error("No capability rule found for protocol '{protocol}' and transport '{transport:?}'")]
    NoMatchingRule {
        protocol: ProtocolType,
        transport: TransportKind,
    },
    #[error("TUN requires sing-box or Mihomo as a primary router")]
    MissingTunRouter,
    #[error("None of the supported cores ({supported:?}) for rule '{rule_id}' are currently installed/available")]
    NoAvailableCore {
        rule_id: String,
        supported: Vec<CoreType>,
    },
}

/// Single rule in the data-driven capability table
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct CapabilityRule {
    pub id: String,
    pub protocol: ProtocolType,
    #[serde(default)]
    pub transports: Vec<TransportKind>,
    pub default_core: CoreType,
    pub supported_cores: Vec<CoreType>,
    #[serde(default)]
    pub notes: Option<String>,
}

/// Complete capability table schema
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct CoreCapabilities {
    pub version: String,
    pub rules: Vec<CapabilityRule>,
}

pub(crate) fn core_label(core: CoreType) -> &'static str {
    match core {
        CoreType::SingBox => "sing-box",
        CoreType::Mihomo => "Mihomo",
        CoreType::Xray => "Xray",
    }
}

/// Reason why a particular core was chosen
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SelectionReason {
    DefaultForProtocol,
    UserPreferred,
    FallbackFromUnsupportedPreferred { requested: CoreType },
    FallbackToAvailableCore { primary_unavailable: CoreType },
}

/// Result of automatic core selection for a proxy node
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct CoreSelection {
    pub core: CoreType,
    pub reason: SelectionReason,
    pub matched_rule_id: String,
    pub supported_cores: Vec<CoreType>,
}

impl CoreCapabilities {
    /// Parses and validates a `CoreCapabilities` table from a JSON string
    pub fn from_json_str(json_str: &str) -> Result<Self, CapabilityError> {
        let trimmed = json_str.trim_start_matches('\u{feff}');
        let caps: CoreCapabilities = serde_json::from_str(trimmed)?;
        caps.validate()?;
        Ok(caps)
    }

    /// Loads default built-in capability matrix without panicking.
    pub fn default_table() -> Self {
        Self::from_json_str(DEFAULT_CAPABILITIES_JSON).unwrap_or_else(|err| {
            tracing::error!(
                error = %err,
                "Built-in DEFAULT_CAPABILITIES_JSON failed to parse; returning empty capability table"
            );
            Self {
                version: "fallback".to_string(),
                rules: Vec::new(),
            }
        })
    }

    pub fn validate(&self) -> Result<(), CapabilityError> {
        for rule in &self.rules {
            if rule.supported_cores.is_empty() {
                return Err(CapabilityError::EmptySupportedCores(rule.id.clone()));
            }
        }
        Ok(())
    }

    /// Finds the most specific matching rule for `(protocol, transport)`
    pub fn find_rule(
        &self,
        protocol: ProtocolType,
        transport: TransportKind,
    ) -> Result<&CapabilityRule, CapabilityError> {
        // 1. Check rules that explicitly list the transport (higher specificity)
        if let Some(specific) = self
            .rules
            .iter()
            .find(|r| r.protocol == protocol && r.transports.contains(&transport))
        {
            return Ok(specific);
        }

        // 2. Fallback to general protocol rule (where transports filter is empty)
        if let Some(general) = self
            .rules
            .iter()
            .find(|r| r.protocol == protocol && r.transports.is_empty())
        {
            return Ok(general);
        }

        Err(CapabilityError::NoMatchingRule {
            protocol,
            transport,
        })
    }

    /// Selects the optimal core for a `ProxyNode` given optional user preference and installed cores.
    /// If `available_cores` is empty, all cores in the rule are assumed available.
    pub fn select_core_for_node(
        &self,
        node: &ProxyNode,
        global_preferred: Option<CoreType>,
        available_cores: &[CoreType],
    ) -> Result<CoreSelection, CapabilityError> {
        let transport = node.transport_kind();
        let rule = self.find_rule(node.protocol, transport)?;

        // A transport rule alone cannot express SIP003 or REALITY restrictions.
        let mut effective_supported = rule.supported_cores.clone();
        if !crate::generator::xray::is_xray_supported(node) {
            effective_supported.retain(|&c| c != CoreType::Xray);
        }
        if effective_supported.is_empty() {
            return Err(CapabilityError::NoAvailableCore {
                rule_id: rule.id.clone(),
                supported: Vec::new(),
            });
        }
        let effective_default = if effective_supported.contains(&rule.default_core) {
            rule.default_core
        } else {
            effective_supported[0]
        };

        let is_available =
            |core: CoreType| available_cores.is_empty() || available_cores.contains(&core);

        let effective_preferred = node.preferred_core.or(global_preferred);

        // If user or node specified a preferred core:
        if let Some(pref) = effective_preferred {
            if effective_supported.contains(&pref) && is_available(pref) {
                return Ok(CoreSelection {
                    core: pref,
                    reason: SelectionReason::UserPreferred,
                    matched_rule_id: rule.id.clone(),
                    supported_cores: effective_supported,
                });
            }

            // A valid but missing preference must not be reported as incompatible.
            let reason = if effective_supported.contains(&pref) {
                SelectionReason::FallbackToAvailableCore {
                    primary_unavailable: pref,
                }
            } else {
                SelectionReason::FallbackFromUnsupportedPreferred { requested: pref }
            };
            if is_available(effective_default) {
                return Ok(CoreSelection {
                    core: effective_default,
                    reason,
                    matched_rule_id: rule.id.clone(),
                    supported_cores: effective_supported,
                });
            }

            if let Some(&fallback) = effective_supported.iter().find(|&&c| is_available(c)) {
                return Ok(CoreSelection {
                    core: fallback,
                    reason,
                    matched_rule_id: rule.id.clone(),
                    supported_cores: effective_supported,
                });
            }

            return Err(CapabilityError::NoAvailableCore {
                rule_id: rule.id.clone(),
                supported: effective_supported,
            });
        }

        // Standard automatic selection:
        // Use the protocol rule's native `default_core` (typically `sing-box`, whose 1.14.x uTLS
        // REALITY client handles standard VLESS/Trojan REALITY natively in a single process).
        // This avoids launching an unnecessary dual-core (`sing-box` + `xray`, ~118 MB RSS) relay
        // when Xray happens to be installed. Protocols that genuinely require Xray (`xhttp`,
        // `mkcp`) match their dedicated rules above, and users can still pin `preferred_core =
        // Xray` on individual nodes if a niche server requires Xray-only REALITY extensions.
        let target_default = effective_default;

        if is_available(target_default) {
            return Ok(CoreSelection {
                core: target_default,
                reason: SelectionReason::DefaultForProtocol,
                matched_rule_id: rule.id.clone(),
                supported_cores: effective_supported,
            });
        }

        // Otherwise pick first available supported core
        if let Some(&fallback) = effective_supported.iter().find(|&&c| is_available(c)) {
            return Ok(CoreSelection {
                core: fallback,
                reason: SelectionReason::FallbackToAvailableCore {
                    primary_unavailable: effective_default,
                },
                matched_rule_id: rule.id.clone(),
                supported_cores: effective_supported,
            });
        }

        Err(CapabilityError::NoAvailableCore {
            rule_id: rule.id.clone(),
            supported: effective_supported,
        })
    }
}

/// Thread-safe, hot-reloadable registry holding the active `CoreCapabilities` table
#[derive(Clone)]
pub struct CoreCapabilitiesRegistry {
    inner: Arc<RwLock<CoreCapabilities>>,
}

impl Default for CoreCapabilitiesRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl CoreCapabilitiesRegistry {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(CoreCapabilities::default_table())),
        }
    }

    pub fn snapshot(&self) -> CoreCapabilities {
        self.inner.read().clone()
    }

    /// Hot-reloads the capability table from a JSON string at runtime
    pub fn reload_from_json(&self, json_str: &str) -> Result<String, CapabilityError> {
        let new_table = CoreCapabilities::from_json_str(json_str)?;
        let version = new_table.version.clone();
        *self.inner.write() = new_table;
        Ok(version)
    }

    /// Hot-reloads the capability table from a JSON file on disk
    pub fn reload_from_file(&self, path: impl AsRef<Path>) -> Result<String, CapabilityError> {
        let content = std::fs::read_to_string(path)?;
        self.reload_from_json(&content)
    }

    pub fn select_core_for_node(
        &self,
        node: &ProxyNode,
        global_preferred: Option<CoreType>,
        available_cores: &[CoreType],
    ) -> Result<CoreSelection, CapabilityError> {
        self.inner
            .read()
            .select_core_for_node(node, global_preferred, available_cores)
    }
}
