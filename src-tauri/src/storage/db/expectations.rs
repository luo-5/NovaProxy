//! Simulator examples stay local. Never add them to generated configurations,
//! diagnostics, automatic imports or the portable backup payload.
use super::{settings::*, Database, StorageError, TransactionBehavior};
use crate::model::{AppSettings, RoutingExpectation};
use crate::service::expectations::{Edit, ExpectationError, MAX_EXPECTATIONS};

const KEY: &str = "routing_expectations";

impl Database {
    pub(crate) fn routing_examples(
        &self,
        cli: bool,
        edit: Edit,
    ) -> Result<Vec<RoutingExpectation>, ExpectationError> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction_with_behavior(if matches!(edit, Edit::List) {
                TransactionBehavior::Deferred
            } else {
                TransactionBehavior::Immediate
            })
            .map_err(StorageError::from)?;
        if !cli
            && !read_json_setting_conn::<AppSettings>(&tx, APP_SETTINGS_KEY, true)?
                .rule_simulator_enabled
        {
            return Err(ExpectationError::Disabled);
        }
        let mut items: Vec<RoutingExpectation> = read_json_setting_conn(&tx, KEY, true)?;
        if items.len() > MAX_EXPECTATIONS {
            return Err(ExpectationError::Full);
        }
        match edit {
            Edit::List => return Ok(items),
            Edit::Add(item) => {
                if items.len() >= MAX_EXPECTATIONS {
                    return Err(ExpectationError::Full);
                }
                items.push(item.normalized()?);
            }
            Edit::Remove(key) => {
                // Select and remove under one writer lock. GUI callers always
                // pass the durable ID, never a stale position in a visible list.
                let index = if let (true, Ok(position)) = (cli, key.parse::<usize>()) {
                    position.checked_sub(1).filter(|i| *i < items.len())
                } else {
                    items.iter().position(|item| item.id == key)
                }
                .ok_or(ExpectationError::Missing)?;
                items.remove(index);
            }
        }
        if items.is_empty() {
            tx.execute("DELETE FROM settings WHERE key = ?1", [KEY])
                .map_err(StorageError::from)?;
        } else {
            write_json_setting_tx(&tx, KEY, &items)?;
        }
        tx.commit().map_err(StorageError::from)?;
        Ok(items)
    }
}

pub(crate) struct SimulationInputs {
    pub app_settings: AppSettings,
    pub nodes: Vec<crate::model::ProxyNode>,
    pub groups: Vec<crate::model::NodeGroup>,
    pub dns: crate::model::DnsSettings,
    pub routing: crate::model::RoutingSettings,
}

impl Database {
    // Take one consistent read snapshot. A concurrent subscription update cannot
    // give half the examples a different set of group members.
    pub(crate) fn simulation_inputs(
        &self,
        cli: bool,
    ) -> super::StorageResult<Option<SimulationInputs>> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        let mut app_settings: AppSettings = read_json_setting_conn(&tx, APP_SETTINGS_KEY, true)?;
        if !cli && !app_settings.rule_simulator_enabled {
            return Ok(None);
        }
        decrypt_app_settings_from_storage(&self.secrets, &mut app_settings)?;
        let mut routing: crate::model::RoutingSettings =
            read_json_setting_conn(&tx, ROUTING_SETTINGS_KEY, true)?;
        routing.custom_rules = Self::list_routing_rules_conn(&tx)?;
        Ok(Some(SimulationInputs {
            app_settings,
            routing,
            nodes: self.list_nodes_conn(&tx, true)?,
            groups: Self::list_groups_conn(&tx)?,
            dns: read_json_setting_conn(&tx, DNS_SETTINGS_KEY, true)?,
        }))
    }
}
