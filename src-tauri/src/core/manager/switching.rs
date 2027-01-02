//! Bind a node change to the session that was current before probing or planning.
use super::*;

pub(crate) struct SwitchSnapshot {
    pub(crate) status: CoreStatusInfo,
    instance_id: u64,
    generation: u64,
}

pub(crate) struct NodeSwitch<'a> {
    manager: &'a CoreManager,
    generation: u64,
    _lifecycle: tokio::sync::MutexGuard<'a, ()>,
    pub(crate) hot_switched: Option<CoreType>,
}

impl CoreManager {
    pub(crate) fn switch_snapshot(&self) -> SwitchSnapshot {
        let state = self.state.lock();
        SwitchSnapshot {
            status: state.status.clone(),
            instance_id: state.active_instance_id,
            generation: state.config_generation,
        }
    }

    pub(crate) fn switch_is_current(&self, expected: &SwitchSnapshot, switched: bool) -> bool {
        let state = self.state.lock();
        let current = &state.status;
        // A successful selector PUT already changed the running core. Record
        // the selection and leave concurrent configuration edits marked dirty.
        (switched || expected.generation == state.config_generation)
            && expected.instance_id == state.active_instance_id
            && expected.status.lifecycle == CoreLifecycleState::Running
            && current.lifecycle == CoreLifecycleState::Running
            && current.runtime_active_node_id == expected.status.runtime_active_node_id
            && current.preferred_node_id == expected.status.preferred_node_id
    }

    /// Preserve the exact active topology, including failover, hot switches and
    /// settings that have not been applied yet. Never expose this request over IPC.
    pub(crate) fn running_plan(&self) -> Option<CoreStartRequest> {
        self.state.lock().last_start_request.clone()
    }

    /// Recheck identity after slow candidate validation, before stopping anything.
    /// The caller also holds the hot switch lock through recovery.
    pub(crate) fn begin_upgrade(&self, expected: &SwitchSnapshot) -> Option<NodeSwitch<'_>> {
        let lifecycle = self.try_lock_lifecycle()?;
        let state = self.state.lock();
        if state.config_generation != expected.generation
            || state.active_instance_id != expected.instance_id
            || state.status.lifecycle != expected.status.lifecycle
            || state.status.runtime_active_node_id != expected.status.runtime_active_node_id
            || state.status.preferred_node_id != expected.status.preferred_node_id
            || !matches!(
                state.status.lifecycle,
                CoreLifecycleState::Running | CoreLifecycleState::Stopped
            )
        {
            return None;
        }
        Some(NodeSwitch {
            manager: self,
            generation: state.started_generation.unwrap_or(state.config_generation),
            _lifecycle: lifecycle,
            hot_switched: None,
        })
    }

    /// The caller holds hot_switch_lock. Keep the lifecycle lock free during
    /// asynchronous selector requests so a stop can interrupt a slow API.
    /// Revalidate under that lock before publishing or doing a fallback restart.
    pub(crate) async fn begin_node_switch(
        &self,
        expected: &SwitchSnapshot,
        mode: RoutingMode,
        candidates: &[&str],
    ) -> Option<NodeSwitch<'_>> {
        let mut changes = self.status_changes();
        if !self.switch_is_current(expected, false) {
            return None;
        }
        let hot_switched = match (
            expected.status.active_core,
            expected.status.actual_clash_api_port,
        ) {
            (Some(core), Some(port)) if !candidates.is_empty() => {
                let secret = self.active_clash_api_secret();
                let session_ended = async {
                    while changes.changed().await.is_ok() {
                        if !self.switch_is_current(expected, true) {
                            break;
                        }
                    }
                };
                let attempt_hot_switch = async {
                    if crate::core::try_hot_switch_for_core(
                        core,
                        mode,
                        port,
                        secret.as_deref(),
                        candidates,
                    )
                    .await
                    .is_ok()
                    {
                        return Some(core);
                    }
                    // Right after sing-box TUN startup, the Clash API port may still be
                    // finishing its bind; wait briefly and retry once before falling back
                    // to a full core restart.
                    let recently_started = expected.status.started_at.is_some_and(|started_ms| {
                        Utc::now().timestamp_millis().saturating_sub(started_ms) < 6_000
                    });
                    if recently_started
                        && super::lifecycle::listener_ready(port, Duration::from_millis(1200)).await
                        && crate::core::try_hot_switch_for_core(
                            core,
                            mode,
                            port,
                            secret.as_deref(),
                            candidates,
                        )
                        .await
                        .is_ok()
                    {
                        return Some(core);
                    }
                    None
                };
                tokio::select! {
                    biased;
                    _ = session_ended => return None,
                    result = attempt_hot_switch => result,
                }
            }
            _ => None,
        };
        let lifecycle = self.lifecycle_lock.lock().await;
        self.switch_is_current(expected, hot_switched.is_some())
            .then_some(NodeSwitch {
                manager: self,
                generation: expected.generation,
                _lifecycle: lifecycle,
                hot_switched,
            })
    }
}

impl NodeSwitch<'_> {
    pub(crate) async fn restart(
        &self,
        req: CoreStartRequest,
    ) -> Result<CoreStatusInfo, ManagerError> {
        self.manager.stop_locked().await?;
        self.manager.start_locked(req, self.generation).await
    }

    pub(crate) async fn stop(&self) -> Result<CoreStatusInfo, ManagerError> {
        self.manager.stop_locked().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn queued_switch_cannot_restart_a_stopped_session() {
        let work = crate::test_support::WorkDir::new();
        let manager = CoreManager::new(&work.0, &work.0);
        manager
            .update_lifecycle(CoreLifecycleState::Starting)
            .unwrap();
        manager
            .update_lifecycle(CoreLifecycleState::Running)
            .unwrap();
        let expected = manager.switch_snapshot();
        let lifecycle = manager.lifecycle_lock.lock().await;
        let switch = manager.begin_node_switch(&expected, RoutingMode::Rule, &[]);
        tokio::pin!(switch);
        tokio::select! {
            biased;
            _ = &mut switch => panic!("switch must wait for the lifecycle lock"),
            _ = tokio::task::yield_now() => {}
        }
        manager.stop_locked().await.unwrap();
        drop(lifecycle);
        assert!(switch.await.is_none());
        assert_eq!(manager.status().lifecycle, CoreLifecycleState::Stopped);
    }

    #[tokio::test]
    async fn switch_snapshot_expires_after_switch_restart_or_edit() {
        let work = crate::test_support::WorkDir::new();
        let manager = CoreManager::new(&work.0, &work.0);
        {
            let mut state = manager.state.lock();
            state.active_instance_id = 1;
            state.status.lifecycle = CoreLifecycleState::Running;
            state.status.runtime_active_node_id = Some("original".into());
        }
        let expected = manager.switch_snapshot();
        assert!(manager.begin_upgrade(&expected).is_some());
        let switch = manager
            .begin_node_switch(&expected, RoutingMode::Rule, &[])
            .await
            .unwrap();
        assert!(switch.hot_switched.is_none());
        assert!(manager.try_lock_lifecycle().is_none());
        drop(switch);

        manager.state.lock().status.runtime_active_node_id = Some("manual".into());
        assert!(manager.begin_upgrade(&expected).is_none());
        assert!(manager
            .begin_node_switch(&expected, RoutingMode::Rule, &[])
            .await
            .is_none());
        let expected = manager.switch_snapshot();
        manager.state.lock().active_instance_id = 2;
        assert!(manager.begin_upgrade(&expected).is_none());
        assert!(manager
            .begin_node_switch(&expected, RoutingMode::Rule, &[])
            .await
            .is_none());
        let expected = manager.switch_snapshot();
        manager.mark_config_dirty();
        assert!(manager.begin_upgrade(&expected).is_none());
        assert!(manager
            .begin_node_switch(&expected, RoutingMode::Rule, &[])
            .await
            .is_none());
    }
}
