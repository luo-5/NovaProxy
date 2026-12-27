//! Select the primary engine, derive effective DNS settings and plan optional relay routes.

use super::*;
use crate::core::capabilities::{core_label, SelectionReason};

impl CoreStatusInfo {
    /// Only the node-facing engine participates in capability selection. The
    /// primary router can still be the user's preference in a relay topology.
    pub fn selection_notice(&self) -> Option<String> {
        if self.lifecycle != CoreLifecycleState::Running {
            return None;
        }
        let primary = self.active_core?;
        let chosen = core_label(self.upstream_core.unwrap_or(primary));
        let reason = match self.selection_reason.as_ref() {
            Some(SelectionReason::FallbackFromUnsupportedPreferred { requested }) => Some(format!(
                "首选内核 {} 不支持此节点的协议或传输配置",
                core_label(*requested)
            )),
            Some(SelectionReason::FallbackToAvailableCore {
                primary_unavailable,
            }) => Some(format!("内核 {} 不可用", core_label(*primary_unavailable))),
            _ => None,
        };
        match (reason, self.upstream_core) {
            (Some(why), Some(_)) => Some(format!("{why}，已启用 {chosen} 上游中继")),
            (Some(why), None) => Some(format!("{why}，已自动切换至 {chosen}")),
            (None, Some(_)) => Some(format!(
                "{} 负责分流，已启用 {chosen} 上游中继",
                core_label(primary)
            )),
            (None, None) => None,
        }
    }
}

impl CoreManager {
    pub(crate) fn build_scene_reconcile_targets(
        core: CoreType,
        routing: &RoutingSettings,
        nodes: &[ProxyNode],
        relay: Option<(&str, CoreType)>,
    ) -> Vec<SceneReconcileTarget> {
        if core == CoreType::Xray || !routing.scene_routing_enabled {
            return Vec::new();
        }
        let mihomo_names = if core == CoreType::Mihomo {
            // Match the same name disambiguation as the generated relay, while
            // keeping the map keyed by the original IDs stored in scene settings.
            let mut candidates = std::borrow::Cow::Borrowed(nodes);
            if let Some((id, upstream)) = relay {
                if let Some(node) = candidates.to_mut().iter_mut().find(|n| n.id == id) {
                    node.name = crate::generator::relay_name(&node.name, upstream);
                }
            }
            Some(
                crate::generator::mihomo::resolve_mihomo_proxy_names_for_routing(
                    &candidates,
                    routing,
                ),
            )
        } else {
            None
        };
        let (auto, direct) = if core == CoreType::Mihomo {
            ("AUTO", "DIRECT")
        } else {
            ("auto", "direct")
        };
        routing
            .scene_groups
            .iter()
            .filter(|g| {
                g.enabled
                    && !(core == CoreType::SingBox
                        && g.target_mode == crate::model::routing::SceneTargetMode::Block)
            })
            .map(|g| {
                // Alternate spellings and raw node names may select a different outbound.
                // Only send the exact tag generated for the running engine.
                let target = match g.target_mode {
                    crate::model::routing::SceneTargetMode::Direct => direct.to_owned(),
                    crate::model::routing::SceneTargetMode::Auto => g
                        .target_group_id
                        .as_deref()
                        .map(crate::service::groups::tag)
                        .unwrap_or_else(|| auto.to_owned()),
                    crate::model::routing::SceneTargetMode::Node => g
                        .target_node_id
                        .as_ref()
                        .and_then(|id| match &mihomo_names {
                            Some(names) => names.get(id).cloned(),
                            None if relay.is_some_and(|(original, _)| original == id) => {
                                Some(crate::generator::relay_id(id))
                            }
                            None => nodes.iter().find(|n| n.id == *id).map(|n| n.id.clone()),
                        })
                        .unwrap_or_else(|| auto.to_owned()),
                    crate::model::routing::SceneTargetMode::Block => "REJECT".to_owned(),
                };
                SceneReconcileTarget {
                    group_tag: g.id.clone(),
                    expected_candidates: vec![target],
                }
            })
            .collect()
    }

    /// Plans an optimal single-core or two-tier cooperative relay `CoreStartRequest`
    /// for the target node, TUN setting, and installed core binaries.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_start_request(
        &self,
        explicit_core: Option<CoreType>,
        mixed_port: Option<u16>,
        allow_lan: Option<bool>,
        auto_port_fallback: Option<bool>,
        nodes: &[ProxyNode],
        groups: &[NodeGroup],
        settings: &AppSettings,
        dns: &DnsSettings,
        routing: &RoutingSettings,
        active_node_id: Option<&str>,
    ) -> Result<CoreStartRequest, ManagerError> {
        self.plan_start_request_with_resolved_ips(
            explicit_core,
            mixed_port,
            allow_lan,
            auto_port_fallback,
            nodes,
            groups,
            settings,
            dns,
            routing,
            active_node_id,
            &[],
        )
    }

    /// Variant of [`Self::plan_start_request`] that accepts pre-resolved IP addresses
    /// of the active exit node for China Mainland / overseas DNS auto-adaptation.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_start_request_with_resolved_ips(
        &self,
        explicit_core: Option<CoreType>,
        mixed_port: Option<u16>,
        allow_lan: Option<bool>,
        auto_port_fallback: Option<bool>,
        nodes: &[ProxyNode],
        groups: &[NodeGroup],
        settings: &AppSettings,
        dns: &DnsSettings,
        routing: &RoutingSettings,
        active_node_id: Option<&str>,
        resolved_node_ips: &[std::net::IpAddr],
    ) -> Result<CoreStartRequest, ManagerError> {
        self.plan_with_available_cores(
            explicit_core,
            mixed_port,
            allow_lan,
            auto_port_fallback,
            nodes,
            groups,
            settings,
            dns,
            routing,
            active_node_id,
            resolved_node_ips,
            &self.available_cores(),
        )
    }

    // A verified update candidate is available for planning before it is installed.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn plan_with_available_cores(
        &self,
        explicit_core: Option<CoreType>,
        mixed_port: Option<u16>,
        allow_lan: Option<bool>,
        auto_port_fallback: Option<bool>,
        nodes: &[ProxyNode],
        groups: &[NodeGroup],
        settings: &AppSettings,
        dns: &DnsSettings,
        routing: &RoutingSettings,
        active_node_id: Option<&str>,
        resolved_node_ips: &[std::net::IpAddr],
        available: &[CoreType],
    ) -> Result<CoreStartRequest, ManagerError> {
        let plan_timer = Instant::now();
        let planned_generation = Some(self.config_generation());
        let target_node_id = active_node_id.or(settings.active_node_id.as_deref());
        let active_node = match target_node_id {
            Some(req_id) if !req_id.trim().is_empty() => {
                let req_trimmed = req_id.trim();
                let found = nodes
                    .iter()
                    .find(|n| n.id == req_trimmed)
                    .or_else(|| nodes.iter().find(|n| n.name.trim() == req_trimmed));
                match found {
                    Some(node) => Some(node),
                    None if routing.mode == RoutingMode::Direct => None,
                    None => {
                        return Err(ManagerError::MissingActiveNode(req_trimmed.to_string()));
                    }
                }
            }
            _ => nodes.first(),
        };
        let target_node_id = active_node.map(|n| n.id.as_str()).or(target_node_id);

        let (effective_dns, detected_region, dns_adapted) =
            resolve_effective_dns_for_node(dns, active_node, resolved_node_ips);
        if dns_adapted {
            tracing::info!(region = ?detected_region, "Auto-adapted DNS policy");
        }

        // Enforce IPv4-only DNS & egress whenever settings.ipv6 is false, dns.disable_ipv6/Ipv4Only is set,
        // or the active node is an IPv4-only WireGuard/AmneziaWG tunnel.
        let (mut effective_dns, ipv4_only_egress) =
            resolve_effective_ipv4_only_dns(settings, &effective_dns, active_node);
        if should_disable_fake_ip_for_android_root(settings, cfg!(target_os = "android"))
            && effective_dns.fake_ip
        {
            tracing::info!(
                "Disabling runtime Fake-IP in Android root transparent proxy mode ({:?}) to prevent netd physical-interface DNS cache poisoning across disconnects and per-app splits",
                settings.android_per_app_mode
            );
            effective_dns.fake_ip = false;
        }
        let effective_ipv6 = !ipv4_only_egress;
        let requested_tun_mode = settings.tun_mode;
        // NP-P0-05: Always enforce a high-entropy Clash API Bearer secret at runtime when none is configured.
        let effective_clash_secret = settings
            .clash_api_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                format!(
                    "{}{}",
                    uuid::Uuid::new_v4().simple(),
                    uuid::Uuid::new_v4().simple()
                )
            });
        let cached_clash_secret = Some(effective_clash_secret.clone());
        let cached_routing_mode = Some(routing.mode);
        let cached_tun_ips = if requested_tun_mode {
            let mut ips = resolved_node_ips.to_vec();
            ips.sort();
            ips.dedup();
            Some(ips)
        } else {
            None
        };
        let dns = &effective_dns;

        let effective_port = mixed_port.unwrap_or(settings.mixed_port);
        let req_port = Some(effective_port);
        let req_lan_val = allow_lan.unwrap_or(settings.allow_lan);
        let req_lan = Some(req_lan_val);
        let req_fallback = Some(auto_port_fallback.unwrap_or(settings.auto_port_fallback));

        let is_avail = |core: CoreType| available.is_empty() || available.contains(&core);
        let requested_preferred = explicit_core.or(settings.preferred_core);

        // On Android, VpnService captures system TUN traffic via hev-socks5-tunnel into our local
        // mixed inbound, so child core configs never spawn a privileged kernel TUN inbound.
        let mut effective_settings = settings.clone();
        effective_settings.mixed_port = effective_port;
        effective_settings.allow_lan = req_lan_val;
        crate::model::settings::validate_allow_lan_settings(&effective_settings)
            .map_err(ManagerError::InvalidConfig)?;
        let cached_lan_username = Some(effective_settings.allow_lan_username.clone());
        let cached_lan_password = Some(effective_settings.allow_lan_password.clone());
        effective_settings.clash_api_secret = Some(effective_clash_secret);
        #[cfg(target_os = "android")]
        {
            effective_settings.tun_mode = false;
        }
        let settings = &effective_settings;

        let pick_tun_primary = || -> Option<CoreType> {
            if explicit_core == Some(CoreType::Mihomo) && is_avail(CoreType::Mihomo) {
                Some(CoreType::Mihomo)
            } else if is_avail(CoreType::SingBox) {
                Some(CoreType::SingBox)
            } else if is_avail(CoreType::Mihomo) {
                Some(CoreType::Mihomo)
            } else {
                None
            }
        };

        let Some(node) = active_node else {
            let mut chosen = requested_preferred
                .filter(|c| is_avail(*c))
                .or_else(|| {
                    [CoreType::SingBox, CoreType::Mihomo, CoreType::Xray]
                        .into_iter()
                        .find(|&c| is_avail(c))
                })
                .unwrap_or(CoreType::SingBox);

            if settings.tun_mode && chosen == CoreType::Xray {
                chosen = pick_tun_primary().ok_or(CapabilityError::MissingTunRouter)?;
            }

            let config_json = generate_core_config_with_resolved_ips(
                chosen,
                nodes,
                groups,
                settings,
                dns,
                routing,
                target_node_id,
                resolved_node_ips,
            )?;
            return Ok(CoreStartRequest {
                core_type: Some(chosen),
                config_json: Some(config_json),
                mixed_port: req_port,
                allow_lan: req_lan,
                auto_port_fallback: req_fallback,
                effective_remote_dns: Some(effective_dns.remote_dns.clone()),
                effective_ipv6: Some(effective_ipv6),
                tun_mode: Some(requested_tun_mode),
                clash_api_secret: cached_clash_secret,
                listener_system_proxy: settings.system_proxy,
                listener_http_port: settings.http_port,
                allow_lan_username: cached_lan_username,
                allow_lan_password: cached_lan_password,
                routing_mode: cached_routing_mode,
                tun_excluded_ips: cached_tun_ips,
                config_gen_ms: plan_timer.elapsed().as_millis() as u64,
                planned_generation,
                preferred_node_id: target_node_id.map(str::to_string),
                runtime_active_node_id: None,
                is_failover_active: false,
                failover_reason: None,
                scene_reconcile_targets: Self::build_scene_reconcile_targets(
                    chosen, routing, nodes, None,
                ),
                ..Default::default()
            });
        };

        let selection =
            self.capabilities
                .select_core_for_node(node, requested_preferred, available)?;

        let relay_pair: Option<(CoreType, CoreType)> = match selection.core {
            CoreType::Xray => {
                let strict_xray = !settings.tun_mode
                    && (explicit_core == Some(CoreType::Xray)
                        || (explicit_core.is_none()
                            && (node.preferred_core == Some(CoreType::Xray)
                                || settings.preferred_core == Some(CoreType::Xray))));
                if strict_xray {
                    None
                } else if let Some(primary) = pick_tun_primary() {
                    Some((primary, CoreType::Xray))
                } else if settings.tun_mode {
                    return Err(CapabilityError::MissingTunRouter.into());
                } else {
                    None
                }
            }
            CoreType::Mihomo => {
                if explicit_core == Some(CoreType::SingBox)
                    && is_avail(CoreType::SingBox)
                    && node.preferred_core != Some(CoreType::Mihomo)
                {
                    Some((CoreType::SingBox, CoreType::Mihomo))
                } else {
                    None
                }
            }
            CoreType::SingBox => None,
        };

        if let Some((primary_core, upstream_core)) = relay_pair {
            let relay_port = find_available_port_excluding(
                18889,
                false,
                &crate::generator::primary_listener_ports(settings),
            )?;
            let relay = generate_multi_core_relay_with_resolved_ips(
                primary_core,
                upstream_core,
                node,
                nodes,
                groups,
                settings,
                dns,
                routing,
                relay_port,
                resolved_node_ips,
            )?;
            return Ok(CoreStartRequest {
                core_type: Some(relay.primary_core),
                selection_reason: Some(selection.reason),
                config_json: Some(relay.primary_config),
                mixed_port: req_port,
                allow_lan: req_lan,
                auto_port_fallback: req_fallback,
                upstream_core_type: Some(relay.upstream_core),
                upstream_config_json: Some(relay.upstream_config),
                relay_port: Some(relay.relay_port),
                effective_remote_dns: Some(effective_dns.remote_dns.clone()),
                effective_ipv6: Some(effective_ipv6),
                tun_mode: Some(requested_tun_mode),
                clash_api_secret: cached_clash_secret,
                listener_system_proxy: settings.system_proxy,
                listener_http_port: settings.http_port,
                allow_lan_username: cached_lan_username,
                allow_lan_password: cached_lan_password,
                routing_mode: cached_routing_mode,
                tun_excluded_ips: cached_tun_ips,
                config_gen_ms: plan_timer.elapsed().as_millis() as u64,
                planned_generation,
                expected_proxy_tags: vec![relay.primary_active_tag.clone()],
                preferred_node_id: Some(node.id.clone()),
                runtime_active_node_id: Some(node.id.clone()),
                is_failover_active: false,
                failover_reason: None,
                scene_reconcile_targets: Self::build_scene_reconcile_targets(
                    relay.primary_core,
                    routing,
                    nodes,
                    Some((&node.id, relay.upstream_core)),
                ),
            });
        }

        let config_json = generate_core_config_with_resolved_ips(
            selection.core,
            nodes,
            groups,
            settings,
            dns,
            routing,
            Some(&node.id),
            resolved_node_ips,
        )?;
        let expected_proxy_tags = match selection.core {
            CoreType::SingBox => vec![node.id.clone()],
            CoreType::Mihomo => {
                let mihomo_names = crate::generator::mihomo::resolve_mihomo_proxy_names_for_routing(
                    nodes, routing,
                );
                // Raw names such as AUTO and duplicate labels can point to other
                // selectors. Only the tag assigned by the generator is authoritative.
                mihomo_names.get(&node.id).cloned().into_iter().collect()
            }
            CoreType::Xray => Vec::new(),
        };
        let scene_reconcile_targets =
            Self::build_scene_reconcile_targets(selection.core, routing, nodes, None);
        Ok(CoreStartRequest {
            core_type: Some(selection.core),
            selection_reason: Some(selection.reason),
            config_json: Some(config_json),
            mixed_port: req_port,
            allow_lan: req_lan,
            auto_port_fallback: req_fallback,
            effective_remote_dns: Some(effective_dns.remote_dns.clone()),
            effective_ipv6: Some(effective_ipv6),
            tun_mode: Some(requested_tun_mode),
            clash_api_secret: cached_clash_secret,
            listener_system_proxy: settings.system_proxy,
            listener_http_port: settings.http_port,
            allow_lan_username: cached_lan_username,
            allow_lan_password: cached_lan_password,
            routing_mode: cached_routing_mode,
            tun_excluded_ips: cached_tun_ips,
            config_gen_ms: plan_timer.elapsed().as_millis() as u64,
            planned_generation,
            expected_proxy_tags,
            scene_reconcile_targets,
            preferred_node_id: Some(node.id.clone()),
            runtime_active_node_id: Some(node.id.clone()),
            is_failover_active: false,
            failover_reason: None,
            ..Default::default()
        })
    }
}
/// Returns true when Android root transparent proxy is active (`all`, `only`, or `bypass`).
/// Unlike `VpnService` (which owns an isolated NetID whose DNS cache is cleared on disconnect),
/// root transparent proxy shares the underlying physical interface's `netd` DNS cache.
/// Emitting `198.18.0.0/15` Fake-IPs (TTL 600s) poisons `netd` after stopping root mode or
/// switching per-app modes, and breaks bypassed/unselected apps. Returning real IPs via sing-box
/// `dns-direct` / `dns-remote` (over proxy) + `sniff` keeps zero-leak split routing without
/// poisoning system DNS cache.
pub(super) fn should_disable_fake_ip_for_android_root(
    settings: &AppSettings,
    is_android: bool,
) -> bool {
    is_android && settings.android_root_mode
}
