//! Tauri IPC commands
//! Thin bridge between frontend requests and backend services, modularized by domain.

pub mod backup;
mod groups;
pub use groups::*;
mod core;
mod ios_core;
mod logs;
mod node;
mod qr;
mod routing;
mod settings;
mod subscription;
mod system;
mod update;

// Glob re-exports preserve Tauri v2's companion `__cmd__*` macro items at `crate::commands::*`.
pub use self::core::*;
pub use self::logs::*;
pub use self::node::*;
pub use self::qr::*;
pub use self::routing::*;
pub use self::settings::*;
pub use self::subscription::*;
pub use self::system::*;
pub use self::update::*;

use crate::core::default_minimal_singbox_config;
use crate::service::run_blocking;
pub use crate::service::AppState;
use crate::system::{detect_platform_info, PlatformInfo};
#[tauri::command]
pub fn get_app_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[tauri::command]
pub fn get_platform_info() -> PlatformInfo {
    detect_platform_info()
}

#[tauri::command]
pub fn core_default_config(mixed_port: Option<u16>) -> String {
    default_minimal_singbox_config(mixed_port.unwrap_or(7890))
}

#[cfg(test)]
mod wave1_tests {
    use super::core::{
        find_target_node, resolve_persisted_active_node_id, select_android_vpn_dns,
        select_android_vpn_tun_dns, ANDROID_VPN_VIRTUAL_DNS_V4,
    };
    use super::*;
    use crate::model::{AppSettings, DnsSettings, ProxyNode};

    #[test]
    fn test_select_android_vpn_dns_cn_priority_and_ipv4_only() {
        let dns = DnsSettings {
            remote_dns: vec!["8.8.8.8".to_string(), "1.1.1.1".to_string()],
            domestic_dns: vec![
                "https://[2400:3200::1]/dns-query".to_string(),
                "https://223.5.5.5/dns-query".to_string(),
            ],
            ..Default::default()
        };

        // CN active remote DoH with domain name must NOT fall back to overseas raw IP 8.8.8.8
        let active_cn_domain = vec!["https://dns.alidns.com/dns-query".to_string()];
        let picked_cn = select_android_vpn_dns(Some(&active_cn_domain), Some(&dns), false);
        assert_eq!(picked_cn, "223.5.5.5");

        // CN active remote DoH with IPv4 extracts IP directly
        let active_cn_ip = vec!["https://1.12.12.12/dns-query".to_string()];
        let picked_cn_ip = select_android_vpn_dns(Some(&active_cn_ip), Some(&dns), false);
        assert_eq!(picked_cn_ip, "1.12.12.12");

        // Overseas IPv4-only ignores IPv6 remote DNS
        let active_overseas_v6 = vec!["https://[2606:4700:4700::1111]/dns-query".to_string()];
        let picked_v4 = select_android_vpn_dns(Some(&active_overseas_v6), Some(&dns), false);
        assert_eq!(picked_v4, "8.8.8.8");

        // When sing-box DNS hijacking is active on Android VpnService, always expose virtual TUN DNS
        // (`172.19.0.2`) so Android 9+ Opportunistic Private DNS (DoT 853) cannot bypass hijack-dns.
        let picked_tun = select_android_vpn_tun_dns(true, Some(&active_cn_ip), Some(&dns), false);
        assert_eq!(picked_tun, ANDROID_VPN_VIRTUAL_DNS_V4);
        let picked_passthrough =
            select_android_vpn_tun_dns(false, Some(&active_cn_ip), Some(&dns), false);
        assert_eq!(picked_passthrough, "1.12.12.12");
    }

    #[test]
    fn test_merge_app_settings_patch_preserves_active_node_and_dirty_flag() {
        let base = AppSettings {
            active_node_id: Some("node-latest".to_string()),
            mixed_port: 7890,
            ..Default::default()
        };

        // UI-only patch preserves active_node_id and does NOT dirty core config
        let (ui_patched, dirty_ui) = merge_app_settings_patch(
            &base,
            &serde_json::json!({ "theme": "light", "language": "en-US" }),
        )
        .expect("UI patch");
        assert_eq!(ui_patched.active_node_id.as_deref(), Some("node-latest"));
        assert_eq!(ui_patched.theme, "light");
        assert_eq!(ui_patched.language, "en-US");
        assert!(!dirty_ui);

        // Core-affecting patch marks config dirty while still preserving active_node_id
        let (port_patched, dirty_port) =
            merge_app_settings_patch(&ui_patched, &serde_json::json!({ "mixed_port": 17890 }))
                .expect("port patch");
        assert_eq!(port_patched.active_node_id.as_deref(), Some("node-latest"));
        assert_eq!(port_patched.mixed_port, 17890);
        assert_eq!(port_patched.language, "en-US");
        assert!(dirty_port);

        // Non-object patch is rejected
        assert!(merge_app_settings_patch(&base, &serde_json::json!([1, 2, 3])).is_err());
    }

    #[test]
    fn test_find_target_node_strict_and_name_match() {
        let make_node = |id: &str, name: &str| ProxyNode {
            id: id.to_string(),
            name: name.to_string(),
            server: "198.51.100.1".to_string(),
            port: 443,
            protocol: crate::model::ProtocolType::Trojan,
            tls: None,
            transport: None,
            settings: crate::model::ProtocolConfig::Trojan(crate::model::TrojanConfig {
                password: "pw".to_string(),
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };
        let nodes = vec![make_node("id-jp", "JP-Node"), make_node("id-us", "US-Node")];
        let settings = AppSettings {
            active_node_id: Some("missing-id".to_string()),
            ..Default::default()
        };
        // Explicit missing ID must return None (do NOT silently fall back to nodes[0])
        assert!(find_target_node(&nodes, &settings, None).is_none());
        // Name match works when ID differs
        assert_eq!(
            find_target_node(&nodes, &settings, Some("US-Node")).map(|n| n.id.as_str()),
            Some("id-us")
        );
        // Empty selection falls back to first node
        let empty_settings = AppSettings::default();
        assert_eq!(
            find_target_node(&nodes, &empty_settings, None).map(|n| n.id.as_str()),
            Some("id-jp")
        );
    }

    #[test]
    fn test_persist_started_node_keeps_runtime_selection() {
        let make_node = |id: &str, name: &str, latency: Option<i64>| ProxyNode {
            id: id.to_string(),
            name: name.to_string(),
            server: "198.51.100.1".to_string(),
            port: 443,
            protocol: crate::model::ProtocolType::Trojan,
            tls: None,
            transport: None,
            settings: crate::model::ProtocolConfig::Trojan(crate::model::TrojanConfig {
                password: "pw".to_string(),
            }),
            subscription_id: None,
            group_id: None,
            latency,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };
        let nodes = vec![
            make_node("id-first", "First", None),
            make_node("id-fast", "Fast", Some(20_i64)),
        ];

        assert_eq!(
            resolve_persisted_active_node_id(&nodes, Some("id-fast"), Some("id-first")).as_deref(),
            Some("id-fast")
        );
        assert_eq!(
            resolve_persisted_active_node_id(&nodes, None, Some("id-first")).as_deref(),
            Some("id-first")
        );
        assert_eq!(
            resolve_persisted_active_node_id(&nodes, Some("missing-id"), Some("id-first"))
                .as_deref(),
            Some("id-first")
        );
    }

    #[test]
    fn test_resolve_simulator_ipv4_only_matches_effective_dns_policy() {
        let trojan = ProxyNode {
            id: "n1".to_string(),
            name: "Trojan".to_string(),
            server: "198.51.100.1".to_string(),
            port: 443,
            protocol: crate::model::ProtocolType::Trojan,
            tls: None,
            transport: None,
            settings: crate::model::ProtocolConfig::Trojan(crate::model::TrojanConfig {
                password: "pw".to_string(),
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };
        let wg_v4 = ProxyNode {
            id: "wg1".to_string(),
            name: "WG-V4".to_string(),
            server: "198.51.100.2".to_string(),
            port: 51820,
            protocol: crate::model::ProtocolType::WireGuard,
            tls: None,
            transport: None,
            settings: crate::model::ProtocolConfig::WireGuard(crate::model::WireGuardConfig {
                private_key: "priv".to_string(),
                public_key: "pub".to_string(),
                preshared_key: None,
                local_address: vec!["10.0.0.2/32".to_string()],
                mtu: None,
                reserved: None,
                workers: None,
                persistent_keepalive: None,
            }),
            subscription_id: None,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 1,
            multiplex: None,
            ipv4_only_egress: None,
        };
        let nodes = vec![trojan, wg_v4];

        let mut settings = AppSettings {
            ipv6: true,
            ..Default::default()
        };
        let mut dns = DnsSettings::default();
        assert!(!super::routing::resolve_simulator_ipv4_only(
            &settings,
            &dns,
            &nodes,
            Some("n1")
        ));

        // 1. settings.ipv6 == false
        settings.ipv6 = false;
        assert!(super::routing::resolve_simulator_ipv4_only(
            &settings,
            &dns,
            &nodes,
            Some("n1")
        ));
        settings.ipv6 = true;

        // 2. dns.disable_ipv6 == true
        dns.disable_ipv6 = true;
        assert!(super::routing::resolve_simulator_ipv4_only(
            &settings,
            &dns,
            &nodes,
            Some("n1")
        ));
        dns.disable_ipv6 = false;

        // 3. dns.strategy == Ipv4Only
        dns.strategy = crate::model::DnsStrategy::Ipv4Only;
        assert!(super::routing::resolve_simulator_ipv4_only(
            &settings,
            &dns,
            &nodes,
            Some("n1")
        ));
        dns.strategy = crate::model::DnsStrategy::PreferIpv4;

        // 4. IPv4-only WireGuard node
        assert!(super::routing::resolve_simulator_ipv4_only(
            &settings,
            &dns,
            &nodes,
            Some("wg1")
        ));
    }

    #[test]
    fn test_clear_stale_active_node_after_subscription_delete_does_not_deadlock() {
        let make_node = |id: &str, name: &str, sub_id: Option<String>| ProxyNode {
            id: id.to_string(),
            name: name.to_string(),
            server: "198.51.100.1".to_string(),
            port: 443,
            protocol: crate::model::ProtocolType::Trojan,
            tls: None,
            transport: None,
            settings: crate::model::ProtocolConfig::Trojan(crate::model::TrojanConfig {
                password: "pw".to_string(),
            }),
            subscription_id: sub_id,
            group_id: None,
            latency: None,
            dialer_proxy: None,
            preferred_core: None,
            sort_order: 0,
            multiplex: None,
            ipv4_only_egress: None,
        };

        let db = crate::storage::Database::open_in_memory().expect("open in-memory db");
        let sub = crate::model::Subscription {
            id: "sub-1".to_string(),
            name: "Sub1".to_string(),
            url: "https://example.com/sub1".to_string(),
            enabled: true,
            user_agent: None,
            update_interval_mins: None,
            use_proxy: false,
            updated_at: None,
            upload: None,
            download: None,
            total: None,
            expire: None,
            home_url: None,
            sort_order: 0,
            allow_insecure_http: false,
        };
        db.upsert_subscription(&sub).expect("insert subscription");

        let node = make_node("sub-node-1", "SubNode1", Some(sub.id.clone()));
        db.upsert_node(&node).expect("insert subscription node");

        let keep_node = make_node("manual-keep", "ManualKeep", None);
        db.upsert_node(&keep_node).expect("insert manual node");

        // Case 1: Active node belonged to the deleted subscription -> must clear without deadlocking
        db.modify_app_settings_atomic(false, false, |s| {
            s.active_node_id = Some("sub-node-1".to_string());
            Ok((true, ()))
        })
        .unwrap();
        assert!(db.delete_subscription(&sub.id).unwrap());
        super::core::clear_stale_active_node_in_db(&db, None);
        assert_eq!(db.get_app_settings().unwrap().active_node_id, None);

        // Case 2: Active node is a surviving node -> must remain intact without deadlocking
        db.modify_app_settings_atomic(false, false, |s| {
            s.active_node_id = Some("manual-keep".to_string());
            Ok((true, ()))
        })
        .unwrap();
        super::core::clear_stale_active_node_in_db(&db, None);
        assert_eq!(
            db.get_app_settings().unwrap().active_node_id.as_deref(),
            Some("manual-keep")
        );
    }
}

#[cfg(test)]
mod wave2_tests {
    use super::subscription::{
        confirm_deep_link_ticket_with_http, normalize_subscription_for_save,
        preview_deep_link_subscription, save_confirmed_deep_link_subscription, DeepLinkTicketStore,
    };
    use crate::model::Subscription;
    use crate::storage::Database;
    use std::time::Duration;

    #[test]
    fn test_deep_link_preview_does_not_insert_and_masks_url() {
        let db = Database::open_in_memory().expect("open in-memory db");
        let tickets = DeepLinkTicketStore::default();
        let uri = "novaproxy://install-config?url=https%3A%2F%2Fexample.com%2Fsub%3Ftoken%3Dsecret123%26flag%3Dclash&name=MySub";
        let pending = preview_deep_link_subscription(&db, &tickets, uri)
            .expect("preview should succeed")
            .expect("pending deep link");

        assert!(pending.ticket_id.starts_with("dlt-"));
        assert_eq!(pending.url, "https://example.com/***");
        assert_eq!(pending.display_url, pending.url);
        assert!(!serde_json::to_string(&pending)
            .unwrap()
            .contains("secret123"));
        assert_eq!(pending.name.as_deref(), Some("MySub"));
        assert!(!pending.is_http);
        assert!(pending.existing_subscription_name.is_none());
        assert!(db.list_subscriptions().unwrap().is_empty());

        // Non-HTTP(S) schemes are ignored
        assert!(preview_deep_link_subscription(
            &db,
            &tickets,
            "novaproxy://install-config?url=file:///etc/passwd"
        )
        .unwrap()
        .is_none());

        // HTTP deep link is surfaced for confirmation warning with is_http = true
        let http_pending = preview_deep_link_subscription(
            &db,
            &tickets,
            "clash://install-config?url=http://example.com/sub?key=k1&name=PlainHttp",
        )
        .expect("http preview")
        .expect("pending http deep link");
        assert!(http_pending.is_http);
        assert_eq!(http_pending.display_url, "http://example.com/***");
        assert!(db.list_subscriptions().unwrap().is_empty());
    }

    #[test]
    fn deep_link_identity_preserves_case_and_hides_private_urls() {
        let db = Database::open_in_memory().unwrap();
        let tickets = DeepLinkTicketStore::default();
        let preview = |scheme: &str, token: &str| {
            let url = format!(
                "https://account:private@example.com/pathSecret?token={token}&other=hidden"
            );
            let uri = format!(
                "{scheme}://install-config?url={}",
                urlencoding::encode(&url)
            );
            preview_deep_link_subscription(&db, &tickets, &uri)
                .unwrap()
                .unwrap()
        };
        let first = preview("novaproxy", "caseKey");
        let json = serde_json::to_string(&first).unwrap();
        for private in ["account", "private", "pathSecret", "caseKey", "hidden"] {
            assert!(!json.contains(private));
        }
        assert_eq!(first.ticket_id, preview("clash", "caseKey").ticket_id);
        let one =
            confirm_deep_link_ticket_with_http(&db, &tickets, &first.ticket_id, false).unwrap();
        assert!(one.url.contains("caseKey"));
        let second = preview("clash", "CaseKey");
        assert!(second.existing_subscription_name.is_none());
        let two =
            confirm_deep_link_ticket_with_http(&db, &tickets, &second.ticket_id, false).unwrap();
        assert_ne!(one.id, two.id);
        assert_eq!(db.list_subscriptions().unwrap().len(), 2);
    }

    #[test]
    fn test_confirm_deep_link_and_upsert_https_default_rules() {
        let db = Database::open_in_memory().expect("open in-memory db");
        let tickets = DeepLinkTicketStore::default();

        // HTTP rejected without explicit opt-in
        assert!(save_confirmed_deep_link_subscription(
            &db,
            "http://example.com/sub?token=t1",
            Some("HttpSub"),
            false
        )
        .is_err());
        assert!(db.list_subscriptions().unwrap().is_empty());

        // Private/loopback HTTP rejected even with explicit opt-in
        assert!(save_confirmed_deep_link_subscription(
            &db,
            "http://127.0.0.1/sub",
            Some("Loopback"),
            true
        )
        .is_err());
        assert!(save_confirmed_deep_link_subscription(
            &db,
            "http://192.168.1.1/sub",
            Some("Lan"),
            true
        )
        .is_err());

        // Public HTTP allowed with opt-in and persists allow_insecure_http = true
        let saved_http = save_confirmed_deep_link_subscription(
            &db,
            "http://example.com/sub?token=t1",
            Some("HttpSub"),
            true,
        )
        .expect("opt-in public http should succeed");
        assert!(saved_http.allow_insecure_http);
        let reloaded = db
            .get_subscription(&saved_http.id)
            .unwrap()
            .expect("saved subscription");
        assert!(reloaded.allow_insecure_http);

        // Preview of the same URL reports existing_subscription_name
        let dup_preview = preview_deep_link_subscription(
            &db,
            &tickets,
            "novaproxy://install-config?url=http%3A%2F%2Fexample.com%2Fsub%3Ftoken%3Dt1",
        )
        .unwrap()
        .expect("duplicate preview");
        assert_eq!(
            dup_preview.existing_subscription_name.as_deref(),
            Some("HttpSub")
        );

        // HTTPS forces allow_insecure_http = false even if caller passed true
        let saved_https = save_confirmed_deep_link_subscription(
            &db,
            "https://example.com/sub?token=t2",
            Some("HttpsSub"),
            true,
        )
        .expect("https should succeed");
        assert!(!saved_https.allow_insecure_http);

        // normalize_subscription_for_save enforces same rules for manual add/edit
        let mut manual = Subscription {
            id: "sub-m1".to_string(),
            name: "Manual".to_string(),
            url: "http://example.com/feed".to_string(),
            enabled: true,
            user_agent: None,
            update_interval_mins: None,
            use_proxy: false,
            updated_at: None,
            upload: None,
            download: None,
            total: None,
            expire: None,
            home_url: None,
            sort_order: 0,
            allow_insecure_http: false,
        };
        assert!(normalize_subscription_for_save(&mut manual).is_err());

        manual.allow_insecure_http = true;
        assert!(normalize_subscription_for_save(&mut manual).is_ok());
        assert!(manual.allow_insecure_http);

        manual.url = "https://example.com/feed".to_string();
        assert!(normalize_subscription_for_save(&mut manual).is_ok());
        assert!(!manual.allow_insecure_http);

        manual.url = "local://config.yaml".to_string();
        manual.allow_insecure_http = true;
        assert!(normalize_subscription_for_save(&mut manual).is_ok());
        assert!(!manual.allow_insecure_http);
    }

    #[test]
    fn test_save_subscription_in_db_blocks_private_and_loopback_urls() {
        let db = Database::open_in_memory().expect("open in-memory db");
        let make = |id: &str, url: &str, allow_http: bool| Subscription {
            id: id.to_string(),
            name: id.to_string(),
            url: url.to_string(),
            enabled: true,
            user_agent: None,
            update_interval_mins: None,
            use_proxy: false,
            updated_at: None,
            upload: None,
            download: None,
            total: None,
            expire: None,
            home_url: None,
            sort_order: 0,
            allow_insecure_http: allow_http,
        };

        for (idx, (url, allow_http)) in [
            ("https://127.0.0.1/sub", false),
            ("https://192.168.1.1/sub", false),
            ("https://localhost/sub", false),
            ("https://service.local/sub", false),
            ("https://169.254.169.254/latest/meta-data/", false),
            ("http://127.0.0.1/sub", true),
            ("http://example.com/sub", false),
        ]
        .into_iter()
        .enumerate()
        {
            let mut bad = make(&format!("bad-{idx}"), url, allow_http);
            assert!(
                super::subscription::save_subscription_in_db(&db, &mut bad).is_err(),
                "expected rejection for {url} (allow_http={allow_http})"
            );
        }
        assert!(
            db.list_subscriptions().unwrap().is_empty(),
            "rejected URLs must never be persisted into SQLite"
        );

        let mut ok_https = make("ok-https", "https://example.com/sub", true);
        super::subscription::save_subscription_in_db(&db, &mut ok_https)
            .expect("public https should save");
        assert!(!ok_https.allow_insecure_http);

        let mut ok_http = make("ok-http", "http://example.com/sub", true);
        super::subscription::save_subscription_in_db(&db, &mut ok_http)
            .expect("opted-in public http should save");
        assert!(ok_http.allow_insecure_http);

        let mut ok_local = make("ok-local", "local://config.yaml", true);
        super::subscription::save_subscription_in_db(&db, &mut ok_local)
            .expect("local:// exception should save");
        assert!(!ok_local.allow_insecure_http);

        assert_eq!(db.list_subscriptions().unwrap().len(), 3);
    }

    #[test]
    fn test_deep_link_ticket_lifecycle_one_time_ttl_and_cancel() {
        let db = Database::open_in_memory().expect("open in-memory db");
        let tickets = DeepLinkTicketStore::default();

        // Unknown / missing tickets fail cleanly and leave subscriptions untouched
        for bad_id in ["", "   ", "dlt-unknown"] {
            assert!(confirm_deep_link_ticket_with_http(&db, &tickets, bad_id, false).is_err());
        }
        assert!(db.list_subscriptions().unwrap().is_empty());

        // Valid HTTPS ticket imports once
        let https_pending = preview_deep_link_subscription(
            &db,
            &tickets,
            "novaproxy://install-config?url=https%3A%2F%2Fexample.com%2Fonce&name=OnceSub",
        )
        .expect("preview")
        .expect("pending");
        let saved =
            confirm_deep_link_ticket_with_http(&db, &tickets, &https_pending.ticket_id, false)
                .expect("first confirm should succeed");
        assert_eq!(saved.name, "OnceSub");
        assert!(!saved.allow_insecure_http);
        assert_eq!(db.list_subscriptions().unwrap().len(), 1);

        // Reusing the same ticket must fail
        assert!(
            confirm_deep_link_ticket_with_http(&db, &tickets, &https_pending.ticket_id, false)
                .is_err()
        );
        assert_eq!(db.list_subscriptions().unwrap().len(), 1);

        // Expired ticket fails and leaves subscriptions unchanged
        let expired_id = tickets.issue_with_ttl(
            "https://example.com/expired".to_string(),
            Some("Expired".to_string()),
            false,
            Duration::ZERO,
        );
        std::thread::sleep(Duration::from_millis(5));
        assert!(confirm_deep_link_ticket_with_http(&db, &tickets, &expired_id, false).is_err());
        assert_eq!(db.list_subscriptions().unwrap().len(), 1);

        // Cancel drops ticket so later confirm fails
        let cancel_pending = preview_deep_link_subscription(
            &db,
            &tickets,
            "novaproxy://install-config?url=https%3A%2F%2Fexample.com%2Fcancel&name=CancelSub",
        )
        .expect("cancel preview")
        .expect("cancel pending");
        assert!(tickets.discard(&cancel_pending.ticket_id));
        assert!(!tickets.discard(&cancel_pending.ticket_id));
        assert!(confirm_deep_link_ticket_with_http(
            &db,
            &tickets,
            &cancel_pending.ticket_id,
            false
        )
        .is_err());
        assert_eq!(db.list_subscriptions().unwrap().len(), 1);

        // Valid public HTTP ticket preserves allow_http=true from preview
        let http_pending = preview_deep_link_subscription(
            &db,
            &tickets,
            "clash://install-config?url=http%3A%2F%2Fexample.com%2Fhttp-sub&name=HttpTicketSub",
        )
        .expect("http preview")
        .expect("http pending");
        assert!(
            confirm_deep_link_ticket_with_http(&db, &tickets, &http_pending.ticket_id, false)
                .is_err()
        );
        let saved_http =
            confirm_deep_link_ticket_with_http(&db, &tickets, &http_pending.ticket_id, true)
                .expect("http ticket confirm should succeed");
        assert!(saved_http.allow_insecure_http);
        assert_eq!(db.list_subscriptions().unwrap().len(), 2);

        // Private HTTP ticket is rejected by SSRF checks without burning the ticket
        let ssrf_pending = preview_deep_link_subscription(
            &db,
            &tickets,
            "clash://install-config?url=http%3A%2F%2F127.0.0.1%2Fsub",
        )
        .expect("ssrf preview")
        .expect("ssrf pending");
        assert!(
            confirm_deep_link_ticket_with_http(&db, &tickets, &ssrf_pending.ticket_id, true)
                .is_err()
        );
        assert!(
            confirm_deep_link_ticket_with_http(&db, &tickets, &ssrf_pending.ticket_id, true)
                .is_err()
        );
        assert!(tickets.discard(&ssrf_pending.ticket_id));
        assert_eq!(db.list_subscriptions().unwrap().len(), 2);
    }
}
