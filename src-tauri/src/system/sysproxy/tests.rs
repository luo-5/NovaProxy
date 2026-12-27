use super::*;
#[cfg(target_os = "windows")]
use std::sync::Mutex;

#[cfg(target_os = "windows")]
static SYSPROXY_TEST_MUTEX: Mutex<()> = Mutex::new(());

#[test]
fn test_host_port_and_bypass_normalization() {
    assert_eq!(
        split_host_port("127.0.0.1:7890"),
        ("127.0.0.1".into(), 7890)
    );
    assert_eq!(split_host_port("[::1]:17890"), ("::1".into(), 17890));
    let domains = normalize_bypass_domains("<local>;localhost;127.*;192.168.*");
    assert!(domains.contains(&"localhost".to_string()));
    assert!(domains.contains(&"127.0.0.0/8".to_string()));
    assert!(!domains.contains(&"<local>".to_string()));

    let default_norm = normalize_bypass_domains(DEFAULT_BYPASS);
    assert!(default_norm.contains(&"172.16.0.0/12".to_string()));
    assert!(
        !default_norm.iter().any(|d| d.starts_with("172.17.")),
        "DEFAULT_BYPASS must not leak 172.17.* when 172.16.0.0/12 is present: {default_norm:?}"
    );

    let custom_docker = normalize_bypass_domains("localhost;172.17.*");
    assert_eq!(
        custom_docker,
        vec!["localhost".to_string(), "172.17.0.0/16".to_string()],
        "custom 172.17.* without 172.16.* must be mapped rather than dropped"
    );
}

#[test]
fn partial_private_ranges_keep_the_requested_scope() {
    assert_eq!(
        normalize_bypass_domains("172.16.*;172.22.*"),
        ["172.16.0.0/16", "172.22.0.0/16"]
    );
    assert_eq!(
        normalize_bypass_domains("172.16.0.0/12;172.23.*"),
        ["172.16.0.0/12"]
    );
}

#[test]
fn test_clone_drop_does_not_clear_active_proxy_and_restore_resets_active() {
    let manager = SystemProxyManager::new();
    *manager.inner.baseline.lock() = Some(Baseline::default());
    manager.inner.is_active.store(true, Ordering::SeqCst);

    // Dropping a clone must NOT invoke restore_original or clear active flag
    {
        let cloned = manager.clone();
        assert!(cloned.is_active());
    }
    assert!(manager.is_active());

    // Clear baseline before Drop runs on test exit to avoid mutating host registry
    *manager.inner.baseline.lock() = None;
    manager.inner.is_active.store(false, Ordering::SeqCst);
}

#[cfg(target_os = "windows")]
#[test]
fn test_system_proxy_query_and_cycle() {
    let _guard = SYSPROXY_TEST_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let initial = SystemProxyManager::query_current().expect("query initial system proxy");

    let manager = SystemProxyManager::new();
    let set_res = manager
        .set_proxy("127.0.0.1:17890", Some("<local>;localhost;127.*"))
        .expect("set proxy");
    assert!(set_res.enabled);
    assert_eq!(set_res.server, Some("127.0.0.1:17890".to_string()));

    let cleared = manager.clear_proxy().expect("clear proxy");
    assert!(!cleared.enabled);

    manager
        .restore_original()
        .expect("restore original baseline");
    let restored = SystemProxyManager::query_current().expect("query restored");
    assert_eq!(restored.enabled, initial.enabled);
}

#[cfg(target_os = "windows")]
#[test]
fn test_restore_original_noop_when_inactive_without_baseline() {
    let _guard = SYSPROXY_TEST_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let initial = SystemProxyManager::query_current().expect("query initial system proxy");

    let external = SystemProxyManager::new();
    let _ = external
        .set_proxy("127.0.0.1:17891", None)
        .expect("set external");

    let passive_mgr = SystemProxyManager::new();
    assert!(!passive_mgr.is_active());
    passive_mgr
        .restore_original()
        .expect("passive restore_original should succeed");

    let after = SystemProxyManager::query_current().expect("query after passive restore");
    assert!(after.enabled);
    assert_eq!(after.server.as_deref(), Some("127.0.0.1:17891"));

    let _ = external.restore_original();
    let final_snap = SystemProxyManager::query_current().expect("query final");
    assert_eq!(final_snap.enabled, initial.enabled);
    assert_eq!(final_snap.server, initial.server);
}

#[test]
fn ipv6_without_a_port_keeps_its_last_segment() {
    for literal in ["::1", " [::1] ", "2001:db8::2026"] {
        let host = literal.trim().trim_matches(['[', ']']);
        assert_eq!(split_host_port(literal), (host.to_string(), 7890));
    }
    assert_eq!(split_host_port(" [::1]:8081 "), ("::1".into(), 8081));
}
