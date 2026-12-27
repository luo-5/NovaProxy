use super::instance::acquire_single_instance_with_mutex_name;
use super::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[test]
fn test_parse_deep_link() {
    let a = parse_deep_link(
        "novaproxy://install-config?url=https%3A%2F%2Fexample.com%2Fsub&name=TestSub",
    )
    .expect("parse novaproxy link");
    assert_eq!(a.subscription_url, "https://example.com/sub");
    assert_eq!(a.name.as_deref(), Some("TestSub"));

    let b = parse_deep_link("clash://install-config?url=https://a.invalid/c.yaml")
        .expect("parse clash link");
    assert_eq!(b.subscription_url, "https://a.invalid/c.yaml");
    assert!(b.name.is_none());

    assert!(parse_deep_link("https://example.com").is_none());
    assert!(parse_deep_link("novaproxy://install-config?url=file:///etc/passwd").is_none());
    assert!(parse_deep_link("novaproxy://install-config?url=javascript:alert(1)").is_none());
    assert!(parse_deep_link("novaproxy://install-config?url=ftp://example.com/sub").is_none());
    let http_link = parse_deep_link(
        "novaproxy://install-config?url=http%3A%2F%2Fexample.com%2Fsub&name=HttpSub",
    )
    .expect("parse http deep link for confirmation modal");
    assert_eq!(http_link.subscription_url, "http://example.com/sub");
    assert_eq!(http_link.name.as_deref(), Some("HttpSub"));
}

#[test]
fn test_mask_url_sensitive_params() {
    let masked = mask_url_sensitive_params(
            "https://user:pw@example.com:8443/api/sub?token=sec123&flag=clash&access_token=tok9&sig=abcd&region=jp#frag",
        );
    assert_eq!(
            masked,
            "https://***:***@example.com:8443/api/sub?token=***&flag=clash&access_token=***&sig=***&region=jp"
        );
    assert!(!masked.contains("sec123"));
    assert!(!masked.contains("tok9"));
    assert!(!masked.contains("abcd"));
    assert!(!masked.contains("frag"));

    let masked_more = mask_url_sensitive_params(
        "http://example.com/sub?KEY=k1&Secret=s2&auth=a3&password=p4&signature=sg5&code=c6&name=ok",
    );
    assert_eq!(
            masked_more,
            "http://example.com/sub?KEY=***&Secret=***&auth=***&password=***&signature=***&code=***&name=ok"
        );
    assert_eq!(
        mask_url_sensitive_params("https://example.com/plain"),
        "https://example.com/plain"
    );
    assert_eq!(mask_url_sensitive_params("not a url"), "<invalid-url>");
}

#[test]
fn test_extract_deep_link_from_args() {
    let args = vec![
        "novaproxy".to_string(),
        "--minimized".to_string(),
        "clash://install-config?url=https://example.com/sub".to_string(),
    ];
    assert_eq!(
        extract_deep_link_from_args(args),
        Some("clash://install-config?url=https://example.com/sub".to_string())
    );
}

#[test]
fn test_single_instance_ipc_forwarding() {
    let dir = std::env::temp_dir().join(format!("novaproxy_ipc_test_{}", uuid::Uuid::new_v4()));
    let endpoint = dir.join(INSTANCE_IPC_FILENAME);
    let received = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let recv_clone = received.clone();
    let running = Arc::new(AtomicBool::new(true));

    let _port = start_ipc_listener(&endpoint, running.clone(), move |msg| {
        recv_clone.lock().push(msg);
    })
    .expect("start loopback ipc listener");

    let ok = forward_to_ipc_endpoint(
        &endpoint,
        Some("novaproxy://install-config?url=https://example.com/sub"),
    );
    assert!(ok);

    std::thread::sleep(Duration::from_millis(80));
    let items = received.lock();
    assert_eq!(items.len(), 1);
    assert_eq!(
        items[0].as_deref(),
        Some("novaproxy://install-config?url=https://example.com/sub")
    );

    running.store(false, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_has_cli_flag() {
    let args = vec![
        "novaproxy.exe",
        "--elevated",
        "--minimized",
        "novaproxy://install-config?url=https://example.com",
    ];
    assert!(has_cli_flag(&args, "--elevated"));
    assert!(has_cli_flag(&args, "--minimized"));
    assert!(!has_cli_flag(&args, "--elevate"));
    assert!(!has_cli_flag(&args, "novaproxy.exe"));

    let arg0_only = vec!["--elevated", "--other"];
    assert!(!has_cli_flag(&arg0_only, "--elevated"));
    assert!(has_cli_flag(&arg0_only, "--other"));
}

#[test]
fn test_release_lock_allows_reacquire() {
    let test_id = uuid::Uuid::new_v4();
    let dir = std::env::temp_dir().join(format!("novaproxy_release_lock_test_{test_id}"));
    let test_mutex = format!(r"Local\NovaProxy_Test_Mutex_{test_id}");
    let outcome1 = acquire_single_instance_with_mutex_name(&dir, None, false, &test_mutex, |_| {})
        .expect("first single-instance acquire");
    let guard1 = match outcome1 {
        SingleInstanceOutcome::Primary(g) => g,
        SingleInstanceOutcome::ForwardedToExisting => {
            panic!("expected primary outcome for first acquire")
        }
    };
    assert!(guard1.listen_port() > 0);

    guard1.release_lock();
    assert_eq!(guard1.listen_port(), 0);

    let outcome2 = acquire_single_instance_with_mutex_name(&dir, None, false, &test_mutex, |_| {})
        .expect("second single-instance acquire after release_lock");
    assert!(matches!(outcome2, SingleInstanceOutcome::Primary(_)));
    drop(outcome2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_deeplink_uppercase_scheme_and_ipc_crlf_rejected() {
    let parsed = parse_deep_link(
        "NOVAPROXY://install-config?url=HTTPS://example.com/sub?a=1&token=2&name=Upper",
    )
    .expect("parse uppercase HTTPS deep link");
    assert_eq!(
        parsed,
        DeepLinkAction {
            subscription_url: "HTTPS://example.com/sub?a=1&token=2".to_string(),
            name: Some("Upper".to_string()),
        }
    );

    let dir = std::env::temp_dir().join(format!("novaproxy_crlf_ipc_{}", uuid::Uuid::new_v4()));
    let _ = std::fs::create_dir_all(&dir);
    let ep_file = dir.join("instance_ipc.json");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::fs::write(
        &ep_file,
        serde_json::json!({ "port": port, "token": "tok" }).to_string(),
    )
    .unwrap();
    assert!(!forward_to_ipc_endpoint(&ep_file, Some("line1\nline2")));
    assert!(!forward_to_ipc_endpoint(&ep_file, Some("line1\rline2")));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_instance_mutex_name_for_data_dir_isolation() {
    use super::instance::instance_mutex_name_for_data_dir;
    let default_dir = PathBuf::from(r"C:\Users\Alice\AppData\Local\NovaProxy");
    let same_dir = PathBuf::from(r"C:\Users\Alice\AppData\Local\NovaProxy\");
    let custom_a = PathBuf::from(r"C:\Temp\NovaProxy-A");
    let custom_b = PathBuf::from(r"C:\Temp\NovaProxy-B");

    let default_name = instance_mutex_name_for_data_dir(&default_dir, &default_dir);
    assert_eq!(default_name, r"Local\NovaProxy_SingleInstance_Mutex_v1");
    assert_eq!(
        instance_mutex_name_for_data_dir(&same_dir, &default_dir),
        default_name
    );

    let name_a = instance_mutex_name_for_data_dir(&custom_a, &default_dir);
    let name_b = instance_mutex_name_for_data_dir(&custom_b, &default_dir);
    assert_ne!(name_a, default_name);
    assert_ne!(name_b, default_name);
    assert_ne!(name_a, name_b);
    if cfg!(target_os = "windows") {
        let custom_a_case = PathBuf::from("c:/temp/novaproxy-a/");
        assert_eq!(
            instance_mutex_name_for_data_dir(&custom_a_case, &default_dir),
            name_a
        );
    }
}

#[test]
fn deep_link_targets_must_be_valid_and_fit_the_instance_frame() {
    let prefix = "clash://install-config?url=https://";
    for target in ["", ":443", "example.org:65536", "example.org%0Ainvalid"] {
        assert!(parse_deep_link(&format!("{prefix}{target}")).is_none());
    }
    assert!(
        parse_deep_link("clash://install-config?url=https%3A%2F%2Fexample.org%2Fa%0Ab").is_none()
    );
    let base = format!("{prefix}[::1]:65535/");
    let link = format!("{base}{}", "a".repeat(MAX_LINK_BYTES - base.len()));
    assert!(parse_deep_link(&link).is_some());
    assert!(parse_deep_link(&(link + "a")).is_none());
}
