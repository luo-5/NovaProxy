use super::*;

fn simulated_networksetup(args: &[&str]) -> Result<String, SystemError> {
    let output = match args {
        ["-listallnetworkservices"] => {
            "An asterisk (*) denotes a disabled service.\nWi-Fi\n*VPN\nUSB Ethernet"
        }
        ["-getwebproxy", "Wi-Fi"] => "Enabled: Yes\nServer: web.example.org\nPort: 8080",
        ["-getsecurewebproxy", "Wi-Fi"] => "Enabled: No\nServer: saved.example.org\nPort: 8443",
        ["-getsecurewebproxy", "USB Ethernet"] => "Enabled: Yes\nServer: 2001:db8::1\nPort: 443",
        ["-getsocksfirewallproxy", "Wi-Fi"] => {
            "Enabled: Yes\nServer: socks.example.org\nPort: 1080"
        }
        ["-getproxybypassdomains", "Wi-Fi"] => "10.*\ninternal.example.org",
        ["-getproxybypassdomains", "USB Ethernet"] => {
            "There aren't any bypass domains set on USB Ethernet."
        }
        ["-getautoproxyurl", "Wi-Fi"] => "URL: https://example.org/proxy.pac\nEnabled: Yes",
        ["-getautoproxyurl", "USB Ethernet"] => "URL: (null)\nEnabled: No",
        ["-getwebproxy" | "-getsocksfirewallproxy", "USB Ethernet"] => {
            "Enabled: No\nServer: \nPort: 0"
        }
        _ => panic!("unexpected networksetup call: {args:?}"),
    };
    Ok(output.into())
}

#[test]
fn restore_reinstates_each_protocol_bypass_list_and_pac_state_per_service() {
    let baseline = Baseline::capture_with(simulated_networksetup).unwrap();
    let wifi = baseline.0[0].clone().summary();
    assert_eq!(wifi.server.as_deref(), Some("web.example.org:8080"));
    assert_eq!(
        wifi.auto_config_url.as_deref(),
        Some("https://example.org/proxy.pac")
    );
    let usb = baseline.0[1].clone().summary();
    assert!(usb.enabled);
    assert_eq!(usb.server.as_deref(), Some("[2001:db8::1]:443"));

    let mut writes = Vec::new();
    baseline
        .apply_with(Some(("127.0.0.1:7890", "localhost;10.*")), |args| {
            writes.push(args.join("|"));
            Ok(String::new())
        })
        .unwrap();
    assert!(writes
        .iter()
        .any(|s| s == "-setsecurewebproxy|USB Ethernet|127.0.0.1|7890"));
    assert!(writes
        .iter()
        .any(|s| s == "-setproxybypassdomains|Wi-Fi|localhost|10.0.0.0/8"));

    writes.clear();
    baseline
        .apply_with(None, |args| {
            writes.push(args.join("|"));
            Ok(String::new())
        })
        .unwrap();
    assert_eq!(
        writes,
        [
            "-setwebproxy|Wi-Fi|web.example.org|8080",
            "-setwebproxystate|Wi-Fi|on",
            "-setsecurewebproxy|Wi-Fi|saved.example.org|8443",
            "-setsecurewebproxystate|Wi-Fi|off",
            "-setsocksfirewallproxy|Wi-Fi|socks.example.org|1080",
            "-setsocksfirewallproxystate|Wi-Fi|on",
            "-setproxybypassdomains|Wi-Fi|10.*|internal.example.org",
            "-setautoproxystate|Wi-Fi|on",
            "-setwebproxystate|USB Ethernet|off",
            "-setsecurewebproxy|USB Ethernet|2001:db8::1|443",
            "-setsecurewebproxystate|USB Ethernet|on",
            "-setsocksfirewallproxystate|USB Ethernet|off",
            "-setproxybypassdomains|USB Ethernet|Empty",
            "-setautoproxystate|USB Ethernet|off",
        ]
    );
}

#[test]
fn incomplete_capture_is_rejected_and_restore_reports_failures_after_trying_all_services() {
    for raw in ["", "Enabled: Yes\nPort: 0"] {
        let failed = Baseline::capture_with(|args| {
            if args == ["-getwebproxy", "Wi-Fi"] {
                return Ok(raw.into());
            }
            simulated_networksetup(args)
        });
        assert!(failed.is_err());
    }
    let baseline = Baseline::capture_with(simulated_networksetup).unwrap();
    let mut reached_last = false;
    let result = baseline.apply_with(None, |args| {
        if args[0] == "-setwebproxy" {
            return Err(SystemError::General("denied".into()));
        }
        reached_last |= args == ["-setautoproxystate", "USB Ethernet", "off"];
        Ok(String::new())
    });
    assert!(result.is_err());
    assert!(reached_last);
}

#[test]
fn extend_with_captures_hotplugged_service_without_overwriting_existing_baseline() {
    let mut baseline = Baseline::capture_with(|args| match args {
        ["-listallnetworkservices"] => {
            Ok("An asterisk (*) denotes a disabled service.\nWi-Fi".into())
        }
        _ => simulated_networksetup(args),
    })
    .unwrap();
    assert_eq!(baseline.0.len(), 1);
    assert_eq!(baseline.0[0].name, "Wi-Fi");

    // Simulate Wi-Fi now pointing to NovaProxy while a new USB Ethernet dock is plugged in.
    baseline
        .extend_with(|args| match args {
            ["-listallnetworkservices"] => {
                Ok("An asterisk (*) denotes a disabled service.\nWi-Fi\nUSB Ethernet".into())
            }
            ["-getwebproxy", "Wi-Fi"] => panic!("must not re-read already captured Wi-Fi baseline"),
            _ => simulated_networksetup(args),
        })
        .unwrap();
    assert_eq!(baseline.0.len(), 2);
    assert_eq!(baseline.0[1].name, "USB Ethernet");

    let mut writes = Vec::new();
    baseline
        .apply_with(Some(("127.0.0.1:7890", "localhost")), |args| {
            writes.push(args.join("|"));
            Ok(String::new())
        })
        .unwrap();
    assert!(writes.contains(&"-setwebproxy|USB Ethernet|127.0.0.1|7890".to_string()));
    assert_eq!(
        baseline.0[0].clone().summary().server.as_deref(),
        Some("web.example.org:8080")
    );
}
