//! Explicit, single-target system-network checks. Repeated system lookups can share a
//! cache. Agreement only means the answers overlap, not that either was authenticated.

use serde_json::{json, Value};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::{lookup_host, TcpStream};
use tokio::time::timeout;

const DNS_BUDGET: Duration = Duration::from_secs(3);
const TCP_BUDGET: Duration = Duration::from_secs(3);
const MAX_ANSWERS: usize = 64;

#[derive(Debug, PartialEq, Eq)]
enum Failure {
    Blocked,
    Unresolved,
    Inconsistent,
}

pub(super) fn public(ip: IpAddr) -> bool {
    if crate::parser::is_private_or_local_ip(ip) || crate::generator::cn_ip::is_non_public_ip(ip) {
        return false;
    }
    // Conservative exclusions from IANA's special-purpose address registries:
    // https://www.iana.org/assignments/iana-ipv4-special-registry/
    // https://www.iana.org/assignments/iana-ipv6-special-registry/
    match ip {
        IpAddr::V4(v4) => !matches!(v4.octets(), [192, 88, 99, _]),
        IpAddr::V6(v6) => {
            // Only native global unicast, excluding special assignments, documentation
            // and transition prefixes (including IPv4-mapped and translated addresses).
            let [a, b, ..] = v6.segments();
            (0x2000..=0x3fff).contains(&a)
                && !matches!(
                    (a, b),
                    (0x2001, 0..=0x01ff | 0x0db8) | (0x2002, _) | (0x3fff, 0..=0x0fff)
                )
        }
    }
}

fn absolute_name(target: &str) -> Option<String> {
    if target.len() > 254 || target.contains('%') {
        return None;
    }
    let url::Host::Domain(name) = url::Host::parse(target).ok()? else {
        return None;
    };
    let name = name.strip_suffix('.').unwrap_or(&name);
    if name.len() > 253
        || !name.contains('.')
        || name.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || [
            ".localhost",
            ".local",
            ".lan",
            ".internal",
            ".home",
            ".arpa",
            ".onion",
            ".test",
            ".invalid",
            ".example",
        ]
        .iter()
        .any(|suffix| name.ends_with(suffix))
    {
        return None;
    }
    // A trailing dot prevents resolver search suffixes from changing the target.
    Some(format!("{name}."))
}

fn validate_answers(answers: impl Iterator<Item = IpAddr>) -> Result<Vec<IpAddr>, Failure> {
    let mut checked = Vec::new();
    for ip in answers {
        if checked.len() >= MAX_ANSWERS || !public(ip) {
            return Err(Failure::Blocked);
        }
        checked.push(ip);
    }
    if checked.is_empty() {
        return Err(Failure::Unresolved);
    }
    Ok(checked)
}

fn common_address(first: &[IpAddr], second: &[IpAddr]) -> Result<IpAddr, Failure> {
    first
        .iter()
        .copied()
        .find(|ip| second.contains(ip))
        .ok_or(Failure::Inconsistent)
}

async fn resolve(target: &str, port: u16) -> Result<(IpAddr, Option<bool>), Failure> {
    if let Ok(ip) = target.parse::<IpAddr>() {
        return public(ip).then_some((ip, None)).ok_or(Failure::Blocked);
    }
    let name = absolute_name(target).ok_or(Failure::Blocked)?;
    let lookup = || async {
        let answers = lookup_host((name.as_str(), port))
            .await
            .map_err(|_| Failure::Unresolved)?;
        validate_answers(answers.map(|addr| addr.ip()))
    };
    let first = lookup().await?;
    let second = lookup().await?;
    Ok((common_address(&first, &second)?, Some(true)))
}

fn report(
    status: &str,
    resolved: bool,
    consistent: Option<bool>,
    tcp_connected: Option<bool>,
) -> Value {
    json!({
        "status": status,
        "resolved": resolved,
        "consistent": consistent,
        "tcp_connected": tcp_connected,
    })
}

pub(super) async fn check(target: &str, port: u16, proto: &str) -> Value {
    if port == 0 || !matches!(proto, "tcp" | "udp") {
        return report("blocked", false, None, None);
    }
    let (ip, consistent) = match timeout(DNS_BUDGET, resolve(target, port)).await {
        Ok(Ok(result)) => result,
        Ok(Err(Failure::Blocked)) => return report("blocked", false, None, None),
        Ok(Err(Failure::Inconsistent)) => {
            return report("dns_inconsistent", true, Some(false), None)
        }
        Ok(Err(Failure::Unresolved)) | Err(_) => return report("dns_failed", false, None, None),
    };
    if proto == "udp" {
        return report("udp_unverified", true, consistent, None);
    }
    // Pin a single validated address. Never pass the name back to a resolver or
    // HTTP client, attempt another address, or send application data.
    let connected = matches!(
        timeout(TCP_BUDGET, TcpStream::connect(SocketAddr::new(ip, port))).await,
        Ok(Ok(_))
    );
    report(
        if connected {
            "tcp_connected"
        } else {
            "tcp_failed"
        },
        true,
        consistent,
        Some(connected),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_native_public_addresses_are_eligible() {
        for ip in ["1.1.1.1", "2606:4700:4700::1111"] {
            assert!(public(ip.parse().unwrap()));
        }
        for ip in [
            "127.0.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "192.88.99.2",
            "198.18.0.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "64:ff9b::1",
            "2001:db8::1",
            "2001:2::1",
            "2002::1",
            "3fff:fff::1",
        ] {
            assert!(!public(ip.parse().unwrap()));
        }
    }

    #[test]
    fn dns_answers_must_be_bounded_public_and_overlapping() {
        let a: IpAddr = "1.1.1.1".parse().unwrap();
        let b: IpAddr = "8.8.8.8".parse().unwrap();
        let local: IpAddr = "::1".parse().unwrap();
        assert_eq!(
            validate_answers([a, local].into_iter()),
            Err(Failure::Blocked)
        );
        assert_eq!(
            validate_answers(std::iter::empty()),
            Err(Failure::Unresolved)
        );
        assert_eq!(
            validate_answers(std::iter::repeat(a)),
            Err(Failure::Blocked)
        );
        assert_eq!(common_address(&[a, b], &[b, a]), Ok(a));
        assert_eq!(common_address(&[a, b], &[b]), Ok(b));
        assert_eq!(common_address(&[a], &[b]), Err(Failure::Inconsistent));
    }

    #[tokio::test]
    async fn online_report_is_bounded_to_the_four_contract_fields() {
        assert_eq!(
            absolute_name("DocS.Example.org.").as_deref(),
            Some("docs.example.org.")
        );
        for target in [
            "localhost",
            "x.LOCAL.",
            "device",
            "local.home.arpa",
            "127.0.0.1",
            "127.1",
            "::1",
            "https://example.org/path",
        ] {
            assert_eq!(
                check(target, 443, "tcp").await,
                json!({
                    "status":"blocked","resolved":false,"consistent":null,"tcp_connected":null
                })
            );
        }
        assert_eq!(
            check("1.1.1.1", 443, "udp").await,
            json!({
                "status":"udp_unverified","resolved":true,"consistent":null,"tcp_connected":null
            })
        );
        assert_eq!(check("1.1.1.1", 0, "tcp").await["status"], "blocked");
        assert_eq!(check("1.1.1.1", 443, "invalid").await["status"], "blocked");
    }
}
