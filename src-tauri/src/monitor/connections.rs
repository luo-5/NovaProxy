//! Clash API `/connections` inspection and closing helpers.

use parking_lot::Mutex;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;
use tokio::sync::OnceCell;

fn shared_connections_client() -> Result<&'static reqwest::Client, String> {
    static CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_millis(2000))
                .build()
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// Per-manager identity. The generation disambiguates a reused PID and port.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct ConnectionKey {
    pub instance: u64,
    pub pid: Option<u32>,
    pub port: u16,
}

type Flight = OnceCell<Result<Arc<Value>, String>>;

/// Only overlapping reads share a request. The map never owns a result or an
/// API credential. Dropping all readers cancels the request and frees its data.
#[derive(Default)]
pub(crate) struct ConnectionSampler {
    flights: Mutex<HashMap<ConnectionKey, Weak<Flight>>>,
}

impl ConnectionSampler {
    pub async fn fetch(
        &self,
        key: ConnectionKey,
        secret: Option<&str>,
    ) -> Result<Arc<Value>, String> {
        let flight = {
            let mut flights = self.flights.lock();
            flights.retain(|_, flight| flight.strong_count() != 0);
            let slot = flights.entry(key).or_default();
            slot.upgrade()
                .filter(|f| !f.initialized())
                .unwrap_or_else(|| {
                    let fresh = Arc::new(OnceCell::new());
                    *slot = Arc::downgrade(&fresh);
                    fresh
                })
        };
        flight
            .get_or_init(|| async {
                fetch_clash_connections(key.port, secret)
                    .await
                    .map(Arc::new)
            })
            .await
            .clone()
    }

    // A read started before DELETE must never satisfy a subsequent refresh.
    pub fn invalidate(&self, key: ConnectionKey) {
        self.flights.lock().remove(&key);
    }
}

/// Optional sampling API for callers that intentionally skip failed reads.
pub async fn try_fetch_clash_connections(
    clash_api_port: u16,
    clash_api_secret: Option<&str>,
) -> Option<Value> {
    fetch_clash_connections(clash_api_port, clash_api_secret)
        .await
        .ok()
}

/// Reject failed or malformed responses without disclosing API headers, URLs
/// or response bodies. Only a genuine empty list represents zero connections.
pub async fn fetch_clash_connections(
    clash_api_port: u16,
    clash_api_secret: Option<&str>,
) -> Result<Value, String> {
    const INVALID: &str = "连接列表格式异常，请检查内核版本";
    let url = format!("http://127.0.0.1:{clash_api_port}/connections");
    let client = shared_connections_client().map_err(|_| "无法初始化连接列表请求")?;
    let mut req = client.get(url);
    if let Some(secret) = clash_api_secret.filter(|s| !s.is_empty()) {
        req = req.bearer_auth(secret);
    }

    let resp = req.send().await.map_err(|e| {
        if e.is_timeout() {
            "读取连接列表超时"
        } else {
            "无法读取连接列表，请检查内核控制接口"
        }
    })?;
    if !resp.status().is_success() {
        return Err(format!(
            "读取连接列表失败，内核返回 HTTP {}",
            resp.status().as_u16()
        ));
    }
    let mut snapshot: Value = resp.json().await.map_err(|e| {
        if e.is_timeout() {
            "读取连接列表超时"
        } else {
            INVALID
        }
    })?;
    // Mihomo reports an idle list as null alongside both traffic counters.
    if snapshot.get("connections").is_some_and(Value::is_null)
        && snapshot["uploadTotal"].is_u64()
        && snapshot["downloadTotal"].is_u64()
    {
        snapshot["connections"] = serde_json::json!([]);
    }
    let rows = snapshot["connections"].as_array().ok_or(INVALID)?;
    if !rows.is_empty()
        && !rows
            .iter()
            .any(|row| row["id"].as_str().is_some_and(|id| !id.trim().is_empty()))
    {
        return Err(INVALID.to_owned());
    }
    Ok(snapshot)
}

/// Closes a single connection (`id = Some(...)`) or all connections (`id = None`).
pub async fn close_clash_connection(
    clash_api_port: u16,
    clash_api_secret: Option<&str>,
    id: Option<&str>,
) -> Result<(), String> {
    let url = match id {
        Some(cid) if matches!(cid.trim(), "" | "." | "..") => {
            return Err("请选择有效的连接".to_owned());
        }
        Some(cid) => {
            let encoded = urlencoding::encode(cid);
            format!("http://127.0.0.1:{clash_api_port}/connections/{encoded}")
        }
        None => format!("http://127.0.0.1:{clash_api_port}/connections"),
    };

    let client = shared_connections_client()?;

    let mut req = client.delete(&url);
    if let Some(secret) = clash_api_secret.filter(|s| !s.is_empty()) {
        req = req.bearer_auth(secret);
    }

    let resp = req.send().await.map_err(|_| "无法连接到当前内核")?;
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(format!(
            "关闭连接失败，内核返回 HTTP {}",
            resp.status().as_u16()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn closing_one_connection_cannot_be_confused_with_closing_all() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            for path in ["/connections/a%2Fb%3Fc", "/connections"] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (line, _) = crate::http_request::read(&mut stream).await.unwrap();
                assert_eq!(line.trim_end(), format!("DELETE {path} HTTP/1.1"));
                stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
                let _ = stream.shutdown().await;
            }
        });
        for id in ["", "  ", ".", ".."] {
            assert_eq!(
                close_clash_connection(port, None, Some(id))
                    .await
                    .unwrap_err(),
                "请选择有效的连接"
            );
        }
        close_clash_connection(port, None, Some("a/b?c"))
            .await
            .unwrap();
        close_clash_connection(port, None, None).await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_fetch_and_close_clash_connections_mock_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let (req, _) = crate::http_request::read(&mut stream).await.unwrap();
                    if req.starts_with("GET /connections") {
                        let body =
                            r#"{"downloadTotal":100,"uploadTotal":50,"connections":[{"id":"c1"}]}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else if req.starts_with("DELETE /connections/c1") {
                        let _ = stream
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                    let _ = stream.shutdown().await;
                }
            }
        });

        let conns = fetch_clash_connections(port, Some("test-secret"))
            .await
            .unwrap();
        assert_eq!(conns["downloadTotal"], 100);
        assert_eq!(conns["connections"].as_array().unwrap().len(), 1);
        // Reserve an unused local port rather than assuming port 1 is free.
        let reservation = tokio::net::TcpSocket::new_v4().unwrap();
        reservation.bind(([127, 0, 0, 1], 0).into()).unwrap();
        let refused = reservation.local_addr().unwrap().port();
        assert!(try_fetch_clash_connections(refused, None).await.is_none());

        close_clash_connection(port, Some("test-secret"), Some("c1"))
            .await
            .expect("delete connection succeeds");

        server.await.unwrap();
    }

    async fn reply(listener: &TcpListener, status: &str, body: &str) {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (req, _) = crate::http_request::read(&mut stream).await.unwrap();
        assert_eq!(req.trim_end(), "GET /connections HTTP/1.1");
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn a_failed_read_is_not_an_empty_snapshot() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            for (status, body) in [
                ("200 OK", r#"{"connections":[{"id":"a"}]}"#),
                ("503 Service Unavailable", "private-body"),
                ("200 OK", r#"{"connections":[]}"#),
                (
                    "200 OK",
                    r#"{"connections":null,"uploadTotal":0,"downloadTotal":8}"#,
                ),
                ("200 OK", "{"),
                ("200 OK", "{}"),
                ("200 OK", r#"{"connections":"not a list"}"#),
                ("200 OK", r#"{"connections":[{}]}"#),
            ] {
                reply(&listener, status, body).await;
            }
        });

        let read = || fetch_clash_connections(port, None);
        assert_eq!(read().await.unwrap()["connections"][0]["id"], "a");
        let error = read().await.unwrap_err();
        assert!(error.contains("503") && !error.contains("private-body"));
        for _ in 0..2 {
            assert_eq!(read().await.unwrap()["connections"], serde_json::json!([]));
        }
        for _ in 0..4 {
            assert!(read().await.unwrap_err().contains("格式异常"));
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn only_concurrent_reads_of_the_same_instance_and_endpoint_share_a_request() {
        let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let key = ConnectionKey {
            instance: 1,
            pid: Some(7),
            port: a.local_addr().unwrap().port(),
        };
        let other = ConnectionKey {
            port: b.local_addr().unwrap().port(),
            ..key
        };
        let sampler = ConnectionSampler::default();
        // No sleeps. join! polls the readers on this task before either
        // listener can reply. A duplicate request consumes the next response.
        let server = tokio::spawn(async move {
            for id in ["first", "fresh", "one", "two", "three"] {
                reply(
                    &a,
                    "200 OK",
                    &format!(r#"{{"connections":[{{"id":"{id}"}}]}}"#),
                )
                .await;
            }
            reply(&b, "200 OK", r#"{"connections":[{"id":"other"}]}"#).await;
        });
        let get = |key| sampler.fetch(key, None);
        let (first, second, third) = tokio::join!(get(key), get(key), get(key));
        let first = first.unwrap();
        assert_eq!(first["connections"][0]["id"], "first");
        assert!(Arc::ptr_eq(&first, &second.unwrap()) && Arc::ptr_eq(&first, &third.unwrap()));
        assert!(sampler.flights.lock()[&key].upgrade().is_none());
        let fresh = get(key).await.unwrap();
        assert_eq!(fresh["connections"][0]["id"], "fresh");
        let (same, new_id, new_pid, new_port) = tokio::join!(
            get(key),
            get(ConnectionKey { instance: 2, ..key }),
            get(ConnectionKey {
                pid: Some(8),
                ..key
            }),
            get(other),
        );
        let mut ids = [same.unwrap(), new_id.unwrap(), new_pid.unwrap()]
            .map(|rows| rows["connections"][0]["id"].as_str().unwrap().to_owned());
        ids.sort();
        assert_eq!(ids, ["one", "three", "two"]);
        assert_eq!(new_port.unwrap()["connections"][0]["id"], "other");
        server.await.unwrap();
    }
}
