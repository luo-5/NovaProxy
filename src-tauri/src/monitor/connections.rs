//! Clash API `/connections` inspection and closing helpers.

use std::sync::OnceLock;
use std::time::Duration;

fn shared_connections_client() -> Result<&'static reqwest::Client, String> {
    static CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_millis(2000))
                .build()
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(Clone::clone)
}

fn empty_connections_json() -> serde_json::Value {
    serde_json::json!({
        "downloadTotal": 0,
        "uploadTotal": 0,
        "connections": []
    })
}

/// Fetches active connection snapshots from Clash API `/connections`.
/// Returns `None` when the API is unreachable or the payload cannot be parsed, so callers
/// that accumulate counters can skip the sample instead of treating a synthetic zero snapshot
/// as a core counter reset.
pub async fn try_fetch_clash_connections(
    clash_api_port: u16,
    clash_api_secret: Option<&str>,
) -> Option<serde_json::Value> {
    let url = format!("http://127.0.0.1:{clash_api_port}/connections");
    let client = shared_connections_client().ok()?;

    let mut req = client.get(&url);
    if let Some(secret) = clash_api_secret.filter(|s| !s.is_empty()) {
        req = req.bearer_auth(secret);
    }

    match req.send().await {
        Ok(resp) if resp.status().is_success() => resp.json::<serde_json::Value>().await.ok(),
        _ => None,
    }
}

/// Fetches active connection snapshots from Clash API `/connections`.
/// UI callers receive an empty snapshot when the API is temporarily unavailable.
pub async fn fetch_clash_connections(
    clash_api_port: u16,
    clash_api_secret: Option<&str>,
) -> serde_json::Value {
    try_fetch_clash_connections(clash_api_port, clash_api_secret)
        .await
        .unwrap_or_else(empty_connections_json)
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn closing_one_connection_cannot_be_confused_with_closing_all() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            for path in ["/connections/a%2Fb%3Fc", "/connections"] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut bytes = Vec::new();
                while !bytes.ends_with(b"\r\n\r\n") && bytes.len() < 4096 {
                    bytes.push(stream.read_u8().await.unwrap());
                }
                let request = String::from_utf8(bytes).unwrap();
                assert_eq!(
                    request.split("\r\n").next(),
                    Some(format!("DELETE {path} HTTP/1.1").as_str())
                );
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
                    let mut buf = [0u8; 1024];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("GET /connections") {
                        let body =
                            r#"{"downloadTotal":100,"uploadTotal":50,"connections":[{"id":"c1"}]}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else if req.starts_with("DELETE /connections/c1") {
                        let _ = stream
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                }
            }
        });

        let conns = fetch_clash_connections(port, Some("test-secret")).await;
        assert_eq!(conns["downloadTotal"], 100);
        assert_eq!(conns["connections"].as_array().unwrap().len(), 1);
        assert!(try_fetch_clash_connections(1, None).await.is_none());

        close_clash_connection(port, Some("test-secret"), Some("c1"))
            .await
            .expect("delete connection succeeds");

        server.abort();
    }
}
