//! Live Clash API `/traffic` monitor.
//! Maintains a single shared `reqwest::Client` and a reusable persistent streaming reader
//! per `(clash_api_port, secret)` to avoid per-second TCP `TIME_WAIT` storms (F-12).

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::sync::watch;
#[cfg(test)]
use ts_rs::TS;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(TS))]
pub struct TrafficSnapshot {
    #[cfg_attr(test, ts(type = "number"))]
    pub up: u64,
    #[cfg_attr(test, ts(type = "number"))]
    pub down: u64,
}

fn shared_traffic_client() -> Option<reqwest::Client> {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    if let Some(existing) = CLIENT.get() {
        return Some(existing.clone());
    }
    let built = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_millis(800))
        .build()
        .ok()?;
    Some(CLIENT.get_or_init(|| built).clone())
}

struct TrafficStreamState {
    key: (u16, String),
    latest: watch::Sender<Option<TrafficSnapshot>>,
    last_polled: Instant,
    generation: u64,
    backoff_until: Option<Instant>,
}

struct StreamManager {
    state: Mutex<Option<TrafficStreamState>>,
    gen_seq: AtomicU64,
}

fn stream_manager() -> &'static StreamManager {
    static MGR: OnceLock<StreamManager> = OnceLock::new();
    MGR.get_or_init(|| StreamManager {
        state: Mutex::new(None),
        gen_seq: AtomicU64::new(0),
    })
}

fn record_sample_if_generation(generation: u64, snapshot: TrafficSnapshot) {
    let mut guard = stream_manager().state.lock();
    if let Some(st) = guard.as_mut() {
        if st.generation == generation {
            st.latest.send_replace(Some(snapshot));
            st.backoff_until = None;
        }
    }
}

fn clear_if_generation(generation: u64, backoff: Option<Duration>) {
    let mut guard = stream_manager().state.lock();
    if let Some(st) = guard.as_mut() {
        if st.generation == generation {
            if let Some(dur) = backoff {
                st.latest.send_replace(None);
                st.backoff_until = Some(Instant::now() + dur);
            } else {
                *guard = None;
            }
        }
    }
}

fn spawn_traffic_stream_reader(port: u16, secret: String, generation: u64) {
    tokio::spawn(async move {
        let Some(client) = shared_traffic_client() else {
            clear_if_generation(generation, Some(Duration::from_secs(2)));
            return;
        };
        let url = format!("http://127.0.0.1:{port}/traffic");
        let mut req = client.get(&url);
        if !secret.is_empty() {
            req = req.bearer_auth(&secret);
        }
        let Ok(Ok(mut resp)) = tokio::time::timeout(Duration::from_millis(1200), req.send()).await
        else {
            clear_if_generation(generation, Some(Duration::from_secs(2)));
            return;
        };
        if !resp.status().is_success() {
            clear_if_generation(generation, Some(Duration::from_secs(2)));
            return;
        }

        let mut buffer = Vec::with_capacity(256);
        loop {
            // Stop idle stream automatically when no caller has polled for 6 seconds
            let still_active = {
                let guard = stream_manager().state.lock();
                match guard.as_ref() {
                    Some(st) if st.generation == generation => {
                        st.last_polled.elapsed() < Duration::from_secs(6)
                    }
                    _ => false,
                }
            };
            if !still_active {
                break;
            }

            let next_chunk = tokio::time::timeout(Duration::from_secs(3), resp.chunk()).await;
            match next_chunk {
                Ok(Ok(Some(chunk))) => {
                    buffer.extend_from_slice(&chunk);
                    let mut consumed = 0usize;
                    while let Some(rel) = buffer[consumed..].iter().position(|&b| b == b'\n') {
                        let nl_pos = consumed + rel;
                        let line = String::from_utf8_lossy(&buffer[consumed..nl_pos]);
                        if let Ok(snapshot) = serde_json::from_str::<TrafficSnapshot>(line.trim()) {
                            record_sample_if_generation(generation, snapshot);
                        }
                        consumed = nl_pos + 1;
                    }
                    if consumed > 0 {
                        buffer.drain(..consumed);
                    }
                    if buffer.len() > 8192 {
                        tracing::warn!(
                            target: "novaproxy::traffic",
                            bytes = buffer.len(),
                            "Oversized unframed Clash /traffic chunk; resetting stream"
                        );
                        clear_if_generation(generation, Some(Duration::from_secs(2)));
                        return;
                    }
                }
                Ok(Ok(None)) => {
                    if !buffer.is_empty() {
                        let text = String::from_utf8_lossy(&buffer);
                        if let Ok(snapshot) = serde_json::from_str::<TrafficSnapshot>(text.trim()) {
                            record_sample_if_generation(generation, snapshot);
                        }
                    }
                    break;
                }
                _ => break,
            }
        }
        clear_if_generation(generation, None);
    });
}

/// Fetches the current upload/download byte rate snapshot from Clash API `/traffic`,
/// reusing a persistent background stream to eliminate repeated connection teardown.
pub async fn fetch_clash_traffic(
    clash_api_port: u16,
    clash_api_secret: Option<&str>,
) -> TrafficSnapshot {
    let secret = clash_api_secret.unwrap_or("").to_string();
    let key = (clash_api_port, secret.clone());
    let mgr = stream_manager();

    // Each reader owns its channel. A waiter keeps the final frame even if
    // EOF drops the sender before the waiter gets scheduled again.
    let (generation, mut samples, spawn) = {
        let mut guard = mgr.state.lock();
        let now = Instant::now();
        let current = guard.as_mut().filter(|st| st.key == key);
        if let Some(st) = current.as_ref() {
            if st.backoff_until.is_some_and(|until| now < until) {
                return TrafficSnapshot::default();
            }
        }
        if let Some(st) = current.filter(|st| st.backoff_until.is_none()) {
            st.last_polled = now;
            let samples = st.latest.subscribe();
            if let Some(snapshot) = *samples.borrow() {
                return snapshot;
            }
            (st.generation, samples, false)
        } else {
            let generation = mgr.gen_seq.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
            let (latest, samples) = watch::channel(None);
            *guard = Some(TrafficStreamState {
                key,
                latest,
                last_polled: now,
                generation,
                backoff_until: None,
            });
            (generation, samples, true)
        }
    };
    if spawn {
        spawn_traffic_stream_reader(clash_api_port, secret, generation);
    }
    let _ = tokio::time::timeout(Duration::from_millis(1400), samples.changed()).await;
    if mgr.gen_seq.load(Ordering::SeqCst) != generation {
        return TrafficSnapshot::default();
    }
    let snapshot = *samples.borrow();
    snapshot.unwrap_or_default()
}

#[cfg(test)]
use crate::http_request;

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    // Serialize clients of the shared stream manager. Closing one stream must
    // neither swallow its last frame nor hand that frame to a later poll.
    #[tokio::test]
    async fn traffic_handles_finite_responses_and_live_ndjson_without_waiting_for_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (finish, done) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            for payload in ["{\"up\":1,\"down\":2}", "{\"up\":3,\"down\":4}\n"] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (line, body) = http_request::read(&mut stream).await.unwrap();
                assert!(line.starts_with("GET /traffic "));
                assert!(body.is_empty());
                let response = format!(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                stream.write_all(response.as_bytes()).await.unwrap();
                stream.shutdown().await.unwrap();
            }
            let (mut stream, _) = listener.accept().await.unwrap();
            http_request::read(&mut stream).await.unwrap();
            let header = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n";
            let payload = "{\"up\":1234,\"down\":5678}\n";
            let chunk = format!("{:x}\r\n{}\r\n", payload.len(), payload);
            stream.write_all(header.as_bytes()).await.unwrap();
            stream.write_all(chunk.as_bytes()).await.unwrap();
            done.await.unwrap();
            stream.write_all(b"0\r\n\r\n").await.unwrap();
            stream.shutdown().await.unwrap();
        });

        for (up, down) in [(1, 2), (3, 4), (1234, 5678)] {
            let snap = fetch_clash_traffic(port, None).await;
            assert_eq!(snap, TrafficSnapshot { up, down });
        }
        finish.send(()).unwrap();
        server.await.unwrap();
    }
}
