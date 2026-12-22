//! Live Clash API `/traffic` monitor.
//! Maintains a single shared `reqwest::Client` and a reusable persistent streaming reader
//! per `(clash_api_port, secret)` to avoid per-second TCP `TIME_WAIT` storms (F-12).

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::Notify;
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
    latest: TrafficSnapshot,
    has_sample: bool,
    last_polled: Instant,
    generation: u64,
    backoff_until: Option<Instant>,
}

struct StreamManager {
    state: Mutex<Option<TrafficStreamState>>,
    sample_notify: Arc<Notify>,
    gen_seq: AtomicU64,
}

fn stream_manager() -> &'static StreamManager {
    static MGR: OnceLock<StreamManager> = OnceLock::new();
    MGR.get_or_init(|| StreamManager {
        state: Mutex::new(None),
        sample_notify: Arc::new(Notify::new()),
        gen_seq: AtomicU64::new(1),
    })
}

fn record_sample_if_generation(generation: u64, snapshot: TrafficSnapshot) {
    let mut guard = stream_manager().state.lock();
    if let Some(st) = guard.as_mut() {
        if st.generation == generation {
            st.latest = snapshot;
            st.has_sample = true;
            st.backoff_until = None;
            stream_manager().sample_notify.notify_waiters();
        }
    }
}

fn clear_if_generation(generation: u64, backoff: Option<Duration>) {
    let mut guard = stream_manager().state.lock();
    if let Some(st) = guard.as_mut() {
        if st.generation == generation {
            if let Some(dur) = backoff {
                st.has_sample = false;
                st.backoff_until = Some(Instant::now() + dur);
            } else {
                *guard = None;
            }
            stream_manager().sample_notify.notify_waiters();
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

    let (need_spawn, gen_id, cached_ready, in_backoff) = {
        let mut guard = mgr.state.lock();
        let now = Instant::now();
        match guard.as_mut() {
            Some(st) if st.key == key => {
                st.last_polled = now;
                if let Some(until) = st.backoff_until {
                    if now < until {
                        (false, st.generation, None, true)
                    } else {
                        let gen_id = mgr.gen_seq.fetch_add(1, Ordering::SeqCst);
                        *guard = Some(TrafficStreamState {
                            key,
                            latest: TrafficSnapshot::default(),
                            has_sample: false,
                            last_polled: now,
                            generation: gen_id,
                            backoff_until: None,
                        });
                        (true, gen_id, None, false)
                    }
                } else if st.has_sample {
                    (false, st.generation, Some(st.latest), false)
                } else {
                    (false, st.generation, None, false)
                }
            }
            _ => {
                let gen_id = mgr.gen_seq.fetch_add(1, Ordering::SeqCst);
                *guard = Some(TrafficStreamState {
                    key,
                    latest: TrafficSnapshot::default(),
                    has_sample: false,
                    last_polled: now,
                    generation: gen_id,
                    backoff_until: None,
                });
                (true, gen_id, None, false)
            }
        }
    };

    if in_backoff {
        return TrafficSnapshot::default();
    }
    if let Some(snap) = cached_ready {
        return snap;
    }

    // Register waiter BEFORE spawning so the first chunk can never fire a lost wakeup.
    let notified = mgr.sample_notify.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();

    if need_spawn {
        spawn_traffic_stream_reader(clash_api_port, secret, gen_id);
    }

    // Re-check once after enabling in case an existing reader populated between lock release & enable
    {
        let guard = mgr.state.lock();
        if let Some(st) = guard.as_ref() {
            if st.generation == gen_id && st.has_sample {
                return st.latest;
            }
        }
    }

    // Wait briefly for the first NDJSON sample (or immediate failure notification)
    let _ = tokio::time::timeout(Duration::from_millis(1400), notified).await;

    let guard = mgr.state.lock();
    guard
        .as_ref()
        .filter(|st| st.generation == gen_id && st.has_sample)
        .map(|st| st.latest)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn test_fetch_clash_traffic_reads_first_ndjson_chunk_without_waiting_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req_buf = [0u8; 512];
                let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut req_buf).await;
                let header = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n";
                let payload = "{\"up\":1234,\"down\":5678}\n";
                let chunk = format!("{:x}\r\n{}\r\n", payload.len(), payload);
                let _ = stream.write_all(header.as_bytes()).await;
                let _ = stream.write_all(chunk.as_bytes()).await;
                // Keep socket open without EOF to prove we parse immediately on first line
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });

        let started = std::time::Instant::now();
        let snap = fetch_clash_traffic(port, None).await;
        assert_eq!(snap.up, 1234);
        assert_eq!(snap.down, 5678);
        assert!(started.elapsed() < Duration::from_secs(1));

        server.abort();
    }
}
