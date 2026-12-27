use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const DEEP_LINK_TICKET_TTL: Duration = Duration::from_secs(5 * 60);
pub(crate) const MAX_DEEP_LINK_TICKETS: usize = 64;

#[derive(Debug, Clone)]
struct DeepLinkTicket {
    url: String,
    name: Option<String>,
    allow_http: bool,
    expires_at: Instant,
}

/// Short-lived, one-time server-side ticket store binding deep-link previews to confirmations (WP-05).
#[derive(Clone, Default)]
pub struct DeepLinkTicketStore {
    inner: Arc<parking_lot::Mutex<HashMap<String, DeepLinkTicket>>>,
}

impl DeepLinkTicketStore {
    pub fn issue(&self, url: String, name: Option<String>, allow_http: bool) -> String {
        self.issue_with_ttl(url, name, allow_http, DEEP_LINK_TICKET_TTL)
    }

    pub(crate) fn issue_with_ttl(
        &self,
        url: String,
        name: Option<String>,
        allow_http: bool,
        ttl: Duration,
    ) -> String {
        let now = Instant::now();
        let mut map = self.inner.lock();
        map.retain(|_, ticket| ticket.expires_at > now);
        // Repeated delivery through startup and window events must share a
        // single decision. Names and case-sensitive URL parts are significant.
        if let Some((id, _)) = map.iter().find(|(_, ticket)| {
            ticket.url == url && ticket.name == name && ticket.allow_http == allow_http
        }) {
            return id.clone();
        }
        while map.len() >= MAX_DEEP_LINK_TICKETS {
            let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, ticket)| ticket.expires_at)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            map.remove(&oldest_key);
        }
        let ticket_id = format!("dlt-{}", uuid::Uuid::new_v4());
        map.insert(
            ticket_id.clone(),
            DeepLinkTicket {
                url,
                name,
                allow_http,
                expires_at: now + ttl,
            },
        );
        ticket_id
    }

    /// Linearize confirmation and cancellation. The callback only validates
    /// local data and commits a synchronous SQLite write. It never fetches a URL.
    pub(crate) fn confirm<T>(
        &self,
        ticket_id: &str,
        allow_insecure_http: bool,
        save: impl FnOnce(&str, Option<&str>, bool) -> Result<T, String>,
    ) -> Result<T, String> {
        let id = ticket_id.trim();
        let mut map = self.inner.lock();
        let now = Instant::now();
        map.retain(|_, ticket| ticket.expires_at > now);
        let ticket = map.get(id).ok_or("导入确认已失效，请重新打开订阅链接")?;
        if ticket.allow_http && !allow_insecure_http {
            return Err("请先确认允许使用明文 HTTP 订阅".into());
        }
        let result = save(&ticket.url, ticket.name.as_deref(), ticket.allow_http)?;
        map.remove(id);
        Ok(result)
    }

    /// Drops a pending ticket when the user cancels confirmation or when deduplicating.
    pub fn discard(&self, ticket_id: &str) -> bool {
        let trimmed = ticket_id.trim();
        let now = Instant::now();
        let mut map = self.inner.lock();
        map.retain(|_, ticket| ticket.expires_at > now);
        if trimmed.is_empty() {
            return false;
        }
        map.remove(trimmed).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn concurrent_confirmation_performs_one_write_and_failed_save_remains_retryable() {
        let store = DeepLinkTicketStore::default();
        let id = store.issue("https://example.org/feed".into(), None, false);
        assert!(store
            .confirm(&id, false, |_, _, _| Err::<(), _>("busy".into()))
            .is_err());
        let writes = AtomicUsize::new(0);
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        store.confirm(&id, false, |_, _, _| {
                            writes.fetch_add(1, Ordering::SeqCst);
                            Ok(())
                        })
                    })
                })
                .collect();
            let success = workers
                .into_iter()
                .map(|w| w.join().unwrap())
                .filter(Result::is_ok)
                .count();
            assert_eq!(success, 1);
        });
        assert_eq!(writes.load(Ordering::SeqCst), 1);
        assert!(!store.discard(&id));
    }
}
