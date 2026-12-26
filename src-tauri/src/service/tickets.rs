use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const DEEP_LINK_TICKET_TTL: Duration = Duration::from_secs(5 * 60);
const MAX_DEEP_LINK_TICKETS: usize = 64;

#[derive(Debug, Clone)]
struct DeepLinkTicket {
    url: String,
    name: Option<String>,
    allow_http: bool,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
pub(crate) struct DeepLinkTicketPayload {
    pub(crate) url: String,
    pub(crate) name: Option<String>,
    pub(crate) allow_http: bool,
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

    /// Reads a ticket without consuming it. Missing HTTP acknowledgement and later
    /// validation failures must leave the ticket available for retry.
    pub(crate) fn peek_with_http_confirmation(
        &self,
        ticket_id: &str,
        allow_insecure_http: bool,
    ) -> Result<DeepLinkTicketPayload, String> {
        let trimmed = ticket_id.trim();
        if trimmed.is_empty() {
            return Err("Deep-link confirmation ticket is missing".to_string());
        }
        let now = Instant::now();
        let mut map = self.inner.lock();
        map.retain(|_, ticket| ticket.expires_at > now);
        let Some(ticket) = map.get(trimmed) else {
            return Err(
                "Deep-link confirmation ticket is invalid, expired, or already used".to_string(),
            );
        };
        if ticket.allow_http && !allow_insecure_http {
            return Err(
                "Plaintext HTTP deep-link subscriptions require explicit insecure HTTP confirmation"
                    .to_string(),
            );
        }
        Ok(DeepLinkTicketPayload {
            url: ticket.url.clone(),
            name: ticket.name.clone(),
            allow_http: ticket.allow_http,
        })
    }

    /// Consumes a ticket only after HTTP confirmation is satisfied. Missing HTTP
    /// acknowledgement leaves the ticket in the store so the user can confirm again.
    pub(crate) fn consume_with_http_confirmation(
        &self,
        ticket_id: &str,
        allow_insecure_http: bool,
    ) -> Result<DeepLinkTicketPayload, String> {
        let payload = self.peek_with_http_confirmation(ticket_id, allow_insecure_http)?;
        let trimmed = ticket_id.trim();
        let mut map = self.inner.lock();
        if map.remove(trimmed).is_none() {
            return Err(
                "Deep-link confirmation ticket is invalid, expired, or already used".to_string(),
            );
        }
        Ok(payload)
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
