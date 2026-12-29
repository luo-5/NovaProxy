//! Keep the downloaded response in this app only, for one explicit decision.
//! The sleeping expiry task owns neither the report nor the app.
use super::{apply_refresh, preview_refresh, AppState, State, SubscriptionParseReport};
use crate::model::SubscriptionRefreshTicket;
use crate::storage::db::{SubscriptionRefreshPlan, STALE_PREVIEW};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::time::{Duration, Instant};

const TTL: Duration = Duration::from_secs(300);
const MAX_PLANS: usize = 4;
const EXPIRED: &str = "订阅预览已过期，请重新预览";

struct Pending {
    plan: SubscriptionRefreshPlan,
    expires: Instant,
    _cancel: tokio::sync::oneshot::Sender<()>,
}

#[derive(Default)]
pub struct SubscriptionRefreshTickets {
    pending: Arc<parking_lot::Mutex<HashMap<String, Pending>>>,
}

impl SubscriptionRefreshTickets {
    fn issue(&self, plan: SubscriptionRefreshPlan, ttl: Duration) -> SubscriptionRefreshTicket {
        let ticket = uuid::Uuid::new_v4().to_string();
        let preview = plan.preview.clone();
        let expires = Instant::now() + ttl;
        let (cancel, cancelled) = tokio::sync::oneshot::channel();
        let mut map = self.pending.lock();
        map.retain(|_, p| p.plan.source.id != plan.source.id);
        if map.len() >= MAX_PLANS {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, p)| p.expires)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
        map.insert(
            ticket.clone(),
            Pending {
                plan,
                expires,
                _cancel: cancel,
            },
        );
        drop(map);
        let weak = Arc::downgrade(&self.pending);
        let id = ticket.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = cancelled => {},
                _ = tokio::time::sleep_until(expires) => {
                    if let Some(map)=weak.upgrade() { map.lock().remove(&id); }
                }
            }
        });
        SubscriptionRefreshTicket { ticket, preview }
    }

    fn take(&self, ticket: &str, revision: &str) -> Result<SubscriptionRefreshPlan, String> {
        let mut map = self.pending.lock();
        let Some(entry) = map.get(ticket) else {
            return Err(EXPIRED.into());
        };
        if entry.expires <= Instant::now() {
            map.remove(ticket);
            return Err(EXPIRED.into());
        }
        if entry.plan.preview.source_revision != revision {
            return Err(STALE_PREVIEW.into());
        }
        Ok(map.remove(ticket).expect("checked entry exists").plan)
    }
}

#[tauri::command]
pub async fn preview_subscription_refresh(
    state: State<'_, AppState>,
    tickets: State<'_, SubscriptionRefreshTickets>,
    id: String,
) -> Result<SubscriptionRefreshTicket, String> {
    let plan = preview_refresh(&state.db, &state.core_manager, &id, true).await?;
    Ok(tickets.issue(plan, TTL))
}

#[tauri::command]
pub async fn apply_subscription_refresh(
    state: State<'_, AppState>,
    tickets: State<'_, SubscriptionRefreshTickets>,
    ticket: String,
    source_revision: String,
) -> Result<SubscriptionParseReport, String> {
    let plan = tickets.take(&ticket, &source_revision)?;
    apply_refresh(&state.db, &state.core_manager, plan).await
}

#[tauri::command]
pub fn discard_subscription_refresh(
    tickets: State<'_, SubscriptionRefreshTickets>,
    ticket: String,
) -> bool {
    tickets.pending.lock().remove(&ticket).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Database;

    #[tokio::test]
    async fn subscription_preview_tickets_expire_and_are_single_use() {
        let db = Database::open_in_memory().unwrap();
        let source: crate::model::Subscription = serde_json::from_value(serde_json::json!({
            "id":"s","name":"source","url":"https://example.invalid/sub"
        }))
        .unwrap();
        db.upsert_subscription(&source).unwrap();
        let (_, revision) = db
            .subscription_refresh_snapshot(&source.id)
            .unwrap()
            .unwrap();
        let tickets = SubscriptionRefreshTickets::default();
        let issue = |ttl| {
            let report =
                crate::parser::parse_subscription_content("socks5://example.invalid:1080#node")
                    .unwrap();
            let plan = db
                .plan_subscription_refresh(
                    source.clone(),
                    revision.clone(),
                    report,
                    Default::default(),
                    None,
                )
                .unwrap();
            tickets.issue(plan, ttl).ticket
        };
        let expired = issue(Duration::ZERO);
        // Expiry must be judged before revision mismatch and remove the expired entry.
        assert_eq!(
            tickets.take(&expired, "wrong").err().as_deref(),
            Some(EXPIRED)
        );
        assert_eq!(
            tickets.take(&expired, &revision).err().as_deref(),
            Some(EXPIRED)
        );
        let first = issue(TTL);
        let latest = issue(TTL);
        assert_eq!(
            tickets.take(&first, &revision).err().as_deref(),
            Some(EXPIRED)
        );
        // A wrong revision must not consume a still-valid ticket; retrying with the
        // matching revision within TTL succeeds once and then becomes single-use.
        assert_eq!(
            tickets.take(&latest, "wrong").err().as_deref(),
            Some(STALE_PREVIEW)
        );
        assert!(tickets.take(&latest, &revision).is_ok());
        assert_eq!(
            tickets.take(&latest, &revision).err().as_deref(),
            Some(EXPIRED)
        );
        let single = issue(TTL);
        assert!(tickets.take(&single, &revision).is_ok());
        assert_eq!(
            tickets.take(&single, &revision).err().as_deref(),
            Some(EXPIRED)
        );
    }
}
