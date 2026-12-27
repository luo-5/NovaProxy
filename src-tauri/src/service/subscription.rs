use super::runtime::pick_fallback_node;
use super::{run_blocking, AppState};
use crate::core::CoreManager;
use crate::model::Subscription;
use crate::parser::{subscription::fetch_with_runtime_proxy, SubscriptionParseReport};
use crate::storage::Database;
use crate::{
    model,
    parser::{import_local_config_into_db, LocalConfigImportResult},
};
use std::collections::HashMap;
use std::sync::Arc;
pub fn normalize_subscription_for_save(sub: &mut Subscription) -> Result<(), String> {
    let trimmed_url = sub.url.trim().to_string();
    if trimmed_url.is_empty() {
        return Err("Subscription URL is required".to_string());
    }
    sub.url = trimmed_url;
    if sub
        .url
        .get(..crate::parser::LOCAL_CONFIG_URL_PREFIX.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(crate::parser::LOCAL_CONFIG_URL_PREFIX))
    {
        sub.allow_insecure_http = false;
        return Ok(());
    }
    let parsed =
        reqwest::Url::parse(&sub.url).map_err(|e| format!("Invalid subscription URL: {e}"))?;
    match parsed.scheme() {
        "https" => {
            sub.allow_insecure_http = false;
            Ok(())
        }
        "http" => {
            if !sub.allow_insecure_http {
                return Err(
                    "Plaintext http:// subscription URLs require explicit opt-in ('Allow insecure HTTP subscription')."
                        .to_string(),
                );
            }
            Ok(())
        }
        other => Err(format!(
            "Unsupported subscription URL scheme '{other}' (only https://, or explicitly allowed http://, is supported)"
        )),
    }
}

fn subscription_refresh_lock_map(
) -> &'static parking_lot::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>> {
    use std::sync::OnceLock;
    static LOCKS: OnceLock<parking_lot::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> =
        OnceLock::new();
    LOCKS.get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
}

fn subscription_refresh_mutex(id: &str) -> Arc<tokio::sync::Mutex<()>> {
    let mut map = subscription_refresh_lock_map().lock();
    if map.len() > 64 {
        map.retain(|k, v| k == id || Arc::strong_count(v) > 1);
    }
    map.entry(id.to_string())
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

pub fn remove_subscription_refresh_mutex(id: &str) {
    let mut map = subscription_refresh_lock_map().lock();
    if let Some(lock) = map.get(id) {
        if Arc::strong_count(lock) <= 1 {
            map.remove(id);
        }
    }
}

/// Shared single-flight subscription refresh implementation used by both the IPC command
/// and the background auto-refresh scheduler (NP-P1-06 / NP-P2-02).
pub async fn refresh_subscription_by_id(
    db: &Database,
    core_manager: &CoreManager,
    id: &str,
) -> Result<SubscriptionParseReport, String> {
    let (_guard, current) = begin_subscription_refresh(db, id).await?;
    let (sub, revision) = current.ok_or_else(|| "找不到此订阅，请刷新列表".to_string())?;
    refresh_locked_subscription(db, core_manager, sub, revision).await
}

type LockedRefresh = (
    tokio::sync::OwnedMutexGuard<()>,
    Option<(Subscription, String)>,
);

/// Read the source only once and under the same lock as its download. A
/// scheduled job can wait behind a manual refresh or a source edit.
async fn begin_subscription_refresh(db: &Database, id: &str) -> Result<LockedRefresh, String> {
    let guard = subscription_refresh_mutex(id).lock_owned().await;
    let reader = db.clone();
    let key = id.to_owned();
    let sub = run_blocking(move || {
        reader
            .subscription_refresh_snapshot(&key)
            .map_err(|_| "无法读取订阅，请检查本地存储".to_string())
    })
    .await?;
    Ok((guard, sub))
}

async fn download_subscription(
    core_manager: &CoreManager,
    sub: &Subscription,
) -> Result<(SubscriptionParseReport, crate::parser::SubscriptionUserInfo), String> {
    if sub.url.starts_with(crate::parser::LOCAL_CONFIG_URL_PREFIX) {
        return Err("本地配置无法在线刷新，请重新导入文件。".to_string());
    }

    let (core_status, listener) = core_manager.status_with_listener();
    let proxy = super::runtime::build_updater_proxy_url(&core_status, listener.as_ref());

    fetch_with_runtime_proxy(sub, proxy.as_deref(), 15, 2)
        .await
        .map_err(|err| {
            tracing::warn!(target: "novaproxy::subscription", "订阅刷新失败");
            err.to_string()
        })
}

/// Manual clients preview one download. Automatic refresh continues directly
/// through the same merge rules, without a ticket, prompt or additional reads.
pub(crate) async fn preview_refresh(
    db: &Database,
    core_manager: &CoreManager,
    id: &str,
    for_confirmation: bool,
) -> Result<crate::storage::db::SubscriptionRefreshPlan, String> {
    let _guard = subscription_refresh_mutex(id).lock_owned().await;
    let reader = db.clone();
    let key = id.to_owned();
    let (source, revision) = run_blocking(move || {
        reader
            .read_refresh_source(&key, for_confirmation)
            .map_err(|_| "无法读取订阅，请检查本地存储".to_string())?
            .ok_or_else(|| "找不到此订阅，请刷新列表".to_string())
    })
    .await?;
    let (report, info) = download_subscription(core_manager, &source).await?;
    let reader = db.clone();
    let running = core_manager.status().runtime_active_node_id;
    run_blocking(move || {
        reader
            .plan_subscription_refresh(source, revision, report, info, running.as_deref())
            .map_err(refresh_error)
    })
    .await
}

fn refresh_error(err: crate::storage::StorageError) -> String {
    match err {
        crate::storage::StorageError::NotFound(message) => message,
        _ => "订阅保存失败，请检查本地存储后重试".to_string(),
    }
}

#[cfg(feature = "gui")]
pub(crate) async fn apply_refresh(
    db: &Database,
    core_manager: &CoreManager,
    plan: crate::storage::db::SubscriptionRefreshPlan,
) -> Result<SubscriptionParseReport, String> {
    let _guard = subscription_refresh_mutex(&plan.source.id)
        .lock_owned()
        .await;
    let writer = db.clone();
    let core = core_manager.clone();
    let result = run_blocking(move || {
        let running = core.status().runtime_active_node_id;
        let saved = plan
            .commit(&writer, running.as_deref())
            .map_err(refresh_error)?;
        core.mark_config_dirty();
        Ok(saved)
    })
    .await;
    core_manager
        .telemetry()
        .record_subscription_refresh(result.is_ok());
    result
}

async fn refresh_locked_subscription(
    db: &Database,
    core_manager: &CoreManager,
    sub: Subscription,
    revision: String,
) -> Result<SubscriptionParseReport, String> {
    let (report, user_info) = download_subscription(core_manager, &sub)
        .await
        .inspect_err(|_| core_manager.telemetry().record_subscription_refresh(false))?;
    let db_for_write = db.clone();
    let cm_for_write = core_manager.clone();
    let report = run_blocking(move || {
        let prev_settings = db_for_write.get_app_settings().ok();
        let prev_active_node = prev_settings
            .as_ref()
            .and_then(|s| s.active_node_id.as_deref())
            .and_then(|nid| db_for_write.get_node(nid).ok().flatten());
        let prev_sub_id = prev_active_node
            .as_ref()
            .and_then(|n| n.subscription_id.clone());
        let prev_region = prev_active_node
            .as_ref()
            .map(|n| crate::generator::dns::detect_node_region(&n.server, &[]));

        let report = db_for_write
            .commit_subscription_report(&sub, Some((&user_info, &revision)), report)
            .map_err(refresh_error)?;
        cm_for_write.mark_config_dirty();
        if let Some(previous) = prev_settings
            .as_ref()
            .and_then(|s| s.active_node_id.as_deref())
        {
            if db_for_write
                .get_node(previous)
                .map_err(|e| e.to_string())?
                .is_none()
            {
                let all_nodes = db_for_write.list_nodes().map_err(|e| e.to_string())?;
                let preferred = prev_sub_id.as_deref().unwrap_or(&sub.id);
                let replacement = pick_fallback_node(&all_nodes, Some(preferred), prev_region)
                    .map(|n| n.id.clone());
                db_for_write.reconcile_refresh_selection(previous, replacement.as_deref())?;
            }
        }
        Ok(report)
    })
    .await;
    core_manager
        .telemetry()
        .record_subscription_refresh(report.is_ok());
    report
}

/// Normalizes Unix timestamps stored as seconds (current) or legacy milliseconds into seconds.
fn normalize_unix_secs(raw: i64) -> i64 {
    if raw > 10_000_000_000 {
        raw / 1000
    } else {
        raw
    }
}

/// Older databases and restored profiles may predate the periodic minimum.
/// Keep the original value on disk and preserve manual/startup sentinels.
pub(crate) fn effective_refresh_interval_mins(mins: u32) -> u32 {
    match mins {
        model::SUBSCRIPTION_REFRESH_MANUAL | model::SUBSCRIPTION_REFRESH_ON_STARTUP => mins,
        _ => mins.max(model::SUBSCRIPTION_REFRESH_MIN_PERIODIC_MINS),
    }
}

/// Evaluates whether a subscription should be refreshed during the startup pass or a periodic tick.
/// Uses Unix seconds to match `subscriptions.updated_at` (`Utc::now().timestamp()`).
pub fn should_auto_refresh_subscription(
    sub: &model::Subscription,
    now_secs: i64,
    startup_pass: bool,
) -> bool {
    if !sub.enabled || sub.url.starts_with(crate::parser::LOCAL_CONFIG_URL_PREFIX) {
        return false;
    }
    let mins = sub
        .update_interval_mins
        .unwrap_or(model::SUBSCRIPTION_REFRESH_MANUAL);
    if mins == model::SUBSCRIPTION_REFRESH_MANUAL {
        return false;
    }
    if mins == model::SUBSCRIPTION_REFRESH_ON_STARTUP {
        return startup_pass;
    }
    if startup_pass {
        return false;
    }
    let interval_secs = i64::from(effective_refresh_interval_mins(mins)) * 60;
    let last_secs = normalize_unix_secs(sub.updated_at.unwrap_or(0));
    now_secs.saturating_sub(last_secs) >= interval_secs
}

pub async fn import_local_config_file(
    state: &AppState,
    path: String,
) -> Result<LocalConfigImportResult, String> {
    let state = state.clone();
    run_blocking(move || {
        use std::io::Read as _;

        const MAX_LOCAL_CONFIG_BYTES: u64 = 10 * 1024 * 1024;
        const ALLOWED_EXTS: &[&str] = &["yaml", "yml", "json", "txt", "conf", "ini", "sub", "uri"];

        let p = std::path::Path::new(&path);
        let sym_meta = std::fs::symlink_metadata(p)
            .map_err(|e| format!("Failed to inspect config file: {e}"))?;
        if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
            return Err("Dropped item must be a regular non-symlink file".to_string());
        }
        let ext_ok = p
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| ALLOWED_EXTS.contains(&e.to_ascii_lowercase().as_str()))
            .unwrap_or(false);
        if !ext_ok {
            return Err(
                "Unsupported config file extension (allowed: .yaml, .yml, .json, .txt, .conf, .ini, .sub, .uri)"
                    .to_string(),
            );
        }
        if sym_meta.len() > MAX_LOCAL_CONFIG_BYTES {
            return Err("Local config file exceeds maximum size of 10 MiB".to_string());
        }
        let mut options=std::fs::OpenOptions::new();
        #[cfg(unix)]{
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK);
        }
        let file=options.read(true).open(p).map_err(|e| format!("Failed to open config file: {e}"))?;
        if !file.metadata().is_ok_and(|m|m.is_file()){
            return Err("Expected regular file".into())
        }
        let mut buf = Vec::with_capacity(sym_meta.len().min(MAX_LOCAL_CONFIG_BYTES) as usize);
        file.take(MAX_LOCAL_CONFIG_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("Failed to read config file: {e}"))?;
        if buf.len() as u64 > MAX_LOCAL_CONFIG_BYTES {
            return Err("Local config file exceeds maximum size of 10 MiB".to_string());
        }
        let content = String::from_utf8(buf)
            .map_err(|_| "Local config file is not valid UTF-8 text".to_string())?;
        let res = import_local_config_into_db(&state.db, &path, &content)?;
        state.core_manager.mark_config_dirty();
        tracing::info!(
            target: "novaproxy::import",
            "Imported local config file ({} nodes, replaced={})",
            res.report.nodes.len(),
            res.replaced_existing
        );
        Ok(res)
    })
    .await
}

const MAX_STARTUP_REFRESH_ATTEMPTS: u8 = 3;
const STARTUP_REFRESH_RETRY_DELAY_SECS: i64 = 60;

fn subscription_retry_fingerprint(sub: &Subscription) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    sub.url.trim().hash(&mut hasher);
    sub.enabled.hash(&mut hasher);
    sub.user_agent.as_deref().map(str::trim).hash(&mut hasher);
    sub.update_interval_mins.hash(&mut hasher);
    sub.use_proxy.hash(&mut hasher);
    sub.allow_insecure_http.hash(&mut hasher);
    hasher.finish()
}

fn next_refresh<'a>(
    rows: &'a [(String, u32, i64)],
    startup_at: Option<i64>,
    retry: &HashMap<String, (i64, Option<u64>)>,
) -> Option<(&'a str, i64, bool)> {
    rows.iter()
        .filter_map(|(id, mins, updated)| {
            let startup = *mins == model::SUBSCRIPTION_REFRESH_ON_STARTUP;
            let due = if startup {
                startup_at?
            } else {
                normalize_unix_secs(*updated)
                    .saturating_add(i64::from(effective_refresh_interval_mins(*mins)) * 60)
            };
            let due = due.max(retry.get(id).map_or(0, |&(d, _)| d));
            (due != i64::MAX).then_some((id.as_str(), due, startup))
        })
        .min_by_key(|(_, due, _)| *due)
}

async fn prune_stale_retry_backoffs(
    db: &Database,
    retry: &mut HashMap<String, (i64, Option<u64>)>,
) {
    retry.retain(|_, (due, _)| *due != i64::MAX);
    let tracked: Vec<(String, u64)> = retry
        .iter()
        .filter_map(|(id, &(_, fp))| fp.map(|hash| (id.clone(), hash)))
        .collect();
    if tracked.is_empty() {
        return;
    }
    let reader = db.clone();
    let keep: std::collections::HashSet<String> = run_blocking(move || {
        let mut unchanged = std::collections::HashSet::new();
        for (id, prev_fp) in tracked {
            if let Ok(Some(sub)) = reader.get_subscription(&id) {
                if subscription_retry_fingerprint(&sub) == prev_fp {
                    unchanged.insert(id);
                }
            }
        }
        Ok(unchanged)
    })
    .await
    .unwrap_or_default();
    retry.retain(|id, (_, fp)| fp.is_none() || keep.contains(id));
}

/// One scheduler per runtime. Subscribe before reading the snapshot so changes
/// during a query or fetch cannot be lost. Empty schedules have no timer.
pub async fn run_scheduler(
    db: &Database,
    core: &CoreManager,
    serial: Option<&tokio::sync::Mutex<()>>,
    refreshed: impl Fn(&str),
) {
    use tokio::time::{sleep, Duration};
    let mut changed = db.subscription_changes();
    // Only the CLI daemon supplies a command serialization lock.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let _peer = db.listen_for_subscription_changes(serial.is_some());
    let start = chrono::Utc::now().timestamp() + 15;
    let mut startup_pending = None;
    let mut startup_attempts: HashMap<String, u8> = HashMap::new();
    let mut retry: HashMap<String, (i64, Option<u64>)> = HashMap::new();
    let mut next_slot = start;
    let mut schedule_changed = false;
    loop {
        // Acknowledge only the snapshot we are about to reconcile. A new
        // edit during pruning must remain visible to the next iteration.
        let unread = changed.borrow_and_update().has_changed();
        if schedule_changed || unread {
            schedule_changed = false;
            prune_stale_retry_backoffs(db, &mut retry).await;
        }
        let reader = db.clone();
        let Ok(rows) =
            run_blocking(move || reader.refresh_schedule().map_err(|e| e.to_string())).await
        else {
            tracing::warn!("Could not read subscription schedule");
            tokio::select! {
                _ = sleep(Duration::from_secs(300)) => {},
                _ = changed.changed() => { schedule_changed = true; }
            }
            continue;
        };
        retry.retain(|id, _| rows.iter().any(|(key, _, _)| key == id));
        startup_attempts.retain(|id, _| rows.iter().any(|(key, _, _)| key == id));
        let now = chrono::Utc::now().timestamp();
        // Freeze the startup set. Edits later in this session should take
        // effect on the next launch, not trigger another startup pass.
        let pending = startup_pending.get_or_insert_with(|| {
            rows.iter()
                .filter(|(_, mins, _)| *mins == model::SUBSCRIPTION_REFRESH_ON_STARTUP)
                .map(|(id, _, _)| id.clone())
                .collect::<std::collections::HashSet<_>>()
        });
        let rows: Vec<_> = rows
            .into_iter()
            .filter(|(id, mins, _)| {
                *mins != model::SUBSCRIPTION_REFRESH_ON_STARTUP || pending.contains(id)
            })
            .collect();
        let Some((id, due, startup)) = next_refresh(&rows, Some(start), &retry) else {
            if changed.changed().await.is_err() {
                return;
            }
            schedule_changed = true;
            continue;
        };
        let wait = due.max(next_slot).saturating_sub(now);
        if wait > 0 {
            tokio::select! {
                _ = sleep(Duration::from_secs(wait as u64)) => {},
                _ = changed.changed() => { schedule_changed = true; },
            }
            continue;
        }
        let _serial = match serial {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        let current = begin_subscription_refresh(db, id).await;
        if changed.has_changed().unwrap_or(true) {
            schedule_changed = true;
            continue;
        }
        // A local source may also carry an old periodic interval. Suppress
        // retries for this run without reading unrelated encrypted URLs.
        let now = chrono::Utc::now().timestamp();
        match current {
            Ok((_guard, Some((sub, revision))))
                if should_auto_refresh_subscription(&sub, now, startup) =>
            {
                let fp = subscription_retry_fingerprint(&sub);
                let result = refresh_locked_subscription(db, core, sub, revision).await;
                let finished = chrono::Utc::now().timestamp();
                if startup {
                    if result.is_ok() {
                        pending.remove(id);
                        startup_attempts.remove(id);
                        retry.remove(id);
                    } else {
                        let attempts = startup_attempts
                            .entry(id.to_owned())
                            .and_modify(|n| *n = n.saturating_add(1))
                            .or_insert(1);
                        if *attempts >= MAX_STARTUP_REFRESH_ATTEMPTS {
                            pending.remove(id);
                            startup_attempts.remove(id);
                            retry.remove(id);
                        } else {
                            next_slot = finished + 15;
                            retry.insert(
                                id.to_owned(),
                                (finished + STARTUP_REFRESH_RETRY_DELAY_SECS, Some(fp)),
                            );
                        }
                    }
                } else {
                    next_slot = finished + 15;
                    if result.is_ok() {
                        retry.insert(id.to_owned(), (finished + 15, None));
                    } else {
                        retry.insert(id.to_owned(), (finished + 300, Some(fp)));
                    }
                }
                if result.is_ok() {
                    refreshed(id);
                }
            }
            Ok(_) => {
                pending.remove(id);
                startup_attempts.remove(id);
                retry.insert(id.to_owned(), (i64::MAX, None));
            }
            Err(_) => {
                retry.insert(id.to_owned(), (now + 300, None));
            }
        }
    }
}

#[cfg(test)]
mod schedule_tests {
    use super::*;
    #[test]
    fn legacy_short_intervals_use_the_same_minimum_when_planning_and_rechecking() {
        let mut sub: Subscription = serde_json::from_value(serde_json::json!({
            "id":"legacy", "url":"https://example.invalid", "name":"A","updated_at":1000
        }))
        .unwrap();
        for mins in 2..=10 {
            sub.update_interval_mins = Some(mins);
            let rows = vec![(sub.id.clone(), mins, 1000)];
            assert_eq!(
                next_refresh(&rows, None, &HashMap::new()),
                Some(("legacy", 1600, false))
            );
            assert!(!should_auto_refresh_subscription(&sub, 1599, false));
            assert!(should_auto_refresh_subscription(&sub, 1600, false));
        }
    }

    #[test]
    fn schedule_sleeps_when_empty_and_tracks_commits() {
        let db = Database::open_in_memory().unwrap();
        let mut observer = db.subscription_changes();
        let settings = db.settings_changes();
        let mut sub: Subscription = serde_json::from_value(serde_json::json!({
            "id":"s","url":"https://example.org","name":"sample","updated_at":1700000000000i64
        }))
        .unwrap();
        db.upsert_subscription(&sub).unwrap();
        assert!(observer.has_changed().unwrap());
        assert!(db.refresh_schedule().unwrap().is_empty());
        sub.update_interval_mins = Some(10);
        db.upsert_subscription(&sub).unwrap();
        observer.borrow_and_update();
        assert_eq!(
            next_refresh(&db.refresh_schedule().unwrap(), None, &HashMap::new()),
            Some(("s", 1700000600, false))
        );
        db.delete_subscription("s").unwrap();
        assert!(observer.has_changed().unwrap());
        assert!(!settings.has_changed().unwrap());
        db.modify_app_settings_atomic(false, false, |_| Ok((false, ())))
            .unwrap();
        assert!(!settings.has_changed().unwrap());
        db.save_app_settings(&Default::default()).unwrap();
        assert!(settings.has_changed().unwrap());
    }
    #[test]
    fn startup_and_failed_jobs_do_not_starve_periodic_jobs() {
        let jobs = vec![
            ("boot".into(), 1, 0),
            ("a".into(), 10, 0),
            ("b".into(), 20, 0),
        ];
        let mut retry = HashMap::new();
        assert_eq!(
            next_refresh(&jobs, Some(15), &retry),
            Some(("boot", 15, true))
        );
        retry.insert("a".into(), (1400, None));
        assert_eq!(next_refresh(&jobs, None, &retry), Some(("b", 1200, false)));
    }

    #[tokio::test]
    async fn queued_schedule_rechecks_disabled_source_under_the_refresh_lock() {
        let db = Database::open_in_memory().unwrap();
        let mut sub: Subscription = serde_json::from_value(serde_json::json!({
            "id":"waiting","url":"https://example.invalid/sub","name":"A","update_interval_mins":10
        }))
        .unwrap();
        db.upsert_subscription(&sub).unwrap();
        assert!(should_auto_refresh_subscription(&sub, 1000, false));
        let changes = db.subscription_changes();
        let lock = subscription_refresh_mutex(&sub.id);
        let busy = lock.lock().await;
        let job = begin_subscription_refresh(&db, "waiting");
        tokio::pin!(job);
        tokio::select! {
            biased;
            _ = &mut job => panic!("scheduler raced the manual refresh"),
            _ = tokio::task::yield_now() => {}
        }
        sub.enabled = false;
        db.upsert_subscription(&sub).unwrap();
        drop(busy);
        let (_guard, current) = job.await.unwrap();
        assert!(changes.has_changed().unwrap());
        assert!(lock.try_lock().is_err());
        assert!(!should_auto_refresh_subscription(
            &current.unwrap().0,
            1000,
            false
        ));
    }

    #[tokio::test]
    async fn edited_subscription_clears_error_backoff_without_resetting_siblings() {
        let db = Database::open_in_memory().unwrap();
        let mut sub_a: Subscription = serde_json::from_value(serde_json::json!({
            "id":"a","url":"https://a.example.org/sub","name":"A","update_interval_mins":10
        }))
        .unwrap();
        let mut sub_b: Subscription = serde_json::from_value(serde_json::json!({
            "id":"b","url":"https://b.example.org/broken","name":"B","update_interval_mins":10
        }))
        .unwrap();
        db.upsert_subscription(&sub_a).unwrap();
        db.upsert_subscription(&sub_b).unwrap();

        let mut retry = HashMap::from([
            (
                "a".to_string(),
                (1500, Some(subscription_retry_fingerprint(&sub_a))),
            ),
            (
                "b".to_string(),
                (1500, Some(subscription_retry_fingerprint(&sub_b))),
            ),
            ("local".to_string(), (i64::MAX, None)),
        ]);

        // Unrelated metadata update on A must preserve both A's and B's failure backoffs,
        // while dropping i64::MAX sentinels for re-evaluation.
        sub_a.updated_at = Some(1700000600000);
        db.upsert_subscription(&sub_a).unwrap();
        prune_stale_retry_backoffs(&db, &mut retry).await;
        assert!(retry.contains_key("a"));
        assert!(retry.contains_key("b"));
        assert!(!retry.contains_key("local"));

        // Fixing B's URL (or use_proxy) immediately clears B's 5-minute backoff while keeping A's.
        sub_b.url = "https://b.example.org/fixed".into();
        db.upsert_subscription(&sub_b).unwrap();
        prune_stale_retry_backoffs(&db, &mut retry).await;
        assert!(retry.contains_key("a"));
        assert!(!retry.contains_key("b"));
    }
}
