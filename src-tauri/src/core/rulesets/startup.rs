//! A cold start may omit unavailable data, never verification. The same budget
//! covers the relay, primary, DNS, redirects and all response bodies.
use super::*;
use tokio::time::{timeout_at, Instant};

const START_BUDGET: Duration = Duration::from_secs(2);
const ATTEMPT: Duration = Duration::from_secs(1);

pub(crate) struct StartupRulesets {
    deadline: Option<Instant>,
    pub(crate) wait: Duration,
    pending: Vec<Source>,
}

struct Source {
    key: String,
    url: String,
    locked: Option<RulesetEntry>,
    loopback: bool,
}

impl Source {
    fn cached(&self, dir: &Path) -> Option<PathBuf> {
        if let Some(entry) = &self.locked {
            resolve_verified_ruleset_cache_path_for_entry(
                dir,
                &self.key,
                entry,
                CacheAccess::Preview,
            )
        } else {
            resolve_custom_ruleset_cache_path(dir, &self.key, &self.url, CacheAccess::Preview)
        }
    }

    async fn fetch(&self, dir: &Path, proxy: Option<&str>) -> Result<PathBuf, String> {
        let limit = self
            .locked
            .as_ref()
            .map_or(MAX_RULESET_DOWNLOAD_BYTES, |e| e.size);
        let bytes = fetch::download(
            proxy,
            &self.key,
            &self.url,
            limit,
            self.loopback,
            proxy.is_none(),
        )
        .await?;
        if let Some(entry) = &self.locked {
            save_verified_ruleset_for_entry(dir, &self.key, entry, &bytes)
        } else {
            staging::save_custom_ruleset(dir, &self.key, &self.url, &bytes)
        }
    }
}

impl StartupRulesets {
    pub(crate) fn new() -> Self {
        Self {
            deadline: None,
            wait: Duration::ZERO,
            pending: Vec::new(),
        }
    }

    // Exercise the real cache and fallback path without a socket or a timer.
    #[cfg(test)]
    pub(crate) fn offline_for_test() -> Self {
        Self {
            deadline: Some(Instant::now()),
            ..Self::new()
        }
    }

    #[cfg(test)]
    pub(crate) fn pending_for_test() -> Self {
        let key = "sing-geosite-ads";
        let entry = &cached_lock().unwrap().rulesets[key];
        Self {
            deadline: None,
            wait: Duration::ZERO,
            pending: vec![Source {
                key: key.into(),
                url: entry.url.clone(),
                locked: Some(entry.clone()),
                loopback: false,
            }],
        }
    }

    // A custom source's key may contain a user-chosen label. Export categories only.
    pub(crate) fn degraded_items(&self) -> Vec<String> {
        let mut items = Vec::new();
        for source in &self.pending {
            let name = match source.locked.as_ref().map(|_| source.key.as_str()) {
                Some("sing-geosite-ads") | Some("clash-reject-txt") => "ads",
                Some("sing-geosite-cn") | Some("clash-direct-txt") => "cn-domain",
                Some("sing-geoip-cn") | Some("clash-cncidr-txt") => "cn-ip",
                _ => "custom",
            };
            if !items.iter().any(|item| item == name) {
                items.push(name.to_owned());
            }
        }
        items
    }

    pub(crate) fn len(&self) -> usize {
        self.pending.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    pub(crate) async fn prepare(
        &mut self,
        core: CoreType,
        config: &str,
        work: &Path,
    ) -> Result<String, String> {
        rewrite::rewrite(
            core,
            config,
            &work.join("rulesets"),
            work,
            cached_lock()?,
            false,
            rewrite::Mode::Startup(self),
        )
        .await
    }

    pub(super) async fn resolve(
        &mut self,
        dir: &Path,
        key: String,
        url: String,
        locked: Option<RulesetEntry>,
        loopback: bool,
    ) -> Option<PathBuf> {
        let source = Source {
            key,
            url,
            locked,
            loopback,
        };
        if let Some(path) = source.cached(dir) {
            return Some(path);
        }
        let now = Instant::now();
        let deadline = *self.deadline.get_or_insert(now + START_BUDGET);
        if now < deadline {
            let fetched = timeout_at(deadline.min(now + ATTEMPT), source.fetch(dir, None)).await;
            self.wait += now.elapsed();
            if let Ok(Ok(path)) = fetched {
                return Some(path);
            }
        }
        self.pending.push(source);
        None
    }

    // Runs inside the process supervisor's select, never as a detached task.
    pub(crate) async fn refill(self, work: &Path, proxy: &str) -> usize {
        let dir = work.join("rulesets");
        let mut restored = 0;
        let deadline = Instant::now() + Duration::from_secs(90);
        for source in self.pending {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            if source.cached(&dir).is_some()
                || matches!(
                    timeout_at(
                        deadline.min(now + Duration::from_secs(25)),
                        source.fetch(&dir, Some(proxy))
                    )
                    .await,
                    Ok(Ok(_))
                )
            {
                restored += 1;
            }
        }
        restored
    }
}

// Preserve the original rule order, targets and DNS references. An unavailable
// ad/custom list has no offline equivalent: drop its matcher, never just the
// predicate (which would turn a targeted rule into a catch-all).
pub(super) fn singbox_fallback(root: &mut serde_json::Value) {
    use serde_json::{json, Value};
    let mut omitted = std::collections::HashSet::new();
    if let Some(sets) = root["route"]["rule_set"].as_array_mut() {
        sets.retain_mut(|set| {
            if set["type"] != "remote" {
                return true;
            }
            let tag = set["tag"].as_str().unwrap_or_default();
            let rule = match tag {
                "geosite-cn" => json!({"domain_suffix": ["cn"]}),
                "geoip-cn" => json!({"ip_cidr": crate::generator::cn_ip::cn_cidrs()}),
                _ => {
                    omitted.insert(tag.to_owned());
                    return false;
                }
            };
            *set = json!({"type":"inline","tag":tag,"rules":[rule]});
            true
        });
    }
    for section in ["route", "dns"] {
        if let Some(rules) = root
            .get_mut(section)
            .and_then(|s| s.get_mut("rules"))
            .and_then(Value::as_array_mut)
        {
            rules.retain_mut(|rule| match rule.get_mut("rule_set") {
                Some(Value::Array(tags)) => {
                    tags.retain(|t| !t.as_str().is_some_and(|name| omitted.contains(name)));
                    !tags.is_empty()
                }
                Some(Value::String(tag)) => !omitted.contains(tag),
                _ => true,
            });
        }
    }
}

pub(super) fn mihomo_fallback(
    map: &mut serde_yaml::Mapping,
    missing: &[String],
) -> Result<(), String> {
    use serde_yaml::Value;
    let Some(Value::Mapping(providers)) = map.get_mut("rule-providers") else {
        return Ok(());
    };
    let mut omitted = std::collections::HashSet::new();
    for name in missing {
        let entry = match name.as_str() {
            "cn-domain" => serde_yaml::to_value(
                serde_json::json!({"type":"inline","behavior":"domain","payload":["+.cn"]}),
            ),
            "cn-ip" => serde_yaml::to_value(
                serde_json::json!({"type":"inline","behavior":"ipcidr","payload":crate::generator::cn_ip::cn_cidrs()}),
            ),
            _ => {
                providers.remove(name.as_str());
                omitted.insert(name.as_str());
                continue;
            }
        };
        providers.insert(
            Value::String(name.clone()),
            entry.map_err(|e| e.to_string())?,
        );
    }
    if providers.is_empty() {
        map.remove("rule-providers");
    }
    if let Some(Value::Sequence(rules)) = map.get_mut("rules") {
        rules.retain(|r| {
            !r.as_str()
                .and_then(|r| r.strip_prefix("RULE-SET,"))
                .and_then(|r| r.split_once(','))
                .is_some_and(|(name, _)| omitted.contains(name))
        });
    }
    Ok(())
}
