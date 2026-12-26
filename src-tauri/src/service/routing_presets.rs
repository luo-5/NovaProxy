//! Opt-in rule packs. Applying a pack never changes routing mode, scene settings,
//! existing rules or the live core. All packs use portable domain suffix matches.
use crate::model::{RuleAction, RuleItem, RuleType};
use crate::storage::{Database, StorageResult};

pub struct RoutingPreset {
    pub name: &'static str,
    pub note: &'static str,
    pub action: RuleAction,
    domains: &'static [&'static str],
}

pub const PRESETS: &[RoutingPreset] = &[
    RoutingPreset {
        name: "dev",
        note: "开发加速（GitHub、npm、crates.io、Docker）",
        action: RuleAction::Proxy,
        domains: &[
            "github.com",
            "githubusercontent.com",
            "githubassets.com",
            "npmjs.com",
            "npmjs.org",
            "crates.io",
            "docker.com",
            "docker.io",
        ],
    },
    RoutingPreset {
        name: "ai",
        note: "AI 服务（OpenAI、Anthropic、Gemini、Perplexity）",
        action: RuleAction::Proxy,
        domains: &[
            "openai.com",
            "chatgpt.com",
            "oaistatic.com",
            "anthropic.com",
            "claude.ai",
            "gemini.google.com",
            "generativelanguage.googleapis.com",
            "aistudio.google.com",
            "perplexity.ai",
        ],
    },
    RoutingPreset {
        name: "privacy",
        note: "隐私保护（常见广告与跟踪域名）",
        action: RuleAction::Block,
        domains: &[
            "doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
            "google-analytics.com",
        ],
    },
    RoutingPreset {
        name: "cn-direct",
        note: "国内直连（.cn 和常用国内域名）",
        action: RuleAction::Direct,
        domains: &[
            "cn",
            "baidu.com",
            "qq.com",
            "taobao.com",
            "jd.com",
            "bilibili.com",
        ],
    },
];

impl RoutingPreset {
    pub fn find(name: &str) -> Option<&'static Self> {
        PRESETS.iter().find(|p| p.name == name)
    }

    pub fn rule_count(&self) -> usize {
        self.domains.len()
    }

    /// Return only eligible additions. Preview and apply use the same merge logic.
    pub fn merge(&self, db: &Database, dry_run: bool) -> StorageResult<Vec<RuleItem>> {
        let rules = self
            .domains
            .iter()
            .map(|domain| RuleItem {
                // Stable IDs keep edited preset rules intact on subsequent applications.
                id: format!("preset-{}-{domain}", self.name),
                enabled: true,
                rule_type: RuleType::DomainSuffix,
                pattern: (*domain).to_owned(),
                action: self.action.clone(),
                description: Some(self.note.to_owned()),
                sort_order: 0,
            })
            .collect();
        db.append_missing_routing_rules(rules, dry_run)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn preview_matches_apply_and_reapplication_is_empty() {
        let db = Database::open_in_memory().unwrap();
        let mut names = HashSet::new();
        let mut count = 0;
        for preset in PRESETS {
            assert!(names.insert(preset.name));
            let preview = preset.merge(&db, true).unwrap();
            assert_eq!(db.list_routing_rules().unwrap().len(), count);
            assert_eq!(preview.len(), preset.rule_count());
            assert_eq!(preset.merge(&db, false).unwrap(), preview);
            assert!(preset.merge(&db, false).unwrap().is_empty());
            count += preview.len();
        }
        let rules = db.get_routing_settings().unwrap();
        assert_eq!(rules.custom_rules.len(), count);
        assert!(!rules.scene_routing_enabled);
        assert!(rules.custom_rules.iter().enumerate().all(|(i, r)| r.enabled
            && r.rule_type == RuleType::DomainSuffix
            && r.sort_order == i as i32));
        assert!(RoutingPreset::find("unknown").is_none());
    }

    #[test]
    fn preserve_disabled_conflicts_and_user_edits() {
        let db = Database::open_in_memory().unwrap();
        let preset = RoutingPreset::find("dev").unwrap();
        let mut existing = preset.merge(&db, true).unwrap();
        existing.truncate(2);
        existing[0].id = "mine".into();
        existing[0].pattern = " .GitHub.COM. ".into();
        existing[0].action = RuleAction::Block;
        existing[0].enabled = false;
        existing[0].sort_order = 42;
        existing[1].pattern = "edited.invalid".into();
        existing[1].sort_order = 45;
        for rule in &existing {
            db.upsert_routing_rule(rule).unwrap();
        }
        let additions = preset.merge(&db, false).unwrap();
        assert_eq!(additions.len(), preset.rule_count() - 2);
        assert_eq!(additions[0].sort_order, 46);
        existing.extend(additions);
        assert_eq!(db.list_routing_rules().unwrap(), existing);
    }

    #[test]
    fn failed_batch_leaves_no_partial_rules() {
        let db = Database::open_in_memory().unwrap();
        let preset = RoutingPreset::find("ai").unwrap();
        let mut original = preset.merge(&db, true).unwrap().pop().unwrap();
        original.sort_order = i32::MAX - 1;
        db.upsert_routing_rule(&original).unwrap();
        assert!(preset.merge(&db, false).is_err());
        assert_eq!(db.list_routing_rules().unwrap(), [original]);
    }

    #[test]
    fn concurrent_apply_adds_one_copy() {
        let db = Database::open_in_memory().unwrap();
        let preset = RoutingPreset::find("privacy").unwrap();
        let writes: usize = std::thread::scope(|s| {
            let first = s.spawn(|| preset.merge(&db, false).unwrap());
            let second = s.spawn(|| preset.merge(&db, false).unwrap());
            first.join().unwrap().len() + second.join().unwrap().len()
        });
        assert_eq!(writes, preset.rule_count());
        assert_eq!(db.list_routing_rules().unwrap().len(), writes);
    }
}
