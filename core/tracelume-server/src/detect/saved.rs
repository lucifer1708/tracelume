//! Rules saved from the UI or API. They live in ClickHouse per organization,
//! apply at once, and replace built-in or file rules with the same id.

use std::{
    collections::BTreeMap,
    sync::{OnceLock, RwLock},
};

use anyhow::{Context, Result, bail};
use regex::Regex;
use serde_json::{Value, json};
use tracing::warn;

use super::rules::{self, Rule, RuleSpec};
use crate::ch::ClickHouse;

/// Every rule is checked against every event, so keep the number sane.
const MAX_SAVED: usize = 5000;
const MAX_YAML: usize = 200_000;
/// Ids that would be shadowed by other `/api/rules/…` routes.
const RESERVED: &[&str] = &["test", "validate", "import-sigma", "draft"];

#[derive(Clone)]
pub struct SavedRule {
    /// As written by the person, comments included.
    pub yaml: String,
    pub spec: RuleSpec,
    pub updated_by: String,
}

impl SavedRule {
    /// Check rule text and get it ready to save. `enabled` overrides the text.
    pub fn new(yaml: &str, enabled: Option<bool>, by: &str) -> Result<Self> {
        if yaml.len() > MAX_YAML {
            bail!("the rule is too large");
        }
        let mut spec = rules::parse_one(yaml)?;
        Rule::compile(spec.clone())?;
        if RESERVED.contains(&spec.id.as_str()) {
            bail!("the rule id {:?} is reserved", spec.id);
        }
        let mut yaml = yaml.to_string();
        if let Some(on) = enabled.filter(|on| *on != spec.enabled) {
            spec.enabled = on;
            yaml = set_enabled(&yaml, &spec)?;
        }
        Ok(SavedRule { yaml, spec, updated_by: by.to_string() })
    }
}

/// Change `enabled` in rule text, keeping comments where possible.
fn set_enabled(yaml: &str, spec: &RuleSpec) -> Result<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"(?m)^enabled:.*$").unwrap());
    let line = format!("enabled: {}", spec.enabled);
    let edited = if re.is_match(yaml) { re.replace(yaml, line.as_str()).into_owned() } else { format!("{}\n{line}\n", yaml.trim_end()) };
    match rules::parse_one(&edited) {
        Ok(s) if json!(s) == json!(spec) => Ok(edited),
        _ => rules::to_yaml(spec),
    }
}

pub struct SavedRules {
    ch: ClickHouse,
    org: String,
    map: RwLock<BTreeMap<String, SavedRule>>,
    /// Saved rules this version cannot use, with the reason.
    problems: Vec<String>,
    /// Held while rules are being changed.
    pub writing: tokio::sync::Mutex<()>,
}

impl SavedRules {
    pub async fn load(ch: ClickHouse, org: &str) -> Result<Self> {
        let r = ch
            .query(
                "SELECT id, yaml, updated_by FROM detection_rules FINAL WHERE org = {org:String} AND deleted = 0",
                &[("org".into(), org.into())],
                false,
                100_000,
            )
            .await
            .context("load saved rules")?;
        let (mut map, mut problems) = (BTreeMap::new(), vec![]);
        for row in r.rows {
            let s = |k: &str| row.get(k).and_then(Value::as_str).unwrap_or_default();
            // One bad saved rule must not stop the server or the other rules.
            match SavedRule::new(s("yaml"), None, s("updated_by")) {
                Ok(x) => {
                    map.insert(x.spec.id.clone(), x);
                }
                Err(e) => {
                    warn!(org, rule = s("id"), error = %format!("{e:#}"), "saved rule skipped");
                    problems.push(format!("{}: {e:#}", s("id")));
                }
            }
        }
        Ok(SavedRules { ch, org: org.into(), map: RwLock::new(map), problems, writing: Default::default() })
    }

    pub fn len(&self) -> usize {
        self.map.read().unwrap().len()
    }

    pub fn has(&self, id: &str) -> bool {
        self.map.read().unwrap().contains_key(id)
    }

    pub fn yaml(&self, id: &str) -> Option<String> {
        self.map.read().unwrap().get(id).map(|r| r.yaml.clone())
    }

    pub fn problems(&self) -> &[String] {
        &self.problems
    }

    /// File rules with the saved ones laid over them.
    pub fn merge(&self, file: &[RuleSpec]) -> Vec<Rule> {
        let map = self.map.read().unwrap();
        let kept = file.iter().filter(|s| !map.contains_key(&s.id));
        // Both kinds were compiled once before, when loaded or saved.
        kept.chain(map.values().map(|r| &r.spec)).filter_map(|s| Rule::compile(s.clone()).ok()).collect()
    }

    fn row(&self, id: &str, yaml: &str, by: &str, deleted: bool) -> Value {
        let us = chrono::Utc::now().timestamp_micros();
        json!({
            "org": self.org, "id": id, "yaml": yaml, "updated_by": by, "deleted": deleted as u8,
            "updated_at": format!("{}.{:06}", us.div_euclid(1_000_000), us.rem_euclid(1_000_000)),
        })
    }

    pub async fn put(&self, list: Vec<SavedRule>) -> Result<()> {
        let new = list.iter().filter(|r| !self.has(&r.spec.id)).count();
        if self.len() + new > MAX_SAVED {
            bail!("an organization can have at most {MAX_SAVED} saved rules");
        }
        let rows: Vec<Value> = list.iter().map(|r| self.row(&r.spec.id, &r.yaml, &r.updated_by, false)).collect();
        self.ch.insert("detection_rules", &rows).await?;
        self.map.write().unwrap().extend(list.into_iter().map(|r| (r.spec.id.clone(), r)));
        Ok(())
    }

    pub async fn remove(&self, id: &str) -> Result<bool> {
        if !self.has(id) {
            return Ok(false);
        }
        self.ch.insert("detection_rules", &[self.row(id, "", "", true)]).await?;
        self.map.write().unwrap().remove(id);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const R: &str = "# why this exists\nid: a\nname: A\nseverity: low\nmatch: {x: 1}\n";

    #[test]
    fn toggling_keeps_comments() {
        let off = SavedRule::new(R, Some(false), "me").unwrap();
        assert!(!off.spec.enabled && off.yaml.starts_with("# why") && off.yaml.contains("enabled: false"));
        let on = SavedRule::new(&off.yaml, Some(true), "me").unwrap();
        assert!(on.spec.enabled && on.yaml.contains("enabled: true") && !on.yaml.contains("enabled: false"));
        // Text where the line can't simply be added is rewritten.
        let wrapped = "rules:\n  - {id: a, name: A, severity: low, match: {x: 1}}\n";
        assert!(!rules::parse_one(&SavedRule::new(wrapped, Some(false), "me").unwrap().yaml).unwrap().enabled);
    }

    #[test]
    fn bad_rules_are_refused() {
        for bad in ["", "id: a", "id: test\nname: x\nseverity: low\nmatch: {x: 1}", "id: a\nname: x\nseverity: low\nmatch: {x: {regex: '('}}"] {
            assert!(SavedRule::new(bad, None, "me").is_err(), "{bad}");
        }
    }
}
