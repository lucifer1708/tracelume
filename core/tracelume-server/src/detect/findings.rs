//! Findings: what detection rules produce. Recent findings are kept in memory
//! so repeated matches update one finding instead of opening many; all of
//! them are persisted to ClickHouse (ReplacingMergeTree keyed by id).

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::warn;

use super::{alerts::Alerter, rules::Rule};
use crate::ch::ClickHouse;

pub const STATUSES: &[&str] = &["open", "acknowledged", "resolved", "false_positive"];
const MAX_SAMPLES: usize = 10;
const MAX_DISTINCT: usize = 100;
/// Findings not seen for this long are dropped from memory (they stay in ClickHouse).
pub const ACTIVE_FOR_MS: i64 = 24 * 3600 * 1000;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Finding {
    pub id: String,
    pub org: String,
    pub rule_id: String,
    pub rule_name: String,
    pub severity: String,
    pub category: String,
    pub mitre: Vec<String>,
    pub title: String,
    pub description: String,
    /// The group_by values that identify who/what this finding is about.
    pub entity: BTreeMap<String, String>,
    pub stream: String,
    pub source: String,
    pub first_seen: i64,
    pub last_seen: i64,
    /// Matching events, including the ones that triggered the rule.
    pub count: u64,
    pub distinct_field: String,
    pub distinct_count: u64,
    pub distinct_values: Vec<String>,
    pub samples: Vec<Value>,
    /// A log search that shows the underlying events.
    pub query: String,
    pub status: String,
    pub note: String,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Finding {
    pub fn from_trigger(org: &str, rule: &Rule, t: Trigger, now: i64) -> Finding {
        let s = &rule.spec;
        Finding {
            id: uuid::Uuid::new_v4().to_string(),
            org: org.to_string(),
            rule_id: s.id.clone(),
            rule_name: s.name.clone(),
            severity: s.severity.as_str().into(),
            category: s.category.clone(),
            mitre: s.mitre.clone(),
            title: s
                .title
                .as_deref()
                .map(|tpl| fill_title(tpl, &t))
                .unwrap_or_else(|| s.name.clone()),
            description: s.description.trim().to_string(),
            query: search_query(rule, &t.entity),
            entity: t.entity,
            stream: t.stream,
            source: format!("{:?}", s.source).to_lowercase(),
            first_seen: t.first_seen,
            last_seen: t.last_seen,
            count: t.count,
            distinct_field: s.distinct.clone().unwrap_or_default(),
            distinct_count: t.distinct_values.len() as u64,
            distinct_values: t.distinct_values.into_iter().take(MAX_DISTINCT).collect(),
            samples: t.samples.into_iter().take(MAX_SAMPLES).collect(),
            status: "open".into(),
            note: String::new(),
            created_at: now,
            updated_at: now,
        }
    }

    /// Whether a match at `ts_ms` still belongs to this finding.
    pub fn accepts(&self, rule: &Rule, ts_ms: i64) -> bool {
        matches!(self.status.as_str(), "open" | "acknowledged") && ts_ms - self.last_seen <= rule.suppress_ms
    }

    /// Count one more matching event.
    pub fn absorb(&mut self, ts_ms: i64, distinct: Option<&str>, sample: impl FnOnce() -> Value) {
        self.count += 1;
        self.last_seen = self.last_seen.max(ts_ms);
        if let Some(d) = distinct
            && !self.distinct_values.iter().any(|v| v == d)
        {
            self.distinct_count += 1;
            if self.distinct_values.len() < MAX_DISTINCT {
                self.distinct_values.push(d.to_string());
            }
        }
        if self.samples.len() < MAX_SAMPLES {
            self.samples.push(sample());
        }
    }
}

/// A finding from a detector that is not a streaming rule.
pub struct Report {
    pub rule_id: String,
    pub rule_name: String,
    pub severity: String,
    pub category: String,
    pub mitre: Vec<String>,
    pub title: String,
    pub description: String,
    pub query: String,
    pub entity: BTreeMap<String, String>,
    pub stream: String,
    /// "anomaly", "hunt", ...
    pub source: String,
    pub first_seen: i64,
    pub last_seen: i64,
    pub count: u64,
    pub samples: Vec<Value>,
    /// Updates within this long of the last one extend the same finding.
    pub suppress_ms: i64,
}

pub fn severity_rank(s: &str) -> u8 {
    ["info", "low", "medium", "high", "critical"].iter().position(|x| *x == s).unwrap_or(0) as u8
}

/// What the engine knows when a rule fires.
pub struct Trigger {
    pub key: String,
    pub entity: BTreeMap<String, String>,
    pub stream: String,
    pub first_seen: i64,
    pub last_seen: i64,
    pub count: u64,
    pub distinct_values: Vec<String>,
    pub samples: Vec<Value>,
}

#[derive(Default)]
struct Inner {
    by_id: HashMap<String, Finding>,
    /// (rule id, group key) -> finding id, for findings still accepting updates.
    by_key: HashMap<(String, String), String>,
    dirty: HashSet<String>,
}

pub struct FindingStore {
    ch: ClickHouse,
    org: String,
    inner: Mutex<Inner>,
    alerts: Arc<Alerter>,
    /// Newly opened findings are offered to the AI agent for triage.
    pub on_open: OnceLock<tokio::sync::mpsc::Sender<Finding>>,
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn fmt_ms(ms: i64) -> String {
    format!("{}.{:03}", ms.div_euclid(1000), ms.rem_euclid(1000))
}

fn fmt_us(us: i64) -> String {
    format!(
        "{}.{:06}",
        us.div_euclid(1_000_000),
        us.rem_euclid(1_000_000)
    )
}

fn row(f: &Finding) -> Value {
    json!({
        "id": f.id, "org": f.org, "rule_id": f.rule_id, "rule_name": f.rule_name,
        "severity": f.severity, "category": f.category, "mitre": f.mitre,
        "title": f.title, "description": f.description, "entity": f.entity,
        "stream": f.stream, "source": f.source,
        "first_seen": fmt_ms(f.first_seen), "last_seen": fmt_ms(f.last_seen),
        "count": f.count, "distinct_field": f.distinct_field, "distinct_count": f.distinct_count,
        "distinct_values": f.distinct_values,
        "samples": serde_json::to_string(&f.samples).unwrap_or_default(),
        "query": f.query, "status": f.status, "note": f.note,
        "created_at": fmt_ms(f.created_at),
        // Version column for ReplacingMergeTree: microseconds so quick
        // successive updates still order correctly.
        "updated_at": fmt_us(chrono::Utc::now().timestamp_micros()),
    })
}

const SELECT: &str = "SELECT id, org, rule_id, rule_name, severity, category, mitre, title, description, entity, \
    stream, source, toUnixTimestamp64Milli(first_seen) AS first_seen, toUnixTimestamp64Milli(last_seen) AS last_seen, \
    count, distinct_field, distinct_count, distinct_values, samples, query, status, note, \
    toUnixTimestamp64Milli(created_at) AS created_at, toUnixTimestamp64Milli(updated_at) AS updated_at \
    FROM findings FINAL";

fn from_row(mut r: serde_json::Map<String, Value>) -> Option<Finding> {
    let samples = r
        .get("samples")
        .and_then(Value::as_str)
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or(json!([]));
    r.insert("samples".into(), samples);
    serde_json::from_value(Value::Object(r))
        .map_err(|e| warn!(error = %e, "bad findings row"))
        .ok()
}

fn fill_title(tpl: &str, t: &Trigger) -> String {
    let mut s = tpl.to_string();
    for (k, v) in &t.entity {
        s = s.replace(
            &format!("{{{k}}}"),
            if v.is_empty() { "unknown" } else { v },
        );
    }
    s.replace("{count}", &t.count.to_string())
        .replace("{distinct}", &t.distinct_values.len().to_string())
}

fn quote(v: &str) -> String {
    if !v.is_empty()
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-:/@".contains(c))
    {
        v.to_string()
    } else {
        format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

/// Log search (Tracelume query language) that shows the events behind a finding.
fn search_query(rule: &Rule, entity: &BTreeMap<String, String>) -> String {
    let mut terms: Vec<String> = rule
        .equality_terms()
        .into_iter()
        .map(|(k, v)| format!("{k}:{}", quote(&v)))
        .collect();
    for (k, v) in entity {
        if v.is_empty() {
            continue;
        }
        // For `a|b` group fields, search the first one (the one usually present).
        let field = k.split('|').next().unwrap_or(k);
        terms.push(format!("{field}:{}", quote(v)));
    }
    terms.join(" ")
}

impl FindingStore {
    pub async fn new(ch: ClickHouse, org: &str, alerts: Arc<Alerter>) -> Result<Arc<Self>> {
        let store = Arc::new(FindingStore {
            ch,
            org: org.to_string(),
            inner: Mutex::new(Inner::default()),
            alerts,
            on_open: OnceLock::new(),
        });
        // Reload recent open findings so suppression survives a restart.
        let since = now_ms() - ACTIVE_FOR_MS;
        let sql = format!(
            "{SELECT} WHERE org = {{org:String}} AND status IN ('open','acknowledged') AND last_seen >= fromUnixTimestamp64Milli({{since:Int64}})"
        );
        let r = store
            .ch
            .query(
                &sql,
                &[
                    ("org".into(), org.into()),
                    ("since".into(), since.to_string()),
                ],
                false,
                100_000,
            )
            .await?;
        let mut inner = store.inner.lock().unwrap();
        for f in r.rows.into_iter().filter_map(from_row) {
            inner
                .by_key
                .insert((f.rule_id.clone(), entity_key(&f.entity)), f.id.clone());
            inner.by_id.insert(f.id.clone(), f);
        }
        drop(inner);
        let s = store.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(2));
            loop {
                tick.tick().await;
                s.flush().await;
                s.evict();
            }
        });
        Ok(store)
    }

    /// If `rule` has a live finding for `key`, count this event into it.
    pub fn bump(
        &self,
        rule: &Rule,
        key: &str,
        ts_ms: i64,
        distinct: Option<&str>,
        sample: impl FnOnce() -> Value,
    ) -> bool {
        let mut g = self.inner.lock().unwrap();
        let k = (rule.spec.id.clone(), key.to_string());
        let Some(id) = g.by_key.get(&k).cloned() else {
            return false;
        };
        let Some(f) = g.by_id.get_mut(&id) else {
            g.by_key.remove(&k);
            return false;
        };
        if !f.accepts(rule, ts_ms) {
            g.by_key.remove(&k);
            return false;
        }
        f.absorb(ts_ms, distinct, sample);
        g.dirty.insert(id);
        true
    }

    /// A rule fired: open a finding and alert on it.
    pub fn open(&self, rule: &Rule, t: Trigger) -> Finding {
        let key = (rule.spec.id.clone(), t.key.clone());
        let f = Finding::from_trigger(&self.org, rule, t, now_ms());
        let mut g = self.inner.lock().unwrap();
        g.by_key.insert(key, f.id.clone());
        g.by_id.insert(f.id.clone(), f.clone());
        g.dirty.insert(f.id.clone());
        drop(g);
        self.alerts.notify(&f);
        if let Some(tx) = self.on_open.get() {
            let _ = tx.try_send(f.clone());
        }
        f
    }

    /// Open a finding for a non-streaming detector (anomaly baselines, hunts),
    /// or update the live one for the same detector and entity. Returns the
    /// finding and whether it was newly opened.
    pub fn report(&self, r: Report) -> (Finding, bool) {
        let now = now_ms();
        let key = (r.rule_id.clone(), entity_key(&r.entity));
        let mut g = self.inner.lock().unwrap();
        if let Some(id) = g.by_key.get(&key).cloned()
            && let Some(f) = g.by_id.get_mut(&id)
            && matches!(f.status.as_str(), "open" | "acknowledged")
            && r.last_seen - f.last_seen <= r.suppress_ms
        {
            f.count += r.count;
            f.last_seen = f.last_seen.max(r.last_seen);
            f.title = r.title;
            if severity_rank(&r.severity) > severity_rank(&f.severity) {
                f.severity = r.severity;
            }
            // Newest samples first, capped.
            let mut samples = r.samples;
            samples.append(&mut f.samples);
            samples.truncate(MAX_SAMPLES);
            f.samples = samples;
            f.updated_at = now;
            let f = f.clone();
            g.dirty.insert(id);
            return (f, false);
        }
        let f = Finding {
            id: uuid::Uuid::new_v4().to_string(),
            org: self.org.clone(),
            rule_id: r.rule_id,
            rule_name: r.rule_name,
            severity: r.severity,
            category: r.category,
            mitre: r.mitre,
            title: r.title,
            description: r.description,
            query: r.query,
            entity: r.entity,
            stream: r.stream,
            source: r.source,
            first_seen: r.first_seen,
            last_seen: r.last_seen,
            count: r.count,
            distinct_field: String::new(),
            distinct_count: 0,
            distinct_values: vec![],
            samples: r.samples.into_iter().take(MAX_SAMPLES).collect(),
            status: "open".into(),
            note: String::new(),
            created_at: now,
            updated_at: now,
        };
        g.by_key.insert(key, f.id.clone());
        g.by_id.insert(f.id.clone(), f.clone());
        g.dirty.insert(f.id.clone());
        drop(g);
        self.alerts.notify(&f);
        if let Some(tx) = self.on_open.get() {
            let _ = tx.try_send(f.clone());
        }
        (f, true)
    }

    pub async fn flush(&self) {
        let rows: Vec<Value> = {
            let mut g = self.inner.lock().unwrap();
            let ids: Vec<String> = g.dirty.drain().collect();
            ids.iter()
                .filter_map(|id| g.by_id.get(id))
                .map(row)
                .collect()
        };
        if rows.is_empty() {
            return;
        }
        if let Err(e) = self.ch.insert("findings", &rows).await {
            warn!(error = %e, n = rows.len(), "persisting findings failed, will retry");
            let mut g = self.inner.lock().unwrap();
            for r in rows {
                if let Some(id) = r["id"].as_str() {
                    g.dirty.insert(id.to_string());
                }
            }
        }
    }

    fn evict(&self) {
        let cutoff = now_ms() - ACTIVE_FOR_MS;
        let mut g = self.inner.lock().unwrap();
        let Inner {
            by_id,
            by_key,
            dirty,
        } = &mut *g;
        by_id.retain(|id, f| f.last_seen >= cutoff || dirty.contains(id));
        by_key.retain(|_, id| by_id.contains_key(id));
    }

    // ---------------- API ----------------

    pub async fn get(&self, id: &str) -> Result<Option<Finding>> {
        if let Some(f) = self.inner.lock().unwrap().by_id.get(id) {
            return Ok(Some(f.clone()));
        }
        let sql = format!("{SELECT} WHERE org = {{org:String}} AND id = {{id:String}} LIMIT 1");
        let r = self
            .ch
            .query(
                &sql,
                &[("org".into(), self.org.clone()), ("id".into(), id.into())],
                false,
                1,
            )
            .await?;
        Ok(r.rows.into_iter().next().and_then(from_row))
    }

    pub async fn list(&self, f: &ListFilter) -> Result<Vec<Finding>> {
        let mut wh = vec!["org = {org:String}".to_string()];
        let mut p: Vec<(String, String)> = vec![("org".into(), self.org.clone())];
        let list = |s: &Option<String>| -> Vec<String> {
            s.as_deref()
                .unwrap_or("")
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        };
        let statuses = list(&f.status);
        if !statuses.is_empty() {
            wh.push("status IN {statuses:Array(String)}".into());
            p.push(("statuses".into(), ch_array(&statuses)));
        }
        let sevs = list(&f.severity);
        if !sevs.is_empty() {
            wh.push("severity IN {sevs:Array(String)}".into());
            p.push(("sevs".into(), ch_array(&sevs)));
        }
        if let Some(r) = f.rule.as_deref().filter(|s| !s.is_empty()) {
            wh.push("rule_id = {rule:String}".into());
            p.push(("rule".into(), r.into()));
        }
        if let Some(q) = f.q.as_deref().filter(|s| !s.is_empty()) {
            wh.push("(positionCaseInsensitive(title, {q:String}) > 0 OR has(mapValues(entity), {q:String}))".into());
            p.push(("q".into(), q.into()));
        }
        if let Some(s) = f.start {
            wh.push("last_seen >= fromUnixTimestamp64Milli({start:Int64})".into());
            p.push(("start".into(), s.to_string()));
        }
        if let Some(e) = f.end {
            wh.push("first_seen <= fromUnixTimestamp64Milli({end:Int64})".into());
            p.push(("end".into(), e.to_string()));
        }
        let limit = f.limit.unwrap_or(200).clamp(1, 1000);
        let sql = format!(
            "{SELECT} WHERE {} ORDER BY last_seen DESC LIMIT {limit}",
            wh.join(" AND ")
        );
        let r = self.ch.query(&sql, &p, false, limit).await?;
        let g = self.inner.lock().unwrap();
        // Counts in memory may be ahead of ClickHouse by one flush interval.
        Ok(r.rows
            .into_iter()
            .filter_map(from_row)
            .map(|f| g.by_id.get(&f.id).cloned().unwrap_or(f))
            .collect())
    }

    pub async fn summary(&self) -> Result<Value> {
        let r = self
            .ch
            .query(
                "SELECT status, severity, count() AS n FROM findings FINAL WHERE org = {org:String} GROUP BY status, severity",
                &[("org".into(), self.org.clone())],
                false,
                1000,
            )
            .await?;
        let mut by_status: BTreeMap<String, u64> = BTreeMap::new();
        let mut open_by_sev: BTreeMap<String, u64> = BTreeMap::new();
        for row in r.rows {
            let st = row["status"].as_str().unwrap_or_default().to_string();
            let n = row["n"].as_u64().unwrap_or(0);
            if st == "open" {
                *open_by_sev
                    .entry(row["severity"].as_str().unwrap_or_default().into())
                    .or_default() += n;
            }
            *by_status.entry(st).or_default() += n;
        }
        Ok(json!({ "by_status": by_status, "open_by_severity": open_by_sev }))
    }

    pub async fn set_status(
        &self,
        id: &str,
        status: &str,
        note: Option<String>,
    ) -> Result<Option<Finding>> {
        if !STATUSES.contains(&status) {
            bail!("status must be one of {}", STATUSES.join(", "));
        }
        let apply = |f: &mut Finding| {
            f.status = status.to_string();
            if let Some(n) = &note {
                f.note = n.clone();
            }
            f.updated_at = now_ms();
        };
        // Update the in-memory copy under the lock so a concurrent count
        // update from the engine isn't lost.
        let in_mem = {
            let mut g = self.inner.lock().unwrap();
            if matches!(status, "resolved" | "false_positive") {
                // New activity from this entity should open a fresh finding.
                g.by_key.retain(|_, v| v != id);
            }
            let f = g.by_id.get_mut(id).map(|f| {
                apply(f);
                f.clone()
            });
            g.dirty.remove(id);
            f
        };
        let f = match in_mem {
            Some(f) => f,
            None => {
                let Some(mut f) = self.get(id).await? else {
                    return Ok(None);
                };
                apply(&mut f);
                f
            }
        };
        self.ch.insert("findings", &[row(&f)]).await?;
        Ok(Some(f))
    }
}

pub fn entity_key(entity: &BTreeMap<String, String>) -> String {
    entity
        .values()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join("\u{1f}")
}

fn ch_array(v: &[String]) -> String {
    format!(
        "[{}]",
        v.iter()
            .map(|s| format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'")))
            .collect::<Vec<_>>()
            .join(",")
    )
}

#[derive(Deserialize, Default)]
pub struct ListFilter {
    pub status: Option<String>,
    pub severity: Option<String>,
    pub rule: Option<String>,
    pub q: Option<String>,
    pub start: Option<i64>,
    pub end: Option<i64>,
    pub limit: Option<u64>,
}
