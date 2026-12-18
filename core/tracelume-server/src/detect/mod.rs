//! Streaming detection. Ingest handlers match each record against the rules
//! (cheap, and parallel across requests) and send only the hits to one
//! engine task, which keeps the sliding windows and opens findings.

pub mod alerts;
pub mod findings;
pub mod lab;
pub mod rules;
pub mod saved;
pub mod sigma;

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    path::{Path, PathBuf},
    sync::{
        Arc, RwLock,
        atomic::{AtomicI64, AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::Result;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tracing::{info, warn};

use self::{
    alerts::Alerter,
    findings::{FindingStore, Trigger, entity_key},
    rules::{Event, Rule, RuleKind, Source},
};
use crate::{
    ch::ClickHouse,
    convert::{LogRow, SpanRow},
};

/// Per-window event cap; a window with more events than this keeps the newest.
const MAX_EVENTS: usize = 20_000;
/// Per-rule cap on tracked groups, so a flood of unique keys can't exhaust memory.
const MAX_GROUPS: usize = 200_000;
const KEEP_SAMPLES: usize = 5;

/// Counters for one rule. Clones share them, so they survive a reload.
#[derive(Default, Clone)]
pub struct RuleStats {
    pub matched: Arc<AtomicU64>,
    pub fired: Arc<AtomicU64>,
    pub last_fired_ms: Arc<AtomicI64>,
}

pub struct Stats {
    pub events: AtomicU64,
    pub hits: AtomicU64,
    pub hits_dropped: AtomicU64,
    pub groups_dropped: AtomicU64,
    pub rules: Vec<RuleStats>,
}

/// One record matched one rule.
pub struct Hit {
    rule: usize,
    /// Matched the rule's `match` part.
    /// (Otherwise it matched a sequence rule's `then` part.)
    first: bool,
    ts_ms: i64,
    key: String,
    entity: BTreeMap<String, String>,
    distinct: Option<String>,
    stream: String,
    sample: Value,
}

/// The rules in force. Replaced as a whole when a saved rule changes.
pub struct RuleSet {
    /// Enabled rules.
    rules: Arc<Vec<Rule>>,
    stats: Arc<Stats>,
    /// Every rule, including the ones that are off.
    specs: Vec<rules::RuleSpec>,
    has_logs: bool,
    has_spans: bool,
}

impl RuleSet {
    fn new(all: Vec<Rule>, prev: Option<&RuleSet>) -> RuleSet {
        let specs: Vec<rules::RuleSpec> = all.iter().map(|r| r.spec.clone()).collect();
        let rules: Vec<Rule> = all.into_iter().filter(|r| r.spec.enabled).collect();
        let count = |f: fn(&Stats) -> &AtomicU64| AtomicU64::new(prev.map_or(0, |p| f(&p.stats).load(Ordering::Relaxed)));
        let rule_stats = |r: &Rule| {
            prev.and_then(|p| p.rules.iter().position(|o| o.spec.id == r.spec.id).map(|i| p.stats.rules[i].clone()))
                .unwrap_or_default()
        };
        RuleSet {
            stats: Arc::new(Stats {
                events: count(|s| &s.events),
                hits: count(|s| &s.hits),
                hits_dropped: count(|s| &s.hits_dropped),
                groups_dropped: count(|s| &s.groups_dropped),
                rules: rules.iter().map(rule_stats).collect(),
            }),
            has_logs: rules.iter().any(|r| r.spec.source == Source::Logs),
            has_spans: rules.iter().any(|r| r.spec.source == Source::Spans),
            rules: Arc::new(rules),
            specs,
        }
    }
}

enum Msg {
    /// Hits carry the rule set their rule numbers refer to.
    Hits(Arc<RuleSet>, Vec<Hit>),
    Reload(Arc<RuleSet>),
}

pub struct Detector {
    live: RwLock<Arc<RuleSet>>,
    /// Rules from the binary and the rule files.
    file_specs: Vec<rules::RuleSpec>,
    /// Rules saved from the UI or API; they replace file rules with the same id.
    saved: saved::SavedRules,
    pub rules_dir: Option<PathBuf>,
    pub findings: Arc<FindingStore>,
    pub alerts: Arc<Alerter>,
    pub sources: Vec<String>,
    /// Settings for the other detectors, loaded from the same rule files.
    pub hunts: Vec<rules::HuntSpec>,
    pub anomalies: rules::AnomalySpec,
    pub patterns: rules::PatternSpec,
    pub actions: Vec<crate::respond::ActionSpec>,
    tx: mpsc::Sender<Msg>,
}

impl Detector {
    pub async fn start(
        ch: ClickHouse,
        org: &str,
        rules_dir: Option<&Path>,
        public_url: Option<String>,
    ) -> Result<Arc<Self>> {
        let loaded = rules::load(rules_dir, Some(org))?;
        let file_specs: Vec<rules::RuleSpec> = loaded.rules.iter().map(|r| r.spec.clone()).collect();
        let saved = saved::SavedRules::load(ch.clone(), org).await?;
        let set = Arc::new(RuleSet::new(saved.merge(&file_specs), None));
        info!(
            rules = set.rules.len(),
            saved = saved.len(),
            destinations = loaded.destinations.len(),
            sources = %loaded.sources.join(", "),
            "detection rules loaded"
        );
        let alerts = Alerter::new(loaded.destinations, public_url);
        let findings = FindingStore::new(ch, org, alerts.clone()).await?;
        let (tx, mut rx) = mpsc::channel::<Msg>(4096);
        let mut current = set.clone();
        let mut engine = Engine::new(set.rules.clone(), set.stats.clone(), findings.clone());
        tokio::spawn(async move {
            let mut gc = tokio::time::interval(Duration::from_secs(30));
            loop {
                tokio::select! {
                    batch = rx.recv() => match batch {
                        Some(Msg::Hits(set, hits)) => {
                            let moved = !Arc::ptr_eq(&set, &current);
                            for mut h in hits {
                                if moved {
                                    // Matched just before a reload: find the rule's new number.
                                    let id = &set.rules[h.rule].spec.id;
                                    match current.rules.iter().position(|r| r.spec.id == *id) {
                                        Some(i) => h.rule = i,
                                        None => continue,
                                    }
                                }
                                engine.handle(h);
                            }
                        }
                        Some(Msg::Reload(set)) => {
                            engine.reload(set.rules.clone(), set.stats.clone());
                            current = set;
                        }
                        None => break,
                    },
                    _ = gc.tick() => engine.gc(chrono::Utc::now().timestamp_millis()),
                }
            }
        });
        Ok(Arc::new(Detector {
            live: RwLock::new(set),
            file_specs,
            saved,
            rules_dir: rules_dir.map(Path::to_path_buf),
            findings,
            alerts,
            sources: loaded.sources,
            hunts: loaded.hunts,
            anomalies: loaded.anomalies,
            patterns: loaded.patterns,
            actions: loaded.actions,
            tx,
        }))
    }

    fn live(&self) -> Arc<RuleSet> {
        self.live.read().unwrap().clone()
    }

    /// A rule as it is now, and whether it is a saved one.
    pub fn rule_yaml(&self, id: &str) -> Option<(String, bool)> {
        if let Some(y) = self.saved.yaml(id) {
            return Some((y, true));
        }
        let spec = self.file_specs.iter().find(|s| s.id == id)?;
        rules::to_yaml(spec).ok().map(|y| (y, false))
    }

    /// Save rules for this organization and start using them.
    pub async fn save_rules(&self, list: Vec<saved::SavedRule>) -> Result<()> {
        let _g = self.saved.writing.lock().await;
        self.saved.put(list).await?;
        self.reload().await
    }

    /// Remove a saved rule. A rule file or built-in rule with its id applies again.
    pub async fn delete_rule(&self, id: &str) -> Result<bool> {
        let _g = self.saved.writing.lock().await;
        if !self.saved.remove(id).await? {
            return Ok(false);
        }
        self.reload().await?;
        Ok(true)
    }

    async fn reload(&self) -> Result<()> {
        let set = Arc::new(RuleSet::new(self.saved.merge(&self.file_specs), Some(&self.live())));
        // The engine must know the new set before any hit refers to it.
        self.tx.send(Msg::Reload(set.clone())).await.map_err(|_| anyhow::anyhow!("the detection engine has stopped"))?;
        *self.live.write().unwrap() = set;
        Ok(())
    }

    pub fn observe_logs(&self, rows: &[LogRow]) {
        let set = self.live();
        if set.has_logs {
            self.observe(set, rows.iter().map(Event::from_log), Source::Logs, rows.len());
        }
    }

    pub fn observe_spans(&self, rows: &[SpanRow]) {
        let set = self.live();
        if set.has_spans {
            self.observe(set, rows.iter().map(Event::from_span), Source::Spans, rows.len());
        }
    }

    fn observe<'a>(&self, set: Arc<RuleSet>, events: impl Iterator<Item = Event<'a>>, src: Source, n: usize) {
        set.stats.events.fetch_add(n as u64, Ordering::Relaxed);
        let now = chrono::Utc::now().timestamp_millis();
        let hits: Vec<Hit> = events
            .flat_map(|e| hits_for(&set.rules, &e, src, now))
            .collect();
        if hits.is_empty() {
            return;
        }
        let n = hits.len() as u64;
        set.stats.hits.fetch_add(n, Ordering::Relaxed);
        // Detection is best effort: never slow down or fail ingestion.
        if self.tx.try_send(Msg::Hits(set.clone(), hits)).is_err() {
            set.stats.hits_dropped.fetch_add(n, Ordering::Relaxed);
            warn!(n, "detection queue full, dropping hits");
        }
    }

    pub fn rules_json(&self) -> Value {
        let set = self.live();
        let all = &set.specs;
        let stats: HashMap<&str, &RuleStats> = set
            .rules
            .iter()
            .zip(&set.stats.rules)
            .map(|(r, s)| (r.spec.id.as_str(), s))
            .collect();
        let rules: Vec<Value> = all
            .iter()
            .map(|spec| {
                let s = stats.get(spec.id.as_str());
                let mut v = serde_json::to_value(spec).unwrap_or(json!({}));
                v["enabled"] = json!(s.is_some());
                v["saved"] = json!(self.saved.has(&spec.id));
                v["matched"] = json!(s.map(|s| s.matched.load(Ordering::Relaxed)).unwrap_or(0));
                v["fired"] = json!(s.map(|s| s.fired.load(Ordering::Relaxed)).unwrap_or(0));
                v["last_fired_ms"] = json!(
                    s.map(|s| s.last_fired_ms.load(Ordering::Relaxed))
                        .filter(|t| *t > 0)
                );
                v
            })
            .collect();
        let destinations: Vec<Value> = self
            .alerts
            .destinations
            .iter()
            .map(|d| {
                json!({
                    "name": d.spec.name,
                    "type": d.spec.kind,
                    "min_severity": d.spec.min_severity,
                    "rules": d.spec.rules,
                    "sent": d.sent.load(Ordering::Relaxed),
                    "failed": d.failed.load(Ordering::Relaxed),
                    "dropped": d.dropped.load(Ordering::Relaxed),
                    "last_sent_ms": Some(d.last_sent_ms.load(Ordering::Relaxed)).filter(|t| *t > 0),
                    "last_error": d.last_error.lock().unwrap().clone(),
                })
            })
            .collect();
        json!({
            "rules": rules,
            "destinations": destinations,
            "sources": self.sources,
            "problems": self.saved.problems(),
            "stats": {
                "events": set.stats.events.load(Ordering::Relaxed),
                "hits": set.stats.hits.load(Ordering::Relaxed),
                "hits_dropped": set.stats.hits_dropped.load(Ordering::Relaxed),
                "groups_dropped": set.stats.groups_dropped.load(Ordering::Relaxed),
            },
        })
    }
}

fn hits_for(rules: &[Rule], e: &Event, src: Source, now: i64) -> Vec<Hit> {
    let mut out = vec![];
    for (i, rule) in rules.iter().enumerate() {
        if rule.spec.source != src {
            continue;
        }
        let first = rule.matches(e);
        let then = !first && rule.spec.kind == RuleKind::Sequence && rule.matches_then(e);
        if !first && !then {
            continue;
        }
        // Trust event time unless it's missing or from the future.
        let ts_ms = if e.ts_ms <= 0 || e.ts_ms > now + 300_000 {
            now
        } else {
            e.ts_ms
        };
        let entity: BTreeMap<String, String> = rule
            .spec
            .group_by
            .iter()
            .map(|f| {
                (
                    f.clone(),
                    f.split('|')
                        .find_map(|p| e.get(p.trim()))
                        .unwrap_or("")
                        .to_string(),
                )
            })
            .collect();
        out.push(Hit {
            rule: i,
            first,
            ts_ms,
            key: entity_key(&entity),
            entity,
            distinct: rule
                .spec
                .distinct
                .as_deref()
                .and_then(|f| f.split('|').find_map(|p| e.get(p.trim())))
                .map(String::from),
            stream: e.stream.to_string(),
            sample: e.sample(),
        });
    }
    out
}

// ---------------- engine ----------------

/// Where the engine sends its decisions (the finding store, or a test double).
pub trait Sink {
    /// Count a hit into a live finding for this rule and key, if there is one.
    fn bump(
        &self,
        rule: &Rule,
        key: &str,
        ts_ms: i64,
        distinct: Option<&str>,
        sample: Value,
    ) -> bool;
    fn open(&self, rule: &Rule, t: Trigger);
}

impl Sink for Arc<FindingStore> {
    fn bump(
        &self,
        rule: &Rule,
        key: &str,
        ts_ms: i64,
        distinct: Option<&str>,
        sample: Value,
    ) -> bool {
        FindingStore::bump(self, rule, key, ts_ms, distinct, || sample)
    }
    fn open(&self, rule: &Rule, t: Trigger) {
        let f = FindingStore::open(self, rule, t);
        info!(rule = %f.rule_id, severity = %f.severity, title = %f.title, "finding opened");
    }
}

#[derive(Default)]
struct Win {
    events: VecDeque<(i64, Option<String>)>,
    distinct: HashMap<String, u32>,
    samples: VecDeque<Value>,
    newest: i64,
}

impl Win {
    fn pop_front(&mut self) {
        if let Some((_, Some(d))) = self.events.pop_front()
            && let Some(n) = self.distinct.get_mut(&d)
        {
            *n -= 1;
            if *n == 0 {
                self.distinct.remove(&d);
            }
        }
    }
    fn evict(&mut self, cutoff: i64) {
        while self.events.front().is_some_and(|(t, _)| *t < cutoff) {
            self.pop_front();
        }
    }
    fn push(&mut self, ts: i64, d: Option<String>, sample: Value) {
        if self.events.len() >= MAX_EVENTS {
            self.pop_front();
        }
        if let Some(d) = &d {
            *self.distinct.entry(d.clone()).or_default() += 1;
        }
        self.events.push_back((ts, d));
        if self.samples.len() >= KEEP_SAMPLES {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
    }
}

pub struct Engine<S: Sink> {
    rules: Arc<Vec<Rule>>,
    stats: Arc<Stats>,
    sink: S,
    windows: Vec<HashMap<String, Win>>,
}

impl<S: Sink> Engine<S> {
    pub fn new(rules: Arc<Vec<Rule>>, stats: Arc<Stats>, sink: S) -> Self {
        let windows = rules.iter().map(|_| HashMap::new()).collect();
        Engine {
            rules,
            stats,
            sink,
            windows,
        }
    }

    /// Switch to new rules. Partial counts are kept for rules that did not change.
    pub fn reload(&mut self, rules: Arc<Vec<Rule>>, stats: Arc<Stats>) {
        let json = |r: &Rule| serde_json::to_value(&r.spec).unwrap_or_default();
        let windows = rules
            .iter()
            .map(|r| {
                let i = self.rules.iter().position(|o| o.spec.id == r.spec.id)?;
                (json(r) == json(&self.rules[i])).then(|| std::mem::take(&mut self.windows[i]))
            })
            .map(Option::unwrap_or_default)
            .collect();
        self.rules = rules;
        self.stats = stats;
        self.windows = windows;
    }

    pub fn handle(&mut self, h: Hit) {
        let rule = &self.rules[h.rule];
        let st = &self.stats.rules[h.rule];
        st.matched.fetch_add(1, Ordering::Relaxed);

        if self.sink.bump(
            rule,
            &h.key,
            h.ts_ms,
            h.distinct.as_deref(),
            h.sample.clone(),
        ) {
            return;
        }
        let map = &mut self.windows[h.rule];
        if !map.contains_key(&h.key) && map.len() >= MAX_GROUPS {
            self.stats.groups_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let w = map.entry(h.key.clone()).or_default();
        w.newest = w.newest.max(h.ts_ms);
        let cutoff = w.newest - rule.window_ms;
        w.evict(cutoff);
        if h.ts_ms < cutoff {
            return; // too late for this window
        }
        let threshold = rule.spec.threshold;
        let fire = match rule.spec.kind {
            RuleKind::Threshold => {
                w.push(h.ts_ms, h.distinct.clone(), h.sample.clone());
                let n = if rule.spec.distinct.is_some() {
                    w.distinct.len()
                } else {
                    w.events.len()
                };
                n as u64 >= threshold
            }
            RuleKind::Sequence if h.first => {
                w.push(h.ts_ms, None, h.sample.clone());
                false
            }
            RuleKind::Sequence => {
                if (w.events.len() as u64) < threshold {
                    // The sequence was broken (e.g. a normal successful login): start over.
                    map.remove(&h.key);
                    return;
                }
                true
            }
        };
        if !fire {
            return;
        }
        let w = map.remove(&h.key).unwrap_or_default();
        let sequence = rule.spec.kind == RuleKind::Sequence;
        let mut samples: Vec<Value> = w.samples.into();
        if sequence {
            samples.push(h.sample);
        }
        let mut distinct_values: Vec<String> = w.distinct.into_keys().collect();
        distinct_values.sort();
        let trigger = Trigger {
            key: h.key,
            entity: h.entity,
            stream: h.stream,
            first_seen: w.events.front().map(|e| e.0).unwrap_or(h.ts_ms),
            last_seen: h.ts_ms.max(w.newest),
            count: w.events.len() as u64 + sequence as u64,
            distinct_values,
            samples,
        };
        st.fired.fetch_add(1, Ordering::Relaxed);
        st.last_fired_ms
            .store(chrono::Utc::now().timestamp_millis(), Ordering::Relaxed);
        self.sink.open(rule, trigger);
    }

    pub fn gc(&mut self, now: i64) {
        for (map, rule) in self.windows.iter_mut().zip(self.rules.iter()) {
            map.retain(|_, w| w.newest >= now - rule.window_ms);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::convert::Attrs;

    #[derive(Default)]
    struct Mock {
        open: Mutex<Vec<(String, Trigger)>>,
        live: Mutex<HashMap<(String, String), u64>>,
    }

    impl Sink for Arc<Mock> {
        fn bump(&self, rule: &Rule, key: &str, _: i64, _: Option<&str>, _: Value) -> bool {
            match self
                .live
                .lock()
                .unwrap()
                .get_mut(&(rule.spec.id.clone(), key.to_string()))
            {
                Some(n) => {
                    *n += 1;
                    true
                }
                None => false,
            }
        }
        fn open(&self, rule: &Rule, t: Trigger) {
            self.live
                .lock()
                .unwrap()
                .insert((rule.spec.id.clone(), t.key.clone()), t.count);
            self.open.lock().unwrap().push((rule.spec.id.clone(), t));
        }
    }

    fn setup() -> (Vec<Rule>, Engine<Arc<Mock>>, Arc<Mock>) {
        let rules: Vec<Rule> = rules::load(None, None).unwrap().rules;
        let stats = Arc::new(Stats {
            events: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            hits_dropped: AtomicU64::new(0),
            groups_dropped: AtomicU64::new(0),
            rules: rules.iter().map(|_| RuleStats::default()).collect(),
        });
        let mock = Arc::new(Mock::default());
        let rules2: Vec<Rule> = rules::load(None, None).unwrap().rules;
        (
            rules2,
            Engine::new(Arc::new(rules), stats, mock.clone()),
            mock,
        )
    }

    fn log(ts_s: i64, body: &str, attrs: &[(&str, &str)]) -> LogRow {
        LogRow {
            org: "default".into(),
            stream: "default".into(),
            timestamp: (ts_s * 1_000_000_000) as u64,
            observed_timestamp: 0,
            service: "auth-api".into(),
            severity_text: "WARN".into(),
            severity_number: 13,
            body: body.into(),
            trace_id: String::new(),
            span_id: String::new(),
            scope_name: String::new(),
            attributes: attrs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<Attrs>(),
            resource_attributes: Attrs::new(),
            retention_days: 30,
            template_id: 0,
        }
    }

    fn login(ts_s: i64, user: &str, ip: &str, ok: bool) -> LogRow {
        log(
            ts_s,
            "login",
            &[
                ("event.name", "auth.login"),
                ("event.outcome", if ok { "success" } else { "failure" }),
                ("user.id", user),
                ("source.ip", ip),
            ],
        )
    }

    const T0: i64 = 1_800_000_000;

    fn feed(rules: &[Rule], eng: &mut Engine<Arc<Mock>>, rows: &[LogRow]) {
        for r in rows {
            for h in hits_for(
                rules,
                &Event::from_log(r),
                Source::Logs,
                (T0 + 100_000) * 1000,
            ) {
                eng.handle(h);
            }
        }
    }

    fn fired(m: &Mock, id: &str) -> Vec<u64> {
        m.open
            .lock()
            .unwrap()
            .iter()
            .filter(|(r, _)| r == id)
            .map(|(_, t)| t.count)
            .collect()
    }

    #[test]
    fn bruteforce_fires_once_then_updates() {
        let (rules, mut eng, m) = setup();
        let rows: Vec<_> = (0..40)
            .map(|i| login(T0 + i, "alice", "185.220.101.7", false))
            .collect();
        feed(&rules, &mut eng, &rows);
        assert_eq!(fired(&m, "auth.bruteforce"), vec![20]);
        assert_eq!(
            m.live.lock().unwrap()[&(
                "auth.bruteforce".to_string(),
                "185.220.101.7\u{1f}alice".to_string()
            )],
            40
        );
    }

    #[test]
    fn reload_keeps_counts_of_unchanged_rules() {
        let (rules, mut eng, m) = setup();
        let rows: Vec<_> = (0..15).map(|i| login(T0 + i, "alice", "185.220.101.7", false)).collect();
        feed(&rules, &mut eng, &rows);
        // Reload in another order, with one rule changed.
        let mut next: Vec<Rule> = rules::load(None, None).unwrap().rules;
        next.reverse();
        let i = next.iter().position(|r| r.spec.id == "auth.bruteforce_success").unwrap();
        let mut changed = next[i].spec.clone();
        changed.threshold = 5;
        next[i] = Rule::compile(changed).unwrap();
        let set = RuleSet::new(next, None);
        eng.reload(set.rules.clone(), set.stats.clone());
        let mut rows: Vec<_> = (15..20).map(|i| login(T0 + i, "alice", "185.220.101.7", false)).collect();
        rows.pop();
        feed(&set.rules, &mut eng, &rows);
        assert!(fired(&m, "auth.bruteforce").is_empty());
        feed(&set.rules, &mut eng, &[login(T0 + 19, "alice", "185.220.101.7", false)]);
        assert_eq!(fired(&m, "auth.bruteforce"), vec![20], "unchanged rule kept its window");
        feed(&set.rules, &mut eng, &[login(T0 + 20, "alice", "185.220.101.7", true)]);
        assert_eq!(fired(&m, "auth.bruteforce_success"), vec![6], "changed rule started over");
    }

    #[test]
    fn slow_failures_do_not_fire() {
        let (rules, mut eng, m) = setup();
        // 30 failures, one every 20s: never 20 within 5 minutes.
        let rows: Vec<_> = (0..30)
            .map(|i| login(T0 + i * 20, "bob", "10.0.0.1", false))
            .collect();
        feed(&rules, &mut eng, &rows);
        assert!(fired(&m, "auth.bruteforce").is_empty());
    }

    #[test]
    fn success_after_bruteforce() {
        let (rules, mut eng, m) = setup();
        let mut rows: Vec<_> = (0..12)
            .map(|i| login(T0 + i, "carol", "1.2.3.4", false))
            .collect();
        rows.push(login(T0 + 13, "carol", "1.2.3.4", true));
        // A normal user: one typo then success.
        rows.push(login(T0 + 14, "dave", "10.0.0.2", false));
        rows.push(login(T0 + 15, "dave", "10.0.0.2", true));
        feed(&rules, &mut eng, &rows);
        assert_eq!(fired(&m, "auth.bruteforce_success"), vec![13]);
    }

    #[test]
    fn password_spray_counts_distinct_users() {
        let (rules, mut eng, m) = setup();
        let rows: Vec<_> = (0..15)
            .map(|i| login(T0 + i, &format!("user{i}"), "45.155.205.9", false))
            .collect();
        feed(&rules, &mut eng, &rows);
        let t = m.open.lock().unwrap();
        let spray: Vec<_> = t
            .iter()
            .filter(|(r, _)| r == "auth.password_spray")
            .collect();
        assert_eq!(spray.len(), 1);
        assert_eq!(spray[0].1.distinct_values.len(), 10);
        // Many failures for the same user don't count as a spray.
        drop(t);
        let (rules, mut eng, m) = setup();
        let rows: Vec<_> = (0..15)
            .map(|i| login(T0 + i, "erin", "45.155.205.10", false))
            .collect();
        feed(&rules, &mut eng, &rows);
        assert!(fired(&m, "auth.password_spray").is_empty());
    }

    #[test]
    fn sqli_and_traversal() {
        let (rules, mut eng, m) = setup();
        let rows = vec![
            log(
                T0,
                "GET /api/products",
                &[
                    ("url.query", "id=' OR '1'='1"),
                    ("client.address", "89.248.165.3"),
                ],
            ),
            log(
                T0 + 1,
                "GET",
                &[
                    ("url.query", "id=1 UNION SELECT password FROM users"),
                    ("client.address", "89.248.165.3"),
                ],
            ),
            log(
                T0 + 2,
                "GET",
                &[
                    ("url.query", "file=../../etc/passwd"),
                    ("client.address", "89.248.165.3"),
                ],
            ),
            log(
                T0 + 3,
                "GET",
                &[
                    ("url.query", "q=union station&page=2"),
                    ("client.address", "10.0.0.3"),
                ],
            ),
        ];
        feed(&rules, &mut eng, &rows);
        assert_eq!(fired(&m, "web.sqli"), vec![1]);
        assert_eq!(fired(&m, "web.path_traversal"), vec![1]);
        let t = m.open.lock().unwrap();
        let (_, sqli) = t.iter().find(|(r, _)| r == "web.sqli").unwrap();
        assert_eq!(sqli.entity["client.address|source.ip"], "89.248.165.3");
    }

    #[test]
    fn sdk_event_rules() {
        let (rules, mut eng, m) = setup();
        let mut rows: Vec<_> = (0..5)
            .map(|i| log(T0 + i, "mfa failed", &[("event.name", "auth.mfa"), ("event.outcome", "failure"), ("user.id", "alice")]))
            .collect();
        rows.push(log(
            T0 + 6,
            "root granted admin to mallory",
            &[("event.name", "auth.permission_change"), ("event.action", "grant"), ("auth.permission", "org:Admin"), ("user.id", "root"), ("user.target.id", "mallory")],
        ));
        rows.push(log(
            T0 + 7,
            "root granted viewer to bob",
            &[("event.name", "auth.permission_change"), ("event.action", "grant"), ("auth.permission", "viewer"), ("user.id", "root"), ("user.target.id", "bob")],
        ));
        feed(&rules, &mut eng, &rows);
        assert_eq!(fired(&m, "auth.mfa_bruteforce"), vec![5]);
        assert_eq!(fired(&m, "auth.admin_grant"), vec![1]);
    }

    #[test]
    fn url_encoded_payloads() {
        let (rules, mut eng, m) = setup();
        let rows = vec![
            log(T0, "GET /api/products", &[("url.query", "id=1%27%20OR%20%271%27%3D%271"), ("client.address", "45.9.20.1")]),
            log(T0 + 1, "GET /files", &[("url.query", "f=..%2F..%2Fetc%2Fpasswd"), ("client.address", "45.9.20.1")]),
            // An encoded but harmless query must stay quiet.
            log(T0 + 2, "GET /search", &[("url.query", "q=union+station&page=2"), ("client.address", "10.0.0.3")]),
        ];
        feed(&rules, &mut eng, &rows);
        assert_eq!(fired(&m, "web.sqli"), vec![1]);
        assert_eq!(fired(&m, "web.path_traversal"), vec![1]);
    }

    #[test]
    fn numeric_and_list_conditions() {
        let (rules, mut eng, m) = setup();
        let rows: Vec<_> = (0..30)
            .map(|i| {
                log(
                    T0 + i,
                    "x",
                    &[
                        (
                            "http.response.status_code",
                            if i % 2 == 0 { "401" } else { "403" },
                        ),
                        ("source.ip", "5.6.7.8"),
                    ],
                )
            })
            .collect();
        feed(&rules, &mut eng, &rows);
        assert_eq!(fired(&m, "web.auth_errors"), vec![30]);
    }

    #[test]
    fn rejects_bad_rules() {
        let bad = r#"rules: [{id: x, name: x, severity: high, match: {a: {regex: "("}}}]"#;
        let f: rules::RuleFile = serde_yaml_ng::from_str(bad).unwrap();
        assert!(Rule::compile(f.rules.into_iter().next().unwrap()).is_err());
        let seq = r#"rules: [{id: y, name: y, severity: low, type: sequence, match: {a: b}}]"#;
        let f: rules::RuleFile = serde_yaml_ng::from_str(seq).unwrap();
        assert!(Rule::compile(f.rules.into_iter().next().unwrap()).is_err());
    }
}
