//! Rule lab: replays stored logs or spans through the detection engine to
//! show what a rule would have found. It runs the same matching, windows and
//! finding updates as live detection, on one rule, and writes nothing.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    sync::{Arc, Mutex, atomic::AtomicU64},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Semaphore, watch};

use super::{
    Engine, RuleStats, Sink, Stats,
    findings::{ACTIVE_FOR_MS, Finding, Trigger},
    hits_for,
    rules::{CondSpec, Event, GroupSpec, Rule, RuleKind, RuleSpec, Source, stored_fields},
};
use crate::{ch::ClickHouse, convert::Attrs};

/// Rows per query, so ClickHouse never sorts the whole range at once.
const SLICE_ROWS: u64 = 200_000;
/// Rows handed to the engine at a time.
const CHUNK: usize = 5_000;
/// Findings returned with their details, and the most that are counted.
const SHOW_FINDINGS: usize = 100;
const MAX_FINDINGS: usize = 50_000;
/// Finished tests kept for the UI to read.
const KEEP_JOBS: usize = 20;
const MAX_RANGE_MS: i64 = 90 * 86_400_000;
const DAY_MS: f64 = 86_400_000.0;

#[derive(Clone, Copy)]
pub struct Limits {
    pub max_rows: u64,
    pub max_time: Duration,
}

impl Limits {
    pub fn from_env() -> Self {
        let n = |k: &str, d: u64| std::env::var(k).ok().and_then(|v| v.parse().ok()).filter(|n| *n > 0).unwrap_or(d);
        Limits {
            max_rows: n("TRACELUME_RULE_TEST_MAX_ROWS", 5_000_000),
            max_time: Duration::from_secs(n("TRACELUME_RULE_TEST_MAX_SECONDS", 120)),
        }
    }
}

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Running,
    Done,
    Cancelled,
    Error,
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq)]
pub struct Bucket {
    pub t: i64,
    pub matches: u64,
    pub findings: u64,
}

#[derive(Serialize, Clone, Debug)]
pub struct Report {
    pub id: String,
    pub status: Status,
    pub error: String,
    pub rule_id: String,
    /// The time range asked for, and the part that was replayed.
    pub range: [i64; 2],
    pub covered: [i64; 2],
    /// Why less than the whole range was replayed. Empty if all of it was.
    pub limited: String,
    /// Stored rows in the covered range that could match, and how many were replayed.
    pub total: u64,
    pub scanned: u64,
    pub matches: u64,
    pub findings_total: u64,
    /// Findings per day over the covered range.
    pub per_day: f64,
    /// quiet, moderate, noisy or very_noisy.
    pub noise: &'static str,
    pub step_ms: i64,
    pub buckets: Vec<Bucket>,
    /// The first findings the rule would have opened.
    pub findings: Vec<Finding>,
    /// The first matching events, whether or not they led to a finding.
    pub samples: Vec<Value>,
    pub took_ms: u64,
}

struct Job {
    rx: watch::Receiver<Report>,
    stop: watch::Sender<bool>,
}

pub struct Lab {
    ch: ClickHouse,
    org: String,
    limits: Limits,
    jobs: Mutex<VecDeque<(String, Job)>>,
    slots: Semaphore,
}

impl Lab {
    pub fn new(ch: ClickHouse, org: &str) -> Arc<Self> {
        Arc::new(Lab {
            ch,
            org: org.into(),
            limits: Limits::from_env(),
            jobs: Mutex::new(VecDeque::new()),
            slots: Semaphore::new(2),
        })
    }

    /// Start a test in the background and return its id.
    pub fn start(self: &Arc<Self>, spec: RuleSpec, start: i64, end: i64) -> Result<String> {
        let rule = Rule::compile(spec)?;
        let now = chrono::Utc::now().timestamp_millis();
        let end = end.min(now);
        if end <= start {
            bail!("the time range is empty");
        }
        if end - start > MAX_RANGE_MS {
            bail!("the time range is longer than 90 days");
        }
        let id = uuid::Uuid::new_v4().to_string();
        let step_ms = step(end - start);
        let first = start.div_euclid(step_ms) * step_ms;
        let report = Report {
            id: id.clone(),
            status: Status::Running,
            error: String::new(),
            rule_id: rule.spec.id.clone(),
            range: [start, end],
            covered: [start, end],
            limited: String::new(),
            total: 0,
            scanned: 0,
            matches: 0,
            findings_total: 0,
            per_day: 0.0,
            noise: "quiet",
            step_ms,
            buckets: (0..=(end - first) / step_ms).map(|i| Bucket { t: first + i * step_ms, matches: 0, findings: 0 }).collect(),
            findings: vec![],
            samples: vec![],
            took_ms: 0,
        };
        let (tx, rx) = watch::channel(report);
        let (stop, stopped) = watch::channel(false);
        {
            let mut jobs = self.jobs.lock().unwrap();
            let running = jobs.iter().filter(|(_, j)| j.rx.borrow().status == Status::Running).count();
            if running >= KEEP_JOBS {
                bail!("too many rule tests are running; wait for one to finish");
            }
            while jobs.len() >= KEEP_JOBS {
                let Some(i) = jobs.iter().position(|(_, j)| j.rx.borrow().status != Status::Running) else { break };
                jobs.remove(i);
            }
            jobs.push_back((id.clone(), Job { rx, stop }));
        }
        tokio::spawn(self.clone().run(Arc::new(vec![rule]), tx, stopped));
        Ok(id)
    }

    pub fn get(&self, id: &str) -> Option<Report> {
        let jobs = self.jobs.lock().unwrap();
        jobs.iter().find(|(i, _)| i == id).map(|(_, j)| j.rx.borrow().clone())
    }

    pub fn cancel(&self, id: &str) -> bool {
        let jobs = self.jobs.lock().unwrap();
        jobs.iter().find(|(i, _)| i == id).is_some_and(|(_, j)| j.stop.send(true).is_ok())
    }

    /// Run a test and wait for its result. Dropping the future cancels it.
    pub async fn run_to_end(self: &Arc<Self>, spec: RuleSpec, start: i64, end: i64) -> Result<Report> {
        struct Cancel<'a>(&'a Lab, String);
        impl Drop for Cancel<'_> {
            fn drop(&mut self) {
                self.0.cancel(&self.1);
            }
        }
        let id = self.start(spec, start, end)?;
        let guard = Cancel(self, id.clone());
        let mut rx = {
            let jobs = self.jobs.lock().unwrap();
            jobs.iter().find(|(i, _)| *i == id).map(|(_, j)| j.rx.clone()).context("the test was dropped")?
        };
        let r = rx.wait_for(|r| r.status != Status::Running).await.context("the test stopped unexpectedly")?.clone();
        drop(guard);
        Ok(r)
    }

    async fn run(self: Arc<Self>, rules: Arc<Vec<Rule>>, tx: watch::Sender<Report>, mut stopped: watch::Receiver<bool>) {
        let began = Instant::now();
        let result = tokio::select! {
            r = async {
                let _slot = self.slots.acquire().await?;
                self.replay(rules, &tx).await
            } => r.map(|_| Status::Done),
            _ = stopped.wait_for(|s| *s) => Ok(Status::Cancelled),
        };
        tx.send_modify(|r| {
            r.took_ms = began.elapsed().as_millis() as u64;
            match result {
                Ok(s) => r.status = s,
                Err(e) => {
                    r.status = Status::Error;
                    r.error = format!("{e:#}");
                }
            }
        });
    }

    async fn replay(&self, rules: Arc<Vec<Rule>>, tx: &watch::Sender<Report>) -> Result<()> {
        let began = Instant::now();
        let [start, end] = tx.borrow().range;
        let spec = &rules[0].spec;
        let (filter, mut params) = prefilter(spec);
        params.push(("org".into(), self.org.clone()));
        let (table, cols) = match spec.source {
            Source::Logs => ("logs", "severity_text AS severity, body, '' AS status"),
            Source::Spans => ("spans", "'' AS severity, name AS body, status_code AS status"),
        };
        let scope = format!(
            "FROM {table} WHERE org = {{org:String}} AND timestamp >= fromUnixTimestamp64Milli({{start:Int64}}) \
             AND timestamp < fromUnixTimestamp64Milli({{end:Int64}}) AND ({filter})"
        );

        // Count first: it shows progress and tells how to cut the range up.
        let slot = ((end - start) / 2000).max(1000);
        let mut p = params.clone();
        p.extend([("start".into(), start.to_string()), ("end".into(), (end + 1).to_string())]);
        let r = self
            .ch
            .query(
                &format!("SELECT intDiv(toUnixTimestamp64Milli(timestamp) - {{start:Int64}}, {slot}) AS s, count() AS c {scope} GROUP BY s ORDER BY s"),
                &p,
                true,
                10_000,
            )
            .await
            .context("counting the stored events")?;
        let num = |v: Option<&Value>| v.and_then(Value::as_i64).unwrap_or(0);
        let counts: Vec<(i64, u64)> = r.rows.iter().map(|r| (num(r.get("s")), num(r.get("c")) as u64)).collect();
        let (slices, from) = plan(&counts, self.limits.max_rows);
        let total: u64 = slices.iter().map(|s| s.2).sum();
        tx.send_modify(|r| {
            r.total = total;
            if from > 0 {
                r.covered[0] = start + from * slot;
                r.limited = format!("The range holds more events than one test may read ({}), so only the newest part was tested.", self.limits.max_rows);
            }
        });

        let mut player = Player::new(rules, tx.borrow().clone());
        for (a, b, _) in slices {
            let (a, b) = (start + a * slot, (start + b * slot).min(end + 1));
            let mut p = params.clone();
            p.extend([("start".into(), a.to_string()), ("end".into(), b.to_string())]);
            let sql = format!(
                "SELECT toUnixTimestamp64Milli(timestamp) AS ts_ms, stream, service, trace_id, {cols}, attributes, resource_attributes \
                 {scope} ORDER BY timestamp"
            );
            let mut rows = std::pin::pin!(self.ch.stream_lines(&sql, &p).await?.ready_chunks(64));
            let mut batch: Vec<Vec<u8>> = vec![];
            loop {
                let next = rows.next().await;
                let last = next.is_none();
                for l in next.into_iter().flatten() {
                    batch.extend(l?);
                }
                if batch.len() < CHUNK && !last {
                    continue;
                }
                let lines = std::mem::take(&mut batch);
                // Matching is CPU work; keep it off the threads that serve ingest.
                player = tokio::task::spawn_blocking(move || player.feed(&lines).map(|_| player)).await??;
                let mut why = String::new();
                if began.elapsed() > self.limits.max_time {
                    why = format!("Stopped after {} seconds, the limit for one test.", self.limits.max_time.as_secs());
                } else if player.sink.lock().unwrap().all.len() >= MAX_FINDINGS {
                    why = format!("Stopped after {MAX_FINDINGS} findings.");
                }
                let cut = !why.is_empty();
                tx.send_modify(|r| player.report(r, cut.then_some(why)));
                if cut {
                    return Ok(());
                }
                if last {
                    break;
                }
            }
        }
        tx.send_modify(|r| player.report(r, None));
        Ok(())
    }
}

/// Group time slots into queries of about `SLICE_ROWS`, newest `max` rows
/// only. Returns `(first slot, end slot, rows)` and the first slot covered.
fn plan(counts: &[(i64, u64)], max: u64) -> (Vec<(i64, i64, u64)>, i64) {
    let (mut sum, mut skip) = (0u64, 0);
    for (i, (_, c)) in counts.iter().enumerate().rev() {
        sum += c;
        // Always test at least the newest slot.
        if sum > max && i + 1 < counts.len() {
            skip = i + 1;
            break;
        }
    }
    let mut out: Vec<(i64, i64, u64)> = vec![];
    for (s, c) in &counts[skip..] {
        match out.last_mut() {
            Some(l) if l.2 + c <= SLICE_ROWS => (l.1, l.2) = (s + 1, l.2 + c),
            _ => out.push((*s, s + 1, *c)),
        }
    }
    (out, if skip > 0 { counts[skip].0 } else { 0 })
}

/// A round bucket size giving about 60 buckets.
fn step(span_ms: i64) -> i64 {
    const NICE: &[i64] = &[1, 5, 10, 30, 60, 300, 600, 1800, 3600, 7200, 21600, 43200, 86400, 172800];
    NICE.iter().map(|s| s * 1000).find(|s| span_ms / s <= 60).unwrap_or(172_800_000)
}

fn noise(per_day: f64) -> &'static str {
    match per_day {
        n if n <= 2.0 => "quiet",
        n if n <= 10.0 => "moderate",
        n if n <= 50.0 => "noisy",
        _ => "very_noisy",
    }
}

// ---------------- replay ----------------

#[derive(Deserialize)]
struct StoredRow {
    ts_ms: i64,
    stream: String,
    service: String,
    trace_id: String,
    severity: String,
    body: String,
    status: String,
    attributes: Attrs,
    resource_attributes: Attrs,
}

/// Findings kept in memory, updated the way the finding store does it.
#[derive(Default)]
struct Found {
    all: Vec<Finding>,
    live: HashMap<String, usize>,
}

impl Sink for Arc<Mutex<Found>> {
    fn bump(&self, rule: &Rule, key: &str, ts_ms: i64, distinct: Option<&str>, sample: Value) -> bool {
        let mut g = self.lock().unwrap();
        let Some(&i) = g.live.get(key) else { return false };
        let f = &mut g.all[i];
        // The store also forgets findings that have been quiet for a day.
        if !f.accepts(rule, ts_ms) || ts_ms - f.last_seen > ACTIVE_FOR_MS {
            g.live.remove(key);
            return false;
        }
        f.absorb(ts_ms, distinct, || sample);
        // Only the first ones are shown, so don't hold samples for the rest.
        if i >= SHOW_FINDINGS {
            f.samples.clear();
        }
        true
    }

    fn open(&self, rule: &Rule, t: Trigger) {
        let mut g = self.lock().unwrap();
        let (key, at) = (t.key.clone(), t.last_seen);
        let mut f = Finding::from_trigger("", rule, t, at);
        if g.all.len() >= SHOW_FINDINGS {
            f.samples.clear();
        }
        let i = g.all.len();
        g.live.insert(key, i);
        g.all.push(f);
    }
}

struct Player {
    rules: Arc<Vec<Rule>>,
    engine: Engine<Arc<Mutex<Found>>>,
    sink: Arc<Mutex<Found>>,
    out: Report,
    last_gc: i64,
    newest: i64,
}

impl Player {
    fn new(rules: Arc<Vec<Rule>>, out: Report) -> Self {
        let stats = Arc::new(Stats {
            events: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            hits_dropped: AtomicU64::new(0),
            groups_dropped: AtomicU64::new(0),
            rules: rules.iter().map(|_| RuleStats::default()).collect(),
        });
        let sink = Arc::new(Mutex::new(Found::default()));
        Player { engine: Engine::new(rules.clone(), stats, sink.clone()), rules, sink, newest: 0, last_gc: 0, out }
    }

    fn feed(&mut self, lines: &[Vec<u8>]) -> Result<()> {
        for l in lines {
            let r: StoredRow = serde_json::from_slice(l).context("reading a stored event")?;
            self.event(&Event {
                ts_ms: r.ts_ms,
                stream: &r.stream,
                service: &r.service,
                severity: &r.severity,
                body: &r.body,
                trace_id: &r.trace_id,
                status: &r.status,
                attributes: &r.attributes,
                resource: &r.resource_attributes,
            });
        }
        Ok(())
    }

    fn event(&mut self, e: &Event) {
        self.out.scanned += 1;
        self.newest = self.newest.max(e.ts_ms);
        let first = self.out.buckets[0].t;
        let at = |t: i64| ((t - first).max(0) / self.out.step_ms) as usize;
        for h in hits_for(&self.rules, e, self.rules[0].spec.source, e.ts_ms) {
            self.out.matches += 1;
            let i = at(e.ts_ms).min(self.out.buckets.len() - 1);
            self.out.buckets[i].matches += 1;
            if self.out.samples.len() < 10 {
                self.out.samples.push(e.sample());
            }
            self.engine.handle(h);
        }
        // The live engine drops stale windows every 30 seconds.
        if e.ts_ms - self.last_gc > 30_000 {
            self.last_gc = e.ts_ms;
            self.engine.gc(e.ts_ms);
        }
    }

    /// Write what is known so far into the shared report. `cut` says why the
    /// replay stopped early, if it did.
    fn report(&self, r: &mut Report, cut: Option<String>) {
        if let Some(why) = cut {
            r.covered[1] = self.newest.max(r.covered[0]);
            r.limited = why;
        }
        let g = self.sink.lock().unwrap();
        r.scanned = self.out.scanned;
        r.matches = self.out.matches;
        r.samples = self.out.samples.clone();
        r.buckets = self.out.buckets.clone();
        for f in &g.all {
            // created_at is the time of the event that opened the finding.
            let i = ((f.created_at - r.buckets[0].t).max(0) / r.step_ms) as usize;
            if let Some(b) = r.buckets.get_mut(i) {
                b.findings += 1;
            }
        }
        r.findings_total = g.all.len() as u64;
        r.findings = g.all.iter().take(SHOW_FINDINGS).cloned().collect();
        let until = if r.covered[1] < r.range[1] || self.out.scanned >= r.total { r.covered[1] } else { self.newest };
        r.per_day = r.findings_total as f64 * DAY_MS / (until - r.covered[0]).max(60_000) as f64;
        r.noise = noise(r.per_day);
    }
}

// ---------------- prefilter ----------------

/// SQL that is true for every row the rule could match (and for others: the
/// engine decides). It spares reading rows that lack the fields.
fn prefilter(s: &RuleSpec) -> (String, Vec<(String, String)>) {
    let mut p = Params(vec![], s.source);
    let mut first = vec![p.conds(&s.match_all)];
    if !s.match_any.is_empty() {
        first.push(s.match_any.iter().map(|m| p.conds(m)).reduce(or).flatten());
    }
    if let Some(g) = &s.where_ {
        first.push(p.group(g));
    }
    let first = all(first);
    let sql = if s.kind == RuleKind::Threshold {
        first
    } else if s.kind == RuleKind::Sequence {
        let then = s.then.as_ref().and_then(|t| p.conds(t));
        or(first, then)
    } else {
        None
    };
    (sql.unwrap_or_else(|| "1".into()), p.0)
}

/// `None` means "no restriction".
type Sql = Option<String>;

fn all(v: Vec<Sql>) -> Sql {
    let v: Vec<String> = v.into_iter().flatten().collect();
    (!v.is_empty()).then(|| format!("({})", v.join(" AND ")))
}

fn or(a: Sql, b: Sql) -> Sql {
    Some(format!("({} OR {})", a?, b?))
}

struct Params(Vec<(String, String)>, Source);

impl Params {
    fn bind(&mut self, v: &str) -> String {
        let n = format!("f{}", self.0.len());
        // ClickHouse reads parameters as escaped text.
        let v = v.replace('\\', "\\\\").replace('\t', "\\t").replace('\n', "\\n");
        self.0.push((n.clone(), v));
        format!("{{{n}:String}}")
    }

    fn conds(&mut self, m: &BTreeMap<String, CondSpec>) -> Sql {
        let v = m.iter().map(|(f, c)| self.cond(f, c)).collect();
        all(v)
    }

    fn group(&mut self, g: &GroupSpec) -> Sql {
        let mut v = vec![self.conds(&g.match_all)];
        v.extend(g.all.iter().map(|g| self.group(g)).collect::<Vec<_>>());
        if !g.any.is_empty() {
            v.push(g.any.iter().map(|g| self.group(g)).collect::<Vec<_>>().into_iter().reduce(or).flatten());
        }
        // Nothing can be said about `not`.
        all(v)
    }

    fn cond(&mut self, field: &str, c: &CondSpec) -> Sql {
        let names: Vec<&str> = field.split('|').map(str::trim).flat_map(stored_fields).collect();
        let values = match c {
            CondSpec::Eq(v) => Some(vec![v.text()]),
            CondSpec::AnyOf(v) => Some(v.iter().map(|v| v.text()).collect()),
            CondSpec::Ops(o) => {
                let needs_value = o.eq.is_some()
                    || o.one_of.is_some()
                    || o.contains.is_some()
                    || o.startswith.is_some()
                    || o.endswith.is_some()
                    || o.cidr.is_some()
                    || o.regex.is_some()
                    || o.exists == Some(true)
                    || o.gt.or(o.gte).or(o.lt).or(o.lte).is_some();
                if !needs_value {
                    return None;
                }
                // Looser than the operator: the field only has to be there.
                None
            }
        };
        let mut v = vec![];
        for n in names {
            let logs = self.1 == Source::Logs;
            // The columns behind `Event::get`.
            let col = match n {
                "body" | "message" | "name" => Some(if logs { "body" } else { "name" }),
                "service" | "service.name" => Some("service"),
                "severity" | "level" => Some(if logs { "severity_text" } else { "''" }),
                "stream" => Some("stream"),
                "trace_id" => Some("trace_id"),
                "status" => Some(if logs { "''" } else { "status_code" }),
                _ => None,
            };
            let is = |p: &mut Self, e: &str| {
                values.as_ref().map(|vs: &Vec<String>| {
                    let vs: Vec<String> = vs.iter().map(|v| p.bind(v)).collect();
                    if vs.is_empty() { "0".to_string() } else { format!("{e} IN ({})", vs.join(", ")) }
                })
            };
            v.push(match col {
                Some(c) => is(self, c).unwrap_or_else(|| format!("{c} != ''")),
                None => {
                    let k = self.bind(n);
                    let has = format!("(mapContains(attributes, {k}) OR mapContains(resource_attributes, {k}))");
                    match is(self, &format!("attributes[{k}]")) {
                        Some(a) => {
                            let r = is(self, &format!("resource_attributes[{k}]")).unwrap_or_default();
                            format!("({has} AND ({a} OR {r}))")
                        }
                        None => has,
                    }
                }
            });
        }
        Some(format!("({})", v.join(" OR ")))
    }
}

impl Report {
    /// A short version for the AI agent.
    pub fn summary(&self) -> Value {
        json!({
            "status": self.status,
            "error": self.error,
            "covered": self.covered.map(|t| chrono::DateTime::from_timestamp_millis(t).map(|t| t.to_rfc3339()).unwrap_or_default()),
            "limited": self.limited,
            "events_checked": self.scanned,
            "matching_events": self.matches,
            "findings": self.findings_total,
            "findings_per_day": (self.per_day * 10.0).round() / 10.0,
            "noise": self.noise,
            "first_findings": self.findings.iter().take(10).map(|f| json!({
                "title": f.title, "entity": f.entity, "events": f.count, "distinct": f.distinct_values.iter().take(10).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "sample_events": self.samples.iter().take(3).collect::<Vec<_>>(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{super::rules::parse_one, *};

    fn spec(y: &str) -> RuleSpec {
        parse_one(&format!("id: t\nname: T\nseverity: low\n{y}")).unwrap()
    }

    #[test]
    fn plans_newest_rows_in_slices() {
        assert_eq!(plan(&[], 10), (vec![], 0));
        assert_eq!(plan(&[(0, 5), (3, 5)], 10), (vec![(0, 4, 10)], 0), "gaps hold no rows");
        assert_eq!(plan(&[(0, 5), (3, 5), (9, 5)], 10), (vec![(3, 10, 10)], 3));
        assert_eq!(plan(&[(1, 5), (2, 50)], 10), (vec![(2, 3, 50)], 2), "the newest slot is always tested");
        let big = SLICE_ROWS - 1;
        assert_eq!(plan(&[(0, big), (1, big)], u64::MAX).0, [(0, 1, big), (1, 2, big)]);
    }

    #[test]
    fn buckets_are_round() {
        assert_eq!(step(3_600_000), 60_000);
        assert_eq!(step(86_400_000), 1_800_000);
        assert!(MAX_RANGE_MS / step(MAX_RANGE_MS) <= 60);
    }

    #[test]
    fn prefilter_only_skips_rows_that_cannot_match() {
        let (sql, p) = prefilter(&spec("match: {a: \"x\\ty\", b: {contains: z}, c: {ne: q}, d: {exists: false}, body: {contains: z}}"));
        assert!(sql.contains("attributes[{f0:String}] IN ({f1:String})") && sql.contains("body != ''"), "{sql}");
        let names: Vec<&str> = p.iter().map(|(_, v)| v.as_str()).collect();
        assert_eq!(names, ["a", "x\\ty", "x\\ty", "b"], "c and d also match rows without the field");
        assert_eq!(prefilter(&spec("match: {d: {exists: false}}")).0, "1");
        assert_eq!(prefilter(&spec("match_any: [{a: x}, {d: {exists: false}}]")).0, "1", "one open branch opens all");
        let (_, p) = prefilter(&spec("match: {url.path_and_query: {contains: x}}"));
        assert!(p.iter().any(|(_, v)| v == "url.path") && !p.iter().any(|(_, v)| v == "url.path_and_query"));
        assert!(prefilter(&spec("type: sequence\nmatch: {a: x}\nthreshold: 2\nwindow: 1m\nthen: {b: y}")).0.contains(" OR "));
        let evil = prefilter(&spec("match: {\"a') OR 1=1 --\": x}"));
        assert!(!evil.0.contains("1=1"), "fields are bound, not pasted");
    }

    fn play(y: &str, rows: &[Value]) -> Report {
        let rules = Arc::new(vec![Rule::compile(spec(y)).unwrap()]);
        let out = Report {
            id: String::new(),
            status: Status::Running,
            error: String::new(),
            rule_id: "t".into(),
            range: [0, 3_600_000],
            covered: [0, 3_600_000],
            limited: String::new(),
            total: rows.len() as u64,
            scanned: 0,
            matches: 0,
            findings_total: 0,
            per_day: 0.0,
            noise: "quiet",
            step_ms: 60_000,
            buckets: (0..=60).map(|i| Bucket { t: i * 60_000, matches: 0, findings: 0 }).collect(),
            findings: vec![],
            samples: vec![],
            took_ms: 0,
        };
        let mut p = Player::new(rules, out.clone());
        let lines: Vec<Vec<u8>> = rows.iter().map(|r| r.to_string().into_bytes()).collect();
        p.feed(&lines).unwrap();
        let mut r = out;
        p.report(&mut r, None);
        r
    }

    fn row(ts: i64, ip: &str) -> Value {
        json!({"ts_ms": ts, "stream": "default", "service": "s", "trace_id": "", "severity": "INFO", "body": "b", "status": "",
               "attributes": {"ip": ip, "k": "bad"}, "resource_attributes": {}})
    }

    #[test]
    fn replays_windows_and_groups_findings() {
        let y = "match: {k: bad}\ngroup_by: [ip]\nthreshold: 3\nwindow: 1m";
        // One address crosses the threshold and goes on; another is too slow.
        let mut rows: Vec<Value> = (0..6).map(|i| row(120_000 + i * 1000, "a")).collect();
        rows.extend((0..5).map(|i| row(200_000 + i * 50_000, "b")));
        let r = play(y, &rows);
        assert_eq!((r.scanned, r.matches, r.findings_total), (11, 11, 1));
        assert_eq!((r.findings[0].count, r.findings[0].first_seen), (6, 120_000), "later events update the open finding");
        assert_eq!((r.buckets[2].matches, r.buckets[2].findings), (6, 1));
        assert_eq!((r.per_day, r.noise), (24.0, "noisy"));
        assert_eq!(play(y, &[]).findings_total, 0);
    }
}
