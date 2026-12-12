//! Scheduled hunts: searches that run on a timer over a longer window than
//! streaming rules can hold (low-and-slow activity, joins across events,
//! AI-driven reviews). Results become findings.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tracing::{info, warn};

use crate::{
    agent::Agent,
    ch::ClickHouse,
    detect::{
        findings::{FindingStore, Report, severity_rank},
        rules::{HuntSpec, parse_duration},
    },
    query_lang::{self, Target},
};

const MAX_RESULTS: usize = 200;

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct HuntRun {
    pub hunt_id: String,
    pub started_at: i64,
    pub finished_at: i64,
    /// ok, error
    pub status: String,
    pub range: [i64; 2],
    pub results: usize,
    pub findings_opened: usize,
    pub findings_updated: usize,
    pub error: String,
    /// AI hunts: the agent's summary.
    pub summary: String,
    pub cost_usd: f64,
    /// The first few results, for display.
    pub preview: Vec<Value>,
    /// "schedule" or "manual"
    pub trigger: String,
}

#[derive(Default)]
struct State {
    next_run: HashMap<String, i64>,
    last: HashMap<String, HuntRun>,
    running: HashSet<String>,
}

/// One result before it becomes a finding.
struct Hit {
    entity: BTreeMap<String, String>,
    count: u64,
    first: i64,
    last: i64,
    samples: Vec<Value>,
    title: Option<String>,
    severity: Option<String>,
    description: Option<String>,
}

pub struct Hunter {
    specs: Vec<HuntSpec>,
    ch: ClickHouse,
    org: String,
    findings: Arc<FindingStore>,
    agent: Arc<Agent>,
    st: Mutex<State>,
}

fn every_ms(h: &HuntSpec) -> i64 {
    parse_duration(&h.every).map(|d| d.as_millis() as i64).unwrap_or(3_600_000)
}

fn lookback_ms(h: &HuntSpec) -> i64 {
    h.lookback.as_deref().and_then(|l| parse_duration(l).ok()).map(|d| d.as_millis() as i64).unwrap_or_else(|| every_ms(h))
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

impl Hunter {
    pub async fn start(specs: Vec<HuntSpec>, ch: ClickHouse, org: &str, findings: Arc<FindingStore>, agent: Arc<Agent>) -> Result<Arc<Self>> {
        let h = Arc::new(Hunter { specs, ch, org: org.into(), findings, agent, st: Mutex::new(State::default()) });
        // Resume the schedule from the last recorded runs.
        let r = h
            .ch
            .query(
                "SELECT hunt_id, argMax(data, started_at) AS data FROM hunt_runs WHERE org = {org:String} GROUP BY hunt_id",
                &[("org".into(), h.org.clone())],
                false,
                10_000,
            )
            .await?;
        let now = now_ms();
        {
            let mut st = h.st.lock().unwrap();
            for row in r.rows {
                if let Some(run) = row.get("data").and_then(Value::as_str).and_then(|s| serde_json::from_str::<HuntRun>(s).ok()) {
                    st.last.insert(run.hunt_id.clone(), run);
                }
            }
            for (i, spec) in h.specs.iter().enumerate() {
                let next = match st.last.get(&spec.id) {
                    Some(l) => l.started_at + every_ms(spec),
                    // First run shortly after startup, staggered.
                    None => now + 60_000 + i as i64 * 10_000,
                };
                st.next_run.insert(spec.id.clone(), next.max(now + 30_000));
            }
        }
        let enabled = h.specs.iter().filter(|s| s.enabled).count();
        info!(hunts = h.specs.len(), enabled, "hunts loaded");
        let hh = h.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(15));
            loop {
                t.tick().await;
                let now = now_ms();
                let due: Vec<HuntSpec> = {
                    let st = hh.st.lock().unwrap();
                    hh.specs
                        .iter()
                        .filter(|s| s.enabled && !st.running.contains(&s.id) && st.next_run.get(&s.id).is_some_and(|n| *n <= now))
                        .cloned()
                        .collect()
                };
                for spec in due {
                    let hh = hh.clone();
                    tokio::spawn(async move {
                        hh.run(&spec, "schedule").await;
                    });
                }
            }
        });
        Ok(h)
    }

    pub fn list(&self) -> Vec<Value> {
        let st = self.st.lock().unwrap();
        self.specs
            .iter()
            .map(|s| {
                json!({
                    "id": s.id, "name": s.name, "description": s.description, "enabled": s.enabled,
                    "severity": s.severity.as_str(), "category": s.category, "mitre": s.mitre,
                    "every": s.every, "lookback": s.lookback.clone().unwrap_or_else(|| s.every.clone()),
                    "kind": if s.ai.is_some() { "ai" } else if s.sql.is_some() { "sql" } else { "query" },
                    "query": s.query, "sql": s.sql, "ai": s.ai, "stream": s.stream, "group_by": s.group_by, "threshold": s.threshold,
                    "running": st.running.contains(&s.id),
                    "next_run": if s.enabled { st.next_run.get(&s.id).copied() } else { None },
                    "last_run": st.last.get(&s.id),
                })
            })
            .collect()
    }

    pub async fn runs(&self, id: &str) -> Result<Vec<HuntRun>> {
        let r = self
            .ch
            .query(
                "SELECT data FROM hunt_runs WHERE org = {org:String} AND hunt_id = {id:String} ORDER BY started_at DESC LIMIT 30",
                &[("org".into(), self.org.clone()), ("id".into(), id.into())],
                false,
                30,
            )
            .await?;
        Ok(r.rows.iter().filter_map(|row| row.get("data")?.as_str()).filter_map(|s| serde_json::from_str(s).ok()).collect())
    }

    /// Start a run now (from the UI). Errors if it is unknown or already running.
    pub fn trigger(self: &Arc<Self>, id: &str) -> Result<()> {
        let spec = self.specs.iter().find(|s| s.id == id).cloned().ok_or_else(|| anyhow!("no hunt {id}"))?;
        if self.st.lock().unwrap().running.contains(id) {
            bail!("this hunt is already running");
        }
        if spec.ai.is_some() && !self.agent.enabled() {
            bail!("AI hunts need the AI agent: set ANTHROPIC_API_KEY");
        }
        let h = self.clone();
        tokio::spawn(async move { h.run(&spec, "manual").await });
        Ok(())
    }

    async fn run(&self, spec: &HuntSpec, trigger: &str) {
        {
            let mut st = self.st.lock().unwrap();
            if !st.running.insert(spec.id.clone()) {
                return;
            }
        }
        let started = now_ms();
        let end = started;
        let start = end - lookback_ms(spec);
        let mut run = HuntRun { hunt_id: spec.id.clone(), started_at: started, range: [start, end], trigger: trigger.into(), ..Default::default() };
        let result = if let Some(q) = &spec.query {
            self.query_hunt(spec, q, start, end).await
        } else if let Some(sql) = &spec.sql {
            self.sql_hunt(spec, sql, start, end).await
        } else if let Some(brief) = &spec.ai {
            self.ai_hunt(spec, brief, start, end, &mut run).await
        } else {
            Err(anyhow!("hunt has no query, sql or ai"))
        };
        match result {
            Ok(hits) => {
                run.status = "ok".into();
                run.results = hits.len();
                run.preview = hits.iter().take(20).map(|h| json!({ "entity": h.entity, "count": h.count, "title": h.title })).collect();
                for hit in hits.into_iter().take(MAX_RESULTS) {
                    let (_, opened) = self.findings.report(self.to_report(spec, hit, start, end));
                    if opened {
                        run.findings_opened += 1;
                    } else {
                        run.findings_updated += 1;
                    }
                }
            }
            Err(e) => {
                run.status = "error".into();
                run.error = format!("{e:#}");
                warn!(hunt = %spec.id, error = %run.error, "hunt failed");
            }
        }
        run.finished_at = now_ms();
        info!(hunt = %spec.id, status = %run.status, results = run.results, opened = run.findings_opened, ms = run.finished_at - started, "hunt finished");
        let row = json!({
            "org": self.org, "hunt_id": spec.id,
            "started_at": format!("{}.{:03}", started.div_euclid(1000), started.rem_euclid(1000)),
            "data": serde_json::to_string(&run).unwrap_or_default(),
        });
        if let Err(e) = self.ch.insert("hunt_runs", &[row]).await {
            warn!(error = %e, "hunt run not saved");
        }
        let mut st = self.st.lock().unwrap();
        st.running.remove(&spec.id);
        st.next_run.insert(spec.id.clone(), started + every_ms(spec));
        st.last.insert(spec.id.clone(), run);
    }

    fn to_report(&self, spec: &HuntSpec, hit: Hit, start: i64, end: i64) -> Report {
        let title = hit.title.clone().unwrap_or_else(|| match &spec.title {
            Some(tpl) => {
                let mut t = tpl.replace("{count}", &hit.count.to_string());
                for (k, v) in &hit.entity {
                    t = t.replace(&format!("{{{k}}}"), if v.is_empty() { "unknown" } else { v });
                }
                t
            }
            None if hit.entity.is_empty() => format!("{} ({} events)", spec.name, hit.count),
            None => format!("{}: {}", spec.name, hit.entity.values().cloned().collect::<Vec<_>>().join(", ")),
        });
        // AI hunts choose a severity per finding, capped at the hunt's.
        let severity = match hit.severity {
            Some(s) if severity_rank(&s) <= severity_rank(spec.severity.as_str()) => s,
            _ => spec.severity.as_str().to_string(),
        };
        let mut query = spec.query.clone().unwrap_or_default();
        for (k, v) in &hit.entity {
            if !v.is_empty() && !v.contains(char::is_whitespace) {
                query.push_str(&format!(" {k}:{v}"));
            }
        }
        Report {
            rule_id: spec.id.clone(),
            rule_name: spec.name.clone(),
            severity,
            category: if spec.category.is_empty() { "hunt".into() } else { spec.category.clone() },
            mitre: spec.mitre.clone(),
            title,
            description: hit.description.unwrap_or_else(|| spec.description.trim().to_string()),
            query: query.trim().to_string(),
            entity: hit.entity,
            stream: spec.stream.clone().unwrap_or_else(|| "default".into()),
            source: "hunt".into(),
            first_seen: if hit.first > 0 { hit.first } else { start },
            last_seen: if hit.last > 0 { hit.last } else { end },
            count: hit.count.max(1),
            samples: hit.samples,
            suppress_ms: every_ms(spec) * 2 + 60_000,
        }
    }

    async fn query_hunt(&self, spec: &HuntSpec, q: &str, start: i64, end: i64) -> Result<Vec<Hit>> {
        let c = query_lang::compile(q, Target::Logs, "q")?;
        let mut params = vec![
            ("org".to_string(), self.org.clone()),
            ("stream".to_string(), spec.stream.clone().unwrap_or_else(|| "default".into())),
            ("start".to_string(), start.to_string()),
            ("end".to_string(), end.to_string()),
            ("threshold".to_string(), spec.threshold.to_string()),
        ];
        params.extend(c.params);
        let mut cols = Vec::new();
        for (i, f) in spec.group_by.iter().enumerate() {
            let expr = match f.as_str() {
                "service" => "service".to_string(),
                "level" => "severity_text".to_string(),
                k => {
                    params.push((format!("g{i}"), k.to_string()));
                    format!("if(mapContains(attributes, {{g{i}:String}}), attributes[{{g{i}:String}}], resource_attributes[{{g{i}:String}}])")
                }
            };
            cols.push(format!("{expr} AS g{i}"));
        }
        let group = if cols.is_empty() {
            String::new()
        } else {
            format!("GROUP BY {}", (0..cols.len()).map(|i| format!("g{i}")).collect::<Vec<_>>().join(", "))
        };
        let sel = if cols.is_empty() { String::new() } else { format!("{}, ", cols.join(", ")) };
        let sql = format!(
            "SELECT {sel}count() AS count, toUnixTimestamp64Milli(min(timestamp)) AS first_ms, \
             toUnixTimestamp64Milli(max(timestamp)) AS last_ms, groupArray(3)(substring(body, 1, 500)) AS examples \
             FROM logs WHERE org = {{org:String}} AND stream = {{stream:String}} \
             AND timestamp >= fromUnixTimestamp64Milli({{start:Int64}}) AND timestamp < fromUnixTimestamp64Milli({{end:Int64}}) \
             AND ({}) {group} HAVING count >= {{threshold:UInt64}} ORDER BY count DESC LIMIT {MAX_RESULTS}",
            c.sql
        );
        let r = self.ch.query(&sql, &params, true, MAX_RESULTS as u64).await?;
        Ok(r.rows
            .into_iter()
            .map(|row| {
                let entity = spec
                    .group_by
                    .iter()
                    .enumerate()
                    .map(|(i, f)| (f.clone(), row.get(&format!("g{i}")).and_then(Value::as_str).unwrap_or_default().to_string()))
                    .collect();
                let examples = row.get("examples").and_then(Value::as_array).cloned().unwrap_or_default();
                Hit {
                    entity,
                    count: num(row.get("count")) as u64,
                    first: num(row.get("first_ms")) as i64,
                    last: num(row.get("last_ms")) as i64,
                    samples: examples
                        .into_iter()
                        .map(|b| json!({ "time_ms": num(row.get("last_ms")) as i64, "service": "", "severity": "", "body": b, "trace_id": "", "attributes": {} }))
                        .collect(),
                    title: None,
                    severity: None,
                    description: None,
                }
            })
            .collect())
    }

    async fn sql_hunt(&self, _spec: &HuntSpec, sql: &str, start: i64, end: i64) -> Result<Vec<Hit>> {
        let params = vec![
            ("org".to_string(), self.org.clone()),
            ("start".to_string(), start.to_string()),
            ("end".to_string(), end.to_string()),
        ];
        let r = self.ch.query(sql.trim().trim_end_matches(';'), &params, true, MAX_RESULTS as u64).await?;
        const META: &[&str] = &["count", "first_seen", "last_seen", "sample", "samples", "examples", "title", "description"];
        Ok(r.rows
            .into_iter()
            .map(|row: Map<String, Value>| {
                let entity = row
                    .iter()
                    .filter(|(k, _)| !META.contains(&k.as_str()))
                    .map(|(k, v)| (k.clone(), v.as_str().map(String::from).unwrap_or_else(|| v.to_string())))
                    .collect();
                Hit {
                    entity,
                    count: row.get("count").map(|v| num(Some(v)) as u64).unwrap_or(1),
                    first: time_of(row.get("first_seen")),
                    last: time_of(row.get("last_seen")),
                    samples: vec![json!({ "time_ms": time_of(row.get("last_seen")), "service": "", "severity": "", "body": "", "trace_id": "", "attributes": row.iter().map(|(k, v)| (k.clone(), Value::String(v.as_str().map(String::from).unwrap_or_else(|| v.to_string())))).collect::<Map<_, _>>() })],
                    title: row.get("title").and_then(Value::as_str).map(String::from),
                    severity: None,
                    description: row.get("description").and_then(Value::as_str).map(String::from),
                }
            })
            .collect())
    }

    async fn ai_hunt(&self, spec: &HuntSpec, brief: &str, start: i64, end: i64, run: &mut HuntRun) -> Result<Vec<Hit>> {
        let out = self.agent.hunt(&spec.name, brief, start, end).await?;
        run.summary = out.summary;
        run.cost_usd = out.cost_usd;
        Ok(out
            .findings
            .into_iter()
            .map(|f| {
                let entity: BTreeMap<String, String> = f["entity"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|e| Some((e["field"].as_str()?.to_string(), e["value"].as_str()?.to_string())))
                    .collect();
                let evidence: Vec<String> = f["evidence"].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect();
                Hit {
                    entity,
                    count: 1,
                    first: 0,
                    last: 0,
                    samples: evidence.iter().map(|e| json!({ "time_ms": end, "service": "", "severity": "", "body": e, "trace_id": "", "attributes": {} })).collect(),
                    title: f["title"].as_str().map(String::from),
                    severity: f["severity"].as_str().map(String::from),
                    description: f["summary"].as_str().map(String::from),
                }
            })
            .collect())
    }
}

fn num(v: Option<&Value>) -> f64 {
    v.and_then(|v| v.as_f64().or_else(|| v.as_str().and_then(|s| s.parse().ok()))).unwrap_or(0.0)
}

/// Epoch ms from a number (ms) or a ClickHouse DateTime string.
fn time_of(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
        Some(Value::String(s)) => s
            .parse::<i64>()
            .ok()
            .or_else(|| {
                chrono::NaiveDateTime::parse_from_str(s.get(..19).unwrap_or(s), "%Y-%m-%d %H:%M:%S")
                    .ok()
                    .map(|t| t.and_utc().timestamp_millis())
            })
            .unwrap_or(0),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_hunts_load() {
        let l = crate::detect::rules::load(None, None).unwrap();
        assert_eq!(l.hunts.len(), 3);
        assert!(l.hunts.iter().any(|h| h.id == "hunt.ai_auth_review" && !h.enabled));
        assert!(l.anomalies.enabled && l.patterns.enabled);
    }

    #[test]
    fn times() {
        assert_eq!(time_of(Some(&json!(1234))), 1234);
        assert_eq!(time_of(Some(&json!("2026-12-10 00:00:00.123"))), 1_796_860_800_000);
        assert_eq!(time_of(None), 0);
    }
}
