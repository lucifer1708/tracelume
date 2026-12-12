//! Log pattern mining (a Drain-style online clusterer).
//!
//! Every log body is reduced to a template, e.g.
//! `login failed for user <*> from <*>`, at ingest. The template id is
//! stored on the log row (`logs.template_id`) so logs can be counted and
//! searched by pattern; templates themselves live in `log_templates`.
//!
//! Ids are stable: a pattern keeps the id it was created with as it
//! generalises, and patterns are reloaded at startup.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use anyhow::Result;
use regex::Regex;
use serde_json::{Value, json};
use tracing::warn;

use crate::{
    ch::ClickHouse,
    convert::LogRow,
    detect::{
        findings::{FindingStore, Report},
        rules::{PatternSpec, parse_duration},
    },
};

pub const WILDCARD: &str = "<*>";
const MAX_TOKENS: usize = 64;
const MAX_BODY: usize = 4096;
const MAX_PATTERNS_PER_SERVICE: usize = 5000;
/// OTel severity numbers 17+ are ERROR and FATAL.
const ERROR_SEVERITY: u8 = 17;

#[derive(Clone, Debug)]
pub struct Pattern {
    pub id: u64,
    pub service: String,
    pub tokens: Vec<String>,
    pub count: u64,
    pub first_seen: i64,
    pub last_seen: i64,
    pub severity_number: u8,
    pub level: String,
    pub example: String,
}

impl Pattern {
    pub fn template(&self) -> String {
        self.tokens.join(" ")
    }
}

#[derive(Default)]
struct Service {
    first_seen: i64,
    /// (token count, first token or "*") -> pattern ids
    groups: HashMap<(usize, String), Vec<u64>>,
}

#[derive(Default)]
struct Inner {
    services: HashMap<String, Service>,
    patterns: HashMap<u64, Pattern>,
    dirty: HashSet<u64>,
}

pub struct Miner {
    spec: PatternSpec,
    new_error_after_ms: i64,
    ch: ClickHouse,
    org: String,
    findings: Arc<FindingStore>,
    inner: Mutex<Inner>,
}

fn masks() -> &'static [(Regex, &'static str)] {
    static M: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    M.get_or_init(|| {
        [
            // UUIDs, IPv4 (with port), hex literals, long hex ids, emails, numbers with units.
            (r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b", WILDCARD),
            (r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b", WILDCARD),
            (r"\b0x[0-9a-fA-F]+\b", WILDCARD),
            (r"\b[0-9a-fA-F]{16,}\b", WILDCARD),
            (r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", WILDCARD),
            (r"(?i)\b\d+(?:\.\d+)?(?:ms|us|ns|s|m|h|kb|mb|gb|b|%)?\b", WILDCARD),
        ]
        .into_iter()
        .map(|(r, w)| (Regex::new(r).expect("mask regex"), w))
        .collect()
    })
}

/// Mask variable parts and split into tokens.
pub fn tokenize(body: &str) -> Vec<String> {
    let mut b = body;
    if b.len() > MAX_BODY {
        let mut i = MAX_BODY;
        while !b.is_char_boundary(i) {
            i -= 1;
        }
        b = &b[..i];
    }
    let mut s = b.to_string();
    for (re, w) in masks() {
        if re.is_match(&s) {
            s = re.replace_all(&s, *w).into_owned();
        }
    }
    s.split_whitespace()
        .take(MAX_TOKENS)
        .map(collapse)
        .collect()
}

/// A token made only of wildcards and separators ("<*>:<*>") becomes one
/// wildcard. Closing punctuation at the end ("<*>)" or "<*>,") is kept so
/// templates still read naturally.
fn collapse(t: &str) -> String {
    let core = t.trim_end_matches([')', ']', '}', ',', ';', '.', '"', '\'']);
    let tail = &t[core.len()..];
    if core.contains(WILDCARD) && core != WILDCARD && core.chars().all(|c| !c.is_alphabetic()) {
        format!("{WILDCARD}{tail}")
    } else {
        t.to_string()
    }
}

fn group_key(tokens: &[String]) -> (usize, String) {
    let first = tokens.first().map(String::as_str).unwrap_or("");
    let first = if first.contains(WILDCARD) || first.chars().any(|c| c.is_ascii_digit()) { "*" } else { first };
    (tokens.len(), first.to_string())
}

/// Words that carry the meaning of a message ("failed" vs "succeeded"), so
/// two messages that differ in one of them are never merged.
fn is_outcome(t: &str) -> bool {
    const WORDS: &[&str] = &[
        "fail", "failed", "failure", "fails", "success", "succeeded", "successful", "ok", "error", "denied",
        "allowed", "accepted", "rejected", "granted", "invalid", "valid", "timeout", "timed", "refused",
        "blocked", "unauthorized", "forbidden", "started", "stopped", "crashed",
    ];
    let w = t.trim_matches(|c: char| !c.is_alphanumeric()).to_lowercase();
    WORDS.contains(&w.as_str())
}

/// Drain similarity: share of positions where the tokens are equal and not
/// wildcards. Wildcards do not count as matches, so a generic pattern does
/// not attract unrelated lines of the same length.
fn similarity(pattern: &[String], tokens: &[String]) -> f64 {
    if pattern.is_empty() {
        return 1.0;
    }
    if pattern.iter().zip(tokens).any(|(p, t)| p != t && (is_outcome(p) || is_outcome(t))) {
        return 0.0;
    }
    let same = pattern.iter().zip(tokens).filter(|(p, t)| *p == *t && p.as_str() != WILDCARD).count();
    same as f64 / pattern.len() as f64
}

/// FNV-1a: stable across builds and platforms.
fn fnv(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h & 0x7fff_ffff_ffff_ffff // fits Int64 consumers (JSON, JS) more comfortably
}

fn fmt_ms(ms: i64) -> String {
    format!("{}.{:03}", ms.div_euclid(1000), ms.rem_euclid(1000))
}

impl Miner {
    pub async fn start(spec: PatternSpec, ch: ClickHouse, org: &str, findings: Arc<FindingStore>) -> Result<Arc<Self>> {
        let new_error_after_ms = parse_duration(&spec.new_error_after)?.as_millis() as i64;
        let m = Arc::new(Miner { spec, new_error_after_ms, ch, org: org.into(), findings, inner: Mutex::new(Inner::default()) });
        m.load().await?;
        let mm = m.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(10));
            loop {
                t.tick().await;
                mm.flush().await;
            }
        });
        Ok(m)
    }

    async fn load(&self) -> Result<()> {
        let r = self
            .ch
            .query(
                "SELECT service, id, template, count, toUnixTimestamp64Milli(first_seen) AS first_seen, \
                 toUnixTimestamp64Milli(last_seen) AS last_seen, severity_number, level, example \
                 FROM log_templates FINAL WHERE org = {org:String} ORDER BY last_seen DESC LIMIT 500000",
                &[("org".into(), self.org.clone())],
                false,
                500_000,
            )
            .await?;
        let mut g = self.inner.lock().unwrap();
        for row in r.rows {
            let s = |k: &str| row.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
            let n = |k: &str| row.get(k).and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|x| x.parse().ok()))).unwrap_or(0);
            let p = Pattern {
                id: row.get("id").and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|x| x.parse().ok()))).unwrap_or(0),
                service: s("service"),
                tokens: s("template").split(' ').map(String::from).collect(),
                count: n("count") as u64,
                first_seen: n("first_seen"),
                last_seen: n("last_seen"),
                severity_number: n("severity_number") as u8,
                level: s("level"),
                example: s("example"),
            };
            if p.id == 0 {
                continue;
            }
            let svc = g.services.entry(p.service.clone()).or_default();
            if svc.first_seen == 0 || p.first_seen < svc.first_seen {
                svc.first_seen = p.first_seen;
            }
            svc.groups.entry(group_key(&p.tokens)).or_default().push(p.id);
            g.patterns.insert(p.id, p);
        }
        Ok(())
    }

    /// Assign a template id to every row (0 when the body is empty).
    pub fn assign(&self, rows: &mut [LogRow]) {
        if !self.spec.enabled || rows.is_empty() {
            return;
        }
        let mut new_errors = Vec::new();
        {
            let mut g = self.inner.lock().unwrap();
            for row in rows.iter_mut() {
                let ts = (row.timestamp / 1_000_000) as i64;
                row.template_id = self.assign_one(&mut g, row, ts, &mut new_errors);
            }
        }
        for p in new_errors {
            self.report_new_error(&p);
        }
    }

    fn assign_one(&self, g: &mut Inner, row: &LogRow, ts: i64, new_errors: &mut Vec<Pattern>) -> u64 {
        let tokens = tokenize(&row.body);
        if tokens.is_empty() {
            return 0;
        }
        let key = group_key(&tokens);
        let Inner { services, patterns, dirty } = g;
        let svc = services.entry(row.service.clone()).or_default();
        if svc.first_seen == 0 {
            svc.first_seen = ts;
        }
        let ids = svc.groups.entry(key).or_default();
        let best = ids
            .iter()
            .filter_map(|id| patterns.get(id))
            .map(|p| (p.id, similarity(&p.tokens, &tokens)))
            .max_by(|a, b| a.1.total_cmp(&b.1));
        if let Some((id, sim)) = best
            && sim >= self.spec.similarity
        {
            let p = patterns.get_mut(&id).expect("pattern");
            for (pt, t) in p.tokens.iter_mut().zip(&tokens) {
                if pt != t && pt != WILDCARD {
                    *pt = WILDCARD.to_string();
                }
            }
            p.count += 1;
            p.last_seen = p.last_seen.max(ts);
            if row.severity_number > p.severity_number {
                p.severity_number = row.severity_number;
                p.level = row.severity_text.clone();
            }
            dirty.insert(id);
            return id;
        }
        if ids.len() >= MAX_PATTERNS_PER_SERVICE {
            return 0;
        }
        let mut id = fnv(&format!("{}\0{}", row.service, tokens.join(" ")));
        while patterns.contains_key(&id) || id == 0 {
            id = id.wrapping_add(1) & 0x7fff_ffff_ffff_ffff;
        }
        let p = Pattern {
            id,
            service: row.service.clone(),
            tokens,
            count: 1,
            first_seen: ts,
            last_seen: ts,
            severity_number: row.severity_number,
            level: row.severity_text.clone(),
            example: row.body.chars().take(500).collect(),
        };
        // A new error-level pattern in a service we have known for a while.
        if row.severity_number >= ERROR_SEVERITY && ts - svc.first_seen >= self.new_error_after_ms {
            new_errors.push(p.clone());
        }
        ids.push(id);
        patterns.insert(id, p);
        dirty.insert(id);
        id
    }

    fn report_new_error(&self, p: &Pattern) {
        let template = p.template();
        let mut entity = BTreeMap::new();
        entity.insert("service".to_string(), p.service.clone());
        entity.insert("pattern".to_string(), p.id.to_string());
        self.findings.report(Report {
            rule_id: "anomaly.new_error_pattern".into(),
            rule_name: "New error pattern".into(),
            severity: "medium".into(),
            category: "anomaly".into(),
            mitre: vec![],
            title: format!("New error in {}: {}", p.service, clip(&template, 90)),
            description: "A service that has been logging for a while produced an error message it has never logged before. \
                New errors often mark a new failure mode, a bad deploy, or someone probing the service."
                .into(),
            query: format!("service:{} pattern:{}", quote(&p.service), p.id),
            entity,
            stream: String::new(),
            source: "patterns".into(),
            first_seen: p.first_seen,
            last_seen: p.last_seen,
            count: 1,
            samples: vec![json!({ "time_ms": p.first_seen, "service": p.service, "severity": p.level, "body": p.example, "trace_id": "", "attributes": { "pattern": template } })],
            suppress_ms: 24 * 3_600_000,
        });
    }

    async fn flush(&self) {
        let rows: Vec<Value> = {
            let mut g = self.inner.lock().unwrap();
            let ids: Vec<u64> = g.dirty.drain().collect();
            let now = chrono::Utc::now().timestamp_micros();
            ids.iter()
                .filter_map(|id| g.patterns.get(id))
                .map(|p| {
                    json!({
                        "org": self.org, "service": p.service, "id": p.id, "template": p.template(),
                        "count": p.count, "first_seen": fmt_ms(p.first_seen), "last_seen": fmt_ms(p.last_seen),
                        "severity_number": p.severity_number, "level": p.level, "example": p.example,
                        "updated_at": format!("{}.{:06}", now.div_euclid(1_000_000), now.rem_euclid(1_000_000)),
                    })
                })
                .collect()
        };
        if rows.is_empty() {
            return;
        }
        if let Err(e) = self.ch.insert("log_templates", &rows).await {
            warn!(error = %e, n = rows.len(), "saving log patterns failed, will retry");
            let mut g = self.inner.lock().unwrap();
            for r in rows {
                if let Some(id) = r["id"].as_u64() {
                    g.dirty.insert(id);
                }
            }
        }
    }

    pub fn get(&self, id: u64) -> Option<Pattern> {
        self.inner.lock().unwrap().patterns.get(&id).cloned()
    }

    pub fn stats(&self) -> Value {
        let g = self.inner.lock().unwrap();
        json!({ "enabled": self.spec.enabled, "patterns": g.patterns.len(), "services": g.services.len() })
    }
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        return s.to_string();
    }
    format!("{}…", s.chars().take(n).collect::<String>())
}

fn quote(v: &str) -> String {
    if v.chars().any(|c| c.is_whitespace() || c == '"') {
        format!("\"{}\"", v.replace('"', "\\\""))
    } else {
        v.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn toks(s: &str) -> String {
        tokenize(s).join(" ")
    }

    #[test]
    fn masks_variables() {
        assert_eq!(toks("GET /api/orders -> 200 in 12.5ms"), "GET /api/orders -> <*> in <*>");
        assert_eq!(toks("login failed for user bob from 10.0.0.12:5512"), "login failed for user bob from <*>");
        assert_eq!(toks("trace 4bf92f3577b34da6a3ce929d0e0e4736 id=550e8400-e29b-41d4-a716-446655440000"), "trace <*> id=<*>");
        assert_eq!(toks("mail to a.b@example.com failed"), "mail to <*> failed");
        assert_eq!(toks(""), "");
    }

    #[test]
    fn keeps_closing_punctuation() {
        assert_eq!(tokenize("timeout (attempt 2)").join(" "), "timeout (attempt <*>)");
        assert_eq!(tokenize("peer 10.0.0.1:443, retrying").join(" "), "peer <*>, retrying");
    }

    #[test]
    fn similarity_counts_wildcards() {
        let p: Vec<String> = "login failed for user <*>".split(' ').map(String::from).collect();
        let t: Vec<String> = "login failed for user bob".split(' ').map(String::from).collect();
        assert!((similarity(&p, &t) - 0.8).abs() < 1e-9, "the wildcard position does not count");
        let t2: Vec<String> = "login succeeded for user bob".split(' ').map(String::from).collect();
        assert_eq!(similarity(&p, &t2), 0.0, "failed and succeeded must stay apart");
        let t3: Vec<String> = "logout failed for user bob".split(' ').map(String::from).collect();
        assert!((similarity(&p, &t3) - 0.6).abs() < 1e-9);
        // A generic access-log pattern must not swallow an injection attempt.
        let access: Vec<String> = "GET <*> -> <*> in <*>".split(' ').map(String::from).collect();
        let sqli = tokenize("GET /api/products?id=' OR '1'='1 -> 400");
        assert!(similarity(&access, &sqli) < 0.4);
        let normal = tokenize("GET /api/orders -> 200 in 3.1ms");
        assert!(similarity(&access, &normal) >= 0.4);
    }

    #[test]
    fn ids_are_stable() {
        assert_eq!(fnv("svc\0a b"), fnv("svc\0a b"));
        assert_ne!(fnv("svc\0a b"), fnv("svc\0a c"));
    }
}
