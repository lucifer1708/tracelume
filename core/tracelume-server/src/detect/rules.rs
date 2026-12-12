//! Detection rule model, YAML loading and event matching.
//!
//! A rule file holds `rules:` and optionally `destinations:`. Built-in rules
//! ship with the binary; files in `TRACELUME_RULES_DIR` add rules, or replace a
//! built-in one by using the same `id` (`enabled: false` turns it off).

use std::{collections::BTreeMap, path::Path, time::Duration};

use anyhow::{Context, Result, anyhow, bail};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::convert::{Attrs, LogRow, SpanRow};

pub const BUILTIN: &str = include_str!("../../rules/default.yaml");

// ---------------- file format ----------------

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RuleFile {
    #[serde(default)]
    pub rules: Vec<RuleSpec>,
    #[serde(default)]
    pub destinations: Vec<DestinationSpec>,
    #[serde(default)]
    pub hunts: Vec<HuntSpec>,
    /// Replaces the built-in anomaly settings (the last file that sets it wins).
    #[serde(default)]
    pub anomalies: Option<AnomalySpec>,
    #[serde(default)]
    pub patterns: Option<PatternSpec>,
    /// Response actions people or the AI agent may request for findings.
    #[serde(default)]
    pub actions: Vec<crate::respond::ActionSpec>,
}

/// A scheduled search. Exactly one of `query`, `sql` or `ai` is set.
#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct HuntSpec {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    pub severity: Severity,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub mitre: Vec<String>,
    /// How often to run, e.g. 15m.
    pub every: String,
    /// How far back each run looks. Defaults to `every`.
    #[serde(default)]
    pub lookback: Option<String>,
    /// Log search (Tracelume search language); groups by `group_by`.
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub stream: Option<String>,
    #[serde(default)]
    pub group_by: Vec<String>,
    /// Minimum events per group for a result (query hunts).
    #[serde(default = "one")]
    pub threshold: u64,
    /// Read-only ClickHouse SQL; each returned row is a result. `{start:Int64}`
    /// and `{end:Int64}` (epoch ms) and `{org:String}` are bound.
    #[serde(default)]
    pub sql: Option<String>,
    /// Instructions for the AI agent, which investigates and reports findings.
    #[serde(default)]
    pub ai: Option<String>,
    /// `{field}` placeholders from the result; `{count}` too.
    #[serde(default)]
    pub title: Option<String>,
}

#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(deny_unknown_fields, default)]
pub struct AnomalySpec {
    pub enabled: bool,
    /// Robust z-score a minute must exceed to count as anomalous.
    pub sensitivity: f64,
    /// Trailing window the baseline is computed from.
    pub baseline: String,
    /// Minimum history before a series is judged.
    pub min_history: String,
    pub ignore_services: Vec<String>,
}

impl Default for AnomalySpec {
    fn default() -> Self {
        Self { enabled: true, sensitivity: 6.0, baseline: "2h".into(), min_history: "30m".into(), ignore_services: vec![] }
    }
}

#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(deny_unknown_fields, default)]
pub struct PatternSpec {
    pub enabled: bool,
    /// Open a finding when a new error-level pattern appears in a service
    /// that has been sending logs for at least this long.
    pub new_error_after: String,
    /// Token similarity (0-1) needed to join an existing pattern.
    pub similarity: f64,
}

impl Default for PatternSpec {
    fn default() -> Self {
        Self { enabled: true, new_error_after: "1h".into(), similarity: 0.4 }
    }
}

#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    pub severity: Severity,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub mitre: Vec<String>,
    #[serde(default)]
    pub source: Source,
    #[serde(default, rename = "type")]
    pub kind: RuleKind,
    /// All conditions must hold.
    #[serde(default, rename = "match")]
    pub match_all: BTreeMap<String, CondSpec>,
    /// At least one of these condition sets must hold (if given).
    #[serde(default)]
    pub match_any: Vec<BTreeMap<String, CondSpec>>,
    /// Sequence rules: the event that completes the sequence.
    #[serde(default)]
    pub then: Option<BTreeMap<String, CondSpec>>,
    #[serde(default)]
    pub group_by: Vec<String>,
    /// Count distinct values of this field instead of events.
    #[serde(default)]
    pub distinct: Option<String>,
    #[serde(default = "one")]
    pub threshold: u64,
    #[serde(default = "default_window")]
    pub window: String,
    /// After firing, further matches for the same group update the finding
    /// instead of opening a new one, for this long. Defaults to 1h.
    #[serde(default)]
    pub suppress: Option<String>,
    /// `{field}` placeholders are filled from the group_by values;
    /// `{count}` and `{distinct}` are also available.
    #[serde(default)]
    pub title: Option<String>,
}

fn yes() -> bool {
    true
}
fn one() -> u64 {
    1
}
fn default_window() -> String {
    "5m".into()
}

#[derive(Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        serde_yaml_ng::from_str(s).ok()
    }
}

#[derive(Deserialize, Serialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    #[default]
    Logs,
    Spans,
}

#[derive(Deserialize, Serialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RuleKind {
    /// `threshold` matching events (or distinct values) within `window`.
    #[default]
    Threshold,
    /// At least `threshold` `match` events, then a `then` event, within `window`.
    Sequence,
}

/// A field condition: a plain value (equals), a list (any of), or operators.
#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(untagged)]
pub enum CondSpec {
    Eq(Scalar),
    AnyOf(Vec<Scalar>),
    Ops(OpsSpec),
}

#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(untagged)]
pub enum Scalar {
    S(String),
    I(i64),
    F(f64),
    B(bool),
}

impl Scalar {
    fn text(&self) -> String {
        match self {
            Scalar::S(s) => s.clone(),
            Scalar::I(i) => i.to_string(),
            Scalar::F(f) => f.to_string(),
            Scalar::B(b) => b.to_string(),
        }
    }
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(deny_unknown_fields)]
pub struct OpsSpec {
    pub eq: Option<Scalar>,
    pub ne: Option<Scalar>,
    #[serde(rename = "in")]
    pub one_of: Option<Vec<Scalar>>,
    pub not_in: Option<Vec<Scalar>>,
    pub contains: Option<String>,
    /// Rust regex syntax; prefix with `(?i)` for case-insensitive.
    pub regex: Option<String>,
    pub exists: Option<bool>,
    pub gt: Option<f64>,
    pub gte: Option<f64>,
    pub lt: Option<f64>,
    pub lte: Option<f64>,
}

#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct DestinationSpec {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: DestKind,
    /// `${ENV_VAR}` references are expanded.
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default = "default_min_sev")]
    pub min_severity: Severity,
    /// Only alert for these rule ids (all rules if empty).
    #[serde(default)]
    pub rules: Vec<String>,
}

fn default_min_sev() -> Severity {
    Severity::Medium
}

#[derive(Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DestKind {
    Slack,
    Webhook,
}

// ---------------- compiled form ----------------

enum Op {
    Eq(String),
    Ne(String),
    In(Vec<String>),
    NotIn(Vec<String>),
    Contains(String),
    Regex(Regex),
    Exists(bool),
    Num(fn(f64, f64) -> bool, f64),
}

pub struct Cond {
    /// `a|b` means "first of a, b that is present".
    fields: Vec<String>,
    ops: Vec<Op>,
}

pub struct Rule {
    pub spec: RuleSpec,
    pub all: Vec<Cond>,
    pub any: Vec<Vec<Cond>>,
    pub then: Option<Vec<Cond>>,
    pub window_ms: i64,
    pub suppress_ms: i64,
}

pub fn parse_duration(s: &str) -> Result<Duration> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (n, unit) = s.split_at(split);
    let n: u64 = n
        .parse()
        .with_context(|| format!("invalid duration {s:?}"))?;
    let secs = match unit {
        "s" | "" => n,
        "m" => n * 60,
        "h" => n * 3600,
        "d" => n * 86400,
        _ => bail!("invalid duration unit in {s:?} (use s, m, h or d)"),
    };
    if secs == 0 {
        bail!("duration {s:?} must be positive");
    }
    Ok(Duration::from_secs(secs))
}

fn compile_conds(m: &BTreeMap<String, CondSpec>) -> Result<Vec<Cond>> {
    m.iter()
        .map(|(field, spec)| {
            let fields = field.split('|').map(|f| f.trim().to_string()).collect();
            let ops = match spec {
                CondSpec::Eq(v) => vec![Op::Eq(v.text())],
                CondSpec::AnyOf(v) => vec![Op::In(v.iter().map(Scalar::text).collect())],
                CondSpec::Ops(o) => {
                    let mut ops = vec![];
                    if let Some(v) = &o.eq {
                        ops.push(Op::Eq(v.text()));
                    }
                    if let Some(v) = &o.ne {
                        ops.push(Op::Ne(v.text()));
                    }
                    if let Some(v) = &o.one_of {
                        ops.push(Op::In(v.iter().map(Scalar::text).collect()));
                    }
                    if let Some(v) = &o.not_in {
                        ops.push(Op::NotIn(v.iter().map(Scalar::text).collect()));
                    }
                    if let Some(v) = &o.contains {
                        ops.push(Op::Contains(v.clone()));
                    }
                    if let Some(v) = &o.regex {
                        ops.push(Op::Regex(
                            Regex::new(v).with_context(|| format!("field {field}: bad regex"))?,
                        ));
                    }
                    if let Some(v) = o.exists {
                        ops.push(Op::Exists(v));
                    }
                    if let Some(v) = o.gt {
                        ops.push(Op::Num(|a, b| a > b, v));
                    }
                    if let Some(v) = o.gte {
                        ops.push(Op::Num(|a, b| a >= b, v));
                    }
                    if let Some(v) = o.lt {
                        ops.push(Op::Num(|a, b| a < b, v));
                    }
                    if let Some(v) = o.lte {
                        ops.push(Op::Num(|a, b| a <= b, v));
                    }
                    if ops.is_empty() {
                        bail!("field {field}: condition has no operator");
                    }
                    ops
                }
            };
            Ok(Cond { fields, ops })
        })
        .collect()
}

impl Rule {
    pub fn compile(spec: RuleSpec) -> Result<Rule> {
        let ctx = || format!("rule {:?}", spec.id);
        if spec.id.is_empty()
            || !spec
                .id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
        {
            bail!(
                "rule id {:?} must be non-empty and use only letters, digits, '.', '_' or '-'",
                spec.id
            );
        }
        if spec.match_all.is_empty() && spec.match_any.is_empty() {
            bail!("{}: needs `match` or `match_any`", ctx());
        }
        if spec.threshold == 0 {
            bail!("{}: threshold must be at least 1", ctx());
        }
        if spec.kind == RuleKind::Sequence && spec.then.is_none() {
            bail!("{}: sequence rules need `then`", ctx());
        }
        if spec.kind == RuleKind::Sequence && spec.distinct.is_some() {
            bail!("{}: sequence rules don't support `distinct`", ctx());
        }
        let window_ms = parse_duration(&spec.window).with_context(ctx)?.as_millis() as i64;
        let suppress_ms = match &spec.suppress {
            Some(s) => parse_duration(s).with_context(ctx)?.as_millis() as i64,
            None => 3_600_000,
        };
        let all = compile_conds(&spec.match_all).with_context(ctx)?;
        let any = spec
            .match_any
            .iter()
            .map(compile_conds)
            .collect::<Result<_>>()
            .with_context(ctx)?;
        let then = spec
            .then
            .as_ref()
            .map(compile_conds)
            .transpose()
            .with_context(ctx)?;
        Ok(Rule {
            spec,
            all,
            any,
            then,
            window_ms,
            suppress_ms,
        })
    }

    pub fn matches(&self, e: &Event) -> bool {
        self.all.iter().all(|c| c.eval(e))
            && (self.any.is_empty() || self.any.iter().any(|set| set.iter().all(|c| c.eval(e))))
    }

    pub fn matches_then(&self, e: &Event) -> bool {
        self.then
            .as_ref()
            .is_some_and(|t| t.iter().all(|c| c.eval(e)))
    }

    /// Simple equality conditions, used to build a log search for a finding.
    pub fn equality_terms(&self) -> Vec<(String, String)> {
        self.spec
            .match_all
            .iter()
            .filter(|(k, _)| !k.contains('|'))
            .filter_map(|(k, v)| match v {
                CondSpec::Eq(s) => Some((k.clone(), s.text())),
                _ => None,
            })
            .collect()
    }
}

impl Cond {
    fn eval(&self, e: &Event) -> bool {
        let v = self.fields.iter().find_map(|f| e.get(f));
        self.ops.iter().all(|op| match (op, v) {
            (Op::Exists(want), v) => v.is_some() == *want,
            (Op::Ne(x), v) => v != Some(x.as_str()),
            (Op::NotIn(xs), v) => v.is_none_or(|v| !xs.iter().any(|x| x == v)),
            (_, None) => false,
            (Op::Eq(x), Some(v)) => v == x,
            (Op::In(xs), Some(v)) => xs.iter().any(|x| x == v),
            (Op::Contains(x), Some(v)) => v.contains(x.as_str()) || decoded(v).is_some_and(|d| d.contains(x.as_str())),
            (Op::Regex(r), Some(v)) => r.is_match(v) || decoded(v).is_some_and(|d| r.is_match(&d)),
            (Op::Num(f, x), Some(v)) => v.trim().parse::<f64>().is_ok_and(|n| f(n, *x)),
        })
    }
}

/// The URL-decoded form of `v` (`%27` -> `'`, `+` -> space), if it differs.
/// URL attributes from standard instrumentation arrive encoded, and payload
/// patterns are written against the decoded text. Decodes once, like the
/// server that receives the request.
fn decoded(v: &str) -> Option<String> {
    if !v.contains(['%', '+']) {
        return None;
    }
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let hex = |c: u8| (c as char).to_digit(16);
                match (hex(b[i + 1]), hex(b[i + 2])) {
                    (Some(h), Some(l)) => {
                        out.push((h * 16 + l) as u8);
                        i += 2;
                    }
                    _ => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    let d = String::from_utf8_lossy(&out).into_owned();
    (d != v).then_some(d)
}

// ---------------- events ----------------

/// A read-only view of a log record or span, as seen by rules.
pub struct Event<'a> {
    pub ts_ms: i64,
    pub stream: &'a str,
    pub service: &'a str,
    pub severity: &'a str,
    /// Log body, or span name.
    pub body: &'a str,
    pub trace_id: &'a str,
    pub status: &'a str,
    pub attributes: &'a Attrs,
    pub resource: &'a Attrs,
}

impl<'a> Event<'a> {
    pub fn from_log(r: &'a LogRow) -> Self {
        Event {
            ts_ms: (r.timestamp / 1_000_000) as i64,
            stream: &r.stream,
            service: &r.service,
            severity: &r.severity_text,
            body: &r.body,
            trace_id: &r.trace_id,
            status: "",
            attributes: &r.attributes,
            resource: &r.resource_attributes,
        }
    }
    pub fn from_span(r: &'a SpanRow) -> Self {
        Event {
            ts_ms: (r.timestamp / 1_000_000) as i64,
            stream: &r.stream,
            service: &r.service,
            severity: "",
            body: &r.name,
            trace_id: &r.trace_id,
            status: r.status_code,
            attributes: &r.attributes,
            resource: &r.resource_attributes,
        }
    }

    pub fn get(&self, field: &str) -> Option<&'a str> {
        let non_empty = |s: &'a str| (!s.is_empty()).then_some(s);
        match field {
            "body" | "message" | "name" => non_empty(self.body),
            "service" | "service.name" => non_empty(self.service),
            "severity" | "level" => non_empty(self.severity),
            "stream" => non_empty(self.stream),
            "trace_id" => non_empty(self.trace_id),
            "status" => non_empty(self.status),
            k => self
                .attributes
                .get(k)
                .or_else(|| self.resource.get(k))
                .map(String::as_str),
        }
    }

    pub fn sample(&self) -> serde_json::Value {
        serde_json::json!({
            "time_ms": self.ts_ms,
            "service": self.service,
            "severity": self.severity,
            "body": truncate(self.body, 1000),
            "trace_id": self.trace_id,
            "attributes": self.attributes,
        })
    }
}

pub fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

// ---------------- loading ----------------

pub struct Loaded {
    pub rules: Vec<Rule>,
    pub destinations: Vec<DestinationSpec>,
    pub sources: Vec<String>,
    pub hunts: Vec<HuntSpec>,
    pub anomalies: AnomalySpec,
    pub patterns: PatternSpec,
    pub actions: Vec<crate::respond::ActionSpec>,
}

fn validate_hunt(h: &HuntSpec) -> Result<()> {
    if h.id.is_empty() || !h.id.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
        bail!("id must be letters, digits, '.', '_' or '-'");
    }
    let every = parse_duration(&h.every)?;
    if every < Duration::from_secs(60) {
        bail!("every must be at least 1m");
    }
    if let Some(l) = &h.lookback {
        parse_duration(l)?;
    }
    let kinds = [h.query.is_some(), h.sql.is_some(), h.ai.is_some()].iter().filter(|x| **x).count();
    if kinds != 1 {
        bail!("set exactly one of query, sql or ai");
    }
    if let Some(q) = &h.query {
        crate::query_lang::compile(q, crate::query_lang::Target::Logs, "q")?;
    }
    if let Some(sql) = &h.sql {
        let head = sql.trim_start().to_lowercase();
        if !(head.starts_with("select") || head.starts_with("with")) {
            bail!("sql must be a SELECT query");
        }
    }
    if h.ai.is_some() && every < Duration::from_secs(15 * 60) {
        bail!("AI hunts must run at most every 15m (they cost money per run)");
    }
    Ok(())
}

fn parse_file(text: &str, name: &str) -> Result<RuleFile> {
    serde_yaml_ng::from_str(text).with_context(|| format!("parse {name}"))
}

/// Expand `${VAR}` from the environment. A missing variable is an error so a
/// typo doesn't silently disable alerting.
pub fn expand_env(s: &str) -> Result<String> {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("${") {
        out.push_str(&rest[..i]);
        let after = &rest[i + 2..];
        let j = after
            .find('}')
            .ok_or_else(|| anyhow!("unterminated ${{ in {s:?}"))?;
        let var = &after[..j];
        out.push_str(
            &std::env::var(var).map_err(|_| anyhow!("environment variable {var} is not set"))?,
        );
        rest = &after[j + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Built-in rules, then `dir/*.yaml`, then `dir/orgs/<org>/*.yaml`. Later files
/// override earlier ones by id.
pub fn load(dir: Option<&Path>, org: Option<&str>) -> Result<Loaded> {
    let mut specs: Vec<RuleSpec> = vec![];
    let mut destinations = vec![];
    let mut sources = vec!["built-in".to_string()];
    let mut hunts: Vec<HuntSpec> = vec![];
    let mut anomalies = AnomalySpec::default();
    let mut patterns = PatternSpec::default();
    let mut actions: Vec<crate::respond::ActionSpec> = vec![];

    let mut add = |f: RuleFile, name: &str, specs: &mut Vec<RuleSpec>| -> Result<()> {
        let mut seen = std::collections::HashSet::new();
        for r in f.rules {
            if !seen.insert(r.id.clone()) {
                bail!("{name}: duplicate rule id {:?}", r.id);
            }
            match specs.iter_mut().find(|s| s.id == r.id) {
                Some(existing) => *existing = r,
                None => specs.push(r),
            }
        }
        destinations.extend(f.destinations);
        let mut seen = std::collections::HashSet::new();
        for h in f.hunts {
            if !seen.insert(h.id.clone()) {
                bail!("{name}: duplicate hunt id {:?}", h.id);
            }
            validate_hunt(&h).with_context(|| format!("{name}: hunt {:?}", h.id))?;
            match hunts.iter_mut().find(|x| x.id == h.id) {
                Some(existing) => *existing = h,
                None => hunts.push(h),
            }
        }
        let mut seen = std::collections::HashSet::new();
        for a in f.actions {
            if !seen.insert(a.id.clone()) {
                bail!("{name}: duplicate action id {:?}", a.id);
            }
            crate::respond::validate(&a).with_context(|| format!("{name}: action {:?}", a.id))?;
            match actions.iter_mut().find(|x| x.id == a.id) {
                Some(existing) => *existing = a,
                None => actions.push(a),
            }
        }
        if let Some(a) = f.anomalies {
            parse_duration(&a.baseline).with_context(|| format!("{name}: anomalies.baseline"))?;
            parse_duration(&a.min_history).with_context(|| format!("{name}: anomalies.min_history"))?;
            if a.sensitivity <= 0.0 {
                bail!("{name}: anomalies.sensitivity must be positive");
            }
            anomalies = a;
        }
        if let Some(p) = f.patterns {
            parse_duration(&p.new_error_after).with_context(|| format!("{name}: patterns.new_error_after"))?;
            if !(0.1..=1.0).contains(&p.similarity) {
                bail!("{name}: patterns.similarity must be between 0.1 and 1");
            }
            patterns = p;
        }
        Ok(())
    };

    add(
        parse_file(BUILTIN, "built-in rules")?,
        "built-in rules",
        &mut specs,
    )?;

    let mut dirs: Vec<std::path::PathBuf> = vec![];
    if let Some(dir) = dir {
        dirs.push(dir.to_path_buf());
        if let Some(org) = org {
            let d = dir.join("orgs").join(org);
            if d.is_dir() {
                dirs.push(d);
            }
        }
    }
    for dir in &dirs {
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .with_context(|| format!("read rules dir {}", dir.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "yaml" || x == "yml"))
            .collect();
        files.sort();
        for p in files {
            let name = p.display().to_string();
            let text = std::fs::read_to_string(&p).with_context(|| format!("read {name}"))?;
            add(parse_file(&text, &name)?, &name, &mut specs)?;
            sources.push(name);
        }
    }

    // Quick-start alerting from the environment.
    for (var, kind) in [
        ("TRACELUME_SLACK_WEBHOOK_URL", DestKind::Slack),
        ("TRACELUME_ALERT_WEBHOOK_URL", DestKind::Webhook),
    ] {
        if std::env::var(var).is_ok_and(|v| !v.is_empty()) {
            destinations.push(DestinationSpec {
                name: format!(
                    "{} (env)",
                    if kind == DestKind::Slack {
                        "slack"
                    } else {
                        "webhook"
                    }
                ),
                kind,
                url: format!("${{{var}}}"),
                headers: BTreeMap::new(),
                min_severity: std::env::var("TRACELUME_ALERT_MIN_SEVERITY")
                    .ok()
                    .and_then(|s| Severity::parse(&s))
                    .unwrap_or(Severity::Medium),
                rules: vec![],
            });
        }
    }
    for d in &destinations {
        expand_env(&d.url).with_context(|| format!("destination {:?}", d.name))?;
        for v in d.headers.values() {
            expand_env(v).with_context(|| format!("destination {:?}", d.name))?;
        }
    }

    let rules = specs
        .into_iter()
        .map(Rule::compile)
        .collect::<Result<Vec<_>>>()?;
    Ok(Loaded {
        rules,
        destinations,
        sources,
        hunts,
        anomalies,
        patterns,
        actions,
    })
}

#[cfg(test)]
mod tests {
    use super::decoded;

    #[test]
    fn url_decoding() {
        assert_eq!(decoded("id=1%27+OR+%271%27%3D%271").as_deref(), Some("id=1' OR '1'='1"));
        assert_eq!(decoded("plain=1"), None);
        assert_eq!(decoded("bad=%zz&end=%").as_deref(), None);
        assert_eq!(decoded("x=%E2%9C%93").as_deref(), Some("x=\u{2713}"));
    }
}
