//! Detection rule model, YAML loading and event matching.
//!
//! A rule file holds `rules:` and optionally `destinations:`. Built-in rules
//! ship with the binary; files in `TRACELUME_RULES_DIR` add rules, or replace a
//! built-in one by using the same `id` (`enabled: false` turns it off).

use std::{borrow::Cow, collections::BTreeMap, net::IpAddr, path::Path, time::Duration};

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
    /// Nested `all` / `any` / `not` groups; must hold too (if given).
    #[serde(default, rename = "where", skip_serializing_if = "Option::is_none")]
    pub where_: Option<GroupSpec>,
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
    /// Where an imported rule came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
}

/// A group of conditions. Every part that is given must hold.
#[derive(Deserialize, Serialize, Clone, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GroupSpec {
    #[serde(default, rename = "match", skip_serializing_if = "BTreeMap::is_empty")]
    pub match_all: BTreeMap<String, CondSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub all: Vec<GroupSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub any: Vec<GroupSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not: Option<Box<GroupSpec>>,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Origin {
    /// "sigma"
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub id: String,
    /// Sigma rules have no version number, so this is their last change date.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub version: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub author: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub license: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub file: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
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
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(untagged)]
pub enum CondSpec {
    Eq(Scalar),
    AnyOf(Vec<Scalar>),
    Ops(Box<OpsSpec>),
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(untagged)]
pub enum Scalar {
    S(String),
    I(i64),
    F(f64),
    B(bool),
}

impl Scalar {
    pub fn text(&self) -> String {
        match self {
            Scalar::S(s) => s.clone(),
            Scalar::I(i) => i.to_string(),
            Scalar::F(f) => f.to_string(),
            Scalar::B(b) => b.to_string(),
        }
    }
}

/// One value, or a list meaning "any of".
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(untagged)]
pub enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    pub fn values(&self) -> &[String] {
        match self {
            OneOrMany::One(s) => std::slice::from_ref(s),
            OneOrMany::Many(v) => v,
        }
    }
}

#[derive(Deserialize, Serialize, Clone, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OpsSpec {
    pub eq: Option<Scalar>,
    pub ne: Option<Scalar>,
    #[serde(rename = "in")]
    pub one_of: Option<Vec<Scalar>>,
    pub not_in: Option<Vec<Scalar>>,
    pub contains: Option<OneOrMany>,
    pub startswith: Option<OneOrMany>,
    pub endswith: Option<OneOrMany>,
    /// IP address in a network such as 10.0.0.0/8.
    pub cidr: Option<OneOrMany>,
    /// Compare text without regard to upper and lower case.
    pub nocase: Option<bool>,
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
    Contains(Vec<String>),
    StartsWith(Vec<String>),
    EndsWith(Vec<String>),
    Regex(Regex),
    /// Regex on the value as sent, without URL-decoding.
    RawRegex(Regex),
    NotRegex(Regex),
    Cidr(Vec<(IpAddr, u8)>),
    Exists(bool),
    Num(fn(f64, f64) -> bool, f64),
}

pub struct Cond {
    /// `a|b` means "first of a, b that is present".
    fields: Vec<String>,
    ops: Vec<Op>,
}

enum Group {
    Conds(Vec<Cond>),
    All(Vec<Group>),
    Any(Vec<Group>),
    Not(Box<Group>),
}

impl Group {
    fn compile(g: &GroupSpec) -> Result<Group> {
        let mut parts = vec![];
        if !g.match_all.is_empty() {
            parts.push(Group::Conds(compile_conds(&g.match_all)?));
        }
        let list = |v: &[GroupSpec]| v.iter().map(Group::compile).collect::<Result<Vec<_>>>();
        if !g.all.is_empty() {
            parts.push(Group::All(list(&g.all)?));
        }
        if !g.any.is_empty() {
            parts.push(Group::Any(list(&g.any)?));
        }
        if let Some(n) = &g.not {
            parts.push(Group::Not(Box::new(Group::compile(n)?)));
        }
        match parts.len() {
            0 => bail!("`where` has an empty group: give it match, all, any or not"),
            1 => Ok(parts.remove(0)),
            _ => Ok(Group::All(parts)),
        }
    }

    fn eval(&self, e: &Event) -> bool {
        match self {
            Group::Conds(c) => c.iter().all(|c| c.eval(e)),
            Group::All(g) => g.iter().all(|g| g.eval(e)),
            Group::Any(g) => g.iter().any(|g| g.eval(e)),
            Group::Not(g) => !g.eval(e),
        }
    }
}

pub struct Rule {
    pub spec: RuleSpec,
    pub all: Vec<Cond>,
    pub any: Vec<Vec<Cond>>,
    group: Option<Group>,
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

fn parse_cidr(s: &str) -> Result<(IpAddr, u8)> {
    let (ip, len) = s.trim().split_once('/').unwrap_or((s.trim(), ""));
    let ip: IpAddr = ip.parse().with_context(|| format!("bad network {s:?}"))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let len = if len.is_empty() { max } else { len.parse().with_context(|| format!("bad network {s:?}"))? };
    if len > max {
        bail!("bad network {s:?}: prefix longer than {max}");
    }
    Ok((ip, len))
}

fn in_net(v: &str, net: &(IpAddr, u8)) -> bool {
    let shr = |x: u128, bits: u32| x.checked_shr(bits).unwrap_or(0);
    match (v.trim().parse::<IpAddr>().map(|ip| ip.to_canonical()), net.0) {
        (Ok(IpAddr::V4(a)), IpAddr::V4(b)) => {
            let n = 32 - net.1 as u32;
            shr(a.to_bits() as u128, n) == shr(b.to_bits() as u128, n)
        }
        (Ok(IpAddr::V6(a)), IpAddr::V6(b)) => {
            let n = 128 - net.1 as u32;
            shr(a.to_bits(), n) == shr(b.to_bits(), n)
        }
        _ => false,
    }
}

/// A case-insensitive regex for any of `values`, between `pre` and `post`.
fn nocase_regex<'a>(values: impl Iterator<Item = Cow<'a, str>>, pre: &str, post: &str) -> Result<Regex> {
    let alts: Vec<String> = values.map(|v| regex::escape(&v)).collect();
    Ok(Regex::new(&format!("(?i){pre}(?:{}){post}", alts.join("|")))?)
}

/// The operators that compare text, case-insensitively or not.
fn text_ops(o: &OpsSpec, field: &str, ops: &mut Vec<Op>) -> Result<()> {
    let nocase = o.nocase.unwrap_or(false);
    for (name, v) in [("contains", &o.contains), ("startswith", &o.startswith), ("endswith", &o.endswith)] {
        let Some(v) = v else { continue };
        let v = v.values();
        if v.is_empty() {
            bail!("field {field}: `{name}` needs at least one value");
        }
        if nocase {
            let (pre, post) = match name {
                "startswith" => ("^", ""),
                "endswith" => ("", "$"),
                _ => ("", ""),
            };
            ops.push(Op::Regex(nocase_regex(v.iter().map(Into::into), pre, post)?));
        } else {
            ops.push(match name {
                "startswith" => Op::StartsWith(v.to_vec()),
                "endswith" => Op::EndsWith(v.to_vec()),
                _ => Op::Contains(v.to_vec()),
            });
        }
    }
    let list = |v: &[Scalar]| nocase_regex(v.iter().map(|s| s.text().into()), "^", "$");
    let one = std::slice::from_ref;
    if nocase {
        if let Some(v) = &o.eq {
            ops.push(Op::RawRegex(list(one(v))?));
        }
        if let Some(v) = &o.ne {
            ops.push(Op::NotRegex(list(one(v))?));
        }
        if let Some(v) = o.one_of.as_ref().filter(|v| !v.is_empty()) {
            ops.push(Op::RawRegex(list(v)?));
        }
        if let Some(v) = o.not_in.as_ref().filter(|v| !v.is_empty()) {
            ops.push(Op::NotRegex(list(v)?));
        }
    } else {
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
    }
    if let Some(v) = &o.cidr {
        ops.push(Op::Cidr(v.values().iter().map(|s| parse_cidr(s)).collect::<Result<_>>()?));
    }
    if let Some(v) = &o.regex {
        let r = if nocase { format!("(?i){v}") } else { v.clone() };
        ops.push(Op::Regex(Regex::new(&r).with_context(|| format!("field {field}: bad regex"))?));
    }
    Ok(())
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
                    text_ops(o, field, &mut ops)?;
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
        if spec.match_all.is_empty() && spec.match_any.is_empty() && spec.where_.is_none() {
            bail!("{}: needs `match`, `match_any` or `where`", ctx());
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
        let group = spec.where_.as_ref().map(Group::compile).transpose().with_context(ctx)?;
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
            group,
            then,
            window_ms,
            suppress_ms,
        })
    }

    pub fn matches(&self, e: &Event) -> bool {
        self.all.iter().all(|c| c.eval(e))
            && (self.any.is_empty() || self.any.iter().any(|set| set.iter().all(|c| c.eval(e))))
            && self.group.as_ref().is_none_or(|g| g.eval(e))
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
        let v = self.fields.iter().find_map(|f| e.value(f));
        let v = v.as_deref();
        self.ops.iter().all(|op| match (op, v) {
            (Op::Exists(want), v) => v.is_some() == *want,
            (Op::Ne(x), v) => v != Some(x.as_str()),
            (Op::NotIn(xs), v) => v.is_none_or(|v| !xs.iter().any(|x| x == v)),
            (Op::NotRegex(r), v) => v.is_none_or(|v| !r.is_match(v)),
            (_, None) => false,
            (Op::Eq(x), Some(v)) => v == x,
            (Op::In(xs), Some(v)) => xs.iter().any(|x| x == v),
            (Op::Contains(xs), Some(v)) => raw_or_decoded(v, |v| xs.iter().any(|x| v.contains(x.as_str()))),
            (Op::StartsWith(xs), Some(v)) => raw_or_decoded(v, |v| xs.iter().any(|x| v.starts_with(x.as_str()))),
            (Op::EndsWith(xs), Some(v)) => raw_or_decoded(v, |v| xs.iter().any(|x| v.ends_with(x.as_str()))),
            (Op::RawRegex(r), Some(v)) => r.is_match(v),
            (Op::Cidr(nets), Some(v)) => nets.iter().any(|n| in_net(v, n)),
            (Op::Regex(r), Some(v)) => raw_or_decoded(v, |v| r.is_match(v)),
            (Op::Num(f, x), Some(v)) => v.trim().parse::<f64>().is_ok_and(|n| f(n, *x)),
        })
    }
}

fn raw_or_decoded(v: &str, f: impl Fn(&str) -> bool) -> bool {
    f(v) || decoded(v).is_some_and(|d| f(&d))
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

/// The request path with its query string, whichever attributes carry them.
const PATH_AND_QUERY: &str = "url.path_and_query";

/// The stored attributes or columns a rule field is read from. Backtests use
/// this to skip rows that cannot match, so a computed field must list every
/// attribute it can come from.
pub fn stored_fields(field: &str) -> Vec<&str> {
    match field {
        PATH_AND_QUERY => vec!["url.path", "http.target", "url.original", "url.full", "url.query"],
        f => vec![f],
    }
}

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

    /// Like `get`, plus fields computed from others. Keep `stored_fields` in
    /// step when adding one.
    fn value(&self, field: &str) -> Option<Cow<'a, str>> {
        if field != PATH_AND_QUERY {
            return self.get(field).map(Cow::Borrowed);
        }
        if let Some(p) = self.get("url.path") {
            return Some(match self.get("url.query") {
                Some(q) if !q.is_empty() => Cow::Owned(format!("{p}?{q}")),
                _ => Cow::Borrowed(p),
            });
        }
        let u = ["http.target", "url.original", "url.full", "url.query"].iter().find_map(|f| self.get(f))?;
        Some(Cow::Borrowed(match u.split_once("://") {
            Some((scheme, rest)) if !scheme.contains(['/', '?']) => rest.find('/').map_or("/", |i| &rest[i..]),
            _ => u,
        }))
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

/// Parse rule text holding exactly one rule: either a rule file with one
/// entry in `rules:`, or the rule itself.
pub fn parse_one(text: &str) -> Result<RuleSpec> {
    let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(text).context("not valid YAML")?;
    if v.get("rules").is_none() {
        // Parse from the text, not the value, so errors carry line numbers.
        return serde_yaml_ng::from_str(text).map_err(|e| anyhow!("{e}"));
    }
    let mut f: RuleFile = serde_yaml_ng::from_str(text).map_err(|e| anyhow!("{e}"))?;
    if f.rules.len() != 1 {
        bail!("expected one rule, found {}", f.rules.len());
    }
    Ok(f.rules.remove(0))
}

/// Rule as YAML, leaving out settings that have their default value.
pub fn to_yaml(spec: &RuleSpec) -> Result<String> {
    use serde_yaml_ng::Value as Y;
    fn prune(v: &mut Y) {
        match v {
            Y::Mapping(m) => {
                m.retain(|_, v| !v.is_null());
                m.values_mut().for_each(prune);
            }
            Y::Sequence(s) => s.iter_mut().for_each(prune),
            _ => {}
        }
    }
    let mut v = serde_yaml_ng::to_value(spec)?;
    prune(&mut v);
    if let Y::Mapping(m) = &mut v {
        m.retain(|k, v| match (k.as_str().unwrap_or(""), &*v) {
            ("description" | "category", Y::String(s)) => !s.is_empty(),
            ("mitre" | "match_any" | "group_by", Y::Sequence(s)) => !s.is_empty(),
            ("match", Y::Mapping(m)) => !m.is_empty(),
            ("source", Y::String(s)) => s != "logs",
            ("type", Y::String(s)) => s != "threshold",
            ("threshold", Y::Number(n)) => n.as_u64() != Some(1),
            _ => true,
        });
    }
    Ok(serde_yaml_ng::to_string(&v)?)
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
    use super::*;

    fn rule(yaml: &str) -> Rule {
        Rule::compile(parse_one(yaml).unwrap()).unwrap()
    }

    fn hit(r: &Rule, attrs: &[(&str, &str)]) -> bool {
        let a: Attrs = attrs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let none = Attrs::new();
        r.matches(&Event { ts_ms: 1, stream: "default", service: "web", severity: "INFO", body: "b", trace_id: "", status: "", attributes: &a, resource: &none })
    }

    #[test]
    fn url_decoding() {
        assert_eq!(decoded("id=1%27+OR+%271%27%3D%271").as_deref(), Some("id=1' OR '1'='1"));
        assert_eq!(decoded("plain=1"), None);
        assert_eq!(decoded("bad=%zz&end=%").as_deref(), None);
        assert_eq!(decoded("x=%E2%9C%93").as_deref(), Some("x=\u{2713}"));
    }

    #[test]
    fn nested_groups() {
        let r = rule("{id: a, name: a, severity: low, match: {m: GET}, where: {any: [{match: {x: 1}}, {all: [{match: {y: 1}}, {not: {match: {z: 1}}}]}]}}");
        assert!(hit(&r, &[("m", "GET"), ("x", "1")]));
        assert!(hit(&r, &[("m", "GET"), ("y", "1")]));
        assert!(!hit(&r, &[("m", "GET"), ("y", "1"), ("z", "1")]));
        assert!(!hit(&r, &[("x", "1")]), "`match` still applies");
        let empty = parse_one("{id: a, name: a, severity: low, where: {}}").unwrap();
        assert!(Rule::compile(empty).is_err());
    }

    #[test]
    fn text_operators() {
        let r = |c: &str| rule(&format!("{{id: a, name: a, severity: low, match: {{f: {c}}}}}"));
        assert!(hit(&r("{contains: [foo, bar]}"), &[("f", "a bar")]));
        assert!(!hit(&r("{contains: foo}"), &[("f", "a FOO")]));
        assert!(hit(&r("{contains: 'a.b', nocase: true}"), &[("f", "xA.Bx")]));
        assert!(!hit(&r("{contains: 'a.b', nocase: true}"), &[("f", "xaxbx")]));
        assert!(hit(&r("{startswith: /Adm}"), &[("f", "/Admin")]));
        assert!(!hit(&r("{startswith: dm, nocase: true}"), &[("f", "/Admin")]));
        assert!(hit(&r("{endswith: [.php, .asp], nocase: true}"), &[("f", "/X.ASP")]));
        assert!(hit(&r("{endswith: 'a b'}"), &[("f", "q=a%20b")]), "URL-decoded too");
        assert!(hit(&r("{eq: get, nocase: true}"), &[("f", "GET")]));
        assert!(!hit(&r("{eq: get, nocase: true}"), &[("f", "GETS")]));
        assert!(!hit(&r("{not_in: [a, b], nocase: true}"), &[("f", "B")]));
        assert!(hit(&r("{not_in: [a, b], nocase: true}"), &[]));
        let bad = parse_one("{id: a, name: a, severity: low, match: {f: {nocase: true}}}").unwrap();
        assert!(Rule::compile(bad).is_err());
    }

    #[test]
    fn cidr() {
        let r = rule("{id: a, name: a, severity: low, match: {ip: {cidr: [10.0.0.0/8, '2001:db8::/32', 1.2.3.4]}}}");
        for (ip, want) in [("10.9.8.7", true), ("11.0.0.1", false), ("2001:db8:1::1", true), ("2001:db9::1", false), ("1.2.3.4", true), ("::ffff:10.1.1.1", true), ("nope", false)] {
            assert_eq!(hit(&r, &[("ip", ip)]), want, "{ip}");
        }
        assert!(hit(&rule("{id: a, name: a, severity: low, match: {ip: {cidr: 0.0.0.0/0}}}"), &[("ip", "9.9.9.9")]));
        assert!(parse_cidr("10.0.0.0/33").is_err());
    }

    #[test]
    fn path_and_query() {
        let r = rule("{id: a, name: a, severity: low, match: {url.path_and_query: {startswith: '/a?b=1'}}}");
        assert!(hit(&r, &[("url.path", "/a"), ("url.query", "b=1&c")]));
        assert!(hit(&r, &[("http.target", "/a?b=1")]));
        assert!(hit(&r, &[("url.full", "https://shop.example/a?b=1")]));
        assert!(!hit(&r, &[("url.path", "/a")]));
    }

    #[test]
    fn yaml_round_trip() {
        for r in load(None, None).unwrap().rules {
            let y = to_yaml(&r.spec).unwrap();
            let back = parse_one(&y).unwrap_or_else(|e| panic!("{e}\n{y}"));
            assert_eq!(serde_json::to_value(&back).unwrap(), serde_json::to_value(&r.spec).unwrap());
        }
    }
}
