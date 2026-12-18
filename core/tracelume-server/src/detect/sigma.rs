//! Converts Sigma rules (https://sigmahq.io) to Tracelume rules.
//!
//! Mapping files say which log source becomes which stream and filter, and
//! what each field is called. A part of a rule that cannot be converted is
//! dropped only when that makes the rule match less; otherwise the rule is
//! skipped, so an import never alerts on more than its author meant.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::Path,
    sync::OnceLock,
};

use anyhow::{Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_yaml_ng::{Mapping as YMap, Value as Y};

use super::rules::{CondSpec, GroupSpec, OneOrMany, OpsSpec, Origin, Rule, RuleSpec, Scalar, Severity, Source, parse_duration};

const BUILTIN_MAPPINGS: &[(&str, &str)] = &[
    ("webserver.yaml", include_str!("../../rules/sigma-mappings/webserver.yaml")),
    ("authentication.yaml", include_str!("../../rules/sigma-mappings/authentication.yaml")),
];
pub const LICENSE: &str = "Detection Rule License (DRL) 1.1 https://github.com/SigmaHQ/Detection-Rule-License";

// ---------------- mapping files ----------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MappingFile {
    mappings: Vec<LogMapping>,
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct LogMapping {
    name: String,
    logsources: Vec<BTreeMap<String, String>>,
    #[serde(default)]
    stream: Option<String>,
    #[serde(default)]
    source: Source,
    #[serde(default, rename = "match")]
    filter: BTreeMap<String, CondSpec>,
    #[serde(default)]
    group_by: Vec<String>,
    #[serde(default)]
    keywords: Vec<String>,
    #[serde(default)]
    fields: BTreeMap<String, FieldMap>,
}

#[derive(Deserialize, Clone)]
#[serde(untagged)]
enum FieldMap {
    Name(String),
    Values { field: String, values: BTreeMap<String, String> },
}

pub struct Mappings(Vec<LogMapping>);

impl Mappings {
    /// `custom` (file name, text) come first, then the built-in mappings.
    pub fn new(custom: &[(String, String)]) -> Result<Self> {
        let mut all = vec![];
        let builtin = BUILTIN_MAPPINGS.iter().map(|(n, t)| (n.to_string(), t.to_string()));
        for (name, text) in custom.iter().cloned().chain(builtin) {
            let f: MappingFile = serde_yaml_ng::from_str(&text).with_context(|| format!("mapping file {name}"))?;
            all.extend(f.mappings);
        }
        Ok(Mappings(all))
    }

    /// Built-in mappings plus `<rules dir>/sigma-mappings/*.yaml`.
    pub fn load(rules_dir: Option<&Path>) -> Result<Self> {
        let mut custom = vec![];
        if let Some(d) = rules_dir.map(|d| d.join("sigma-mappings")).filter(|d| d.is_dir()) {
            for p in yaml_files(&d)? {
                custom.push((p.display().to_string(), std::fs::read_to_string(&p)?));
            }
        }
        Self::new(&custom)
    }

    /// The most specific mapping for a log source; earlier ones win ties.
    fn find(&self, ls: &BTreeMap<String, String>) -> Option<(&LogMapping, &BTreeMap<String, String>)> {
        let mut best: Option<(&LogMapping, &BTreeMap<String, String>)> = None;
        for m in &self.0 {
            for want in &m.logsources {
                let fits = !want.is_empty() && want.iter().all(|(k, v)| ls.get(k).is_some_and(|x| x.eq_ignore_ascii_case(v)));
                if fits && best.is_none_or(|(_, b)| want.len() > b.len()) {
                    best = Some((m, want));
                }
            }
        }
        best
    }
}

/// YAML files under a path (or the path itself), in a stable order.
pub fn yaml_files(p: &Path) -> Result<Vec<std::path::PathBuf>> {
    if !p.is_dir() {
        return Ok(vec![p.to_path_buf()]);
    }
    let mut out = vec![];
    for e in std::fs::read_dir(p).with_context(|| format!("read {}", p.display()))? {
        let e = e?;
        // Do not follow links: they could loop.
        if e.file_type()?.is_dir() {
            out.extend(yaml_files(&e.path())?);
        } else if e.path().extension().is_some_and(|x| x == "yml" || x == "yaml") {
            out.push(e.path());
        }
    }
    out.sort();
    Ok(out)
}

// ---------------- results ----------------

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Converted,
    /// Usable, but something in the original was left out or approximated.
    Partial,
    Skipped,
}

#[derive(Serialize)]
pub struct Item {
    pub file: String,
    pub title: String,
    pub sigma_id: String,
    pub state: State,
    /// Why it is partial or skipped, and other remarks.
    pub notes: Vec<String>,
    #[serde(skip)]
    pub rule: Option<RuleSpec>,
}

#[derive(Default)]
struct Notes {
    partial: bool,
    list: Vec<String>,
}

impl Notes {
    fn partial(&mut self, s: String) {
        self.partial = true;
        self.info(s);
    }
    fn info(&mut self, s: String) {
        if !self.list.contains(&s) {
            self.list.push(s);
        }
    }
}

/// `Err` is the reason something cannot be converted.
type Conv<T = GroupSpec> = std::result::Result<T, String>;

// ---------------- conversion ----------------

struct Doc {
    file: String,
    y: YMap,
}

impl Doc {
    fn s(&self, k: &str) -> String {
        self.y.get(k).and_then(text).unwrap_or_default().trim().to_string()
    }
}

/// Convert Sigma files (name, text). Every rule found gets one report item.
pub fn convert(files: &[(String, String)], maps: &Mappings, enabled: bool) -> Vec<Item> {
    let skipped = |file: &str, title: String, id: String, why: String| Item {
        file: file.into(),
        title,
        sigma_id: id,
        state: State::Skipped,
        notes: vec![why],
        rule: None,
    };
    let mut items = vec![];
    let mut docs = vec![];
    for (file, body) in files {
        let before = docs.len();
        for d in serde_yaml_ng::Deserializer::from_str(body) {
            match Y::deserialize(d) {
                Ok(Y::Mapping(y)) => docs.push(Doc { file: file.clone(), y }),
                Ok(Y::Null) => {}
                Ok(_) => items.push(skipped(file, String::new(), String::new(), "not a Sigma rule".into())),
                Err(e) => {
                    items.push(skipped(file, String::new(), String::new(), format!("not valid YAML: {e}")));
                    break;
                }
            }
        }
        if docs[before..].iter().any(|d| d.y.contains_key("action")) {
            docs.truncate(before);
            items.push(skipped(file, String::new(), String::new(), "uses the old `action: global` multi-document format".into()));
        }
    }

    // Correlations refer to other rules by id or name.
    let mut by_ref: HashMap<String, usize> = HashMap::new();
    for (i, d) in docs.iter().enumerate() {
        for k in ["id", "name"].map(|k| d.s(k)).into_iter().filter(|k| !k.is_empty()) {
            by_ref.entry(k).or_insert(i);
        }
    }
    let mut used_by: HashMap<usize, String> = HashMap::new();
    for d in &docs {
        if let Some(c) = d.y.get("correlation").filter(|c| c.get("generate").and_then(Y::as_bool) != Some(true)) {
            for i in list(c.get("rules")).iter().filter_map(text).filter_map(|r| by_ref.get(&r).copied()) {
                used_by.insert(i, d.s("title"));
            }
        }
    }

    let mut seen = HashSet::new();
    for (i, d) in docs.iter().enumerate() {
        let (title, id) = (d.s("title"), d.s("id"));
        if let Some(c) = used_by.get(&i) {
            items.push(skipped(&d.file, title, id, format!("only used as part of the correlation {c:?}")));
            continue;
        }
        let mut notes = Notes::default();
        let r = if let Some(c) = d.y.get("correlation") {
            correlation(d, c, &docs, &by_ref, maps, &mut notes)
        } else {
            rule(d, maps, &mut notes)
        };
        let r = r.and_then(|mut s| {
            s.enabled = enabled;
            if !seen.insert(s.id.clone()) {
                return Err(format!("another rule in this import has the id {}", s.id));
            }
            Rule::compile(s.clone()).map(|_| s).map_err(|e| format!("the converted rule is not valid: {e:#}"))
        });
        items.push(match r {
            Ok(s) => Item {
                file: d.file.clone(),
                title,
                sigma_id: id,
                state: if notes.partial { State::Partial } else { State::Converted },
                notes: notes.list,
                rule: Some(s),
            },
            Err(why) => skipped(&d.file, title, id, why),
        });
    }
    items
}

fn text(v: &Y) -> Option<String> {
    match v {
        Y::String(s) => Some(s.clone()),
        Y::Number(n) => Some(n.to_string()),
        Y::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// A list, or a single value as a list of one.
fn list(v: Option<&Y>) -> Vec<Y> {
    match v {
        None | Some(Y::Null) => vec![],
        Some(Y::Sequence(s)) => s.clone(),
        Some(x) => vec![x.clone()],
    }
}

fn header(d: &Doc) -> Conv<RuleSpec> {
    let title = d.s("title");
    if title.is_empty() {
        return Err("has no title".into());
    }
    let sigma_id = d.s("id");
    let slug = |s: &str| {
        let s: String = s.to_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
        s.split('-').filter(|p| !p.is_empty()).collect::<Vec<_>>().join("-")
    };
    let id = slug(if sigma_id.is_empty() { &title } else { &sigma_id });
    if id.is_empty() {
        return Err("has no usable id or title".into());
    }
    let severity = match d.s("level").as_str() {
        "informational" => Severity::Info,
        "" => Severity::Medium,
        l => Severity::parse(l).ok_or_else(|| format!("unknown level {l:?}"))?,
    };
    let tags: Vec<String> = list(d.y.get("tags")).iter().filter_map(text).map(|t| t.to_lowercase()).collect();
    let attack: Vec<&str> = tags.iter().filter_map(|t| t.strip_prefix("attack.")).collect();
    let is_technique = |t: &str| t.len() > 4 && t.starts_with('t') && t[1..].chars().all(|c| c.is_ascii_digit() || c == '.');
    let is_group_or_tool = |t: &str| t.len() > 1 && (t.starts_with('g') || t.starts_with('s')) && t[1..].chars().all(|c| c.is_ascii_digit());
    let (author, date) = (d.s("author"), |k: &str| d.s(k).replace('/', "-"));
    let mut description = d.s("description");
    let fps: Vec<String> = list(d.y.get("falsepositives")).iter().filter_map(text).filter(|s| !s.eq_ignore_ascii_case("unknown")).collect();
    if !fps.is_empty() {
        description += &format!("\n\nKnown false positives: {}", fps.join("; "));
    }
    // The license asks for the author to be named in messages about matches,
    // and findings and alerts carry the description.
    description += &format!("\n\nSigma rule{} ({LICENSE})", if author.is_empty() { String::new() } else { format!(" by {author}") });
    Ok(RuleSpec {
        id: format!("sigma.{id}"),
        name: title,
        description: description.trim().to_string(),
        enabled: false,
        severity,
        category: attack.iter().find(|t| !is_technique(t) && !is_group_or_tool(t)).map(|t| t.replace('_', "-")).unwrap_or_default(),
        mitre: attack.iter().filter(|t| is_technique(t)).map(|t| t.to_uppercase()).collect(),
        source: Source::Logs,
        kind: Default::default(),
        match_all: BTreeMap::new(),
        match_any: vec![],
        where_: None,
        then: None,
        group_by: vec![],
        distinct: None,
        threshold: 1,
        window: "5m".into(),
        suppress: None,
        title: None,
        origin: Some(Origin {
            kind: "sigma".into(),
            id: sigma_id,
            version: Some(date("modified")).filter(|s| !s.is_empty()).unwrap_or_else(|| date("date")),
            status: d.s("status"),
            author,
            license: LICENSE.into(),
            file: d.file.clone(),
            references: list(d.y.get("references")).iter().filter_map(text).collect(),
        }),
    })
}

/// `Rule name ({entity})`, which findings fill in.
fn set_title(s: &mut RuleSpec) {
    let who: Vec<String> = s.group_by.iter().map(|g| format!("{{{g}}}")).collect();
    s.title = (!who.is_empty()).then(|| format!("{} ({})", s.name, who.join(", ")));
}

fn mapping_for<'a>(d: &Doc, maps: &'a Mappings, notes: &mut Notes) -> Conv<&'a LogMapping> {
    let ls: BTreeMap<String, String> = d
        .y
        .get("logsource")
        .and_then(Y::as_mapping)
        .map(|m| m.iter().filter_map(|(k, v)| Some((text(k)?, text(v)?))).filter(|(k, _)| k != "definition").collect())
        .unwrap_or_default();
    let show = |m: &mut dyn Iterator<Item = (&String, &String)>| m.map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join(", ");
    let (m, want) = maps.find(&ls).ok_or_else(|| format!("no mapping for the log source ({})", show(&mut ls.iter())))?;
    let rest = show(&mut ls.iter().filter(|(k, _)| !want.contains_key(*k)));
    if !rest.is_empty() {
        notes.partial(format!("log source {rest} is not checked; the {} mapping covers more than that", m.name));
    }
    Ok(m)
}

fn rule(d: &Doc, maps: &Mappings, notes: &mut Notes) -> Conv<RuleSpec> {
    let mut s = header(d)?;
    let det = d.y.get("detection").and_then(Y::as_mapping).ok_or("has no detection section")?;
    let m = mapping_for(d, maps, notes)?;
    s.source = m.source;
    s.group_by = m.group_by.clone();

    let conds: Vec<String> = list(det.get("condition")).iter().filter_map(text).collect();
    let (query, agg) = match conds.as_slice() {
        [] => return Err("has no condition".into()),
        [one] => one.split_once('|').map_or((one.clone(), None), |(q, a)| (q.to_string(), Some(a.trim().to_string()))),
        many if many.iter().any(|c| c.contains('|')) => return Err("several conditions with aggregations".into()),
        many => (many.iter().map(|c| format!("({c})")).collect::<Vec<_>>().join(" or "), None),
    };
    let names: Vec<String> = det.keys().filter_map(text).filter(|k| k != "condition" && k != "timeframe").collect();
    let ast = parse_condition(&query, &names)?;
    let mut lower = Lower { det, map: m, notes };
    let g = lower.ast(&ast, true)?;
    place(&mut s, m, g);

    let timeframe = d.y.get("detection").and_then(|x| x.get("timeframe")).and_then(text);
    match (agg, timeframe) {
        (Some(a), tf) => {
            aggregate(&mut s, &a, m, notes)?;
            match tf {
                Some(tf) => s.window = window(&tf)?,
                None => notes.partial("counts events but gives no timeframe; a window of 5m is used".into()),
            }
        }
        (None, Some(tf)) => notes.info(format!("timeframe {tf} has no effect without an aggregation")),
        (None, None) => {}
    }
    set_title(&mut s);
    Ok(s)
}

fn window(tf: &str) -> Conv<String> {
    parse_duration(tf).map(|_| tf.trim().to_string()).map_err(|_| format!("timeframe {tf:?} is not supported"))
}

/// Put the converted conditions into `match` and `match_any` where they fit,
/// and the rest into `where`.
fn place(s: &mut RuleSpec, m: &LogMapping, g: GroupSpec) {
    s.match_all = m.filter.clone();
    if let Some(st) = &m.stream {
        s.match_all.insert("stream".into(), CondSpec::Eq(Scalar::S(st.clone())));
    }
    let only_exists = |c: &CondSpec| *c == exists(true);
    let mut rest = vec![];
    for part in conjuncts(g) {
        if is_leaf(&part) {
            for (f, c) in part.match_all {
                match s.match_all.get(&f) {
                    Some(old) if *old == c => {}
                    // A condition on a value implies that the field is there.
                    Some(old) if !only_exists(old) || c == exists(false) => rest.push(leaf(&f, c)),
                    _ => {
                        s.match_all.insert(f, c);
                    }
                }
            }
        } else if s.match_any.is_empty() && part.match_all.is_empty() && part.all.is_empty() && part.not.is_none() && part.any.iter().all(is_leaf) {
            s.match_any = part.any.into_iter().map(|g| g.match_all).collect();
        } else {
            rest.push(part);
        }
    }
    s.where_ = match rest.len() {
        0 => None,
        1 => rest.pop(),
        _ => Some(GroupSpec { all: rest, ..Default::default() }),
    };
}

fn aggregate(s: &mut RuleSpec, agg: &str, m: &LogMapping, notes: &mut Notes) -> Conv<()> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"(?i)^(\w+)\(\s*([^)]*?)\s*\)\s*(?:by\s+(.+?)\s*)?(>=|<=|==|>|<|=)\s*(\d+)$").unwrap());
    let c = re.captures(agg).ok_or_else(|| format!("aggregation {agg:?} is not supported"))?;
    let func = c[1].to_lowercase();
    if func != "count" {
        return Err(format!("aggregation {func}() is not supported, only count()"));
    }
    let n: u64 = c[5].parse().map_err(|_| "count is too large".to_string())?;
    threshold(s, &c[4], n, notes)?;
    s.group_by = match c.get(3) {
        Some(b) => b.as_str().split(',').map(|f| field(f.trim(), m, notes).0).collect(),
        None => vec![],
    };
    match &c[2] {
        "" | "*" => {}
        // Every event of a log source has the same category, so this can only
        // mean the number of events.
        f @ ("category" | "product" | "service") => notes.info(format!("count({f}) counts events")),
        f => s.distinct = Some(field(f, m, notes).0),
    }
    Ok(())
}

fn threshold(s: &mut RuleSpec, op: &str, n: u64, notes: &mut Notes) -> Conv<()> {
    s.threshold = match op {
        ">" => n.saturating_add(1),
        ">=" => n.max(1),
        "=" | "==" if n > 0 => {
            notes.info(format!("fires when the count reaches {n}"));
            n
        }
        _ => return Err(format!("a count {op} {n} is not supported: rules can only fire on reaching a number")),
    };
    Ok(())
}

/// Sigma's newer way of counting: a separate document that refers to a rule.
fn correlation(d: &Doc, c: &Y, docs: &[Doc], by_ref: &HashMap<String, usize>, maps: &Mappings, notes: &mut Notes) -> Conv<RuleSpec> {
    let kind = c.get("type").and_then(text).unwrap_or_default();
    if kind != "event_count" && kind != "value_count" {
        return Err(format!("correlation type {kind:?} is not supported, only event_count and value_count"));
    }
    let refs: Vec<String> = list(c.get("rules")).iter().filter_map(text).collect();
    let [r] = refs.as_slice() else {
        return Err("correlations of several rules are not supported".into());
    };
    let base = by_ref.get(r).map(|i| &docs[*i]).ok_or_else(|| format!("the rule {r:?} it refers to is not in this import"))?;
    let mut s = rule(base, maps, notes)?;
    if s.threshold != 1 || s.distinct.is_some() {
        return Err("correlates a rule that already counts events".into());
    }
    let m = mapping_for(base, maps, &mut Notes::default())?;
    let h = header(d)?;
    s = RuleSpec {
        id: h.id,
        name: h.name,
        description: h.description,
        origin: h.origin,
        severity: if d.s("level").is_empty() { s.severity } else { h.severity },
        category: if h.category.is_empty() { s.category } else { h.category },
        mitre: if h.mitre.is_empty() { s.mitre } else { h.mitre },
        ..s
    };
    s.group_by = list(c.get("group-by")).iter().filter_map(text).map(|f| field(&f, m, notes).0).collect();
    s.window = window(&c.get("timespan").and_then(text).ok_or("has no timespan")?)?;
    let cond = c.get("condition").and_then(Y::as_mapping).ok_or("has no simple count condition")?;
    let mut counted = false;
    for (k, v) in cond {
        let k = text(k).unwrap_or_default();
        if k == "field" {
            continue;
        }
        if counted {
            return Err("a count range is not supported".into());
        }
        counted = true;
        let op = match k.as_str() {
            "gt" => ">",
            "gte" => ">=",
            "eq" => "=",
            o => return Err(format!("count condition {o:?} is not supported")),
        };
        threshold(&mut s, op, v.as_u64().ok_or("the count is not a number")?, notes)?;
    }
    if !counted {
        return Err("has no count condition".into());
    }
    if kind == "value_count" {
        let f = cond.get("field").and_then(text).ok_or("value_count needs one field")?;
        s.distinct = Some(field(&f, m, notes).0);
    }
    set_title(&mut s);
    Ok(s)
}

/// The Tracelume field for a Sigma field, and the mapping of its values.
fn field<'a>(name: &str, m: &'a LogMapping, notes: &mut Notes) -> (String, Option<&'a BTreeMap<String, String>>) {
    let found = m.fields.get(name).or_else(|| m.fields.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v));
    match found {
        Some(FieldMap::Name(f)) => (f.clone(), None),
        Some(FieldMap::Values { field, values }) => (field.clone(), Some(values)),
        None => {
            notes.partial(format!("field {name} is not in the {} mapping; it is used as the attribute name", m.name));
            (name.to_string(), None)
        }
    }
}

// ---------------- groups ----------------

fn leaf(field: &str, c: CondSpec) -> GroupSpec {
    GroupSpec { match_all: BTreeMap::from([(field.to_string(), c)]), ..Default::default() }
}

fn exists(yes: bool) -> CondSpec {
    CondSpec::Ops(Box::new(OpsSpec { exists: Some(yes), ..Default::default() }))
}

fn is_leaf(g: &GroupSpec) -> bool {
    g.all.is_empty() && g.any.is_empty() && g.not.is_none()
}

fn conjuncts(g: GroupSpec) -> Vec<GroupSpec> {
    if g.match_all.is_empty() && g.any.is_empty() && g.not.is_none() {
        g.all.into_iter().flat_map(conjuncts).collect()
    } else {
        vec![g]
    }
}

fn all_of(parts: Vec<GroupSpec>) -> GroupSpec {
    let mut out = GroupSpec::default();
    for p in parts.into_iter().flat_map(conjuncts) {
        if is_leaf(&p) && p.match_all.keys().all(|k| !out.match_all.contains_key(k)) {
            out.match_all.extend(p.match_all);
        } else {
            out.all.push(p);
        }
    }
    if !out.match_all.is_empty() && !out.all.is_empty() {
        out.all.insert(0, GroupSpec { match_all: std::mem::take(&mut out.match_all), ..Default::default() });
    }
    if out.all.len() == 1 { out.all.remove(0) } else { out }
}

fn any_of(mut parts: Vec<GroupSpec>) -> GroupSpec {
    if parts.len() == 1 { parts.remove(0) } else { GroupSpec { any: parts, ..Default::default() } }
}

// ---------------- condition expression ----------------

#[derive(Debug, PartialEq)]
enum Ast {
    Name(String),
    And(Vec<Ast>),
    Or(Vec<Ast>),
    Not(Box<Ast>),
}

fn parse_condition(s: &str, names: &[String]) -> Conv<Ast> {
    let spaced = s.replace('(', " ( ").replace(')', " ) ");
    let toks: Vec<&str> = spaced.split_whitespace().collect();
    let mut p = Parser { toks, pos: 0, names, depth: 0 };
    let a = p.or()?;
    match p.peek() {
        None => Ok(a),
        Some(t) => Err(format!("condition: unexpected {t:?}")),
    }
}

struct Parser<'a> {
    toks: Vec<&'a str>,
    pos: usize,
    names: &'a [String],
    depth: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&'a str> {
        self.toks.get(self.pos).copied()
    }
    fn take(&mut self, word: &str) -> bool {
        let yes = self.peek().is_some_and(|t| t.eq_ignore_ascii_case(word));
        self.pos += yes as usize;
        yes
    }
    fn or(&mut self) -> Conv<Ast> {
        let mut v = vec![self.and()?];
        while self.take("or") {
            v.push(self.and()?);
        }
        Ok(if v.len() == 1 { v.remove(0) } else { Ast::Or(v) })
    }
    fn and(&mut self) -> Conv<Ast> {
        let mut v = vec![self.not()?];
        while self.take("and") {
            v.push(self.not()?);
        }
        Ok(if v.len() == 1 { v.remove(0) } else { Ast::And(v) })
    }
    fn not(&mut self) -> Conv<Ast> {
        self.depth += 1;
        if self.depth > 50 {
            return Err("condition is nested too deeply".into());
        }
        let r = if self.take("not") { Ok(Ast::Not(Box::new(self.not()?))) } else { self.atom() };
        self.depth -= 1;
        r
    }
    fn atom(&mut self) -> Conv<Ast> {
        let t = self.peek().ok_or("condition ends too early")?;
        self.pos += 1;
        if t == "(" {
            let a = self.or()?;
            return if self.take(")") { Ok(a) } else { Err("condition: missing )".into()) };
        }
        if self.peek().is_some_and(|n| n.eq_ignore_ascii_case("of")) {
            self.pos += 1;
            let pat = self.peek().ok_or("condition ends too early")?;
            self.pos += 1;
            let hits: Vec<Ast> = self
                .names
                .iter()
                .filter(|n| if pat.eq_ignore_ascii_case("them") { !n.starts_with('_') } else { glob(pat, n) })
                .map(|n| Ast::Name(n.clone()))
                .collect();
            if hits.is_empty() {
                return Err(format!("condition: nothing is called {pat}"));
            }
            return match t.to_lowercase().as_str() {
                "1" | "any" => Ok(Ast::Or(hits)),
                "all" => Ok(Ast::And(hits)),
                _ => Err(format!("condition: \"{t} of\" is not supported")),
            };
        }
        if self.names.iter().any(|n| n == t) {
            return Ok(Ast::Name(t.to_string()));
        }
        Err(format!("condition: {t:?} is not defined"))
    }
}

fn glob(pat: &str, s: &str) -> bool {
    let re = format!("^{}$", regex::escape(pat).replace(r"\*", ".*"));
    Regex::new(&re).is_ok_and(|r| r.is_match(s))
}

// ---------------- detection items ----------------

struct Lower<'a> {
    det: &'a YMap,
    map: &'a LogMapping,
    notes: &'a mut Notes,
}

impl Lower<'_> {
    /// Combine converted parts. `pos` is false inside a `not`. A part that
    /// failed may be dropped only if the whole rule then matches less.
    fn combine(&mut self, parts: Vec<Conv>, or: bool, pos: bool) -> Conv {
        let mut ok = vec![];
        let mut errs = vec![];
        for p in parts {
            match p {
                Ok(g) => ok.push(g),
                Err(e) => errs.push(e),
            }
        }
        if let Some(e) = errs.first() {
            if or != pos || ok.is_empty() {
                return Err(e.clone());
            }
            for e in &errs {
                self.notes.partial(format!("left out one alternative: {e}"));
            }
        }
        if ok.is_empty() {
            return Err("has an empty condition".into());
        }
        Ok(if or { any_of(ok) } else { all_of(ok) })
    }

    fn ast(&mut self, a: &Ast, pos: bool) -> Conv {
        match a {
            Ast::Name(n) => {
                let v = self.det.get(n.as_str()).cloned().unwrap_or(Y::Null);
                self.block(&v, pos)
            }
            Ast::Not(x) => Ok(GroupSpec { not: Some(Box::new(self.ast(x, !pos)?)), ..Default::default() }),
            Ast::And(v) | Ast::Or(v) => {
                let parts = v.iter().map(|x| self.ast(x, pos)).collect();
                self.combine(parts, matches!(a, Ast::Or(_)), pos)
            }
        }
    }

    /// A named search: a map of fields, or a list of maps and keywords.
    fn block(&mut self, v: &Y, pos: bool) -> Conv {
        match v {
            Y::Mapping(m) => {
                let parts = m
                    .iter()
                    .map(|(k, v)| {
                        let k = text(k).ok_or("a field name is not text")?;
                        self.item(&k, v, pos)
                    })
                    .collect();
                self.combine(parts, false, pos)
            }
            Y::Sequence(s) if s.iter().any(Y::is_mapping) => {
                let parts = s.iter().map(|x| self.block(x, pos)).collect();
                self.combine(parts, true, pos)
            }
            Y::Null => Err("has an empty search".into()),
            v => self.keywords(&list(Some(v)), &[], pos),
        }
    }

    fn keywords(&mut self, values: &[Y], mods: &[&str], pos: bool) -> Conv {
        if self.map.keywords.is_empty() {
            return Err(format!("the {} mapping has no fields to search for bare strings", self.map.name));
        }
        let all = mods.contains(&"all");
        let mut m: Vec<&str> = mods.iter().copied().filter(|m| *m != "all").collect();
        if !m.iter().any(|m| ["contains", "startswith", "endswith", "re"].contains(m)) {
            m.insert(0, "contains");
        }
        let fields = self.map.keywords.clone();
        // Each string may be in a different field, so `all` works per string.
        let sets: Vec<Vec<Y>> = if all { values.iter().map(|v| vec![v.clone()]).collect() } else { vec![values.to_vec()] };
        let parts = sets
            .iter()
            .map(|set| {
                let per_field = fields.iter().map(|f| self.values(f, None, set, &m, pos)).collect();
                self.combine(per_field, true, pos)
            })
            .collect();
        self.combine(parts, !all, pos)
    }

    fn item(&mut self, key: &str, v: &Y, pos: bool) -> Conv {
        let mut it = key.split('|');
        let name = it.next().unwrap_or_default();
        let mods: Vec<&str> = it.collect();
        let vals = match v {
            Y::Sequence(s) => s.clone(),
            v => vec![v.clone()],
        };
        if name.is_empty() {
            return self.keywords(&vals, &mods, pos);
        }
        let (f, map) = field(name, self.map, self.notes);
        self.values(&f, map, &vals, &mods, pos)
    }

    fn values(&mut self, f: &str, map: Option<&BTreeMap<String, String>>, vals: &[Y], mods: &[&str], pos: bool) -> Conv {
        const KNOWN: &[&str] = &["contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cased", "cidr", "exists", "gt", "gte", "lt", "lte", "neq"];
        if let Some(m) = mods.iter().find(|m| !KNOWN.contains(m)) {
            return Err(format!("modifier {m} is not supported"));
        }
        if mods.contains(&"neq") {
            let rest: Vec<&str> = mods.iter().copied().filter(|m| *m != "neq").collect();
            let g = self.values(f, map, vals, &rest, !pos)?;
            return Ok(GroupSpec { not: Some(Box::new(g)), ..Default::default() });
        }
        if vals.is_empty() {
            return Err(format!("field {f} has an empty list"));
        }
        let all = mods.contains(&"all");
        let parts: Vec<Conv<(Kind, Scalar)>> = vals.iter().map(|v| value(f, map, v, mods)).collect();
        // Put values that compare the same way into one condition.
        let mut merged: Vec<Conv<(Kind, Vec<Scalar>)>> = vec![];
        for p in parts {
            match p {
                Err(e) => merged.push(Err(e)),
                Ok((k, v)) => {
                    let same = merged.iter_mut().find_map(|x| match x {
                        Ok((k2, vs)) if *k2 == k && !all && k.lists() => Some(vs),
                        _ => None,
                    });
                    match same {
                        Some(vs) => vs.push(v),
                        None => merged.push(Ok((k, vec![v]))),
                    }
                }
            }
        }
        let groups = merged.into_iter().map(|p| p.map(|(k, v)| leaf(f, k.cond(v)))).collect();
        self.combine(groups, !all, pos)
    }
}

/// How a value is compared. `bool` is "ignore case".
#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Eq(bool),
    Contains(bool),
    Starts(bool),
    Ends(bool),
    Regex,
    Cidr,
    Exists(bool),
    Num(&'static str),
}

impl Kind {
    fn lists(self) -> bool {
        !matches!(self, Kind::Regex | Kind::Num(_) | Kind::Exists(_))
    }

    fn cond(self, mut v: Vec<Scalar>) -> CondSpec {
        let texts = |v: &[Scalar]| {
            let mut t: Vec<String> = v.iter().map(Scalar::text).collect();
            Some(if t.len() == 1 { OneOrMany::One(t.remove(0)) } else { OneOrMany::Many(t) })
        };
        let nc = |b: bool| b.then_some(true);
        let mut o = OpsSpec::default();
        match self {
            Kind::Eq(false) => return if v.len() == 1 { CondSpec::Eq(v.remove(0)) } else { CondSpec::AnyOf(v) },
            Kind::Eq(true) => {
                o.nocase = Some(true);
                if v.len() == 1 { o.eq = v.pop() } else { o.one_of = Some(v) }
            }
            Kind::Contains(b) => (o.contains, o.nocase) = (texts(&v), nc(b)),
            Kind::Starts(b) => (o.startswith, o.nocase) = (texts(&v), nc(b)),
            Kind::Ends(b) => (o.endswith, o.nocase) = (texts(&v), nc(b)),
            Kind::Regex => o.regex = v.pop().map(|s| s.text()),
            Kind::Cidr => o.cidr = texts(&v),
            Kind::Exists(b) => o.exists = Some(b),
            Kind::Num(op) => {
                let n = v.pop().and_then(|s| s.text().parse().ok());
                match op {
                    "gt" => o.gt = n,
                    "gte" => o.gte = n,
                    "lt" => o.lt = n,
                    _ => o.lte = n,
                }
            }
        }
        CondSpec::Ops(Box::new(o))
    }
}

fn value(f: &str, map: Option<&BTreeMap<String, String>>, v: &Y, mods: &[&str]) -> Conv<(Kind, Scalar)> {
    let has = |m: &str| mods.contains(&m);
    if v.is_null() {
        return Ok((Kind::Exists(false), Scalar::B(false)));
    }
    let t = text(v).ok_or_else(|| format!("field {f} has a value that is not text or a number"))?;
    let s = |t: &str| Scalar::S(t.to_string());
    if has("exists") {
        return Ok((Kind::Exists(v.as_bool().ok_or("exists needs true or false")?), s("")));
    }
    for op in ["gt", "gte", "lt", "lte"] {
        if has(op) {
            t.parse::<f64>().map_err(|_| format!("{op} needs a number, not {t:?}"))?;
            return Ok((Kind::Num(op), Scalar::S(t)));
        }
    }
    if has("cidr") {
        return Ok((Kind::Cidr, Scalar::S(t)));
    }
    if has("re") {
        let flags: String = ["i", "m", "s"].into_iter().filter(|m| has(m)).collect();
        let r = if flags.is_empty() { t.clone() } else { format!("(?{flags}){t}") };
        Regex::new(&r).map_err(|_| format!("regular expression {t:?} uses syntax Tracelume does not support (such as look-around)"))?;
        return Ok((Kind::Regex, Scalar::S(r)));
    }
    if let Some(x) = map.and_then(|m| m.iter().find(|(k, _)| k.eq_ignore_ascii_case(&t))) {
        return Ok((Kind::Eq(false), s(x.1)));
    }

    // Plain text, where * and ? are wildcards unless escaped.
    let mut pat = wildcards(&t);
    if has("contains") || has("endswith") {
        pat.insert(0, Tok::Star);
    }
    if has("contains") || has("startswith") {
        pat.push(Tok::Star);
    }
    let nocase = !has("cased") && t.chars().any(char::is_alphabetic);
    let open_start = pat.first() == Some(&Tok::Star);
    let open_end = pat.len() > 1 && pat.last() == Some(&Tok::Star) || pat == [Tok::Star];
    let lo = pat.iter().take_while(|t| **t == Tok::Star).count();
    let hi = pat.len() - pat.iter().rev().take_while(|t| **t == Tok::Star).count();
    if lo >= hi {
        // Only stars (any value), or nothing at all (an empty value).
        return Ok(if open_start { (Kind::Exists(true), s("")) } else { (Kind::Eq(false), s("")) });
    }
    let mid = &pat[lo..hi];
    if mid.iter().all(|t| matches!(t, Tok::Char(_))) {
        let lit: String = mid.iter().map(|t| if let Tok::Char(c) = t { *c } else { '*' }).collect();
        return Ok(match (open_start, open_end) {
            (true, true) => (Kind::Contains(nocase), Scalar::S(lit)),
            (true, false) => (Kind::Ends(nocase), Scalar::S(lit)),
            (false, true) => (Kind::Starts(nocase), Scalar::S(lit)),
            // Keep numbers as numbers, to read well.
            (false, false) => (Kind::Eq(nocase), v.as_i64().map(Scalar::I).unwrap_or(Scalar::S(lit))),
        });
    }
    let mut r = String::from(if nocase { "(?is)" } else { "(?s)" });
    r += if open_start { "" } else { "^" };
    for t in mid {
        match t {
            Tok::Star => r += ".*",
            Tok::One => r += ".",
            Tok::Char(c) => r += &regex::escape(&c.to_string()),
        }
    }
    r += if open_end { "" } else { "$" };
    Ok((Kind::Regex, Scalar::S(r)))
}

#[derive(PartialEq, Clone, Copy, Debug)]
enum Tok {
    Char(char),
    Star,
    One,
}

/// `\*`, `\?` and `\\` are literal; any other backslash is itself.
fn wildcards(s: &str) -> Vec<Tok> {
    let mut out = vec![];
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        out.push(match c {
            '\\' => match it.next_if(|n| ['*', '?', '\\'].contains(n)) {
                Some(n) => Tok::Char(n),
                None => Tok::Char('\\'),
            },
            '*' => Tok::Star,
            '?' => Tok::One,
            c => Tok::Char(c),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::{
        convert::Attrs,
        detect::rules::{self, Event},
    };

    fn maps() -> Mappings {
        Mappings::new(&[]).unwrap()
    }

    fn one(yaml: &str) -> Item {
        let mut v = convert(&[("t.yml".into(), yaml.into())], &maps(), true);
        assert_eq!(v.len(), 1);
        v.remove(0)
    }

    /// A webserver rule with this detection section (flow style).
    fn web(detection: &str) -> Item {
        one(&format!("title: T\nid: 1\nlevel: high\nlogsource: {{category: webserver}}\ndetection: {{{detection}}}"))
    }

    fn hits(i: &Item, attrs: &[(&str, &str)]) -> bool {
        let spec = i.rule.clone().unwrap_or_else(|| panic!("skipped: {:?}", i.notes));
        let mut a: Attrs = attrs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        a.entry("http.request.method".into()).or_insert("GET".into());
        let none = Attrs::new();
        Rule::compile(spec).unwrap().matches(&Event { ts_ms: 1, stream: "default", service: "gateway", severity: "INFO", body: "", trace_id: "", status: "", attributes: &a, resource: &none })
    }

    fn fixtures() -> (PathBuf, Vec<Item>) {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sigma");
        let files: Vec<(String, String)> = yaml_files(&dir.join("rules"))
            .unwrap()
            .iter()
            .map(|p| (p.file_name().unwrap().to_string_lossy().into_owned(), std::fs::read_to_string(p).unwrap()))
            .collect();
        (dir.join("expected"), convert(&files, &maps(), false))
    }

    #[test]
    fn golden() {
        let (dir, items) = fixtures();
        let mut want: BTreeMap<String, String> = BTreeMap::new();
        want.insert("report.txt".into(), crate::cli::report(&items) + "\n");
        for i in items {
            if let Some(r) = i.rule {
                let y = rules::to_yaml(&r).unwrap();
                let back = rules::parse_one(&y).unwrap();
                assert_eq!(serde_json::to_value(&back).unwrap(), serde_json::to_value(&r).unwrap(), "{} survives YAML", i.file);
                want.insert(i.file.replace(".yml", ".yaml"), y);
            }
        }
        if std::env::var_os("UPDATE_GOLDEN").is_some() {
            for (f, y) in &want {
                std::fs::write(dir.join(f), y).unwrap();
            }
        }
        let have: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(have.len(), want.len(), "stale files in expected/: {have:?}");
        for (f, y) in want {
            let on_disk = std::fs::read_to_string(dir.join(&f)).unwrap_or_default().replace("\r\n", "\n");
            assert_eq!(on_disk, y, "{f} differs (UPDATE_GOLDEN=1 rewrites it)");
        }
    }

    #[test]
    fn converted_rules_match() {
        let (_, items) = fixtures();
        let get = |f: &str| items.iter().find(|i| i.file == f).unwrap();
        let xss = get("web_xss_in_access_logs.yml");
        let q = |q: &'static str, st: &'static str| vec![("url.path", "/api/products"), ("url.query", q), ("http.response.status_code", st)];
        assert!(hits(xss, &q("q=<script>alert(1)</script>", "200")));
        assert!(hits(xss, &q("q=%3CSCRIPT%3Ealert(1)", "200")), "encoded, other case");
        assert!(!hits(xss, &q("q=<script>alert(1)</script>", "404")), "filtered status");
        assert!(!hits(xss, &q("q=lamp", "200")));
        let sqli = get("web_sql_injection_in_access_logs.yml");
        assert!(hits(sqli, &q("id=1 union select password", "500")));
        assert!(hits(sqli, &q("x=select * from users", "200")), "escaped star is literal");
        assert!(!hits(sqli, &q("q=union station", "200")));
        let ua = get("web_susp_useragents.yml");
        assert!(hits(ua, &[("user_agent.original", "sqlmap/1.8#stable")]));
        assert!(!hits(ua, &[("user_agent.original", "Mozilla/5.0")]));
        let shell = get("web_webshell_regeorg.yml");
        let post = [("http.request.method", "POST"), ("url.path", "/t.jsp"), ("url.query", "cmd=connect&target=1")];
        assert!(hits(shell, &post));
        assert!(!hits(shell, &[post[0], post[1], post[2], ("user_agent.original", "curl")]), "null means absent");
        let f5 = get("web_f5_tm_utility_bash_api_request.yml");
        assert!(hits(f5, &[("http.request.method", "POST"), ("url.path", "/mgmt/tm/util/bash")]));
        assert!(!hits(f5, &[("url.path", "/mgmt/tm/util/bash")]));
    }

    #[test]
    fn modifiers() {
        let p = |d: &str, path: &str| hits(&web(&format!("s: {{{d}}}, condition: s")), &[("url.path", path)]);
        assert!(p("cs-uri-stem|startswith: /ADMIN", "/admin/x"));
        assert!(!p("cs-uri-stem|startswith|cased: /ADMIN", "/admin/x"));
        assert!(p("cs-uri-stem|contains|all: [a, b]", "/b/a") && !p("cs-uri-stem|contains|all: [a, b]", "/b"));
        assert!(p("cs-uri-stem: '/a*z?'", "/a-b-zz") && !p("cs-uri-stem: '/a*z?'", "/a-b-z"));
        assert!(p("cs-uri-stem|re: '^/v\\d+/'", "/v12/x"));
        assert!(p("cs-uri-stem|re|i: '^/ADM'", "/adm"));
        assert!(p("cs-uri-stem|neq: /x", "/y") && !p("cs-uri-stem|neq: /x", "/x"));
        assert!(p("cs-uri-stem: '*'", "/y") && p("cs-host: null", "/y"));
        let ip = |d: &str| hits(&web(&format!("s: {{{d}}}, condition: s")), &[("client.address", "10.1.2.3"), ("http.response.status_code", "503")]);
        assert!(ip("c-ip|cidr: 10.0.0.0/8") && !ip("c-ip|cidr: [192.168.0.0/16]"));
        assert!(ip("sc-status|gte: 500") && !ip("sc-status|lt: 500") && ip("sc-status: 5*"));
    }

    #[test]
    fn conditions() {
        let names: Vec<String> = ["sel_a", "sel_b", "filter", "_x"].map(String::from).to_vec();
        let p = |s: &str| parse_condition(s, &names);
        let n = |s: &str| Ast::Name(s.into());
        assert_eq!(p("sel_a or sel_b and not filter"), Ok(Ast::Or(vec![n("sel_a"), Ast::And(vec![n("sel_b"), Ast::Not(Box::new(n("filter")))])])));
        assert_eq!(p("1 of sel_* AND NOT (filter)"), Ok(Ast::And(vec![Ast::Or(vec![n("sel_a"), n("sel_b")]), Ast::Not(Box::new(n("filter")))])));
        assert_eq!(p("all of them"), Ok(Ast::And(vec![n("sel_a"), n("sel_b"), n("filter")])), "_names are not in `them`");
        for bad in ["", "sel_a and", "(sel_a", "nope", "2 of sel_*", "1 of zzz*", "sel_a sel_b", "sel_a)"] {
            assert!(p(bad).is_err(), "{bad}");
        }
        assert!(p(&"not ".repeat(10_000)).is_err(), "deep nesting is refused");
        assert!(p(&"(".repeat(10_000)).is_err());
    }

    /// Parts are only dropped when the rule then matches less.
    #[test]
    fn never_matches_more() {
        let bad = "cs-uri-stem|re: '(?=x)'";
        let i = web(&format!("a: {{cs-uri-stem: /x}}, b: {{{bad}}}, condition: a or b"));
        assert_eq!(i.state, State::Partial);
        assert!(hits(&i, &[("url.path", "/x")]) && !hits(&i, &[("url.path", "/y")]));
        assert_eq!(web(&format!("a: {{cs-uri-stem: /x, {bad}}}, condition: a")).state, State::Skipped);
        assert_eq!(web(&format!("a: {{cs-uri-stem: /x}}, b: {{{bad}}}, condition: a and not b")).state, State::Skipped);
        assert_eq!(web(&format!("a: {{cs-method: GET}}, b: {{cs-uri-stem: /x, {bad}}}, condition: a and not b")).state, State::Partial);
        assert_eq!(web("a: {cs-uri-stem|base64offset: x}, condition: a").state, State::Skipped);
    }

    #[test]
    fn counting() {
        let r = web("s: {sc-status: 401}, timeframe: 2m, condition: s | count(cs-user-agent) by c-ip >= 5").rule.unwrap();
        assert_eq!((r.threshold, r.window.as_str(), r.distinct.as_deref()), (5, "2m", Some("user_agent.original|http.user_agent")));
        assert_eq!(r.group_by, ["client.address|source.ip"]);
        assert_eq!(web("s: {sc-status: 401}, condition: s | count() > 5").state, State::Partial);
        for bad in ["sum(x) by c-ip > 5", "count() by c-ip < 5", "near b"] {
            assert_eq!(web(&format!("s: {{sc-status: 401}}, timeframe: 2m, condition: s | {bad}")).state, State::Skipped, "{bad}");
        }
    }

    #[test]
    fn correlations() {
        let y = "title: Failed\nid: a1\nname: failed\nlogsource: {category: authentication}\ndetection: {s: {action: failure}, condition: s}\n---\n\
                 title: Many failed\nid: a2\nlevel: high\ncorrelation: {type: event_count, rules: [failed], group-by: [user], timespan: 10m, condition: {gte: 20}}\n---\n\
                 title: Order\nid: a3\ncorrelation: {type: temporal, rules: [failed], timespan: 1m}\n";
        let v = convert(&[("c.yml".into(), y.into())], &maps(), true);
        assert_eq!(v.iter().map(|i| i.state).collect::<Vec<_>>(), [State::Skipped, State::Converted, State::Skipped]);
        let r = v[1].rule.as_ref().unwrap();
        assert_eq!((r.id.as_str(), r.threshold, r.window.as_str(), r.group_by[0].as_str()), ("sigma.a2", 20, "10m", "user.id"));
        assert!(r.match_all.contains_key("event.outcome"));
    }

    #[test]
    fn mappings_and_bad_input() {
        let custom = "mappings: [{name: mine, logsources: [{category: webserver, product: nginx}], stream: edge, match: {}, fields: {sc-status: status_code}}]";
        let m = Mappings::new(&[("m.yaml".into(), custom.into())]).unwrap();
        let y = |ls: &str| format!("title: T\nid: 1\nlogsource: {{{ls}}}\ndetection: {{s: {{sc-status: 500}}, condition: s}}");
        let r = convert(&[("a".into(), y("category: webserver, product: nginx"))], &m, true).remove(0).rule.unwrap();
        assert!(r.match_all.contains_key("status_code") && r.match_all.contains_key("stream"));
        let i = convert(&[("a".into(), y("category: webserver, product: apache"))], &m, true).remove(0);
        assert_eq!(i.state, State::Partial, "{:?}", i.notes);
        let twice = [("a".into(), y("category: webserver")), ("b".into(), y("category: webserver"))];
        assert_eq!(convert(&twice, &m, true)[1].state, State::Skipped);
        for bad in ["a: [", "- x", "title: T", "title: T\nlogsource: {category: webserver}\ndetection: {condition: s}", "action: global\n---\ntitle: T"] {
            let v = convert(&[("a".into(), bad.into())], &m, true);
            assert!(!v.is_empty() && v.iter().all(|i| i.state == State::Skipped), "{bad}");
        }
        assert!(Mappings::new(&[("m".into(), "mappings: [{nme: x}]".into())]).is_err());
    }
}
