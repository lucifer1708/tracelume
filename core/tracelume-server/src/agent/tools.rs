//! Read-only investigation tools the agent can call. Every tool queries
//! ClickHouse with bound parameters (or as a `readonly` query) and returns a
//! size-capped JSON string.

use std::sync::Arc;

use anyhow::{Result, anyhow, bail};
use serde_json::{Map, Value, json};

use crate::{
    ch::ClickHouse,
    detect::findings::{FindingStore, ListFilter},
    query_lang::{self, Target},
};

/// Largest tool result sent back to Claude, in bytes.
const MAX_RESULT: usize = 24_000;
const MAX_BODY: usize = 600;

const QUERY_HELP: &str = "Search syntax (terms are ANDed): bare words match the log body \
case-insensitively; \"quoted phrase\"; -word excludes; field:value equals (service, level, \
trace_id, or any attribute such as user.id, source.ip, http.response.status_code, url.path); \
field:/api/* prefix match; field!=v; field>=500 numeric compare; has:field attribute exists. \
Empty query matches everything.";

const TIME_HELP: &str = "Times: `start`/`end` accept RFC 3339 (2026-12-10T14:03:00Z), epoch \
milliseconds, or a lookback such as 15m, 2h, 7d (meaning that long before now). Defaults: start \
1h ago, end now.";

/// Tool definitions. With `triage`, `submit_triage` is included; `actions`
/// lists (id, description) of response actions the agent may propose.
pub fn definitions(triage: bool) -> Vec<Value> {
    definitions_with_actions(triage, &[])
}

pub fn definitions_with_actions(triage: bool, actions: &[(String, String)]) -> Vec<Value> {
    let range = json!({
        "start": { "type": "string", "description": "Start of the time range." },
        "end": { "type": "string", "description": "End of the time range." },
        "stream": { "type": "string", "description": "Stream name. Default: default." }
    });
    let with = |extra: Value| {
        let mut p = range.as_object().unwrap().clone();
        p.extend(extra.as_object().unwrap().clone());
        Value::Object(p)
    };
    let mut tools = vec![
        json!({
            "name": "search_logs",
            "description": format!("Return matching log records, newest first, with the total match count. Use it to read the actual events behind a finding or question. {QUERY_HELP} {TIME_HELP}"),
            "input_schema": { "type": "object", "properties": with(json!({
                "query": { "type": "string", "description": "Search query." },
                "limit": { "type": "integer", "description": "Records to return, 1-50. Default 20." },
                "oldest_first": { "type": "boolean", "description": "Sort oldest first instead." }
            })), "required": ["query"] }
        }),
        json!({
            "name": "aggregate_logs",
            "description": format!("Count matching logs grouped by one field and return the top values with first and last seen times. Use it to see who/what is involved: top IPs, users, services, status codes, paths. {QUERY_HELP} {TIME_HELP}"),
            "input_schema": { "type": "object", "properties": with(json!({
                "query": { "type": "string", "description": "Search query." },
                "group_by": { "type": "string", "description": "Field to group by: service, level, body, or an attribute key such as source.ip." },
                "limit": { "type": "integer", "description": "Top values to return, 1-50. Default 15." }
            })), "required": ["query", "group_by"] }
        }),
        json!({
            "name": "log_timeline",
            "description": format!("Count matching logs per time bucket to see when activity started, peaked and stopped. {QUERY_HELP} {TIME_HELP}"),
            "input_schema": { "type": "object", "properties": with(json!({
                "query": { "type": "string", "description": "Search query." },
                "buckets": { "type": "integer", "description": "Roughly how many buckets, 5-60. Default 30." }
            })), "required": ["query"] }
        }),
        json!({
            "name": "search_traces",
            "description": format!("Find traces with spans matching a query (span name via name:, status:ERROR, service:, span attributes). Returns trace summaries. {QUERY_HELP} {TIME_HELP}"),
            "input_schema": { "type": "object", "properties": with(json!({
                "query": { "type": "string", "description": "Span search query." },
                "errors_only": { "type": "boolean", "description": "Only traces with an error span." },
                "limit": { "type": "integer", "description": "Traces to return, 1-30. Default 10." }
            })), "required": ["query"] }
        }),
        json!({
            "name": "get_trace",
            "description": "Return the spans (and correlated logs) of one trace.",
            "input_schema": { "type": "object", "properties": {
                "trace_id": { "type": "string", "description": "Hex trace id." }
            }, "required": ["trace_id"] }
        }),
        json!({
            "name": "list_findings",
            "description": "List detection findings (rule hits), newest first. Use it to find related activity, e.g. other findings for the same IP or user.",
            "input_schema": { "type": "object", "properties": {
                "status": { "type": "string", "description": "open, acknowledged, resolved, false_positive, or all (default)." },
                "severity": { "type": "string", "description": "Minimum severity: info, low, medium, high, critical." },
                "text": { "type": "string", "description": "Free text matched against title, rule and entity values (an IP, a user)." },
                "since": { "type": "string", "description": "Lookback such as 24h or an RFC 3339 time. Default 24h." },
                "limit": { "type": "integer", "description": "1-50. Default 20." }
            } }
        }),
        json!({
            "name": "get_finding",
            "description": "Return one finding with its entity, counts, distinct values and sample events.",
            "input_schema": { "type": "object", "properties": {
                "id": { "type": "string", "description": "Finding id." }
            }, "required": ["id"] }
        }),
        json!({
            "name": "run_sql",
            "description": "Run a read-only ClickHouse SQL query for anything the other tools cannot answer (joins, percentiles, metrics). \
        Tables: logs(org, stream, timestamp DateTime64(9), service, severity_text, body, trace_id, span_id, attributes Map(String,String), resource_attributes Map(String,String)); \
        spans(org, stream, timestamp, trace_id, span_id, parent_span_id, service, name, kind, duration_ns UInt64, status_code, status_message, attributes, resource_attributes); \
        metrics(org, stream, timestamp, service, name, kind, unit, value Float64, count, sum, attributes, resource_attributes); \
        findings(id, rule_id, severity, title, entity Map(String,String), first_seen, last_seen, count, status, updated_at; ReplacingMergeTree, use FINAL). \
        Read attributes as attributes['source.ip']. Always filter on timestamp and add LIMIT. At most 200 rows are returned.",
            "input_schema": { "type": "object", "properties": {
                "sql": { "type": "string", "description": "A single SELECT query." }
            }, "required": ["sql"] }
        }),
    ];
    if triage {
        tools.push(json!({
            "name": "submit_triage",
            "description": "Record your triage verdict for the finding. Call it exactly once, when your investigation is complete; it ends the investigation.",
            "strict": true,
            "input_schema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "verdict": { "type": "string", "enum": ["true_positive", "benign", "needs_review"],
                        "description": "true_positive: a real attack or compromise attempt. benign: expected or harmless activity. needs_review: the evidence is inconclusive." },
                    "confidence": { "type": "string", "enum": ["low", "medium", "high"] },
                    "summary": { "type": "string", "description": "Two to four sentences for an on-call engineer: what happened, who/what is involved, whether it succeeded." },
                    "evidence": { "type": "array", "items": { "type": "string" }, "description": "Specific observations backing the verdict, each with numbers or values from the data." },
                    "recommended_actions": { "type": "array", "items": { "type": "string" }, "description": "Concrete next steps, most urgent first. Empty if none." },
                    "related_finding_ids": { "type": "array", "items": { "type": "string" }, "description": "Ids of other findings that are part of the same activity. Empty if none." },
                    "incident_title": { "type": "string", "description": "Short title for the incident this belongs to, e.g. 'Credential attack on admin from 203.0.113.7'. Empty if benign." }
                },
                "required": ["verdict", "confidence", "summary", "evidence", "recommended_actions", "related_finding_ids", "incident_title"]
            }
        }));
        if !actions.is_empty() {
            let ids: Vec<&str> = actions.iter().map(|(id, _)| id.as_str()).collect();
            let help: Vec<String> = actions.iter().map(|(id, d)| format!("{id}: {d}")).collect();
            let t = tools.last_mut().unwrap();
            t["input_schema"]["properties"]["propose_actions"] = json!({
                "type": "array",
                "description": format!(
                    "Response actions to request, only for a true_positive you are confident about. \
                     An admin must approve each before it runs. Empty if none. Available: {}", help.join("; ")),
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "action_id": { "type": "string", "enum": ids },
                        "reason": { "type": "string", "description": "One or two sentences on why, with the key evidence." }
                    },
                    "required": ["action_id", "reason"]
                }
            });
            t["input_schema"]["required"].as_array_mut().unwrap().push(json!("propose_actions"));
        }
    }
    tools
}

/// Extra tools for AI hunts. Their calls are recorded, not run.
pub fn hunt_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "report_finding",
            "description": "Report one suspicious activity you found. It becomes a finding that people triage. Call it once per distinct activity.",
            "strict": true,
            "input_schema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "title": { "type": "string", "description": "Short, specific title, e.g. 'Slow password spray from 203.0.113.7 against 14 accounts'." },
                    "severity": { "type": "string", "enum": ["low", "medium", "high", "critical"] },
                    "summary": { "type": "string", "description": "Two to four sentences: what happened, who is involved, why it is suspicious." },
                    "entity": {
                        "type": "array",
                        "description": "Who or what this is about, e.g. [{field: source.ip, value: 203.0.113.7}].",
                        "items": {
                            "type": "object",
                            "additionalProperties": false,
                            "properties": { "field": { "type": "string" }, "value": { "type": "string" } },
                            "required": ["field", "value"]
                        }
                    },
                    "evidence": { "type": "array", "items": { "type": "string" }, "description": "Specific observations with values from the data." }
                },
                "required": ["title", "severity", "summary", "entity", "evidence"]
            }
        }),
        json!({
            "name": "finish_hunt",
            "description": "End the hunt. Call it once, after reporting any findings.",
            "strict": true,
            "input_schema": {
                "type": "object",
                "additionalProperties": false,
                "properties": { "summary": { "type": "string", "description": "What you looked at and what you found, in two or three sentences." } },
                "required": ["summary"]
            }
        }),
    ]
}

const RULE_FORMAT: &str = "Rule format (YAML): \
id (letters, digits, . _ -), name, description, severity (info|low|medium|high|critical), category, \
mitre [T1110], source (logs, the default, or spans), \
match {field: condition} (all must hold), match_any [{field: condition}, ...] (at least one set must hold), \
where (nested groups: {all: [...]}, {any: [...]}, {not: {...}}, {match: {field: condition}}), \
group_by [fields] (one finding per combination), distinct (count different values of this field instead of events), \
threshold (default 1), window (such as 5m, default 5m), suppress (default 1h), \
title with {field} placeholders from group_by and {count}. \
type: sequence with then {field: condition} fires on a `then` event after at least threshold `match` events in the window. \
A condition is a value, a list (any of), or operators: eq, ne, in, not_in, contains, startswith, endswith, cidr, \
regex (Rust syntax, no look-around), exists, gt, gte, lt, lte, and nocase: true to ignore case. \
Fields are attribute names, or body, service, severity, stream, status; a|b means the first one present; \
url.path_and_query is the path with its query string.";

/// Tools for writing detection rules.
pub fn rule_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "log_fields",
            "description": format!("List the attribute names on matching log records with how often they occur and example values. Use it before writing a rule or when you do not know the field names. {QUERY_HELP} {TIME_HELP}"),
            "input_schema": { "type": "object", "properties": {
                "query": { "type": "string", "description": "Search query to narrow the records. Empty for all." },
                "start": { "type": "string", "description": "Start of the time range." },
                "end": { "type": "string", "description": "End of the time range." },
                "stream": { "type": "string", "description": "Stream name. Default: default." }
            }, "required": ["query"] }
        }),
        json!({
            "name": "test_rule",
            "description": format!("Try a detection rule on stored data: replays a time range through the detection engine and returns the findings it would have opened, how many events matched, and findings per day. It changes nothing. Start defaults to 24h ago. {RULE_FORMAT}"),
            "input_schema": { "type": "object", "properties": {
                "yaml": { "type": "string", "description": "The rule, as YAML." },
                "start": { "type": "string", "description": "Start of the time range, such as 24h or 7d." },
                "end": { "type": "string", "description": "End of the time range." }
            }, "required": ["yaml"] }
        }),
    ]
}

/// Ends a rule draft; its input is the result.
pub fn propose_rule_definition() -> Value {
    json!({
        "name": "propose_rule",
        "description": "Hand over the finished rule for the user to review. Call it once, after testing the rule.",
        "strict": true,
        "input_schema": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "yaml": { "type": "string", "description": "The final rule, as YAML." },
                "summary": { "type": "string", "description": "Two to four sentences: what the rule catches, what the tests showed, and what it does not cover." }
            },
            "required": ["yaml", "summary"]
        }
    })
}

pub struct Tools {
    pub ch: ClickHouse,
    /// Free-form SQL runs as the org's restricted ClickHouse user, which a row
    /// policy limits to the org's rows. None: SQL is unavailable.
    pub sql_ch: Option<ClickHouse>,
    pub findings: Arc<FindingStore>,
    pub lab: Arc<crate::detect::lab::Lab>,
    pub org: String,
}

/// Parse a time argument; `None` falls back to `default_ms`.
pub fn parse_time(v: Option<&Value>, now: i64, default_ms: i64) -> Result<i64> {
    let s = match v {
        None | Some(Value::Null) => return Ok(default_ms),
        Some(Value::Number(n)) => return n.as_i64().ok_or_else(|| anyhow!("bad time {n}")),
        Some(Value::String(s)) if s.trim().is_empty() || s == "now" => {
            return Ok(if s == "now" { now } else { default_ms });
        }
        Some(Value::String(s)) => s.trim(),
        Some(o) => bail!("bad time {o}"),
    };
    if let Ok(ms) = s.parse::<i64>() {
        return Ok(ms);
    }
    if let Ok(t) = chrono::DateTime::parse_from_rfc3339(s) {
        return Ok(t.timestamp_millis());
    }
    let d = crate::detect::rules::parse_duration(s.trim_start_matches('-'))
        .map_err(|_| anyhow!("bad time {s:?}: use RFC 3339, epoch ms, or a lookback like 30m"))?;
    Ok(now - d.as_millis() as i64)
}

/// The severities at or above `min`, as a comma list for the findings filter.
fn min_severity(min: &str) -> Option<String> {
    const ORDER: [&str; 5] = ["info", "low", "medium", "high", "critical"];
    let i = ORDER.iter().position(|s| *s == min.trim().to_lowercase())?;
    Some(ORDER[i..].join(","))
}

fn int(input: &Value, k: &str, default: i64, lo: i64, hi: i64) -> i64 {
    input[k].as_i64().unwrap_or(default).clamp(lo, hi)
}

fn s<'a>(input: &'a Value, k: &str) -> &'a str {
    input[k].as_str().unwrap_or_default()
}

fn iso(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        .unwrap_or_default()
}

fn truncate(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_string();
    }
    let mut i = n;
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    format!("{}… [{} more bytes]", &s[..i], s.len() - i)
}

/// Serialise a result, cutting it down if it is too large for the context.
fn finish(v: Value) -> String {
    let out = serde_json::to_string(&v).unwrap_or_default();
    if out.len() <= MAX_RESULT {
        return out;
    }
    // Drop rows from the end of the largest array until it fits.
    let mut v = v;
    for _ in 0..200 {
        let Some(arr) = largest_array(&mut v) else {
            break;
        };
        let keep = (arr.len() * 3 / 4).max(1);
        if keep == arr.len() {
            break;
        }
        arr.truncate(keep);
        let out = serde_json::to_string(&v).unwrap_or_default();
        if out.len() <= MAX_RESULT {
            return out + "\n(result truncated to fit; narrow the query for more)";
        }
    }
    truncate(&serde_json::to_string(&v).unwrap_or_default(), MAX_RESULT)
}

fn largest_array(v: &mut Value) -> Option<&mut Vec<Value>> {
    let o = v.as_object_mut()?;
    let key = o
        .iter()
        .filter_map(|(k, x)| x.as_array().map(|a| (k.clone(), a.len())))
        .max_by_key(|(_, n)| *n)?
        .0;
    o.get_mut(&key)?.as_array_mut()
}

fn field_expr(field: &str, params: &mut Vec<(String, String)>) -> String {
    match field {
        "service" => "service".into(),
        "level" | "severity" | "severity_text" => "severity_text".into(),
        "body" | "message" => "substring(body, 1, 200)".into(),
        "trace_id" => "trace_id".into(),
        k => {
            params.push(("gk".into(), k.into()));
            "if(mapContains(attributes, {gk:String}), attributes[{gk:String}], resource_attributes[{gk:String}])".into()
        }
    }
}

struct Scope {
    where_sql: String,
    params: Vec<(String, String)>,
    start: i64,
    end: i64,
}

impl Tools {
    fn scope(&self, input: &Value, target: Target) -> Result<Scope> {
        let now = chrono::Utc::now().timestamp_millis();
        let end = parse_time(input.get("end"), now, now)?;
        let start = parse_time(input.get("start"), now, end - 3_600_000)?.min(end);
        let c = query_lang::compile(s(input, "query"), target, "q")?;
        let stream = input["stream"]
            .as_str()
            .filter(|x| !x.is_empty())
            .unwrap_or("default");
        let mut params = vec![
            ("org".into(), self.org.clone()),
            ("stream".into(), stream.to_string()),
            ("start".into(), start.to_string()),
            ("end".into(), end.to_string()),
        ];
        params.extend(c.params);
        Ok(Scope {
            where_sql: format!(
                "org = {{org:String}} AND stream = {{stream:String}} AND timestamp >= fromUnixTimestamp64Milli({{start:Int64}}) \
                 AND timestamp <= fromUnixTimestamp64Milli({{end:Int64}}) AND ({})",
                c.sql
            ),
            params,
            start,
            end,
        })
    }

    /// Run one tool. Errors become an error `tool_result` that Claude can read.
    pub async fn run(&self, name: &str, input: &Value) -> Result<String> {
        if let Some(raw) = input.get("__invalid_json") {
            bail!(
                "INVALID_JSON: the tool input could not be parsed ({}). Send the call again with valid JSON.",
                truncate(raw.as_str().unwrap_or(""), 200)
            );
        }
        match name {
            "search_logs" => self.search_logs(input).await,
            "aggregate_logs" => self.aggregate_logs(input).await,
            "log_timeline" => self.log_timeline(input).await,
            "search_traces" => self.search_traces(input).await,
            "get_trace" => self.get_trace(input).await,
            "list_findings" => self.list_findings(input).await,
            "get_finding" => self.get_finding(input).await,
            "run_sql" => self.run_sql(input).await,
            "log_fields" => self.log_fields(input).await,
            "test_rule" => self.test_rule(input).await,
            _ => bail!("unknown tool {name}"),
        }
    }

    async fn search_logs(&self, input: &Value) -> Result<String> {
        let sc = self.scope(input, Target::Logs)?;
        let limit = int(input, "limit", 20, 1, 50);
        let order = if input["oldest_first"].as_bool().unwrap_or(false) {
            "ASC"
        } else {
            "DESC"
        };
        let sql = format!(
            "SELECT toString(timestamp) AS time, service, severity_text AS level, body, trace_id, attributes, resource_attributes \
             FROM logs WHERE {} ORDER BY timestamp {order} LIMIT {limit}",
            sc.where_sql
        );
        let count = format!("SELECT count() AS c FROM logs WHERE {}", sc.where_sql);
        let (rows, total) = tokio::try_join!(
            self.ch.query(&sql, &sc.params, true, limit as u64),
            self.ch.query(&count, &sc.params, true, 1)
        )?;
        let hits: Vec<Value> = rows
            .rows
            .into_iter()
            .map(|mut r| {
                if let Some(Value::String(b)) = r.get("body") {
                    let b = truncate(b, MAX_BODY);
                    r.insert("body".into(), Value::String(b));
                }
                // Resource attributes repeat on every row; keep only the useful ones.
                if let Some(Value::Object(ra)) = r.remove("resource_attributes") {
                    let keep: Map<String, Value> = ra
                        .into_iter()
                        .filter(|(k, _)| k.starts_with("host.") || k.starts_with("deployment."))
                        .collect();
                    if !keep.is_empty() {
                        r.insert("resource".into(), Value::Object(keep));
                    }
                }
                if r.get("trace_id").and_then(Value::as_str) == Some("") {
                    r.remove("trace_id");
                }
                Value::Object(r)
            })
            .collect();
        let total = total
            .rows
            .first()
            .and_then(|r| r.get("c"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        Ok(finish(
            json!({ "range": [iso(sc.start), iso(sc.end)], "total_matches": total, "returned": hits.len(), "logs": hits }),
        ))
    }

    async fn aggregate_logs(&self, input: &Value) -> Result<String> {
        let mut sc = self.scope(input, Target::Logs)?;
        let field = s(input, "group_by").trim();
        if field.is_empty() {
            bail!("group_by is required");
        }
        let expr = field_expr(field, &mut sc.params);
        let limit = int(input, "limit", 15, 1, 50);
        let sql = format!(
            "SELECT {expr} AS value, count() AS count, toString(min(timestamp)) AS first_seen, toString(max(timestamp)) AS last_seen \
             FROM logs WHERE {} GROUP BY value ORDER BY count DESC LIMIT {limit}",
            sc.where_sql
        );
        let totals = format!(
            "SELECT count() AS total, uniq({expr}) AS distinct_values FROM logs WHERE {}",
            sc.where_sql
        );
        let (r, t) = tokio::try_join!(
            self.ch.query(&sql, &sc.params, true, limit as u64),
            self.ch.query(&totals, &sc.params, true, 1)
        )?;
        let t = t.rows.into_iter().next().unwrap_or_default();
        Ok(finish(json!({
            "range": [iso(sc.start), iso(sc.end)], "group_by": field,
            "total_matches": t.get("total"), "distinct_values": t.get("distinct_values"), "top": r.rows
        })))
    }

    async fn log_timeline(&self, input: &Value) -> Result<String> {
        let sc = self.scope(input, Target::Logs)?;
        let n = int(input, "buckets", 30, 5, 60);
        let step = ((sc.end - sc.start) / 1000 / n).max(1);
        let sql = format!(
            "SELECT toString(toStartOfInterval(timestamp, toIntervalSecond({step}))) AS bucket, count() AS count \
             FROM logs WHERE {} GROUP BY bucket ORDER BY bucket",
            sc.where_sql
        );
        let r = self.ch.query(&sql, &sc.params, true, 1000).await?;
        Ok(finish(
            json!({ "range": [iso(sc.start), iso(sc.end)], "bucket_seconds": step, "buckets": r.rows, "note": "empty buckets are omitted" }),
        ))
    }

    async fn search_traces(&self, input: &Value) -> Result<String> {
        let sc = self.scope(input, Target::Spans)?;
        let limit = int(input, "limit", 10, 1, 30);
        let errors = if input["errors_only"].as_bool().unwrap_or(false) {
            "HAVING errors > 0"
        } else {
            ""
        };
        let sql = format!(
            "WITH matched AS (SELECT DISTINCT trace_id FROM spans WHERE {w} LIMIT 2000) \
             SELECT trace_id, toString(min(timestamp)) AS start, \
               round((max(toUnixTimestamp64Nano(timestamp) + duration_ns) - min(toUnixTimestamp64Nano(timestamp))) / 1e6, 2) AS duration_ms, \
               count() AS spans, countIf(status_code = 'ERROR') AS errors, \
               argMinIf(name, timestamp, parent_span_id = '') AS root, groupUniqArray(service) AS services \
             FROM spans WHERE org = {{org:String}} AND trace_id IN matched GROUP BY trace_id {errors} ORDER BY start DESC LIMIT {limit}",
            w = sc.where_sql
        );
        let r = self.ch.query(&sql, &sc.params, true, limit as u64).await?;
        Ok(finish(
            json!({ "range": [iso(sc.start), iso(sc.end)], "traces": r.rows }),
        ))
    }

    async fn get_trace(&self, input: &Value) -> Result<String> {
        let tid = s(input, "trace_id").trim().to_lowercase();
        if tid.is_empty() || tid.len() > 64 || !tid.chars().all(|c| c.is_ascii_hexdigit()) {
            bail!("trace_id must be hex");
        }
        let p = vec![
            ("org".into(), self.org.clone()),
            ("tid".into(), tid.clone()),
        ];
        let spans = self.ch.query(
            "SELECT span_id, parent_span_id, service, name, kind, toString(timestamp) AS start, round(duration_ns / 1e6, 3) AS duration_ms, \
             status_code, status_message, attributes FROM spans WHERE org = {org:String} AND trace_id = {tid:String} ORDER BY timestamp LIMIT 200",
            &p, true, 200,
        );
        let logs = self.ch.query(
            "SELECT toString(timestamp) AS time, service, severity_text AS level, substring(body, 1, 400) AS body, span_id \
             FROM logs WHERE org = {org:String} AND trace_id = {tid:String} ORDER BY timestamp LIMIT 100",
            &p, true, 100,
        );
        let (spans, logs) = tokio::try_join!(spans, logs)?;
        Ok(finish(
            json!({ "trace_id": tid, "spans": spans.rows, "logs": logs.rows }),
        ))
    }

    async fn list_findings(&self, input: &Value) -> Result<String> {
        let now = chrono::Utc::now().timestamp_millis();
        let since = parse_time(input.get("since"), now, now - 24 * 3_600_000)?;
        let status = s(input, "status");
        let f = ListFilter {
            status: (!status.is_empty() && status != "all").then(|| status.to_string()),
            severity: min_severity(s(input, "severity")),
            q: Some(s(input, "text").to_string()).filter(|x| !x.is_empty()),
            start: Some(since),
            limit: Some(int(input, "limit", 20, 1, 50) as u64),
            ..Default::default()
        };
        let list = self.findings.list(&f).await?;
        let rows: Vec<Value> = list
            .iter()
            .map(|f| {
                json!({
                    "id": f.id, "rule": f.rule_id, "severity": f.severity, "title": f.title, "status": f.status,
                    "entity": f.entity, "count": f.count, "first_seen": iso(f.first_seen), "last_seen": iso(f.last_seen),
                })
            })
            .collect();
        Ok(finish(json!({ "findings": rows })))
    }

    async fn get_finding(&self, input: &Value) -> Result<String> {
        let id = s(input, "id");
        let f = self
            .findings
            .get(id)
            .await?
            .ok_or_else(|| anyhow!("no finding with id {id}"))?;
        Ok(finish(finding_json(&f)))
    }

    async fn log_fields(&self, input: &Value) -> Result<String> {
        let sc = self.scope(input, Target::Logs)?;
        let sql = format!(
            "SELECT kv.1 AS field, count() AS count, uniq(kv.2) AS distinct_values, groupUniqArray(5)(substring(kv.2, 1, 100)) AS examples \
             FROM (SELECT arrayJoin(CAST(attributes, 'Array(Tuple(String, String))')) AS kv FROM logs WHERE {} LIMIT 500000) \
             GROUP BY field ORDER BY count DESC LIMIT 80",
            sc.where_sql
        );
        let r = self.ch.query(&sql, &sc.params, true, 80).await?;
        Ok(finish(json!({ "range": [iso(sc.start), iso(sc.end)], "fields": r.rows })))
    }

    async fn test_rule(&self, input: &Value) -> Result<String> {
        let spec = crate::detect::rules::parse_one(s(input, "yaml"))?;
        let now = chrono::Utc::now().timestamp_millis();
        let end = parse_time(input.get("end"), now, now)?;
        let start = parse_time(input.get("start"), now, end - 24 * 3_600_000)?;
        let r = self.lab.run_to_end(spec, start, end).await?;
        Ok(finish(r.summary()))
    }

    async fn run_sql(&self, input: &Value) -> Result<String> {
        let sql = s(input, "sql").trim().trim_end_matches(';');
        let head = sql.trim_start().to_lowercase();
        if !(head.starts_with("select") || head.starts_with("with")) {
            bail!("only SELECT queries are allowed");
        }
        // ClickHouse rejects writes (readonly=2, SELECT-only grants), and a row
        // policy limits the restricted user to this org's rows.
        let ch = self.sql_ch.as_ref().ok_or_else(|| anyhow::anyhow!("SQL is not available for this organization"))?;
        let r = ch.query(sql, &[], true, 200).await?;
        Ok(finish(json!({ "rows": r.rows, "rows_read": r.rows_read })))
    }
}

/// A finding as the agent sees it.
pub fn finding_json(f: &crate::detect::findings::Finding) -> Value {
    json!({
        "id": f.id, "rule_id": f.rule_id, "rule_name": f.rule_name, "severity": f.severity,
        "category": f.category, "mitre": f.mitre, "title": f.title, "description": f.description,
        "entity": f.entity, "stream": f.stream, "source": f.source,
        "first_seen": iso(f.first_seen), "last_seen": iso(f.last_seen), "count": f.count,
        "distinct_field": f.distinct_field, "distinct_count": f.distinct_count,
        "distinct_values": f.distinct_values.iter().take(30).collect::<Vec<_>>(),
        "sample_events": f.samples.iter().take(5).collect::<Vec<_>>(),
        "log_query": f.query, "status": f.status, "analyst_note": f.note,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        let now = 1_800_000_000_000;
        assert_eq!(parse_time(None, now, 5).unwrap(), 5);
        assert_eq!(
            parse_time(Some(&json!("15m")), now, 0).unwrap(),
            now - 900_000
        );
        assert_eq!(
            parse_time(Some(&json!("-2h")), now, 0).unwrap(),
            now - 7_200_000
        );
        assert_eq!(parse_time(Some(&json!("now")), now, 0).unwrap(), now);
        assert_eq!(parse_time(Some(&json!(1234)), now, 0).unwrap(), 1234);
        assert_eq!(
            parse_time(Some(&json!("2026-12-10T00:00:00Z")), now, 0).unwrap(),
            1_796_860_800_000
        );
        assert!(parse_time(Some(&json!("yesterday")), now, 0).is_err());
    }

    #[test]
    fn big_results_are_cut_to_fit() {
        let rows: Vec<Value> = (0..5000)
            .map(|i| json!({ "i": i, "body": "x".repeat(50) }))
            .collect();
        let out = finish(json!({ "total": 5000, "logs": rows }));
        assert!(out.len() <= MAX_RESULT + 100, "{}", out.len());
        assert!(out.contains("\"total\":5000"));
        assert!(out.ends_with("narrow the query for more)"));
    }

    #[test]
    fn severity_floor() {
        assert_eq!(min_severity("high").as_deref(), Some("high,critical"));
        assert_eq!(min_severity(""), None);
    }

    #[test]
    fn triage_tool_is_strict() {
        let defs = definitions(true);
        let t = defs.iter().find(|d| d["name"] == "submit_triage").unwrap();
        assert_eq!(t["strict"], true);
        let props = t["input_schema"]["properties"].as_object().unwrap();
        let req: Vec<&str> = t["input_schema"]["required"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            props.len(),
            req.len(),
            "strict tools must list every property as required"
        );
        assert!(
            !definitions(false)
                .iter()
                .any(|d| d["name"] == "submit_triage")
        );
    }
}
