//! Query & management REST API used by the UI and SDK clients.

use std::{collections::BTreeMap, convert::Infallible, sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
    routing::{get, post, put},
};
use futures::{Stream, StreamExt};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    AppState,
    access::Ctx,
    auth::Role,
    ch::QueryResult,
    query_lang::{self, Target},
    streams::Kind,
};

type S = State<Arc<AppState>>;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/health", get(health))
        .route("/api/streams", get(list_streams))
        .route("/api/streams/{kind}/{name}", put(update_stream))
        .route("/api/streams/{kind}/{name}/stats", get(stream_stats))
        .route("/api/logs/search", post(logs_search))
        .route("/api/logs/histogram", post(logs_histogram))
        .route("/api/logs/fields", post(logs_fields))
        .route("/api/logs/tail", get(logs_tail))
        .route("/api/metrics/names", get(metric_names))
        .route("/api/metrics/query", post(metrics_query))
        .route("/api/traces", post(traces_search))
        .route("/api/traces/{trace_id}", get(trace_get))
        .route("/api/services", get(services))
        .route("/api/sql", post(sql))
        .route("/api/findings", get(findings_list))
        .route("/api/findings/summary", get(findings_summary))
        .route("/api/findings/{id}", get(finding_get))
        .route("/api/findings/{id}/status", post(finding_status))
        .route("/api/rules", get(rules_list))
        .route("/api/alerts/test", post(alert_test))
        .route(
            "/api/findings/{id}/triage",
            get(triage_get).post(triage_run),
        )
        .route("/api/incidents", get(incidents_list))
        .route("/api/incidents/{id}", get(incident_get))
        .route("/api/incidents/{id}/status", post(incident_status))
        .route("/api/agent/status", get(agent_status))
        .route("/api/patterns", post(patterns_list))
        .route("/api/hunts", get(hunts_list))
        .route("/api/hunts/{id}/runs", get(hunt_runs))
        .route("/api/hunts/{id}/run", post(hunt_run))
        .route("/api/insights/status", get(insights_status))
        .route("/api/agent/chat", post(agent_chat))
        .route("/api/agent/conversations", get(conversations_list))
        .route(
            "/api/agent/conversations/{id}",
            get(conversation_get).delete(conversation_delete),
        )
}

// ---------------- errors ----------------

pub struct ApiError(pub StatusCode, pub String);

impl<E: std::fmt::Display> From<E> for ApiError {
    fn from(e: E) -> Self {
        ApiError(StatusCode::BAD_REQUEST, e.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

type R<T = Json<Value>> = Result<T, ApiError>;

// ---------------- helpers ----------------

#[derive(Deserialize, Clone)]
pub struct TimeRange {
    /// Unix epoch milliseconds. Defaults: last 15 minutes.
    start: Option<i64>,
    end: Option<i64>,
}

impl TimeRange {
    fn resolve(&self) -> (i64, i64) {
        let now = chrono::Utc::now().timestamp_millis();
        let end = self.end.unwrap_or(now);
        let start = self.start.unwrap_or(end - 15 * 60 * 1000);
        (start.min(end), end)
    }
}

/// Pick a "nice" bucket size giving roughly `target` buckets.
fn bucket_secs(start: i64, end: i64, target: i64) -> i64 {
    let span = ((end - start) / 1000).max(1);
    let raw = span / target.max(1);
    const NICE: &[i64] = &[
        1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400,
    ];
    *NICE.iter().find(|&&n| n >= raw).unwrap_or(&86400)
}

struct Params(Vec<(String, String)>);

impl Params {
    fn new(org: &str, stream: &str, start: i64, end: i64) -> Self {
        Params(vec![
            ("org".into(), org.into()),
            ("stream".into(), stream.into()),
            ("start".into(), start.to_string()),
            ("end".into(), end.to_string()),
        ])
    }
    fn add(&mut self, k: &str, v: impl ToString) -> &mut Self {
        self.0.push((k.into(), v.to_string()));
        self
    }
    fn extend(&mut self, v: Vec<(String, String)>) {
        self.0.extend(v);
    }
}

const BASE_WHERE: &str = "org = {org:String} AND stream = {stream:String} \
    AND timestamp >= fromUnixTimestamp64Milli({start:Int64}) \
    AND timestamp <= fromUnixTimestamp64Milli({end:Int64})";

fn result_json(r: QueryResult) -> Json<Value> {
    Json(
        json!({ "columns": r.columns, "rows": r.rows, "rows_read": r.rows_read, "took_ms": r.elapsed_ms }),
    )
}

fn num(v: &Value) -> f64 {
    v.as_f64()
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        .unwrap_or(0.0)
}

// ---------------- health & streams ----------------

async fn health(State(app): S) -> Json<Value> {
    Json(
        json!({ "status": "ok", "clickhouse": app.ch.ping().await, "version": env!("CARGO_PKG_VERSION") }),
    )
}

#[derive(Deserialize)]
struct StreamsQ {
    #[serde(rename = "type")]
    kind: Option<String>,
}

async fn list_streams(s: Ctx, Query(q): Query<StreamsQ>) -> R {
    let kind = q
        .kind
        .as_deref()
        .map(|k| Kind::parse(k).ok_or("unknown type"))
        .transpose()?;
    Ok(Json(
        json!({ "streams": s.app.streams.list(&s.org, kind).await }),
    ))
}

#[derive(Deserialize)]
struct StreamUpdate {
    retention_days: Option<u16>,
    description: Option<String>,
}

async fn update_stream(
    s: Ctx,
    Path((kind, name)): Path<(String, String)>,
    Json(b): Json<StreamUpdate>,
) -> R {
    s.need(Role::Admin)?;
    let kind = Kind::parse(&kind).ok_or("unknown type")?;
    s.audit("stream.update", &format!("{}/{name}", kind.as_str()), json!({ "retention_days": b.retention_days })).await;
    let info = s
        .app
        .streams
        .update(&s.org, kind, &name, b.retention_days, b.description)
        .await?;
    Ok(Json(json!(info)))
}

async fn stream_stats(s: Ctx, Path((kind, name)): Path<(String, String)>) -> R {
    let kind = Kind::parse(&kind).ok_or("unknown type")?;
    let p = vec![
        ("org".into(), s.org.clone()),
        ("stream".into(), name.clone()),
    ];
    let r = s
        .ch
        .query(
            &format!(
                "SELECT count() AS rows, min(timestamp) AS first, max(timestamp) AS last, \
                 uniqExact(service) AS services FROM {} WHERE org = {{org:String}} AND stream = {{stream:String}}",
                kind.table()
            ),
            &p,
            true,
            1,
        )
        .await?;
    Ok(Json(
        r.rows
            .into_iter()
            .next()
            .map(Value::Object)
            .unwrap_or(json!({})),
    ))
}

// ---------------- logs ----------------

#[derive(Deserialize, Clone)]
pub struct LogSearch {
    stream: Option<String>,
    #[serde(default)]
    q: String,
    #[serde(flatten)]
    range: TimeRange,
    limit: Option<u32>,
    offset: Option<u32>,
    #[serde(default)]
    asc: bool,
}

fn log_where(org: &str, b: &LogSearch) -> Result<(String, Params), ApiError> {
    let (start, end) = b.range.resolve();
    let mut p = Params::new(org, b.stream.as_deref().unwrap_or("default"), start, end);
    let c = query_lang::compile(&b.q, Target::Logs, "q")?;
    p.extend(c.params);
    Ok((format!("{BASE_WHERE} AND ({})", c.sql), p))
}

const LOG_COLS: &str = "toUnixTimestamp64Nano(timestamp) AS ts_ns, toString(timestamp) AS time, \
    service, severity_text, body, trace_id, span_id, attributes, resource_attributes";

async fn logs_search(s: Ctx, Json(b): Json<LogSearch>) -> R {
    let (w, mut p) = log_where(&s.org, &b)?;
    let limit = b.limit.unwrap_or(100).min(1000);
    p.add("limit", limit).add("offset", b.offset.unwrap_or(0));
    let order = if b.asc { "ASC" } else { "DESC" };
    let sql = format!(
        "SELECT {LOG_COLS} FROM logs WHERE {w} ORDER BY timestamp {order} \
         LIMIT {{limit:UInt32}} OFFSET {{offset:UInt32}}"
    );
    let count_sql = format!("SELECT count() AS c FROM logs WHERE {w}");
    let (hits, total) = tokio::try_join!(
        s.ch.query(&sql, &p.0, true, limit as u64),
        s.ch.query(&count_sql, &p.0, true, 1),
    )?;
    let total = total
        .rows
        .first()
        .and_then(|r| r.get("c"))
        .map(num)
        .unwrap_or(0.0) as u64;
    Ok(Json(
        json!({ "hits": hits.rows, "total": total, "took_ms": hits.elapsed_ms }),
    ))
}

async fn logs_histogram(s: Ctx, Json(b): Json<LogSearch>) -> R {
    let (w, mut p) = log_where(&s.org, &b)?;
    let (start, end) = b.range.resolve();
    let step = bucket_secs(start, end, 60);
    p.add("step", step);
    let sql = format!(
        "SELECT toUnixTimestamp(toStartOfInterval(timestamp, toIntervalSecond({{step:UInt32}}))) * 1000 AS t, \
         severity_text AS level, count() AS c FROM logs WHERE {w} GROUP BY t, level ORDER BY t"
    );
    let r = s.ch.query(&sql, &p.0, true, 100_000).await?;
    Ok(Json(json!({ "step_s": step, "buckets": r.rows })))
}

pub async fn logs_fields(s: Ctx, Json(b): Json<LogSearch>) -> R {
    let (w, p) = log_where(&s.org, &b)?;
    let keys = format!(
        "SELECT k AS key, count() AS c FROM (SELECT arrayJoin(mapKeys(attributes)) AS k FROM logs WHERE {w} LIMIT 50000) \
         GROUP BY k ORDER BY c DESC LIMIT 100"
    );
    let svc = format!(
        "SELECT service AS value, count() AS c FROM logs WHERE {w} GROUP BY value ORDER BY c DESC LIMIT 20"
    );
    let lvl = format!(
        "SELECT severity_text AS value, count() AS c FROM logs WHERE {w} GROUP BY value ORDER BY c DESC LIMIT 20"
    );
    let (k, sv, lv) = tokio::try_join!(
        s.ch.query(&keys, &p.0, true, 100),
        s.ch.query(&svc, &p.0, true, 20),
        s.ch.query(&lvl, &p.0, true, 20),
    )?;
    Ok(Json(
        json!({ "attributes": k.rows, "service": sv.rows, "level": lv.rows }),
    ))
}

#[derive(Deserialize)]
struct TailQ {
    stream: Option<String>,
    #[serde(default)]
    q: String,
}

/// Live tail over Server-Sent Events: polls for rows newer than the last seen.
async fn logs_tail(
    s: Ctx,
    Query(t): Query<TailQ>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let c = query_lang::compile(&t.q, Target::Logs, "q")?;
    let stream = t.stream.unwrap_or_else(|| "default".into());
    let out = async_stream::stream! {
        let mut since = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0) - 5_000_000_000;
        loop {
            let mut p = vec![
                ("org".to_string(), s.org.clone()),
                ("stream".to_string(), stream.clone()),
                ("since".to_string(), since.to_string()),
            ];
            p.extend(c.params.clone());
            let sql = format!(
                "SELECT {LOG_COLS} FROM logs WHERE org = {{org:String}} AND stream = {{stream:String}} \
                 AND timestamp > fromUnixTimestamp64Nano({{since:Int64}}) AND ({}) ORDER BY timestamp ASC LIMIT 500",
                c.sql
            );
            match s.ch.query(&sql, &p, true, 500).await {
                Ok(r) => {
                    for row in r.rows {
                        if let Some(ts) = row.get("ts_ns").map(num) { since = since.max(ts as i64); }
                        yield Ok(Event::default().data(Value::Object(row).to_string()));
                    }
                }
                Err(e) => yield Ok(Event::default().event("error").data(e.to_string())),
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    };
    Ok(Sse::new(out).keep_alive(KeepAlive::default()))
}

// ---------------- metrics ----------------

#[derive(Deserialize)]
pub struct NamesQ {
    stream: Option<String>,
}

pub async fn metric_names(s: Ctx, Query(q): Query<NamesQ>) -> R {
    let p = vec![
        ("org".into(), s.org.clone()),
        (
            "stream".into(),
            q.stream.unwrap_or_else(|| "default".into()),
        ),
    ];
    let r = s
        .ch
        .query(
            "SELECT name, any(kind) AS kind, any(unit) AS unit, groupUniqArray(service) AS services, \
             groupUniqArrayArray(10)(mapKeys(attributes)) AS labels \
             FROM metrics WHERE org = {org:String} AND stream = {stream:String} \
             AND timestamp > now() - INTERVAL 1 DAY GROUP BY name ORDER BY name",
            &p,
            true,
            10_000,
        )
        .await?;
    Ok(Json(json!({ "metrics": r.rows })))
}

#[derive(Deserialize)]
pub struct MetricQ {
    stream: Option<String>,
    name: String,
    /// avg | sum | min | max | count | p50 | p90 | p95 | p99 | rate
    #[serde(default = "default_agg")]
    agg: String,
    /// "service" or an attribute key; empty = single series
    #[serde(default)]
    group_by: Vec<String>,
    #[serde(default)]
    q: String,
    step_s: Option<i64>,
    #[serde(flatten)]
    range: TimeRange,
}

fn default_agg() -> String {
    "avg".into()
}

pub async fn metrics_query(s: Ctx, Json(b): Json<MetricQ>) -> R {
    let (start, end) = b.range.resolve();
    let step = b
        .step_s
        .unwrap_or_else(|| bucket_secs(start, end, 120))
        .max(1);
    let mut p = Params::new(&s.org, b.stream.as_deref().unwrap_or("default"), start, end);
    p.add("name", &b.name).add("step", step);
    let filter = query_lang::compile(&b.q, Target::Spans, "f")?; // generic attr filters
    p.extend(filter.params);

    let mut group_exprs = Vec::new();
    for (i, g) in b.group_by.iter().enumerate() {
        if g == "service" {
            group_exprs.push("service".to_string());
        } else {
            p.add(&format!("g{i}"), g);
            group_exprs.push(format!("attributes[{{g{i}:String}}]"));
        }
    }
    let labels = if group_exprs.is_empty() {
        "[]".into()
    } else {
        format!("[{}]", group_exprs.join(", "))
    };
    let bucket =
        "toUnixTimestamp(toStartOfInterval(timestamp, toIntervalSecond({step:UInt32}))) * 1000";
    let w = format!(
        "{BASE_WHERE} AND name = {{name:String}} AND ({})",
        filter.sql
    );

    let agg_expr = match b.agg.as_str() {
        "avg" => "avg(value)",
        "sum" => "sum(value)",
        "min" => "min(value)",
        "max" => "max(value)",
        "count" => "count()",
        "p50" => "quantile(0.5)(value)",
        "p90" => "quantile(0.9)(value)",
        "p95" => "quantile(0.95)(value)",
        "p99" => "quantile(0.99)(value)",
        "rate" => "",
        other => {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                format!("unknown agg '{other}'"),
            ));
        }
    };

    let mut series: BTreeMap<String, Vec<(i64, f64)>> = BTreeMap::new();
    let mut label_map: BTreeMap<String, Value> = BTreeMap::new();

    if b.agg == "rate" {
        // Per underlying series: last value per bucket, then per-second delta
        // (cumulative) or sum/step (delta temporality); then sum per group.
        let sql = format!(
            "SELECT {labels} AS labels, cityHash64(attributes, service) AS sid, {bucket} AS t, \
             argMax(value, timestamp) AS last, sum(value) AS total, any(temporality) AS temp \
             FROM metrics WHERE {w} GROUP BY labels, sid, t ORDER BY sid, t"
        );
        let r = s.ch.query(&sql, &p.0, true, 1_000_000).await?;
        let mut prev: Option<(u64, f64)> = None;
        let mut acc: BTreeMap<(String, i64), f64> = BTreeMap::new();
        for row in &r.rows {
            let key = row["labels"].to_string();
            label_map
                .entry(key.clone())
                .or_insert(row["labels"].clone());
            let sid = num(&row["sid"]) as u64;
            let t = num(&row["t"]) as i64;
            let rate = if num(&row["temp"]) as u8 == 1 {
                Some(num(&row["total"]) / step as f64)
            } else {
                let last = num(&row["last"]);
                let out = match prev {
                    Some((ps, pv)) if ps == sid => {
                        Some(if last >= pv { last - pv } else { last } / step as f64)
                    }
                    _ => None,
                };
                prev = Some((sid, last));
                out
            };
            if let Some(v) = rate {
                *acc.entry((key, t)).or_default() += v;
            }
        }
        for ((k, t), v) in acc {
            series.entry(k).or_default().push((t, v));
        }
    } else {
        let sql = format!(
            "SELECT {labels} AS labels, {bucket} AS t, {agg_expr} AS v FROM metrics WHERE {w} \
             GROUP BY labels, t ORDER BY t"
        );
        let r = s.ch.query(&sql, &p.0, true, 1_000_000).await?;
        for row in &r.rows {
            let key = row["labels"].to_string();
            label_map
                .entry(key.clone())
                .or_insert(row["labels"].clone());
            series
                .entry(key)
                .or_default()
                .push((num(&row["t"]) as i64, num(&row["v"])));
        }
    }

    let out: Vec<Value> = series
        .into_iter()
        .map(|(k, pts)| {
            let vals = label_map.get(&k).cloned().unwrap_or(json!([]));
            let labels: serde_json::Map<String, Value> = b
                .group_by
                .iter()
                .zip(vals.as_array().cloned().unwrap_or_default())
                .map(|(g, v)| (g.clone(), v))
                .collect();
            json!({ "labels": labels, "points": pts })
        })
        .collect();
    Ok(Json(json!({ "step_s": step, "series": out })))
}

// ---------------- traces ----------------

#[derive(Deserialize)]
struct TraceSearch {
    stream: Option<String>,
    #[serde(default)]
    q: String,
    min_duration_ms: Option<f64>,
    #[serde(default)]
    errors_only: bool,
    limit: Option<u32>,
    #[serde(flatten)]
    range: TimeRange,
}

async fn traces_search(s: Ctx, Json(b): Json<TraceSearch>) -> R {
    let (start, end) = b.range.resolve();
    let mut p = Params::new(&s.org, b.stream.as_deref().unwrap_or("default"), start, end);
    let c = query_lang::compile(&b.q, Target::Spans, "q")?;
    p.extend(c.params);
    p.add("limit", b.limit.unwrap_or(50).min(500));
    p.add("min_ns", (b.min_duration_ms.unwrap_or(0.0) * 1e6) as u64);
    let having_err = if b.errors_only { "AND errors > 0" } else { "" };
    // Find matching traces first, then summarise every span of those traces.
    let sql = format!(
        "WITH matched AS (SELECT DISTINCT trace_id FROM spans WHERE {BASE_WHERE} AND ({c}) LIMIT 5000) \
         SELECT trace_id, toUnixTimestamp64Milli(min(timestamp)) AS start_ms, \
           (max(toUnixTimestamp64Nano(timestamp) + duration_ns) - min(toUnixTimestamp64Nano(timestamp))) / 1e6 AS duration_ms, \
           count() AS spans, countIf(status_code = 'ERROR') AS errors, \
           argMinIf(name, timestamp, parent_span_id = '') AS root_name, \
           argMinIf(service, timestamp, parent_span_id = '') AS root_service, \
           groupUniqArray(service) AS services \
         FROM spans WHERE {BASE_WHERE} AND trace_id IN matched \
         GROUP BY trace_id HAVING duration_ms * 1e6 >= {{min_ns:UInt64}} {having_err} \
         ORDER BY start_ms DESC LIMIT {{limit:UInt32}}",
        c = c.sql
    );
    let r = s.ch.query(&sql, &p.0, true, 500).await?;
    Ok(Json(json!({ "traces": r.rows, "took_ms": r.elapsed_ms })))
}

async fn trace_get(s: Ctx, Path(trace_id): Path<String>) -> R {
    if !trace_id.chars().all(|c| c.is_ascii_hexdigit()) || trace_id.len() > 64 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid trace id".into()));
    }
    let p = vec![
        ("org".into(), s.org.clone()),
        ("tid".into(), trace_id.to_lowercase()),
    ];
    let spans = s.ch.query(
        "SELECT span_id, parent_span_id, service, name, kind, toUnixTimestamp64Nano(timestamp) AS start_ns, \
         duration_ns, status_code, status_message, attributes, resource_attributes, events \
         FROM spans WHERE org = {org:String} AND trace_id = {tid:String} ORDER BY timestamp LIMIT 10000",
        &p, true, 10_000,
    );
    let logs_sql = format!(
        "SELECT {LOG_COLS} FROM logs WHERE org = {{org:String}} AND trace_id = {{tid:String}} ORDER BY timestamp LIMIT 1000"
    );
    let logs = s.ch.query(&logs_sql, &p, true, 1000);
    let (spans, logs) = tokio::try_join!(spans, logs)?;
    Ok(Json(
        json!({ "trace_id": trace_id, "spans": spans.rows, "logs": logs.rows }),
    ))
}

#[derive(Deserialize)]
pub struct ServicesQ {
    stream: Option<String>,
    // Not flattened: serde_urlencoded can't parse numbers through `flatten`.
    start: Option<i64>,
    end: Option<i64>,
}

/// RED metrics per service from server/consumer/root spans.
pub async fn services(s: Ctx, Query(q): Query<ServicesQ>) -> R {
    let (start, end) = TimeRange {
        start: q.start,
        end: q.end,
    }
    .resolve();
    let p = Params::new(&s.org, q.stream.as_deref().unwrap_or("default"), start, end);
    let secs = ((end - start) as f64 / 1000.0).max(1.0);
    let r = s.ch.query(
        &format!(
            "SELECT service, count() AS requests, countIf(status_code = 'ERROR') AS errors, \
             quantile(0.5)(duration_ns) / 1e6 AS p50_ms, quantile(0.95)(duration_ns) / 1e6 AS p95_ms, \
             quantile(0.99)(duration_ns) / 1e6 AS p99_ms \
             FROM spans WHERE {BASE_WHERE} AND (kind IN ('SERVER', 'CONSUMER') OR parent_span_id = '') \
             GROUP BY service ORDER BY requests DESC"
        ),
        &p.0, true, 1000,
    ).await?;
    let rows: Vec<Value> = r
        .rows
        .into_iter()
        .map(|mut row| {
            let req = row.get("requests").map(num).unwrap_or(0.0);
            let err = row.get("errors").map(num).unwrap_or(0.0);
            row.insert("rps".into(), json!(req / secs));
            row.insert(
                "error_rate".into(),
                json!(if req > 0.0 { err / req } else { 0.0 }),
            );
            Value::Object(row)
        })
        .collect();
    Ok(Json(json!({ "services": rows })))
}

// ---------------- raw SQL ----------------

#[derive(Deserialize)]
struct SqlReq {
    sql: String,
    limit: Option<u64>,
}

/// Read-only SQL. ClickHouse enforces `readonly`; results are capped.
async fn sql(s: Ctx, Json(b): Json<SqlReq>) -> R {
    s.need(Role::Analyst)?;
    // Runs as the org's restricted ClickHouse user: SELECT-only, and a row
    // policy shows it only this org's rows.
    let ch = s.sql.as_ref().ok_or_else(|| ApiError(StatusCode::SERVICE_UNAVAILABLE, "SQL is not available for this organization (Tracelume could not create its ClickHouse user)".into()))?;
    let r = ch.query(&b.sql, &[], true, b.limit.unwrap_or(1000).min(10_000)).await?;
    Ok(result_json(r))
}

// ---------------- detection ----------------

async fn findings_list(s: Ctx, Query(f): Query<crate::detect::findings::ListFilter>) -> R {
    let list = s.detect.findings.list(&f).await?;
    let verdicts = s.agent.verdicts();
    let list: Vec<Value> = list
        .into_iter()
        .map(|f| {
            let mut v = json!(f);
            if let Some((status, verdict)) = verdicts.get(&f.id) {
                v["triage"] = json!({ "status": status, "verdict": verdict });
            }
            v
        })
        .collect();
    Ok(Json(json!({ "findings": list })))
}

async fn findings_summary(s: Ctx) -> R {
    Ok(Json(s.detect.findings.summary().await?))
}

async fn finding_get(s: Ctx, Path(id): Path<String>) -> R {
    match s.detect.findings.get(&id).await? {
        Some(f) => Ok(Json(json!(f))),
        None => Err(ApiError(StatusCode::NOT_FOUND, "finding not found".into())),
    }
}

#[derive(Deserialize)]
pub struct StatusReq {
    status: String,
    note: Option<String>,
}

pub async fn finding_status(s: Ctx, Path(id): Path<String>, Json(b): Json<StatusReq>) -> R {
    s.need(Role::Analyst)?;
    s.audit("finding.status", &id, json!({ "status": b.status, "note": b.note })).await;
    match s.detect.findings.set_status(&id, &b.status, b.note).await? {
        Some(f) => Ok(Json(json!(f))),
        None => Err(ApiError(StatusCode::NOT_FOUND, "finding not found".into())),
    }
}

async fn rules_list(s: Ctx) -> Json<Value> {
    Json(s.detect.rules_json())
}

#[derive(Deserialize)]
struct AlertTest {
    destination: String,
}

async fn alert_test(s: Ctx, Json(b): Json<AlertTest>) -> R {
    s.need(Role::Admin)?;
    s.detect
        .alerts
        .test(&b.destination)
        .await
        .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e.to_string()))?;
    Ok(Json(json!({ "ok": true })))
}

// ---------------- AI agent ----------------

async fn agent_status(s: Ctx) -> Json<Value> {
    Json(s.agent.status())
}

async fn triage_get(s: Ctx, Path(id): Path<String>) -> Json<Value> {
    Json(json!({ "triage": s.agent.triage(&id) }))
}

#[derive(Deserialize, Default)]
pub struct TriageReq {
    #[serde(default)]
    force: bool,
}

pub async fn triage_run(s: Ctx, Path(id): Path<String>, body: Option<Json<TriageReq>>) -> R {
    s.need(Role::Analyst)?;
    if s.detect.findings.get(&id).await?.is_none() {
        return Err(ApiError(StatusCode::NOT_FOUND, "finding not found".into()));
    }
    let force = body.map(|b| b.0.force).unwrap_or_default();
    let t = s
        .agent
        .request_triage(&id, force)
        .map_err(|e| ApiError(StatusCode::SERVICE_UNAVAILABLE, e.to_string()))?;
    Ok(Json(json!({ "triage": t })))
}

#[derive(Deserialize)]
struct IncidentsQ {
    status: Option<String>,
}

async fn incidents_list(s: Ctx, Query(q): Query<IncidentsQ>) -> Json<Value> {
    Json(json!({ "incidents": s.agent.incidents(q.status.as_deref()) }))
}

pub async fn incident_get(s: Ctx, Path(id): Path<String>) -> R {
    let inc = s
        .agent
        .incident(&id)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "incident not found".into()))?;
    let mut findings = Vec::new();
    for fid in &inc.finding_ids {
        if let Some(f) = s.detect.findings.get(fid).await? {
            let mut v = json!(f);
            v["samples"] = json!([]);
            v["triage"] = json!(s.agent.triage(fid));
            findings.push(v);
        }
    }
    Ok(Json(json!({ "incident": inc, "findings": findings })))
}

async fn incident_status(s: Ctx, Path(id): Path<String>, Json(b): Json<StatusReq>) -> R {
    s.need(Role::Analyst)?;
    s.audit("incident.status", &id, json!({ "status": b.status })).await;
    match s
        .agent
        .set_incident_status(&id, &b.status)
        .await
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?
    {
        Some(i) => Ok(Json(json!(i))),
        None => Err(ApiError(StatusCode::NOT_FOUND, "incident not found".into())),
    }
}

#[derive(Deserialize)]
struct ChatReq {
    conversation_id: Option<String>,
    message: String,
}

/// One chat turn, streamed as server-sent events (one JSON object each).
async fn agent_chat(
    s: Ctx,
    Json(b): Json<ChatReq>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    s.need(Role::Analyst)?;
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    // The turn runs to completion even if the browser disconnects.
    tokio::spawn(s.agent.clone().chat(b.conversation_id, b.message, tx));
    let stream = tokio_stream::wrappers::UnboundedReceiverStream::new(rx).map(|ev| {
        Ok::<_, Infallible>(Event::default().data(serde_json::to_string(&ev).unwrap_or_default()))
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))))
}

async fn conversations_list(s: Ctx) -> Json<Value> {
    Json(json!({ "conversations": s.agent.conversations() }))
}

async fn conversation_get(s: Ctx, Path(id): Path<String>) -> R {
    s.agent
        .conversation(&id)
        .map(Json)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "conversation not found".into()))
}

async fn conversation_delete(s: Ctx, Path(id): Path<String>) -> R {
    s.need(Role::Analyst)?;
    if s.agent.delete_conversation(&id).await {
        Ok(Json(json!({ "ok": true })))
    } else {
        Err(ApiError(
            StatusCode::NOT_FOUND,
            "conversation not found".into(),
        ))
    }
}

// ---------------- patterns, anomalies, hunts ----------------

/// Log patterns in a time range with their counts, and the counts in the
/// preceding range of the same length (to spot new and growing patterns).
async fn patterns_list(s: Ctx, Json(b): Json<LogSearch>) -> R {
    let (start, end) = b.range.resolve();
    let len = (end - start).max(1);
    let prev = LogSearch { range: TimeRange { start: Some(start - len), end: Some(start) }, ..b.clone() };
    let (w, p) = log_where(&s.org, &b)?;
    let (pw, pp) = log_where(&s.org, &prev)?;
    let sql = |w: &str| {
        format!(
            "SELECT service, template_id AS id, count() AS c, toUnixTimestamp64Milli(max(timestamp)) AS last_ms \
             FROM logs WHERE {w} AND template_id != 0 GROUP BY service, id ORDER BY c DESC LIMIT 500"
        )
    };
    let total_sql = format!("SELECT count() AS c, countIf(template_id = 0) AS unpatterned FROM logs WHERE {w}");
    let cur_sql = sql(&w);
    let prev_sql = format!("SELECT template_id AS id, count() AS c FROM logs WHERE {pw} AND template_id != 0 GROUP BY id");
    let (cur, before, total) = tokio::try_join!(
        s.ch.query(&cur_sql, &p.0, true, 500),
        s.ch.query(&prev_sql, &pp.0, true, 100_000),
        s.ch.query(&total_sql, &p.0, true, 1),
    )?;
    let prev_counts: std::collections::HashMap<u64, f64> = before
        .rows
        .iter()
        .filter_map(|r| Some((id_of(r.get("id")?)?, num(r.get("c")?))))
        .collect();
    let patterns: Vec<Value> = cur
        .rows
        .iter()
        .filter_map(|r| {
            let id = id_of(r.get("id")?)?;
            // Logs can point at patterns that were since deleted (TTL or reset).
            let pat = Some(s.patterns.get(id)?);
            Some(json!({
                "id": id.to_string(),
                "service": r.get("service"),
                "count": num(r.get("c")?),
                "prev_count": prev_counts.get(&id).copied().unwrap_or(0.0),
                "last_ms": r.get("last_ms"),
                "template": pat.as_ref().map(|p| p.template()).unwrap_or_default(),
                "level": pat.as_ref().map(|p| p.level.clone()).unwrap_or_default(),
                "severity_number": pat.as_ref().map(|p| p.severity_number).unwrap_or(0),
                "first_seen": pat.as_ref().map(|p| p.first_seen),
                "example": pat.as_ref().map(|p| p.example.clone()).unwrap_or_default(),
            }))
        })
        .collect();
    let t = total.rows.first();
    Ok(Json(json!({
        "patterns": patterns,
        "total": t.and_then(|r| r.get("c")).map(num).unwrap_or(0.0),
        "unpatterned": t.and_then(|r| r.get("unpatterned")).map(num).unwrap_or(0.0),
        "range": [start, end],
    })))
}

fn id_of(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok()))
}

async fn hunts_list(s: Ctx) -> Json<Value> {
    Json(json!({ "hunts": s.hunts.list(), "agent_enabled": s.agent.enabled() }))
}

async fn hunt_runs(s: Ctx, Path(id): Path<String>) -> R {
    Ok(Json(json!({ "runs": s.hunts.runs(&id).await? })))
}

async fn hunt_run(s: Ctx, Path(id): Path<String>) -> R {
    s.need(Role::Analyst)?;
    s.audit("hunt.run", &id, json!({})).await;
    s.hunts.trigger(&id).map_err(|e| ApiError(StatusCode::CONFLICT, e.to_string()))?;
    Ok(Json(json!({ "ok": true })))
}

async fn insights_status(s: Ctx) -> Json<Value> {
    Json(json!({ "anomalies": s.baselines.status(), "patterns": s.patterns.stats() }))
}
