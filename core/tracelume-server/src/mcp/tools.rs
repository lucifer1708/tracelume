//! MCP tools: the agent's read-only tools (agent/tools.rs) as they are, plus
//! tools over the REST handlers, which keep their own role checks and audit
//! records.

use std::sync::{Arc, LazyLock};

use anyhow::{Result, anyhow, bail};
use axum::{
    Json,
    extract::{Path, Query},
};
use rmcp::model::{Tool, ToolAnnotations};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::{
    access::Ctx,
    agent::tools::{self as agent_tools, finish, iso, parse_time},
    api::{self, ApiError},
    auth::Role,
    respond::{self, ActionSpec},
};

/// Agent tools a viewer may call. Any other agent tool needs an analyst, so a
/// tool added to the agent later is not opened to viewers by accident.
const VIEWER_AGENT_TOOLS: &[&str] = &[
    "search_logs",
    "aggregate_logs",
    "log_timeline",
    "search_traces",
    "get_trace",
    "list_findings",
    "get_finding",
];

/// Most points per series in a metrics_query result.
const MAX_POINTS: i64 = 240;

struct Def {
    role: Role,
    name: String,
    description: String,
    schema: Value,
    hints: ToolAnnotations,
}

static DEFS: LazyLock<Vec<Def>> = LazyLock::new(definitions);

fn read_only() -> ToolAnnotations {
    ToolAnnotations::new().read_only(true).open_world(false)
}

fn changes() -> ToolAnnotations {
    ToolAnnotations::new().read_only(false).destructive(false)
}

fn definitions() -> Vec<Def> {
    let mut v: Vec<Def> = agent_tools::definitions(false)
        .into_iter()
        .map(|mut d| {
            let name = d["name"].as_str().unwrap_or_default().to_string();
            Def {
                role: if VIEWER_AGENT_TOOLS.contains(&name.as_str()) { Role::Viewer } else { Role::Analyst },
                description: d["description"].as_str().unwrap_or_default().to_string(),
                schema: d["input_schema"].take(),
                hints: read_only(),
                name,
            }
        })
        .collect();
    let time = "RFC 3339, epoch milliseconds, or a lookback such as 15m or 2h.";
    let mut add = |role, name: &str, description: &str, props: Value, required: Value, hints| {
        v.push(Def {
            role,
            name: name.into(),
            description: description.into(),
            schema: json!({ "type": "object", "properties": props, "required": required }),
            hints,
        })
    };
    add(
        Role::Viewer,
        "service_metrics",
        "Request rate, error count and rate, and latency percentiles (p50, p95, p99 in ms) per service, from its server, consumer and root spans. Use it to see which services are unhealthy.",
        json!({
            "service": { "type": "string", "description": "Only this service. Default: all." },
            "start": { "type": "string", "description": format!("Start of the range: {time} Default 1h ago.") },
            "end": { "type": "string", "description": "End of the range. Default now." },
            "stream": { "type": "string", "description": "Stream name. Default: default." }
        }),
        json!([]),
        read_only(),
    );
    add(
        Role::Viewer,
        "list_metrics",
        "List the metrics received in the last day with their kind, unit, services and labels. Use it to find names for metrics_query.",
        json!({
            "contains": { "type": "string", "description": "Only names containing this text." },
            "stream": { "type": "string", "description": "Stream name. Default: default." }
        }),
        json!([]),
        read_only(),
    );
    add(
        Role::Viewer,
        "metrics_query",
        "Return one metric as time series. Points are [epoch ms, value].",
        json!({
            "name": { "type": "string", "description": "Metric name, from list_metrics." },
            "agg": { "type": "string", "enum": ["avg", "sum", "min", "max", "count", "p50", "p90", "p95", "p99", "rate"],
                "description": "How to combine values in each step. rate is per second, for counters. Default avg." },
            "group_by": { "type": "array", "items": { "type": "string" }, "maxItems": 5,
                "description": "One series per value of these: service, or a metric label." },
            "query": { "type": "string", "description": "Filter on service or labels, e.g. service:orders outcome:failed." },
            "step_seconds": { "type": "integer", "description": "Seconds per point. Default: chosen for the range." },
            "start": { "type": "string", "description": format!("Start of the range: {time} Default 1h ago.") },
            "end": { "type": "string", "description": "End of the range. Default now." },
            "stream": { "type": "string", "description": "Stream name. Default: default." }
        }),
        json!(["name"]),
        read_only(),
    );
    add(
        Role::Viewer,
        "list_incidents",
        "List incidents (groups of related findings), most recently updated first.",
        json!({
            "status": { "type": "string", "enum": ["open", "resolved", "all"], "description": "Default open." },
            "limit": { "type": "integer", "description": "1-50. Default 20." }
        }),
        json!([]),
        read_only(),
    );
    add(
        Role::Viewer,
        "get_incident",
        "Return one incident with its notes, recommended actions, and findings with their AI verdicts.",
        json!({ "id": { "type": "string", "description": "Incident id." } }),
        json!(["id"]),
        read_only(),
    );
    add(
        Role::Viewer,
        "get_triage",
        "Return the AI investigation of a finding: its status, verdict, confidence, summary, evidence and recommended actions.",
        json!({ "finding_id": { "type": "string", "description": "Finding id." } }),
        json!(["finding_id"]),
        read_only(),
    );
    add(
        Role::Analyst,
        "start_investigation",
        "Queue an AI investigation of a finding on the Tracelume server, which costs Claude API usage there. Returns at once; read the result with get_triage after a minute or two.",
        json!({
            "finding_id": { "type": "string", "description": "Finding id." },
            "force": { "type": "boolean", "description": "Investigate again even if it was already done." }
        }),
        json!(["finding_id"]),
        changes(),
    );
    add(
        Role::Analyst,
        "set_finding_status",
        "Change a finding's status. Confirm with the user first.",
        json!({
            "finding_id": { "type": "string", "description": "Finding id." },
            "status": { "type": "string", "enum": ["open", "acknowledged", "resolved", "false_positive"] },
            "note": { "type": "string", "description": "Why; replaces the finding's analyst note." }
        }),
        json!(["finding_id", "status"]),
        changes().idempotent(true),
    );
    add(
        Role::Analyst,
        REQUEST_ACTION,
        "Request a response action (such as blocking an address) for a finding. It does not run: an admin must approve it in Tracelume first. Confirm with the user before requesting.",
        json!({
            "finding_id": { "type": "string", "description": "Finding id." },
            "action_id": { "type": "string", "description": "Which action." },
            "reason": { "type": "string", "description": "One or two sentences for the approver, with the key evidence." }
        }),
        json!(["finding_id", "action_id", "reason"]),
        changes(),
    );
    v
}

const REQUEST_ACTION: &str = "request_response_action";

pub fn exists(name: &str) -> bool {
    DEFS.iter().any(|d| d.name == name)
}

/// Fail unless `role` may call the tool.
fn allow(role: Role, name: &str) -> Result<()> {
    let d = DEFS.iter().find(|d| d.name == name).ok_or_else(|| anyhow!("unknown tool {name}"))?;
    if role < d.role {
        bail!("{name} needs an API token with the {} role; this one is {}", d.role.as_str(), role.as_str());
    }
    Ok(())
}

/// The tools `role` may call. The response-action tool names the configured
/// `actions`, and is left out when there are none.
pub fn list(role: Role, actions: &[ActionSpec]) -> Vec<Tool> {
    DEFS.iter()
        .filter(|d| role >= d.role)
        .filter(|d| d.name != REQUEST_ACTION || !actions.is_empty())
        .map(|d| {
            let mut schema = d.schema.clone();
            let mut description = d.description.clone();
            if d.name == REQUEST_ACTION {
                schema["properties"]["action_id"]["enum"] = actions.iter().map(|a| a.id.as_str()).collect();
                let help: Vec<String> = actions.iter().map(|a| format!("{}: {}. {}", a.id, a.name, a.description)).collect();
                description = format!("{description} Available: {}", help.join("; "));
            }
            let Value::Object(schema) = schema else { unreachable!("tool schemas are objects") };
            Tool::new(d.name.clone(), description, Arc::new(schema)).with_annotations(d.hints.clone())
        })
        .collect()
}

// ---------------------------------------------------------------- calls

fn arg<'a>(args: &'a Value, k: &str) -> Option<&'a str> {
    args[k].as_str().map(str::trim).filter(|s| !s.is_empty())
}

fn need<'a>(args: &'a Value, k: &str) -> Result<&'a str> {
    arg(args, k).ok_or_else(|| anyhow!("{k} is required"))
}

/// The time range in epoch ms, by default the last hour.
fn range(args: &Value) -> Result<(i64, i64)> {
    let now = chrono::Utc::now().timestamp_millis();
    let end = parse_time(args.get("end"), now, now)?;
    Ok((parse_time(args.get("start"), now, end - 3_600_000)?.min(end), end))
}

/// Arguments for a REST handler.
fn body<T: DeserializeOwned>(v: Value) -> Result<T> {
    Ok(serde_json::from_value(v)?)
}

/// What a REST handler answered.
pub fn answer(r: Result<Json<Value>, ApiError>) -> Result<Value> {
    r.map(|j| j.0).map_err(|e| anyhow!(e.1))
}

/// Turn the epoch-ms times the API uses into RFC 3339 for a model to read.
fn readable_times(v: &mut Value) {
    const TIMES: &[&str] = &["first_seen", "last_seen", "created_at", "updated_at", "requested_at", "expires_at", "at"];
    match v {
        Value::Array(a) => a.iter_mut().for_each(readable_times),
        Value::Object(o) => {
            for (k, x) in o {
                match x.as_i64() {
                    Some(ms) if TIMES.contains(&k.as_str()) => *x = json!(iso(ms)),
                    _ => readable_times(x),
                }
            }
        }
        _ => {}
    }
}

fn done(mut v: Value) -> Result<String> {
    readable_times(&mut v);
    Ok(finish(v))
}

/// A triage without the agent's own query log and bookkeeping.
fn slim_triage(t: &mut Value) {
    if let Some(o) = t.as_object_mut() {
        for k in ["steps", "progress", "usage", "model"] {
            o.remove(k);
        }
    }
}

pub async fn call(ctx: &Ctx, name: &str, args: &Value) -> Result<String> {
    allow(ctx.p.role, name)?;
    match name {
        "service_metrics" => service_metrics(ctx, args).await,
        "list_metrics" => list_metrics(ctx, args).await,
        "metrics_query" => metrics_query(ctx, args).await,
        "list_incidents" => list_incidents(ctx, args),
        "get_incident" => get_incident(ctx, args).await,
        "get_triage" => get_triage(ctx, args).await,
        "start_investigation" => {
            let req = Json(body(json!({ "force": args["force"].as_bool().unwrap_or(false) }))?);
            let mut v = answer(api::triage_run(ctx.clone(), Path(need(args, "finding_id")?.into()), Some(req)).await)?;
            slim_triage(&mut v["triage"]);
            done(v)
        }
        "set_finding_status" => {
            let req = Json(body(json!({ "status": need(args, "status")?, "note": arg(args, "note") }))?);
            let f = answer(api::finding_status(ctx.clone(), Path(need(args, "finding_id")?.into()), req).await)?;
            done(json!({ "id": f["id"], "title": f["title"], "status": f["status"], "analyst_note": f["note"] }))
        }
        REQUEST_ACTION => {
            let req = Json(body(json!({
                "finding_id": need(args, "finding_id")?, "action_id": need(args, "action_id")?, "reason": need(args, "reason")?,
            }))?);
            let mut v = answer(respond::request(ctx.clone(), req).await)?;
            v["note"] = json!("Not run yet: an admin must approve it on the Actions page.");
            done(v)
        }
        _ => ctx.agent.tools().run(name, args).await,
    }
}

async fn service_metrics(ctx: &Ctx, args: &Value) -> Result<String> {
    let (start, end) = range(args)?;
    let q = Query(body(json!({ "stream": arg(args, "stream"), "start": start, "end": end }))?);
    let mut v = answer(api::services(ctx.clone(), q).await)?;
    if let (Some(want), Some(rows)) = (arg(args, "service"), v["services"].as_array_mut()) {
        rows.retain(|r| r["service"] == want);
    }
    v["range"] = json!([iso(start), iso(end)]);
    v["note"] = json!("rps is requests per second; error_rate is a fraction of requests");
    done(v)
}

async fn list_metrics(ctx: &Ctx, args: &Value) -> Result<String> {
    let q = Query(body(json!({ "stream": arg(args, "stream") }))?);
    let mut v = answer(api::metric_names(ctx.clone(), q).await)?;
    if let (Some(want), Some(rows)) = (arg(args, "contains"), v["metrics"].as_array_mut()) {
        let want = want.to_lowercase();
        rows.retain(|r| r["name"].as_str().is_some_and(|n| n.to_lowercase().contains(&want)));
    }
    done(v)
}

async fn metrics_query(ctx: &Ctx, args: &Value) -> Result<String> {
    let (start, end) = range(args)?;
    let mut req = json!({
        "name": need(args, "name")?, "agg": arg(args, "agg").unwrap_or("avg"), "q": arg(args, "query").unwrap_or(""),
        "stream": arg(args, "stream"), "start": start, "end": end,
    });
    if let Some(g) = args["group_by"].as_array() {
        if g.len() > 5 {
            bail!("group_by takes at most 5 fields");
        }
        req["group_by"] = json!(g);
    }
    if let Some(step) = args["step_seconds"].as_i64() {
        req["step_s"] = json!(step.max((end - start) / 1000 / MAX_POINTS));
    }
    let mut v = answer(api::metrics_query(ctx.clone(), Json(body(req)?)).await)?;
    v["range"] = json!([iso(start), iso(end)]);
    done(v)
}

fn list_incidents(ctx: &Ctx, args: &Value) -> Result<String> {
    let all = ctx.agent.incidents(Some(arg(args, "status").unwrap_or("open")));
    let limit = args["limit"].as_i64().unwrap_or(20).clamp(1, 50) as usize;
    let rows: Vec<Value> = all
        .iter()
        .take(limit)
        .map(|i| {
            json!({
                "id": i.id, "title": i.title, "severity": i.severity, "status": i.status, "summary": i.summary,
                "entities": i.entities, "findings": i.finding_ids.len(), "created_at": i.created_at, "updated_at": i.updated_at,
            })
        })
        .collect();
    done(json!({ "total": all.len(), "incidents": rows }))
}

async fn get_incident(ctx: &Ctx, args: &Value) -> Result<String> {
    let mut v = answer(api::incident_get(ctx.clone(), Path(need(args, "id")?.into())).await)?;
    for f in v["findings"].as_array_mut().into_iter().flatten() {
        let mut triage = f["triage"].take();
        slim_triage(&mut triage);
        *f = json!({
            "id": f["id"], "title": f["title"], "rule_id": f["rule_id"], "severity": f["severity"], "status": f["status"],
            "entity": f["entity"], "count": f["count"], "first_seen": f["first_seen"], "last_seen": f["last_seen"], "triage": triage,
        });
    }
    done(v)
}

async fn get_triage(ctx: &Ctx, args: &Value) -> Result<String> {
    let id = need(args, "finding_id")?;
    let Some(t) = ctx.agent.triage(id) else {
        if ctx.detect.findings.get(id).await?.is_none() {
            bail!("no finding with id {id}");
        }
        return done(json!({ "triage": null, "note": "this finding has not been investigated" }));
    };
    let mut t = json!(t);
    slim_triage(&mut t);
    done(json!({ "triage": t }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(role: Role, actions: &[ActionSpec]) -> Vec<String> {
        list(role, actions).iter().map(|t| t.name.to_string()).collect()
    }

    fn block_ip() -> ActionSpec {
        serde_yaml_ng::from_str("id: block_ip\nname: Block address\nurl: http://fw.internal").unwrap()
    }

    const ANALYST_ONLY: &[&str] = &["run_sql", "start_investigation", "set_finding_status", REQUEST_ACTION];

    #[test]
    fn viewers_get_only_read_tools() {
        let v = names(Role::Viewer, &[block_ip()]);
        for t in VIEWER_AGENT_TOOLS.iter().chain(&["service_metrics", "list_metrics", "metrics_query", "list_incidents", "get_incident", "get_triage"]) {
            assert!(v.iter().any(|n| n == t), "viewer is missing {t}");
            allow(Role::Viewer, t).unwrap();
        }
        for t in ANALYST_ONLY {
            assert!(!v.iter().any(|n| n == t), "viewer can see {t}");
            let e = allow(Role::Viewer, t).unwrap_err().to_string();
            assert!(e.contains("analyst role"), "{e}");
        }
        assert!(list(Role::Viewer, &[]).iter().all(|t| t.annotations.as_ref().unwrap().read_only_hint == Some(true)));
    }

    #[test]
    fn analysts_and_admins_get_everything() {
        for role in [Role::Analyst, Role::Admin] {
            let v = names(role, &[block_ip()]);
            assert_eq!(v.len(), DEFS.len());
            for t in ANALYST_ONLY {
                assert!(v.iter().any(|n| n == t), "{role:?} is missing {t}");
                allow(role, t).unwrap();
            }
        }
    }

    #[test]
    fn unlisted_agent_tools_need_an_analyst() {
        for d in agent_tools::definitions(false) {
            let name = d["name"].as_str().unwrap();
            assert_eq!(allow(Role::Viewer, name).is_ok(), VIEWER_AGENT_TOOLS.contains(&name), "{name}");
        }
        assert!(allow(Role::Admin, "submit_triage").is_err());
        assert!(!exists("submit_triage") && !exists("approve_response_action"));
    }

    #[test]
    fn names_are_unique() {
        let mut v: Vec<&str> = DEFS.iter().map(|d| d.name.as_str()).collect();
        v.sort();
        let n = v.len();
        v.dedup();
        assert_eq!(v.len(), n);
    }

    #[test]
    fn offers_the_configured_actions() {
        let t = list(Role::Analyst, &[block_ip()]).into_iter().find(|t| t.name == REQUEST_ACTION).unwrap();
        assert_eq!(t.input_schema["properties"]["action_id"]["enum"], json!(["block_ip"]));
        assert!(t.description.unwrap().contains("block_ip: Block address"));
        assert!(!names(Role::Admin, &[]).iter().any(|n| n == REQUEST_ACTION));
    }

    #[test]
    fn times_become_readable() {
        let mut v = json!({ "a": [{ "first_seen": 0, "count": 5 }], "created_at": "already text" });
        readable_times(&mut v);
        assert_eq!(v["a"][0], json!({ "first_seen": "1970-01-01T00:00:00.000Z", "count": 5 }));
        assert_eq!(v["created_at"], "already text");
    }
}
