//! REST API for writing detection rules: validate, test on stored data,
//! save, import from Sigma and draft with the AI agent.

use std::{convert::Infallible, sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path},
    http::StatusCode,
    response::sse::{Event, KeepAlive, Sse},
    routing::{get, post},
};
use futures::{Stream, StreamExt};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    AppState,
    access::Ctx,
    api::ApiError,
    auth::Role,
    detect::{
        lab::Report,
        rules::{self, Rule},
        saved::SavedRule,
        sigma,
    },
};

type R<T = Json<Value>> = Result<T, ApiError>;

const MAX_IMPORT_BYTES: usize = 20 << 20;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/rules/validate", post(validate))
        .route("/api/rules/test", post(test_start))
        .route("/api/rules/test/{id}", get(test_get).delete(test_cancel))
        .route("/api/rules/import-sigma", post(import_sigma).layer(DefaultBodyLimit::max(MAX_IMPORT_BYTES)))
        .route("/api/rules/draft", post(draft))
        .route("/api/rules/{id}", get(rule_get).put(rule_put).delete(rule_delete))
}

fn bad(e: anyhow::Error) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, format!("{e:#}"))
}

fn not_found(what: &str) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, format!("{what} not found"))
}

#[derive(Deserialize)]
struct RuleText {
    yaml: String,
}

/// Answers 200 either way, so an editor can tell a bad rule from a failed call.
async fn validate(_s: Ctx, Json(b): Json<RuleText>) -> Json<Value> {
    Json(match rules::parse_one(&b.yaml).and_then(Rule::compile) {
        Ok(r) => json!({ "valid": true, "rule": r.spec }),
        Err(e) => json!({ "valid": false, "error": format!("{e:#}") }),
    })
}

#[derive(Deserialize)]
struct TestReq {
    yaml: String,
    /// Epoch milliseconds. Defaults: the last 24 hours.
    start: Option<i64>,
    end: Option<i64>,
}

async fn test_start(s: Ctx, Json(b): Json<TestReq>) -> R<(StatusCode, Json<Report>)> {
    s.need(Role::Analyst)?;
    let spec = rules::parse_one(&b.yaml).map_err(bad)?;
    let end = b.end.unwrap_or_else(|| chrono::Utc::now().timestamp_millis());
    let start = b.start.unwrap_or(end.saturating_sub(24 * 3_600_000));
    let id = s.lab.start(spec, start, end).map_err(bad)?;
    Ok((StatusCode::ACCEPTED, Json(s.lab.get(&id).ok_or_else(|| not_found("test"))?)))
}

async fn test_get(s: Ctx, Path(id): Path<String>) -> R<Json<Report>> {
    s.need(Role::Analyst)?;
    s.lab.get(&id).map(Json).ok_or_else(|| not_found("test"))
}

async fn test_cancel(s: Ctx, Path(id): Path<String>) -> R {
    s.need(Role::Analyst)?;
    if s.lab.get(&id).is_none() {
        return Err(not_found("test"));
    }
    Ok(Json(json!({ "ok": s.lab.cancel(&id) })))
}

async fn rule_get(s: Ctx, Path(id): Path<String>) -> R {
    let (yaml, saved) = s.detect.rule_yaml(&id).ok_or_else(|| not_found("rule"))?;
    Ok(Json(json!({ "id": id, "yaml": yaml, "saved": saved })))
}

#[derive(Deserialize)]
struct SaveReq {
    /// The rule. Left out to only turn the current one on or off.
    yaml: Option<String>,
    enabled: Option<bool>,
}

async fn rule_put(s: Ctx, Path(id): Path<String>, Json(b): Json<SaveReq>) -> R {
    s.need(Role::Admin)?;
    let yaml = match b.yaml {
        Some(y) => y,
        None => s.detect.rule_yaml(&id).ok_or_else(|| not_found("rule"))?.0,
    };
    let r = SavedRule::new(&yaml, b.enabled, &s.p.name).map_err(bad)?;
    if r.spec.id != id {
        return Err(ApiError(StatusCode::BAD_REQUEST, format!("the rule's id is {:?}, not {id:?}", r.spec.id)));
    }
    let out = json!({ "id": id, "yaml": r.yaml, "saved": true, "enabled": r.spec.enabled });
    s.detect.save_rules(vec![r]).await.map_err(bad)?;
    s.audit("rule.save", &id, json!({ "enabled": out["enabled"] })).await;
    Ok(Json(out))
}

async fn rule_delete(s: Ctx, Path(id): Path<String>) -> R {
    s.need(Role::Admin)?;
    if !s.detect.delete_rule(&id).await.map_err(bad)? {
        return Err(ApiError(StatusCode::NOT_FOUND, "no saved rule has this id (rules from files can only be turned off)".into()));
    }
    s.audit("rule.delete", &id, json!({})).await;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct SigmaFile {
    name: String,
    content: String,
}

#[derive(Deserialize)]
struct ImportReq {
    files: Vec<SigmaFile>,
    /// false: only report what would be imported.
    #[serde(default)]
    save: bool,
    #[serde(default)]
    enabled: bool,
    /// Save only these rule ids (all converted rules if left out).
    only: Option<Vec<String>>,
}

async fn import_sigma(s: Ctx, Json(b): Json<ImportReq>) -> R {
    s.need(if b.save { Role::Admin } else { Role::Analyst })?;
    let dir = s.detect.rules_dir.clone();
    let files: Vec<(String, String)> = b.files.into_iter().map(|f| (f.name, f.content)).collect();
    let items = tokio::task::spawn_blocking(move || {
        Ok::<_, anyhow::Error>(sigma::convert(&files, &sigma::Mappings::load(dir.as_deref())?, b.enabled))
    })
    .await?
    .map_err(bad)?;
    let mut out = vec![];
    let mut save = vec![];
    for i in &items {
        let mut v = json!(i);
        if let Some(r) = &i.rule {
            let yaml = rules::to_yaml(r).map_err(bad)?;
            v["rule_id"] = json!(r.id);
            v["yaml"] = json!(yaml);
            v["exists"] = json!(s.detect.rule_yaml(&r.id).is_some());
            if b.save && b.only.as_ref().is_none_or(|o| o.contains(&r.id)) {
                save.push(SavedRule::new(&yaml, None, &s.p.name).map_err(bad)?);
            }
        }
        out.push(v);
    }
    let saved = save.len();
    if saved > 0 {
        s.detect.save_rules(save).await.map_err(bad)?;
        s.audit("rule.import", "sigma", json!({ "rules": saved, "enabled": b.enabled })).await;
    }
    Ok(Json(json!({ "items": out, "saved": saved })))
}

#[derive(Deserialize)]
struct DraftReq {
    description: String,
    /// The rule in the editor, if the request is about changing it.
    yaml: Option<String>,
}

/// Draft a rule with the AI agent, streamed as server-sent events.
async fn draft(s: Ctx, Json(b): Json<DraftReq>) -> R<Sse<impl Stream<Item = Result<Event, Infallible>>>> {
    s.need(Role::Analyst)?;
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(s.agent.clone().draft_rule(b.description, b.yaml, tx));
    let stream = tokio_stream::wrappers::UnboundedReceiverStream::new(rx)
        .map(|ev| Ok::<_, Infallible>(Event::default().data(serde_json::to_string(&ev).unwrap_or_default())));
    Ok(Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))))
}
