//! Response actions: things Tracelume can do about a finding (block an address,
//! disable an account, open a ticket) by calling a webhook. Actions are
//! defined in rule files; people or the AI agent propose them for a finding,
//! and nothing runs until enough admins other than the requester approve.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use axum::{
    Json, Router,
    extract::{Path, Query},
    http::StatusCode,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::{info, warn};

use crate::{
    AppState,
    access::Ctx,
    api::ApiError,
    auth::{Role, now_ms, write_audit},
    ch::ClickHouse,
    detect::{
        findings::{Finding, FindingStore},
        rules::{expand_env, parse_duration},
    },
};

/// An action as defined in a rule file.
#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct ActionSpec {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Only `webhook` for now.
    #[serde(default = "webhook")]
    pub kind: String,
    /// `${ENV}` is expanded; `{field}` placeholders are filled (URL-encoded).
    pub url: String,
    #[serde(default = "post_method")]
    pub method: String,
    /// `${ENV}` is expanded, so secrets stay out of the file.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Request body; `{field}` placeholders are filled (JSON-escaped).
    #[serde(default)]
    pub body: Option<String>,
    /// Entity fields the finding must have, e.g. [source.ip].
    #[serde(default)]
    pub requires: Vec<String>,
    /// Rule ids it is offered for; empty means any finding with the fields.
    #[serde(default)]
    pub rules: Vec<String>,
    /// Distinct admins (other than the requester) who must approve.
    #[serde(default = "one")]
    pub approvals: u8,
    /// How long a request waits for approval.
    #[serde(default = "day")]
    pub expires: String,
}

fn webhook() -> String {
    "webhook".into()
}
fn post_method() -> String {
    "POST".into()
}
fn one() -> u8 {
    1
}
fn day() -> String {
    "24h".into()
}

const FINDING_FIELDS: &[&str] = &["finding.id", "finding.title", "finding.rule_id", "finding.severity"];
const ACTION_FIELDS: &[&str] = &["action.id", "action.reason", "action.requested_by", "action.approved_by"];

fn placeholders(s: &str) -> Vec<String> {
    let mut out = vec![];
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'{'
            && let Some(len) = s[i + 1..].find('}')
        {
            let name = &s[i + 1..i + 1 + len];
            if !name.is_empty()
                && name.starts_with(|c: char| c.is_ascii_alphabetic())
                && name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
            {
                out.push(name.to_string());
                i += len + 2;
                continue;
            }
        }
        i += 1;
    }
    out
}

pub fn validate(a: &ActionSpec) -> Result<()> {
    if a.id.is_empty() || !a.id.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
        bail!("id must be letters, digits, '.', '_' or '-'");
    }
    if a.kind != "webhook" {
        bail!("kind must be webhook");
    }
    if !matches!(a.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE" | "GET") {
        bail!("method must be POST, PUT, PATCH, DELETE or GET");
    }
    if !(1..=5).contains(&a.approvals) {
        bail!("approvals must be 1 to 5");
    }
    parse_duration(&a.expires).context("expires")?;
    for p in placeholders(&a.url).into_iter().chain(a.body.as_deref().map(placeholders).unwrap_or_default()) {
        if !a.requires.contains(&p) && !FINDING_FIELDS.contains(&p.as_str()) && !ACTION_FIELDS.contains(&p.as_str()) {
            bail!("placeholder {{{p}}} is neither in requires nor one of {FINDING_FIELDS:?} {ACTION_FIELDS:?}");
        }
    }
    Ok(())
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Decision {
    pub by: String,
    pub at: i64,
    #[serde(default)]
    pub note: String,
}

/// One request to run an action for a finding.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ResponseAction {
    pub id: String,
    pub org: String,
    pub action_id: String,
    pub action_name: String,
    pub finding_id: String,
    pub finding_title: String,
    pub rule_id: String,
    /// The entity values the action acts on, from the finding.
    pub params: BTreeMap<String, String>,
    pub reason: String,
    pub requested_by: String,
    pub requested_at: i64,
    pub expires_at: i64,
    pub approvals_needed: u8,
    pub approvals: Vec<Decision>,
    /// pending, approved (running), rejected, expired, executed, failed
    pub status: String,
    #[serde(default)]
    pub rejected: Option<Decision>,
    #[serde(default)]
    pub executed_at: Option<i64>,
    /// Outcome of the call: status code and the start of the response.
    #[serde(default)]
    pub result: String,
}

pub struct Responder {
    org: String,
    ch: ClickHouse,
    specs: Vec<ActionSpec>,
    findings: Arc<FindingStore>,
    items: Mutex<HashMap<String, ResponseAction>>,
    http: reqwest::Client,
}

impl Responder {
    pub async fn start(specs: Vec<ActionSpec>, ch: ClickHouse, org: &str, findings: Arc<FindingStore>) -> Result<Arc<Self>> {
        let r = Arc::new(Responder {
            org: org.into(),
            ch,
            specs,
            findings,
            items: Mutex::new(HashMap::new()),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
        });
        let rows = r
            .ch
            .query(
                "SELECT argMax(data, updated_at) AS data FROM response_actions WHERE org = {org:String} GROUP BY id",
                &[("org".into(), org.into())],
                false,
                100_000,
            )
            .await?;
        {
            let mut items = r.items.lock().unwrap();
            for row in rows.rows {
                if let Some(a) = row.get("data").and_then(Value::as_str).and_then(|s| serde_json::from_str::<ResponseAction>(s).ok()) {
                    items.insert(a.id.clone(), a);
                }
            }
            // A restart interrupted these; they may or may not have run.
            for a in items.values_mut().filter(|a| a.status == "approved") {
                a.status = "failed".into();
                a.result = "Tracelume restarted while the action was running; check the target before retrying".into();
            }
        }
        let me = r.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                me.expire().await;
            }
        });
        Ok(r)
    }

    pub fn specs(&self) -> &[ActionSpec] {
        &self.specs
    }

    /// Actions that can act on this finding.
    pub fn available(&self, f: &Finding) -> Vec<&ActionSpec> {
        self.specs
            .iter()
            .filter(|s| s.rules.is_empty() || s.rules.contains(&f.rule_id))
            .filter(|s| s.requires.iter().all(|k| f.entity.get(k).is_some_and(|v| !v.is_empty())))
            .collect()
    }

    pub fn list(&self, status: Option<&str>, finding: Option<&str>) -> Vec<ResponseAction> {
        let mut v: Vec<ResponseAction> = self
            .items
            .lock()
            .unwrap()
            .values()
            .filter(|a| status.is_none_or(|s| a.status == s))
            .filter(|a| finding.is_none_or(|f| a.finding_id == f))
            .cloned()
            .collect();
        v.sort_by_key(|a| -a.requested_at);
        v
    }

    pub fn get(&self, id: &str) -> Option<ResponseAction> {
        self.items.lock().unwrap().get(id).cloned()
    }

    pub fn pending_count(&self) -> usize {
        self.items.lock().unwrap().values().filter(|a| a.status == "pending").count()
    }

    async fn save(&self, a: &ResponseAction) {
        let n = now_ms() * 1000 + (rand::random::<u16>() % 1000) as i64;
        let row = json!({
            "org": a.org, "id": a.id, "data": serde_json::to_string(a).unwrap_or_default(),
            "updated_at": format!("{}.{:06}", n.div_euclid(1_000_000), n.rem_euclid(1_000_000)),
        });
        if let Err(e) = self.ch.insert("response_actions", &[row]).await {
            warn!(error = %e, "response action not saved");
        }
    }

    async fn audit(&self, actor: &str, action: &str, a: &ResponseAction, data: Value) {
        write_audit(&self.ch, &self.org, actor, action, &format!("{} ({})", a.action_id, a.id), "", data).await;
    }

    /// Ask for an action on a finding. A request that is already pending for
    /// the same action and values is returned instead of a duplicate.
    pub async fn request(&self, finding_id: &str, action_id: &str, reason: &str, by: &str) -> Result<(ResponseAction, bool)> {
        let f = self.findings.get(finding_id).await?.ok_or_else(|| anyhow!("finding not found"))?;
        let spec = self
            .available(&f)
            .into_iter()
            .find(|s| s.id == action_id)
            .ok_or_else(|| anyhow!("action {action_id:?} does not apply to this finding"))?
            .clone();
        let params: BTreeMap<String, String> = spec.requires.iter().filter_map(|k| f.entity.get(k).map(|v| (k.clone(), v.clone()))).collect();
        if let Some(a) = self
            .items
            .lock()
            .unwrap()
            .values()
            .find(|a| a.action_id == spec.id && a.params == params && matches!(a.status.as_str(), "pending" | "approved"))
        {
            return Ok((a.clone(), false));
        }
        let now = now_ms();
        let a = ResponseAction {
            id: uuid::Uuid::new_v4().to_string(),
            org: self.org.clone(),
            action_id: spec.id.clone(),
            action_name: spec.name.clone(),
            finding_id: f.id.clone(),
            finding_title: f.title.clone(),
            rule_id: f.rule_id.clone(),
            params,
            reason: reason.chars().take(2000).collect(),
            requested_by: by.into(),
            requested_at: now,
            expires_at: now + parse_duration(&spec.expires)?.as_millis() as i64,
            approvals_needed: spec.approvals,
            approvals: vec![],
            status: "pending".into(),
            rejected: None,
            executed_at: None,
            result: String::new(),
        };
        self.items.lock().unwrap().insert(a.id.clone(), a.clone());
        self.save(&a).await;
        self.audit(by, "action.request", &a, json!({ "finding": a.finding_id, "params": a.params, "reason": a.reason })).await;
        info!(org = %self.org, action = %a.action_id, by, "response action requested");
        Ok((a, true))
    }

    /// Approve as `by`. Runs the action once enough people approve.
    pub async fn approve(&self, id: &str, by: &str, note: &str) -> Result<ResponseAction> {
        let a = {
            let mut items = self.items.lock().unwrap();
            let a = items.get_mut(id).ok_or_else(|| anyhow!("no such request"))?;
            if a.status == "pending" && a.expires_at <= now_ms() {
                a.status = "expired".into();
            }
            if a.status != "pending" {
                bail!("this request is {}", a.status);
            }
            if a.requested_by == by {
                bail!("you requested this action; someone else must approve it");
            }
            if a.approvals.iter().any(|d| d.by == by) {
                bail!("you already approved this action");
            }
            a.approvals.push(Decision { by: by.into(), at: now_ms(), note: note.chars().take(1000).collect() });
            if a.approvals.len() >= a.approvals_needed as usize {
                a.status = "approved".into();
            }
            a.clone()
        };
        self.save(&a).await;
        self.audit(by, "action.approve", &a, json!({ "note": note, "approvals": a.approvals.len(), "needed": a.approvals_needed })).await;
        if a.status != "approved" {
            return Ok(a);
        }
        Ok(self.execute(a).await)
    }

    pub async fn reject(&self, id: &str, by: &str, note: &str) -> Result<ResponseAction> {
        let a = {
            let mut items = self.items.lock().unwrap();
            let a = items.get_mut(id).ok_or_else(|| anyhow!("no such request"))?;
            if a.status != "pending" {
                bail!("this request is {}", a.status);
            }
            a.status = "rejected".into();
            a.rejected = Some(Decision { by: by.into(), at: now_ms(), note: note.chars().take(1000).collect() });
            a.clone()
        };
        self.save(&a).await;
        self.audit(by, "action.reject", &a, json!({ "note": note })).await;
        Ok(a)
    }

    async fn execute(&self, mut a: ResponseAction) -> ResponseAction {
        let outcome = match self.specs.iter().find(|s| s.id == a.action_id) {
            None => Err(anyhow!("the action {:?} is no longer defined", a.action_id)),
            Some(spec) => self.call(spec, &a).await,
        };
        a.executed_at = Some(now_ms());
        match outcome {
            Ok(r) => {
                a.status = "executed".into();
                a.result = r;
            }
            Err(e) => {
                a.status = "failed".into();
                a.result = format!("{e:#}");
            }
        }
        self.items.lock().unwrap().insert(a.id.clone(), a.clone());
        self.save(&a).await;
        let approvers: Vec<&str> = a.approvals.iter().map(|d| d.by.as_str()).collect();
        self.audit(&approvers.join(", "), &format!("action.{}", a.status), &a, json!({ "result": a.result, "params": a.params })).await;
        info!(org = %self.org, action = %a.action_id, status = %a.status, "response action ran");
        a
    }

    async fn call(&self, spec: &ActionSpec, a: &ResponseAction) -> Result<String> {
        let mut vals: BTreeMap<String, String> = a.params.clone();
        vals.insert("finding.id".into(), a.finding_id.clone());
        vals.insert("finding.title".into(), a.finding_title.clone());
        vals.insert("finding.rule_id".into(), a.rule_id.clone());
        if let Ok(Some(f)) = self.findings.get(&a.finding_id).await {
            vals.insert("finding.severity".into(), f.severity);
        }
        vals.insert("action.id".into(), a.id.clone());
        vals.insert("action.reason".into(), a.reason.clone());
        vals.insert("action.requested_by".into(), a.requested_by.clone());
        vals.insert("action.approved_by".into(), a.approvals.iter().map(|d| d.by.as_str()).collect::<Vec<_>>().join(", "));
        let url = fill(&expand_env(&spec.url)?, &vals, urlencode);
        let method = reqwest::Method::from_bytes(spec.method.as_bytes())?;
        let mut req = self.http.request(method, &url).header("x-tracelume-action", &a.id);
        for (k, v) in &spec.headers {
            req = req.header(k, expand_env(v)?);
        }
        if let Some(body) = &spec.body {
            let json_body = body.trim_start().starts_with(['{', '[']);
            let filled = fill(body, &vals, |v| if json_body { json_escape(v) } else { v.to_string() });
            if json_body && !spec.headers.keys().any(|k| k.eq_ignore_ascii_case("content-type")) {
                req = req.header("content-type", "application/json");
            }
            req = req.body(filled);
        }
        let resp = req.send().await.context("call the action's webhook")?;
        let status = resp.status();
        let text: String = resp.text().await.unwrap_or_default().chars().take(500).collect();
        if !status.is_success() {
            bail!("the webhook answered {status}: {text}");
        }
        Ok(format!("{status} {text}").trim().to_string())
    }

    async fn expire(&self) {
        let now = now_ms();
        let gone: Vec<ResponseAction> = {
            let mut items = self.items.lock().unwrap();
            items
                .values_mut()
                .filter(|a| a.status == "pending" && a.expires_at <= now)
                .map(|a| {
                    a.status = "expired".into();
                    a.clone()
                })
                .collect()
        };
        for a in gone {
            self.save(&a).await;
            self.audit("tracelume", "action.expired", &a, json!({})).await;
        }
    }
}

fn fill(template: &str, vals: &BTreeMap<String, String>, enc: impl Fn(&str) -> String) -> String {
    let mut out = template.to_string();
    for p in placeholders(template) {
        if let Some(v) = vals.get(&p) {
            out = out.replace(&format!("{{{p}}}"), &enc(v));
        }
    }
    out
}

fn json_escape(v: &str) -> String {
    let s = serde_json::to_string(v).unwrap_or_default();
    s[1..s.len() - 1].to_string()
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

// ---------------------------------------------------------------- API

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/actions", get(list).post(request))
        .route("/api/actions/catalog", get(catalog))
        .route("/api/actions/{id}/approve", post(approve))
        .route("/api/actions/{id}/reject", post(reject))
}

/// The catalog as the UI sees it: no URLs, headers or bodies.
fn spec_json(s: &ActionSpec) -> Value {
    json!({ "id": s.id, "name": s.name, "description": s.description, "requires": s.requires,
            "rules": s.rules, "approvals": s.approvals, "expires": s.expires })
}

#[derive(Deserialize)]
struct CatalogQ {
    finding: Option<String>,
}

async fn catalog(s: Ctx, Query(q): Query<CatalogQ>) -> Result<Json<Value>, ApiError> {
    let list: Vec<Value> = match q.finding {
        Some(fid) => {
            let f = s.detect.findings.get(&fid).await?.ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "finding not found".into()))?;
            s.actions.available(&f).into_iter().map(spec_json).collect()
        }
        None => s.actions.specs().iter().map(spec_json).collect(),
    };
    Ok(Json(json!({ "actions": list })))
}

#[derive(Deserialize)]
struct ListQ {
    status: Option<String>,
    finding: Option<String>,
}

async fn list(s: Ctx, Query(q): Query<ListQ>) -> Json<Value> {
    Json(json!({ "requests": s.actions.list(q.status.as_deref(), q.finding.as_deref()), "pending": s.actions.pending_count() }))
}

#[derive(Deserialize)]
pub struct RequestB {
    finding_id: String,
    action_id: String,
    #[serde(default)]
    reason: String,
}

pub async fn request(s: Ctx, Json(b): Json<RequestB>) -> Result<Json<Value>, ApiError> {
    s.need(Role::Analyst)?;
    if b.reason.trim().is_empty() {
        return Err(ApiError(StatusCode::BAD_REQUEST, "say why the action is needed".into()));
    }
    let (a, created) = s.actions.request(&b.finding_id, &b.action_id, &b.reason, &s.p.name).await?;
    Ok(Json(json!({ "request": a, "created": created })))
}

#[derive(Deserialize, Default)]
struct DecideB {
    #[serde(default)]
    note: String,
}

async fn approve(s: Ctx, Path(id): Path<String>, b: Option<Json<DecideB>>) -> Result<Json<Value>, ApiError> {
    s.need(Role::Admin)?;
    if s.p.user_id.is_none() && !s.app.auth.disabled {
        return Err(ApiError(StatusCode::FORBIDDEN, "approvals need a person, not an API token".into()));
    }
    let note = b.map(|b| b.0.note).unwrap_or_default();
    let a = s.actions.approve(&id, &s.p.name, &note).await.map_err(|e| ApiError(StatusCode::CONFLICT, e.to_string()))?;
    Ok(Json(json!({ "request": a })))
}

async fn reject(s: Ctx, Path(id): Path<String>, b: Option<Json<DecideB>>) -> Result<Json<Value>, ApiError> {
    s.need(Role::Admin)?;
    let note = b.map(|b| b.0.note).unwrap_or_default();
    let a = s.actions.reject(&id, &s.p.name, &note).await.map_err(|e| ApiError(StatusCode::CONFLICT, e.to_string()))?;
    Ok(Json(json!({ "request": a })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(yaml: &str) -> ActionSpec {
        serde_yaml_ng::from_str(yaml).unwrap()
    }

    #[test]
    fn templates() {
        let s = spec("id: block\nname: Block\nurl: http://fw/block/{source.ip}\nbody: '{\"ip\": \"{source.ip}\", \"why\": \"{action.reason}\"}'\nrequires: [source.ip]");
        validate(&s).unwrap();
        assert_eq!(placeholders(s.body.as_deref().unwrap()), vec!["source.ip", "action.reason"]);
        let vals: BTreeMap<String, String> =
            [("source.ip".to_string(), "1.2.3.4".to_string()), ("action.reason".into(), "say \"hi\"\n".into())].into();
        let body = fill(s.body.as_deref().unwrap(), &vals, json_escape);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["why"], "say \"hi\"\n");
        assert_eq!(fill("http://x/{source.ip}", &[("source.ip".to_string(), "a/b c".to_string())].into(), urlencode), "http://x/a%2Fb%20c");
    }

    #[test]
    fn rejects_unknown_placeholders() {
        assert!(validate(&spec("id: x\nname: X\nurl: http://fw/{user.id}")).is_err());
        assert!(validate(&spec("id: x\nname: X\nurl: http://fw\napprovals: 0")).is_err());
        assert!(validate(&spec("id: 'x y'\nname: X\nurl: http://fw")).is_err());
    }
}
