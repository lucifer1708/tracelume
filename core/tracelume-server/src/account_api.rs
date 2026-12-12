//! Sign-in, members, API tokens, organizations and the audit log.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{FromRequestParts, Path, Query, State},
    http::{StatusCode, request::Parts},
    response::IntoResponse,
    routing::{delete, get, post, put},
};
use axum_extra::extract::{
    CookieJar,
    cookie::{Cookie, SameSite},
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    AppState,
    access::{Ctx, client_ip, principal, user_agent},
    api::ApiError,
    auth::{DEFAULT_ORG, LoginError, Principal, Role, SESSION_COOKIE, TokenKind, sha256_hex},
    convert::{Attrs, LogRow},
};

type S = State<Arc<AppState>>;
type R<T = Json<Value>> = Result<T, ApiError>;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/auth/config", get(config))
        .route("/api/auth/me", get(me))
        .route("/api/auth/setup", post(setup))
        .route("/api/auth/login", post(login))
        .route("/api/auth/logout", post(logout))
        .route("/api/auth/org", post(switch_org))
        .route("/api/auth/password", post(change_password))
        .route("/api/org/members", get(members).post(add_member))
        .route("/api/org/members/{user_id}", put(set_role).delete(remove_member))
        .route("/api/org/members/{user_id}/password", post(reset_password))
        .route("/api/org/tokens", get(tokens).post(create_token))
        .route("/api/org/tokens/{id}", delete(revoke_token))
        .route("/api/org/audit", get(audit))
        .route("/api/admin/orgs", get(orgs).post(create_org))
        .route("/api/admin/storage", get(storage))
}

/// Request facts needed before the caller is known.
pub struct Client {
    pub ip: String,
    pub ua: String,
}

impl FromRequestParts<Arc<AppState>> for Client {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, app: &Arc<AppState>) -> Result<Self, ApiError> {
        Ok(Client { ip: client_ip(parts, app.cfg.trusted_proxies), ua: user_agent(&parts.headers) })
    }
}

/// The caller, if signed in; never fails.
pub struct MaybePrincipal(pub Option<Principal>);

impl FromRequestParts<Arc<AppState>> for MaybePrincipal {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, app: &Arc<AppState>) -> Result<Self, ApiError> {
        Ok(MaybePrincipal(principal(parts, app).ok()))
    }
}

fn session_cookie(app: &AppState, token: String) -> Cookie<'static> {
    Cookie::build((SESSION_COOKIE, token))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(app.auth.secure_cookie)
        .max_age(time::Duration::days(7))
        .build()
}

fn bad(msg: impl std::fmt::Display) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, msg.to_string())
}

fn forbidden(msg: &str) -> ApiError {
    ApiError(StatusCode::FORBIDDEN, msg.into())
}

impl AppState {
    /// Record a security event about Tracelume itself in the default org's logs,
    /// where the detection rules see it like any application's events.
    pub fn self_event(&self, name: &str, outcome: &str, user: &str, ip: &str, ua: &str, reason: Option<&str>) {
        let Some(t) = self.tenants.get(DEFAULT_ORG) else { return };
        let now = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0) as u64;
        let mut attrs = Attrs::new();
        attrs.insert("event.name".into(), name.into());
        attrs.insert("event.outcome".into(), outcome.into());
        attrs.insert("user.id".into(), user.into());
        attrs.insert("source.ip".into(), ip.into());
        attrs.insert("user_agent.original".into(), ua.into());
        let mut body = format!("{name} {outcome} for user {user}");
        if let Some(r) = reason {
            attrs.insert("event.reason".into(), r.into());
            body.push_str(": ");
            body.push_str(r);
        }
        let failed = outcome == "failure";
        let mut res = Attrs::new();
        res.insert("service.name".into(), "tracelume".into());
        let mut rows = vec![LogRow {
            org: DEFAULT_ORG.into(),
            stream: "default".into(),
            timestamp: now,
            observed_timestamp: now,
            service: "tracelume".into(),
            severity_text: if failed { "WARN" } else { "INFO" }.into(),
            severity_number: if failed { 13 } else { 9 },
            body,
            trace_id: String::new(),
            span_id: String::new(),
            scope_name: "tracelume.security".into(),
            attributes: attrs,
            resource_attributes: res,
            retention_days: self.cfg.default_retention_days,
            template_id: 0,
        }];
        t.patterns.assign(&mut rows);
        t.detect.observe_logs(&rows);
        let _ = self.logs.push(rows);
    }
}

// ---------------------------------------------------------------- sign-in

async fn config(State(app): S) -> Json<Value> {
    Json(json!({
        "auth_enabled": !app.auth.disabled,
        "setup_required": app.auth.setup_required(),
        "sso": app.sso.as_ref().map(|s| json!({ "name": s.display_name })),
        "password_login": app.sso.as_ref().is_none_or(|s| s.allow_password),
    }))
}

fn me_json(app: &AppState, p: &Principal) -> Value {
    let orgs: Vec<Value> = match &p.user_id {
        Some(uid) => app.auth.orgs_of(uid).into_iter().map(|(o, r)| json!({ "id": o.id, "name": o.name, "role": r })).collect(),
        None => vec![json!({ "id": p.org, "name": app.auth.org(&p.org).map(|o| o.name).unwrap_or_default(), "role": p.role })],
    };
    let user = p.user_id.as_deref().and_then(|id| app.auth.user(id));
    json!({
        "user": user.map(|u| json!({ "id": u.id, "email": u.email, "name": u.name, "superadmin": u.superadmin, "sso": u.sso.is_some() })),
        "name": p.name,
        "org": p.org,
        "role": p.role,
        "superadmin": p.superadmin,
        "orgs": orgs,
    })
}

async fn me(State(app): S, MaybePrincipal(p): MaybePrincipal) -> R {
    let p = p.ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "sign in required".into()))?;
    Ok(Json(me_json(&app, &p)))
}

#[derive(Deserialize)]
struct SetupReq {
    code: String,
    email: String,
    #[serde(default)]
    name: String,
    password: String,
}

async fn setup(State(app): S, c: Client, jar: CookieJar, Json(b): Json<SetupReq>) -> R<impl IntoResponse> {
    let u = app.auth.setup(&b.code, &b.email, &b.name, &b.password).await.map_err(bad)?;
    let (token, p) = app.auth.start_session(u.clone(), None, &c.ip, &c.ua).await.map_err(bad)?;
    app.auth.audit(DEFAULT_ORG, &u.email, "auth.setup", &u.email, &c.ip, json!({})).await;
    Ok((jar.add(session_cookie(&app, token)), Json(me_json(&app, &p))))
}

#[derive(Deserialize)]
struct LoginReq {
    email: String,
    password: String,
}

async fn login(State(app): S, c: Client, jar: CookieJar, Json(b): Json<LoginReq>) -> R<impl IntoResponse> {
    if app.sso.as_ref().is_some_and(|s| !s.allow_password) {
        return Err(forbidden("password sign-in is turned off; use single sign-on"));
    }
    let email = b.email.trim().to_lowercase();
    match app.auth.login(&email, &b.password, &c.ip, &c.ua).await {
        Ok((token, p)) => {
            app.self_event("auth.login", "success", &email, &c.ip, &c.ua, None);
            app.auth.audit(&p.org, &email, "auth.login", &email, &c.ip, json!({ "method": "password" })).await;
            Ok((jar.add(session_cookie(&app, token)), Json(me_json(&app, &p))))
        }
        Err(LoginError::Invalid) => {
            app.self_event("auth.login", "failure", &email, &c.ip, &c.ua, Some("invalid credentials"));
            Err(ApiError(StatusCode::UNAUTHORIZED, "wrong email or password".into()))
        }
        Err(LoginError::Locked) => {
            app.self_event("auth.login", "failure", &email, &c.ip, &c.ua, Some("locked out"));
            Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "too many failed attempts; try again in 15 minutes".into()))
        }
        Err(LoginError::Other(e)) => Err(forbidden(&e.to_string())),
    }
}

async fn logout(State(app): S, c: Client, MaybePrincipal(p): MaybePrincipal, jar: CookieJar) -> impl IntoResponse {
    if let Some(cookie) = jar.get(SESSION_COOKIE) {
        app.auth.logout(&sha256_hex(cookie.value())).await;
    }
    if let Some(p) = p {
        app.auth.audit(&p.org, &p.name, "auth.logout", &p.name, &c.ip, json!({})).await;
    }
    (jar.remove(Cookie::build(SESSION_COOKIE).path("/").build()), Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct OrgReq {
    org: String,
}

async fn switch_org(State(app): S, MaybePrincipal(p): MaybePrincipal, Json(b): Json<OrgReq>) -> R {
    let p = p.ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "sign in required".into()))?;
    let session = p.session.ok_or_else(|| bad("only signed-in people can switch organizations"))?;
    let p = app.auth.switch_org(&session, &b.org).await.map_err(|e| forbidden(&e.to_string()))?;
    app.tenants.get_or_start(&p.org).await.map_err(bad)?;
    Ok(Json(me_json(&app, &p)))
}

#[derive(Deserialize)]
struct PasswordReq {
    #[serde(default)]
    current: String,
    new: String,
}

async fn change_password(s: Ctx, Json(b): Json<PasswordReq>) -> R {
    let uid = s.p.user_id.clone().ok_or_else(|| bad("API tokens have no password"))?;
    s.app.auth.change_password(&uid, &b.current, &b.new).await.map_err(bad)?;
    s.audit("user.password_change", &s.p.name, json!({})).await;
    s.app.self_event("auth.password_change", "success", &s.p.name, &s.ip, &s.ua, None);
    Ok(Json(json!({ "ok": true })))
}

// ---------------------------------------------------------------- members

async fn members(s: Ctx) -> R {
    s.need(Role::Admin)?;
    let list: Vec<Value> = s
        .app
        .auth
        .members(&s.org)
        .into_iter()
        .map(|(u, r)| {
            json!({ "id": u.id, "email": u.email, "name": u.name, "role": r, "sso": u.sso.is_some(),
                    "password": u.password_hash.is_some(), "disabled": u.disabled, "last_login": u.last_login })
        })
        .collect();
    Ok(Json(json!({ "members": list })))
}

#[derive(Deserialize)]
struct AddMember {
    email: String,
    #[serde(default)]
    name: String,
    role: String,
    /// Initial password for a new user. Without one the user can only sign
    /// in with single sign-on.
    password: Option<String>,
}

async fn add_member(s: Ctx, Json(b): Json<AddMember>) -> R {
    s.need(Role::Admin)?;
    let role = Role::parse(&b.role).ok_or_else(|| bad("role must be viewer, analyst or admin"))?;
    let auth = &s.app.auth;
    let (user, created) = match auth.user_by_email(&b.email) {
        Some(u) => (u, false),
        None => {
            let pw = b.password.as_deref().filter(|p| !p.is_empty());
            if pw.is_none() && s.app.sso.is_none() {
                return Err(bad("set an initial password (single sign-on is not configured)"));
            }
            (auth.create_user(&b.email, &b.name, pw, false).await.map_err(bad)?, true)
        }
    };
    if auth.role_of(&s.org, &user.id).is_some() {
        return Err(ApiError(StatusCode::CONFLICT, "already a member; change their role instead".into()));
    }
    auth.set_member(&s.org, &user.id, role).await.map_err(bad)?;
    s.audit("member.add", &user.email, json!({ "role": role, "new_user": created })).await;
    s.app.self_event("iam.permission_change", "success", &user.email, &s.ip, &s.ua, Some(&format!("granted {} by {}", role.as_str(), s.p.name)));
    Ok(Json(json!({ "id": user.id, "email": user.email, "role": role, "created": created })))
}

#[derive(Deserialize)]
struct RoleReq {
    role: String,
}

async fn set_role(s: Ctx, Path(user_id): Path<String>, Json(b): Json<RoleReq>) -> R {
    s.need(Role::Admin)?;
    let role = Role::parse(&b.role).ok_or_else(|| bad("role must be viewer, analyst or admin"))?;
    let auth = &s.app.auth;
    let old = auth.role_of(&s.org, &user_id).ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "not a member".into()))?;
    if old == Role::Admin && role != Role::Admin && auth.other_admins(&s.org, &user_id) == 0 {
        return Err(bad("the organization needs at least one admin"));
    }
    auth.set_member(&s.org, &user_id, role).await.map_err(bad)?;
    let email = auth.user(&user_id).map(|u| u.email).unwrap_or_default();
    s.audit("member.role", &email, json!({ "from": old, "to": role })).await;
    Ok(Json(json!({ "ok": true })))
}

async fn remove_member(s: Ctx, Path(user_id): Path<String>) -> R {
    s.need(Role::Admin)?;
    let auth = &s.app.auth;
    let old = auth.role_of(&s.org, &user_id).ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "not a member".into()))?;
    if old == Role::Admin && auth.other_admins(&s.org, &user_id) == 0 {
        return Err(bad("the organization needs at least one admin"));
    }
    auth.remove_member(&s.org, &user_id).await.map_err(bad)?;
    let email = auth.user(&user_id).map(|u| u.email).unwrap_or_default();
    s.audit("member.remove", &email, json!({ "role": old })).await;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct ResetReq {
    password: String,
}

async fn reset_password(s: Ctx, Path(user_id): Path<String>, Json(b): Json<ResetReq>) -> R {
    s.need(Role::Admin)?;
    let auth = &s.app.auth;
    auth.role_of(&s.org, &user_id).ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "not a member".into()))?;
    let u = auth.user(&user_id).ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no such user".into()))?;
    // A user in several orgs could be taken over by any one org's admin.
    if u.superadmin || auth.orgs_of(&user_id).len() > 1 {
        return Err(forbidden("this user belongs to other organizations too; only they can change their password"));
    }
    auth.reset_password(&user_id, &b.password).await.map_err(bad)?;
    s.audit("member.password_reset", &u.email, json!({})).await;
    Ok(Json(json!({ "ok": true })))
}

// ---------------------------------------------------------------- tokens

async fn tokens(s: Ctx) -> R {
    s.need(Role::Admin)?;
    let list: Vec<Value> = s.app.auth.tokens(&s.org).iter().map(|t| t.public()).collect();
    Ok(Json(json!({ "tokens": list })))
}

#[derive(Deserialize)]
struct TokenReq {
    name: String,
    kind: String,
    expires_days: Option<u32>,
}

async fn create_token(s: Ctx, Json(b): Json<TokenReq>) -> R {
    s.need(Role::Admin)?;
    let kind = TokenKind::parse(&b.kind).ok_or_else(|| bad("kind must be ingest, viewer, analyst or admin"))?;
    let (token, t) = s.app.auth.create_token(&s.org, &b.name, kind, &s.p.name, b.expires_days).await.map_err(bad)?;
    s.audit("token.create", &t.name, json!({ "kind": t.kind, "id": t.id })).await;
    Ok(Json(json!({ "token": token, "info": t.public() })))
}

async fn revoke_token(s: Ctx, Path(id): Path<String>) -> R {
    s.need(Role::Admin)?;
    let t = s.app.auth.revoke_token(&s.org, &id).await.map_err(|e| ApiError(StatusCode::NOT_FOUND, e.to_string()))?;
    s.audit("token.revoke", &t.name, json!({ "id": t.id })).await;
    Ok(Json(json!({ "ok": true })))
}

// ---------------------------------------------------------------- audit and orgs

#[derive(Deserialize)]
struct AuditQ {
    limit: Option<u64>,
}

async fn audit(s: Ctx, Query(q): Query<AuditQ>) -> R {
    s.need(Role::Admin)?;
    let rows = s.app.auth.audit_list(&s.org, q.limit.unwrap_or(200).min(2000)).await?;
    Ok(Json(json!({ "events": rows })))
}

/// Where telemetry is stored: compressed bytes and rows per table and disk.
async fn storage(s: Ctx) -> R {
    if !s.p.superadmin {
        return Err(forbidden("only super-admins see storage"));
    }
    let r = s
        .app
        .ch
        .query(
            "SELECT table, disk_name AS disk, sum(bytes_on_disk) AS bytes, sum(rows) AS rows, count() AS parts, \
             toUnixTimestamp(min(min_time)) AS oldest, toUnixTimestamp(max(max_time)) AS newest \
             FROM system.parts WHERE active AND database = currentDatabase() AND table IN ('logs', 'metrics', 'spans') \
             GROUP BY table, disk ORDER BY table, disk",
            &[],
            false,
            100,
        )
        .await?;
    Ok(Json(json!({
        "policy": s.app.cfg.cold_policy,
        "cold_after_secs": s.app.cfg.cold_policy.as_ref().map(|_| s.app.cfg.cold_after.as_secs()),
        "parts": r.rows,
    })))
}

async fn orgs(s: Ctx) -> R {
    if !s.p.superadmin {
        return Err(forbidden("only super-admins manage organizations"));
    }
    let list: Vec<Value> = s
        .app
        .auth
        .orgs()
        .into_iter()
        .map(|o| json!({ "id": o.id, "name": o.name, "created_at": o.created_at, "members": s.app.auth.members(&o.id).len(), "running": s.app.tenants.get(&o.id).is_some() }))
        .collect();
    Ok(Json(json!({ "orgs": list })))
}

#[derive(Deserialize)]
struct NewOrg {
    id: String,
    #[serde(default)]
    name: String,
}

async fn create_org(s: Ctx, Json(b): Json<NewOrg>) -> R {
    if !s.p.superadmin {
        return Err(forbidden("only super-admins create organizations"));
    }
    let o = s.app.auth.create_org(&b.id, &b.name).await.map_err(bad)?;
    if let Some(uid) = &s.p.user_id {
        s.app.auth.set_member(&o.id, uid, Role::Admin).await.map_err(bad)?;
    }
    s.app.tenants.get_or_start(&o.id).await.map_err(bad)?;
    s.app.auth.audit(&o.id, &s.p.name, "org.create", &o.id, &s.ip, json!({ "name": o.name })).await;
    s.audit("org.create", &o.id, json!({ "name": o.name })).await;
    Ok(Json(json!(o)))
}
