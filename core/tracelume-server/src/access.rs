//! Request authentication: every API handler that touches data takes a
//! [`Ctx`], which proves who is calling and gives the handler that caller's
//! organization and nothing else.

use std::{net::SocketAddr, ops::Deref, sync::Arc};

use axum::{
    extract::{ConnectInfo, FromRequestParts},
    http::{HeaderMap, Method, StatusCode, header, request::Parts},
};
use axum_extra::extract::CookieJar;
use serde_json::Value;

use crate::{
    AppState,
    api::ApiError,
    auth::{Principal, Role, SESSION_COOKIE},
    tenant::Tenant,
};

#[derive(Clone)]
pub struct Ctx {
    pub p: Principal,
    pub t: Arc<Tenant>,
    pub app: Arc<AppState>,
    pub ip: String,
    pub ua: String,
}

impl Deref for Ctx {
    type Target = Tenant;
    fn deref(&self) -> &Tenant {
        &self.t
    }
}

impl Ctx {
    /// Fail with 403 unless the caller has at least `role`.
    pub fn need(&self, role: Role) -> Result<(), ApiError> {
        if self.p.can(role) {
            Ok(())
        } else {
            Err(ApiError(StatusCode::FORBIDDEN, format!("this needs the {} role", role.as_str())))
        }
    }

    pub async fn audit(&self, action: &str, target: &str, data: Value) {
        self.app.auth.audit(&self.p.org, &self.p.name, action, target, &self.ip, data).await;
    }
}

/// The client address: the socket peer, or the X-Forwarded-For entry written
/// by the outermost of `proxies` trusted proxies.
pub fn client_ip(parts: &Parts, proxies: usize) -> String {
    let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip().to_string()).unwrap_or_default();
    if proxies > 0 {
        let xff: Vec<String> = parts
            .headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty())
            .collect();
        if xff.len() >= proxies {
            return xff[xff.len() - proxies].clone();
        }
    }
    peer
}

pub fn user_agent(h: &HeaderMap) -> String {
    h.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("").chars().take(300).collect()
}

pub fn bearer(h: &HeaderMap) -> Option<&str> {
    h.get(header::AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer ").map(str::trim)
}

/// Reject cross-site requests that change things using the session cookie.
/// The cookie is SameSite=Lax, which already blocks most; this also covers
/// older browsers and same-site subdomains.
fn cross_site(parts: &Parts) -> bool {
    if matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return false;
    }
    let host = parts.headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    match parts.headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        Some(origin) => origin.split("://").nth(1).is_none_or(|o| o != host),
        None => false,
    }
}

/// Resolve the caller from a bearer token or the session cookie.
pub fn principal(parts: &Parts, app: &AppState) -> Result<Principal, ApiError> {
    if app.auth.disabled {
        return Ok(app.auth.open_principal());
    }
    let unauth = || ApiError(StatusCode::UNAUTHORIZED, "sign in required".into());
    if let Some(token) = bearer(&parts.headers) {
        return app.auth.token_principal(token).ok_or_else(unauth);
    }
    let jar = CookieJar::from_headers(&parts.headers);
    let cookie = jar.get(SESSION_COOKIE).ok_or_else(unauth)?;
    if cross_site(parts) {
        return Err(ApiError(StatusCode::FORBIDDEN, "cross-site request refused".into()));
    }
    app.auth.session(cookie.value()).ok_or_else(unauth)
}

impl FromRequestParts<Arc<AppState>> for Ctx {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<AppState>) -> Result<Self, ApiError> {
        let p = principal(parts, app)?;
        let t = app
            .tenants
            .get(&p.org)
            .ok_or_else(|| ApiError(StatusCode::FORBIDDEN, "this organization is not available".into()))?;
        Ok(Ctx { ip: client_ip(parts, app.cfg.trusted_proxies), ua: user_agent(&parts.headers), p, t, app: app.clone() })
    }
}
