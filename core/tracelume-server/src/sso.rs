//! OpenID Connect single sign-on: authorization code flow with PKCE, a
//! nonce, and ID tokens verified against the provider's published keys.
//!
//! Configure with TRACELUME_OIDC_ISSUER, TRACELUME_OIDC_CLIENT_ID and (for
//! confidential clients) TRACELUME_OIDC_CLIENT_SECRET. The redirect URI to
//! register at the provider is `{TRACELUME_PUBLIC_URL}/api/auth/sso/callback`.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use axum::{
    Router,
    extract::{Query, State},
    response::{IntoResponse, Redirect, Response},
    routing::get,
};
use axum_extra::extract::{
    CookieJar,
    cookie::{Cookie, SameSite},
};
use base64::Engine;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, jwk::JwkSet};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use tracing::{info, warn};

use crate::{
    AppState,
    account_api::Client,
    auth::{DEFAULT_ORG, Role, SESSION_COOKIE, random_token},
};

const FLOW_COOKIE: &str = "tracelume_sso";
const FLOW_TTL: Duration = Duration::from_secs(600);

pub struct Sso {
    pub display_name: String,
    /// Keep email-and-password sign-in alongside single sign-on.
    pub allow_password: bool,
    issuer: String,
    client_id: String,
    client_secret: Option<String>,
    redirect_uri: String,
    scopes: String,
    /// Organization that new single-sign-on users join.
    org: String,
    /// Role for users no mapping matches; None refuses them.
    default_role: Option<Role>,
    /// Claim holding group or role names (e.g. "groups"), and which names
    /// give which role. When set, the role is updated at every sign-in.
    role_claim: Option<String>,
    role_map: Vec<(String, Role)>,
    allowed_domains: Vec<String>,
    http: reqwest::Client,
    meta: RwLock<Option<Meta>>,
    jwks: RwLock<(JwkSet, Option<Instant>)>,
    flows: Mutex<HashMap<String, Flow>>,
}

#[derive(Deserialize, Clone)]
struct Meta {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
}

struct Flow {
    verifier: String,
    nonce: String,
    started: Instant,
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: Option<Value>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    preferred_username: Option<String>,
    #[serde(flatten)]
    rest: HashMap<String, Value>,
}

impl Sso {
    pub fn from_env(public_url: Option<&str>) -> Result<Option<Sso>> {
        let e = |k: &str| std::env::var(k).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let Some(issuer) = e("TRACELUME_OIDC_ISSUER") else { return Ok(None) };
        let client_id = e("TRACELUME_OIDC_CLIENT_ID").context("TRACELUME_OIDC_CLIENT_ID is required with TRACELUME_OIDC_ISSUER")?;
        let public = public_url.context("TRACELUME_PUBLIC_URL is required for single sign-on (it forms the redirect URI)")?;
        let default_role = match e("TRACELUME_OIDC_DEFAULT_ROLE").as_deref() {
            None => Some(Role::Viewer),
            Some("none") => None,
            Some(r) => Some(Role::parse(r).with_context(|| format!("TRACELUME_OIDC_DEFAULT_ROLE: unknown role {r:?}"))?),
        };
        let mut role_map = vec![];
        for pair in e("TRACELUME_OIDC_ROLE_MAP").unwrap_or_default().split(',').filter(|p| !p.trim().is_empty()) {
            let (group, role) = pair.split_once('=').with_context(|| format!("TRACELUME_OIDC_ROLE_MAP: expected group=role, got {pair:?}"))?;
            let role = Role::parse(role.trim()).with_context(|| format!("TRACELUME_OIDC_ROLE_MAP: unknown role {role:?}"))?;
            role_map.push((group.trim().to_string(), role));
        }
        let org = e("TRACELUME_OIDC_ORG").unwrap_or_else(|| DEFAULT_ORG.into());
        Ok(Some(Sso {
            display_name: e("TRACELUME_OIDC_NAME").unwrap_or_else(|| "single sign-on".into()),
            allow_password: !matches!(e("TRACELUME_PASSWORD_LOGIN").as_deref(), Some("off" | "false" | "0")),
            issuer: issuer.trim_end_matches('/').to_string(),
            client_id,
            client_secret: e("TRACELUME_OIDC_CLIENT_SECRET"),
            redirect_uri: format!("{}/api/auth/sso/callback", public.trim_end_matches('/')),
            scopes: e("TRACELUME_OIDC_SCOPES").unwrap_or_else(|| "openid email profile".into()),
            org,
            default_role,
            role_claim: e("TRACELUME_OIDC_ROLE_CLAIM"),
            role_map,
            allowed_domains: e("TRACELUME_OIDC_ALLOWED_DOMAINS")
                .map(|d| d.split(',').map(|x| x.trim().to_lowercase()).filter(|x| !x.is_empty()).collect())
                .unwrap_or_default(),
            http: reqwest::Client::builder().timeout(Duration::from_secs(15)).build()?,
            meta: RwLock::new(None),
            jwks: RwLock::new((JwkSet { keys: vec![] }, None)),
            flows: Mutex::new(HashMap::new()),
        }))
    }

    pub fn org(&self) -> &str {
        &self.org
    }

    async fn meta(&self) -> Result<Meta> {
        if let Some(m) = self.meta.read().await.clone() {
            return Ok(m);
        }
        let url = format!("{}/.well-known/openid-configuration", self.issuer);
        let m: Meta = self.http.get(&url).send().await?.error_for_status()?.json().await.context("read the provider's discovery document")?;
        if m.issuer.trim_end_matches('/') != self.issuer {
            bail!("the provider says its issuer is {:?}, not {:?}", m.issuer, self.issuer);
        }
        *self.meta.write().await = Some(m.clone());
        Ok(m)
    }

    /// The provider's signing key with this id, refetching the key set when
    /// the id is unknown (keys rotate), at most once a minute.
    async fn key(&self, kid: Option<&str>) -> Result<DecodingKey> {
        for attempt in 0..2 {
            {
                let g = self.jwks.read().await;
                let jwk = match kid {
                    Some(k) => g.0.find(k),
                    None if g.0.keys.len() == 1 => g.0.keys.first(),
                    None => None,
                };
                if let Some(j) = jwk {
                    return Ok(DecodingKey::from_jwk(j)?);
                }
                if attempt == 1 || g.1.is_some_and(|t| t.elapsed() < Duration::from_secs(60)) {
                    break;
                }
            }
            let uri = self.meta().await?.jwks_uri;
            let set: JwkSet = self.http.get(&uri).send().await?.error_for_status()?.json().await.context("read the provider's keys")?;
            *self.jwks.write().await = (set, Some(Instant::now()));
        }
        bail!("the ID token is signed with an unknown key")
    }

    async fn start(&self) -> Result<(String, String)> {
        let m = self.meta().await?;
        let state = random_token(24);
        let verifier = random_token(48);
        let nonce = random_token(24);
        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        {
            let mut f = self.flows.lock().unwrap();
            f.retain(|_, x| x.started.elapsed() < FLOW_TTL);
            if f.len() > 10_000 {
                bail!("too many sign-ins in progress");
            }
            f.insert(state.clone(), Flow { verifier, nonce: nonce.clone(), started: Instant::now() });
        }
        let mut url = reqwest::Url::parse(&m.authorization_endpoint)?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", &self.redirect_uri)
            .append_pair("scope", &self.scopes)
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        Ok((state, url.to_string()))
    }

    /// Exchange the code and verify the ID token. Returns the claims.
    async fn finish(&self, state: &str, code: &str) -> Result<Claims> {
        let flow = self.flows.lock().unwrap().remove(state).filter(|f| f.started.elapsed() < FLOW_TTL).ok_or_else(|| anyhow!("the sign-in expired; try again"))?;
        let m = self.meta().await?;
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", self.redirect_uri.as_str()),
            ("client_id", self.client_id.as_str()),
            ("code_verifier", flow.verifier.as_str()),
        ];
        if let Some(s) = &self.client_secret {
            form.push(("client_secret", s));
        }
        let mut enc = reqwest::Url::parse("http://form.invalid/")?;
        enc.query_pairs_mut().extend_pairs(&form);
        let resp = self
            .http
            .post(&m.token_endpoint)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(enc.query().unwrap_or_default().to_string())
            .send()
            .await?;
        let status = resp.status();
        let body: Value = resp.json().await.unwrap_or_default();
        if !status.is_success() {
            bail!("the provider refused the code: {}", body["error_description"].as_str().or(body["error"].as_str()).unwrap_or(status.as_str()));
        }
        let id_token = body["id_token"].as_str().ok_or_else(|| anyhow!("the provider returned no ID token"))?;
        let header = jsonwebtoken::decode_header(id_token).map_err(|_| anyhow!("the ID token is not valid"))?;
        const ALLOWED: &[Algorithm] = &[Algorithm::RS256, Algorithm::RS384, Algorithm::RS512, Algorithm::PS256, Algorithm::ES256, Algorithm::ES384, Algorithm::EdDSA];
        if !ALLOWED.contains(&header.alg) {
            bail!("ID tokens signed with {:?} are not accepted", header.alg);
        }
        let key = self.key(header.kid.as_deref()).await?;
        let mut v = Validation::new(header.alg);
        v.set_audience(&[&self.client_id]);
        v.set_issuer(&[&self.issuer, &m.issuer]);
        v.leeway = 60;
        let claims = jsonwebtoken::decode::<Claims>(id_token, &key, &v).context("the ID token is not valid")?.claims;
        if claims.nonce.as_deref() != Some(flow.nonce.as_str()) {
            bail!("the ID token's nonce does not match this sign-in");
        }
        Ok(claims)
    }

    /// The role the claims give: from the role mapping if configured and
    /// matched, else the default role.
    fn role_for(&self, c: &Claims) -> Option<Role> {
        if let Some(claim) = &self.role_claim {
            let names: Vec<String> = match c.rest.get(claim) {
                Some(Value::Array(a)) => a.iter().filter_map(|v| v.as_str().map(String::from)).collect(),
                Some(Value::String(s)) => s.split([',', ' ']).filter(|x| !x.is_empty()).map(String::from).collect(),
                _ => vec![],
            };
            let best = self.role_map.iter().filter(|(g, _)| names.iter().any(|n| n == g)).map(|(_, r)| *r).max();
            if best.is_some() {
                return best;
            }
        }
        self.default_role
    }
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new().route("/api/auth/sso/start", get(start)).route("/api/auth/sso/callback", get(callback))
}

fn fail(jar: CookieJar, msg: &str) -> Response {
    let to = format!("/login?error={}", urlencode(msg));
    (jar.remove(Cookie::build(FLOW_COOKIE).path("/api/auth/sso").build()), Redirect::to(&to)).into_response()
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

async fn start(State(app): State<Arc<AppState>>, jar: CookieJar) -> Response {
    let Some(sso) = &app.sso else { return fail(jar, "single sign-on is not configured") };
    match sso.start().await {
        Ok((state, url)) => {
            // Binds the flow to this browser, so a link to someone else's
            // callback cannot sign the victim in as the attacker.
            let c = Cookie::build((FLOW_COOKIE, state))
                .path("/api/auth/sso")
                .http_only(true)
                .same_site(SameSite::Lax)
                .secure(app.auth.secure_cookie)
                .max_age(time::Duration::minutes(10))
                .build();
            (jar.add(c), Redirect::to(&url)).into_response()
        }
        Err(e) => {
            warn!(error = %format!("{e:#}"), "single sign-on could not start");
            fail(jar, "the identity provider is unreachable")
        }
    }
}

#[derive(Deserialize)]
struct CallbackQ {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

async fn callback(State(app): State<Arc<AppState>>, c: Client, jar: CookieJar, Query(q): Query<CallbackQ>) -> Response {
    let Some(sso) = &app.sso else { return fail(jar, "single sign-on is not configured") };
    if let Some(e) = q.error {
        return fail(jar, &q.error_description.unwrap_or(e));
    }
    let (Some(code), Some(state)) = (q.code, q.state) else { return fail(jar, "the provider sent no code") };
    if jar.get(FLOW_COOKIE).map(|c| c.value()) != Some(state.as_str()) {
        return fail(jar, "this sign-in was started in another browser; try again");
    }
    let claims = match sso.finish(&state, &code).await {
        Ok(c) => c,
        Err(e) => {
            warn!(error = %format!("{e:#}"), "single sign-on failed");
            app.self_event("auth.login", "failure", "unknown", &c.ip, &c.ua, Some("single sign-on: invalid response"));
            return fail(jar, &format!("{e}"));
        }
    };
    match sign_in(&app, sso, &claims, &c).await {
        Ok(token) => {
            let session = Cookie::build((SESSION_COOKIE, token))
                .path("/")
                .http_only(true)
                .same_site(SameSite::Lax)
                .secure(app.auth.secure_cookie)
                .max_age(time::Duration::days(7))
                .build();
            let jar = jar.remove(Cookie::build(FLOW_COOKIE).path("/api/auth/sso").build()).add(session);
            (jar, Redirect::to("/")).into_response()
        }
        Err(e) => {
            let who = claims.email.clone().unwrap_or_else(|| claims.sub.clone());
            app.self_event("auth.login", "failure", &who, &c.ip, &c.ua, Some(&format!("single sign-on: {e}")));
            fail(jar, &e.to_string())
        }
    }
}

async fn sign_in(app: &AppState, sso: &Sso, claims: &Claims, c: &Client) -> Result<String> {
    let email = claims.email.as_deref().map(|e| e.trim().to_lowercase()).ok_or_else(|| anyhow!("the provider did not share an email address"))?;
    let verified = match &claims.email_verified {
        None => true,
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s == "true",
        Some(_) => false,
    };
    if !verified {
        bail!("your email address is not verified at the identity provider");
    }
    if !sso.allowed_domains.is_empty() && !sso.allowed_domains.iter().any(|d| email.ends_with(&format!("@{d}"))) {
        bail!("accounts from this email domain may not sign in");
    }
    let role = sso.role_for(claims);
    let auth = &app.auth;
    let existing = auth.user_by_email(&email);
    // An existing password account is linked only when the provider vouches
    // for the email (checked above) and the account is not a super-admin,
    // whose takeover through a misconfigured provider would be worst.
    if let Some(u) = &existing
        && u.sso.is_none()
        && u.superadmin
    {
        bail!("this account signs in with a password");
    }
    let name = claims.name.clone().or(claims.preferred_username.clone()).unwrap_or_default();
    let user = auth.sso_user(&format!("{}|{}", claims.iss, claims.sub), &email, &name).await?;
    if user.sso.as_deref() != Some(&format!("{}|{}", claims.iss, claims.sub)) {
        bail!("this email belongs to a different single-sign-on identity");
    }
    let current = auth.role_of(sso.org(), &user.id);
    match (current, role) {
        (None, None) if auth.orgs_of(&user.id).is_empty() => bail!("you have no access to Tracelume; ask an admin"),
        (None, Some(r)) => {
            auth.set_member(sso.org(), &user.id, r).await?;
            auth.audit(sso.org(), "sso", "member.add", &email, &c.ip, json!({ "role": r, "via": "sso" })).await;
        }
        // Keep roles in step with the provider's groups when mapping is on.
        (Some(cur), Some(r)) if sso.role_claim.is_some() && cur != r => {
            auth.set_member(sso.org(), &user.id, r).await?;
            auth.audit(sso.org(), "sso", "member.role", &email, &c.ip, json!({ "from": cur, "to": r, "via": "sso" })).await;
        }
        (Some(_), None) if sso.role_claim.is_some() => {
            auth.remove_member(sso.org(), &user.id).await?;
            auth.audit(sso.org(), "sso", "member.remove", &email, &c.ip, json!({ "via": "sso" })).await;
            if auth.orgs_of(&user.id).is_empty() {
                bail!("you have no access to Tracelume; ask an admin");
            }
        }
        _ => {}
    }
    let (token, p) = auth.start_session(user, Some(sso.org()), &c.ip, &c.ua).await?;
    app.self_event("auth.login", "success", &email, &c.ip, &c.ua, None);
    auth.audit(&p.org, &email, "auth.login", &email, &c.ip, json!({ "method": "sso" })).await;
    info!(email, role = ?p.role, "single sign-on");
    Ok(token)
}

#[cfg(test)]
mod tests {
    #[test]
    fn encodes() {
        assert_eq!(super::urlencode("a b/é"), "a%20b%2F%C3%A9");
    }
}
