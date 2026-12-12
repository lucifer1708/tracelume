//! Accounts and access control: organizations, users and their roles,
//! sessions, API tokens, the first-admin setup and the audit log.
//!
//! Everything is small, so it is kept in memory and written through to the
//! `auth_objects` table (newest row per id wins).

use std::{
    collections::HashMap,
    sync::{Mutex, RwLock},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::{ch::ClickHouse, tenant::valid_org_id};

pub const DEFAULT_ORG: &str = "default";
pub const SESSION_COOKIE: &str = "tracelume_session";
const SESSION_TTL_MS: i64 = 7 * 24 * 3600 * 1000;
const MIN_PASSWORD: usize = 10;
/// Failed sign-ins before a lockout: per email and address pair, so an
/// attacker elsewhere cannot lock a real user out, and per address.
const LOCKOUT_PAIR: u32 = 10;
const LOCKOUT_IP: u32 = 50;
const LOCKOUT_WINDOW: Duration = Duration::from_secs(15 * 60);

// ---------------------------------------------------------------- roles

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Read logs, traces, metrics, findings and incidents.
    Viewer,
    /// Also triage findings and incidents, run hunts and SQL, use the AI
    /// agent, and propose response actions.
    Analyst,
    /// Also manage members, tokens and streams, and approve response actions.
    Admin,
}

impl Role {
    pub fn parse(s: &str) -> Option<Role> {
        match s {
            "viewer" => Some(Role::Viewer),
            "analyst" => Some(Role::Analyst),
            "admin" => Some(Role::Admin),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Analyst => "analyst",
            Role::Admin => "admin",
        }
    }
}

/// What an API token may do: send telemetry, or call the API with a role.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TokenKind {
    Ingest,
    Viewer,
    Analyst,
    Admin,
}

impl TokenKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ingest" => Some(Self::Ingest),
            _ => Role::parse(s).map(|r| match r {
                Role::Viewer => Self::Viewer,
                Role::Analyst => Self::Analyst,
                Role::Admin => Self::Admin,
            }),
        }
    }
    pub fn role(self) -> Option<Role> {
        match self {
            Self::Ingest => None,
            Self::Viewer => Some(Role::Viewer),
            Self::Analyst => Some(Role::Analyst),
            Self::Admin => Some(Role::Admin),
        }
    }
}

// ---------------------------------------------------------------- records

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Org {
    pub id: String,
    pub name: String,
    pub created_at: i64,
    #[serde(default)]
    pub deleted: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct User {
    pub id: String,
    pub email: String,
    pub name: String,
    /// Argon2id PHC string. None for single-sign-on-only users.
    #[serde(default)]
    pub password_hash: Option<String>,
    /// Can create organizations and acts as an admin in every one.
    #[serde(default)]
    pub superadmin: bool,
    #[serde(default)]
    pub disabled: bool,
    pub created_at: i64,
    /// Issuer and subject of the user's single-sign-on identity.
    #[serde(default)]
    pub sso: Option<String>,
    #[serde(default)]
    pub last_login: Option<i64>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct Member {
    org: String,
    user_id: String,
    role: Role,
    #[serde(default)]
    deleted: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ApiToken {
    pub id: String,
    pub org: String,
    pub name: String,
    /// SHA-256 of the token; the token itself is shown once and not stored.
    #[serde(default)]
    hash: String,
    /// First characters, to recognize a token in lists.
    pub prefix: String,
    pub kind: TokenKind,
    pub created_by: String,
    pub created_at: i64,
    #[serde(default)]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub last_used: Option<i64>,
}

impl ApiToken {
    /// The token as the API shows it: without its hash.
    pub fn public(&self) -> Value {
        let mut v = json!(self);
        if let Some(o) = v.as_object_mut() {
            o.remove("hash");
        }
        v
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct Session {
    hash: String,
    user_id: String,
    org: String,
    created_at: i64,
    expires_at: i64,
    ip: String,
    user_agent: String,
    #[serde(default)]
    revoked: bool,
}

/// Who is making a request, in which organization, with which role.
#[derive(Clone, Debug, Serialize)]
pub struct Principal {
    pub user_id: Option<String>,
    /// Email for people, "token:<name>" for API tokens.
    pub name: String,
    pub org: String,
    pub role: Role,
    pub superadmin: bool,
    pub token_id: Option<String>,
    #[serde(skip)]
    pub session: Option<String>,
}

impl Principal {
    pub fn can(&self, role: Role) -> bool {
        self.role >= role
    }
}

#[derive(Default)]
struct State {
    orgs: HashMap<String, Org>,
    users: HashMap<String, User>,
    /// org -> user -> role
    members: HashMap<String, HashMap<String, Role>>,
    tokens: HashMap<String, ApiToken>,
    sessions: HashMap<String, Session>,
}

impl State {
    fn user_by_email(&self, email: &str) -> Option<&User> {
        let e = email.trim().to_lowercase();
        self.users.values().find(|u| u.email == e)
    }
    fn role_in(&self, user: &User, org: &str) -> Option<Role> {
        if !self.orgs.get(org).is_some_and(|o| !o.deleted) {
            return None;
        }
        match self.members.get(org).and_then(|m| m.get(&user.id)) {
            Some(r) => Some(*r),
            None if user.superadmin => Some(Role::Admin),
            None => None,
        }
    }
    fn orgs_of(&self, user: &User) -> Vec<(Org, Role)> {
        let mut v: Vec<(Org, Role)> = self
            .orgs
            .values()
            .filter(|o| !o.deleted)
            .filter_map(|o| self.role_in(user, &o.id).map(|r| (o.clone(), r)))
            .collect();
        v.sort_by(|a, b| a.0.id.cmp(&b.0.id));
        v
    }
}

pub struct Auth {
    ch: ClickHouse,
    st: RwLock<State>,
    failures: Mutex<HashMap<String, (u32, Instant)>>,
    setup_code: Mutex<Option<String>>,
    /// Access control is off: every request is an admin of the default org.
    pub disabled: bool,
    /// Set the Secure flag on the session cookie.
    pub secure_cookie: bool,
    /// Legacy single ingest token from TRACELUME_INGEST_TOKEN (default org).
    legacy_ingest: Option<String>,
    dummy_hash: String,
}

pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// A URL-safe random string with `bytes` bytes of entropy.
pub fn random_token(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    rand::fill(&mut b[..]);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

pub fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

fn hash_password(pw: &str) -> Result<String> {
    Argon2::default().hash_password(pw.as_bytes()).map(|h| h.to_string()).map_err(|e| anyhow!("hash password: {e}"))
}

fn verify_password(pw: &str, hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok())
}

fn check_password_strength(pw: &str, email: &str) -> Result<()> {
    if pw.chars().count() < MIN_PASSWORD {
        bail!("use at least {MIN_PASSWORD} characters");
    }
    if pw.eq_ignore_ascii_case(email) {
        bail!("the password must not be your email address");
    }
    Ok(())
}

fn valid_email(e: &str) -> bool {
    let e = e.trim();
    e.len() <= 254 && e.split_once('@').is_some_and(|(a, d)| !a.is_empty() && d.contains('.') && !e.contains(char::is_whitespace))
}

/// Outcome of a login attempt, for audit and detection.
pub enum LoginError {
    Invalid,
    Locked,
    Other(anyhow::Error),
}

impl Auth {
    pub async fn load(ch: ClickHouse, disabled: bool, secure_cookie: bool, legacy_ingest: Option<String>) -> Result<Self> {
        let auth = Auth {
            ch,
            st: RwLock::new(State::default()),
            failures: Mutex::new(HashMap::new()),
            setup_code: Mutex::new(None),
            disabled,
            secure_cookie,
            legacy_ingest,
            dummy_hash: hash_password(&random_token(16))?,
        };
        let r = auth
            .ch
            .query(
                "SELECT kind, id, argMax(data, updated_at) AS data FROM auth_objects GROUP BY kind, id",
                &[],
                false,
                1_000_000,
            )
            .await?;
        let now = now_ms();
        {
            let mut st = auth.st.write().unwrap();
            for row in r.rows {
                let kind = row.get("kind").and_then(Value::as_str).unwrap_or_default();
                let data = row.get("data").and_then(Value::as_str).unwrap_or_default();
                match kind {
                    "org" => {
                        if let Ok(o) = serde_json::from_str::<Org>(data) {
                            st.orgs.insert(o.id.clone(), o);
                        }
                    }
                    "user" => {
                        if let Ok(u) = serde_json::from_str::<User>(data) {
                            st.users.insert(u.id.clone(), u);
                        }
                    }
                    "member" => {
                        if let Ok(m) = serde_json::from_str::<Member>(data) {
                            let e = st.members.entry(m.org.clone()).or_default();
                            if m.deleted {
                                e.remove(&m.user_id);
                            } else {
                                e.insert(m.user_id, m.role);
                            }
                        }
                    }
                    "token" => {
                        if let Ok(t) = serde_json::from_str::<ApiToken>(data) {
                            st.tokens.insert(t.hash.clone(), t);
                        }
                    }
                    "session" => {
                        if let Ok(s) = serde_json::from_str::<Session>(data)
                            && !s.revoked
                            && s.expires_at > now
                        {
                            st.sessions.insert(s.hash.clone(), s);
                        }
                    }
                    _ => {}
                }
            }
        }
        if !auth.st.read().unwrap().orgs.contains_key(DEFAULT_ORG) {
            let o = Org { id: DEFAULT_ORG.into(), name: "Default".into(), created_at: now, deleted: false };
            auth.put("org", &o.id, &o).await?;
            auth.st.write().unwrap().orgs.insert(o.id.clone(), o);
        }
        auth.bootstrap().await?;
        Ok(auth)
    }

    /// With no users yet: create the admin from TRACELUME_ADMIN_EMAIL and
    /// TRACELUME_ADMIN_PASSWORD, or print a one-time setup code to the log.
    async fn bootstrap(&self) -> Result<()> {
        if self.disabled || !self.st.read().unwrap().users.is_empty() {
            return Ok(());
        }
        let email = std::env::var("TRACELUME_ADMIN_EMAIL").unwrap_or_default();
        let password = std::env::var("TRACELUME_ADMIN_PASSWORD").unwrap_or_default();
        if !email.is_empty() && !password.is_empty() {
            let u = self.create_first_admin(&email, "Admin", &password).await?;
            info!(email = %u.email, "created the first admin from TRACELUME_ADMIN_EMAIL");
            return Ok(());
        }
        let code = random_token(9);
        warn!(
            "No users yet. Open the Tracelume UI and create the first admin with this setup code: {code} \
             (or set TRACELUME_ADMIN_EMAIL and TRACELUME_ADMIN_PASSWORD and restart)"
        );
        *self.setup_code.lock().unwrap() = Some(code);
        Ok(())
    }

    async fn put<T: Serialize>(&self, kind: &str, id: &str, v: &T) -> Result<()> {
        let n = now_ms() * 1000 + (rand::random::<u16>() % 1000) as i64;
        let row = json!({
            "kind": kind, "id": id, "data": serde_json::to_string(v)?,
            "updated_at": format!("{}.{:06}", n.div_euclid(1_000_000), n.rem_euclid(1_000_000)),
        });
        self.ch.insert("auth_objects", &[row]).await.context("save account data")
    }

    // ------------------------------------------------------------ setup

    pub fn setup_required(&self) -> bool {
        !self.disabled && self.st.read().unwrap().users.is_empty()
    }

    pub async fn setup(&self, code: &str, email: &str, name: &str, password: &str) -> Result<User> {
        let expected = self.setup_code.lock().unwrap().clone();
        let ok = expected.as_deref().is_some_and(|e| constant_eq(e.as_bytes(), code.trim().as_bytes()));
        if !self.setup_required() || !ok {
            bail!("the setup code is wrong or setup is already done");
        }
        let u = self.create_first_admin(email, name, password).await?;
        *self.setup_code.lock().unwrap() = None;
        Ok(u)
    }

    async fn create_first_admin(&self, email: &str, name: &str, password: &str) -> Result<User> {
        let u = self.create_user(email, name, Some(password), true).await?;
        self.set_member(DEFAULT_ORG, &u.id, Role::Admin).await?;
        Ok(u)
    }

    // ------------------------------------------------------------ users

    pub async fn create_user(&self, email: &str, name: &str, password: Option<&str>, superadmin: bool) -> Result<User> {
        let email = email.trim().to_lowercase();
        if !valid_email(&email) {
            bail!("enter a valid email address");
        }
        if self.st.read().unwrap().user_by_email(&email).is_some() {
            bail!("a user with this email already exists");
        }
        let password_hash = match password {
            Some(p) => {
                check_password_strength(p, &email)?;
                Some(hash_password(p)?)
            }
            None => None,
        };
        let u = User {
            id: uuid::Uuid::new_v4().to_string(),
            name: if name.trim().is_empty() { email.split('@').next().unwrap_or("").to_string() } else { name.trim().to_string() },
            email,
            password_hash,
            superadmin,
            disabled: false,
            created_at: now_ms(),
            sso: None,
            last_login: None,
        };
        self.put("user", &u.id, &u).await?;
        self.st.write().unwrap().users.insert(u.id.clone(), u.clone());
        Ok(u)
    }

    pub fn user(&self, id: &str) -> Option<User> {
        self.st.read().unwrap().users.get(id).cloned()
    }

    pub fn user_by_email(&self, email: &str) -> Option<User> {
        self.st.read().unwrap().user_by_email(email).cloned()
    }

    async fn save_user(&self, u: User) -> Result<()> {
        self.put("user", &u.id, &u).await?;
        self.st.write().unwrap().users.insert(u.id.clone(), u);
        Ok(())
    }

    pub async fn change_password(&self, user_id: &str, current: &str, new: &str) -> Result<()> {
        let mut u = self.user(user_id).ok_or_else(|| anyhow!("no such user"))?;
        if let Some(h) = &u.password_hash
            && !verify_password(current, h)
        {
            bail!("the current password is wrong");
        }
        check_password_strength(new, &u.email)?;
        u.password_hash = Some(hash_password(new)?);
        self.save_user(u).await?;
        // Sign out other sessions.
        self.revoke_sessions_where(|s| s.user_id == user_id).await;
        Ok(())
    }

    /// Set a new password for someone else (admin reset).
    pub async fn reset_password(&self, user_id: &str, new: &str) -> Result<()> {
        let mut u = self.user(user_id).ok_or_else(|| anyhow!("no such user"))?;
        check_password_strength(new, &u.email)?;
        u.password_hash = Some(hash_password(new)?);
        self.save_user(u).await?;
        self.revoke_sessions_where(|s| s.user_id == user_id).await;
        Ok(())
    }

    /// Find or create the user for a single-sign-on identity.
    pub async fn sso_user(&self, issuer_subject: &str, email: &str, name: &str) -> Result<User> {
        let existing = {
            let st = self.st.read().unwrap();
            st.users
                .values()
                .find(|u| u.sso.as_deref() == Some(issuer_subject))
                .or_else(|| st.user_by_email(email))
                .cloned()
        };
        match existing {
            Some(mut u) => {
                if u.disabled {
                    bail!("this account is disabled");
                }
                if u.sso.is_none() {
                    u.sso = Some(issuer_subject.to_string());
                    self.save_user(u.clone()).await?;
                }
                Ok(u)
            }
            None => {
                let mut u = self.create_user(email, name, None, false).await?;
                u.sso = Some(issuer_subject.to_string());
                self.save_user(u.clone()).await?;
                Ok(u)
            }
        }
    }

    // ------------------------------------------------------------ orgs and members

    pub fn org(&self, id: &str) -> Option<Org> {
        self.st.read().unwrap().orgs.get(id).filter(|o| !o.deleted).cloned()
    }

    pub fn orgs(&self) -> Vec<Org> {
        let mut v: Vec<Org> = self.st.read().unwrap().orgs.values().filter(|o| !o.deleted).cloned().collect();
        v.sort_by(|a, b| a.id.cmp(&b.id));
        v
    }

    pub async fn create_org(&self, id: &str, name: &str) -> Result<Org> {
        if !valid_org_id(id) {
            bail!("org ids are 2–40 lowercase letters, digits and dashes, starting with a letter");
        }
        if self.org(id).is_some() {
            bail!("an organization with this id already exists");
        }
        let o = Org { id: id.into(), name: if name.trim().is_empty() { id.into() } else { name.trim().into() }, created_at: now_ms(), deleted: false };
        self.put("org", &o.id, &o).await?;
        self.st.write().unwrap().orgs.insert(o.id.clone(), o.clone());
        Ok(o)
    }

    pub fn orgs_of(&self, user_id: &str) -> Vec<(Org, Role)> {
        let st = self.st.read().unwrap();
        st.users.get(user_id).map(|u| st.orgs_of(u)).unwrap_or_default()
    }

    pub fn members(&self, org: &str) -> Vec<(User, Role)> {
        let st = self.st.read().unwrap();
        let mut v: Vec<(User, Role)> = st
            .members
            .get(org)
            .into_iter()
            .flatten()
            .filter_map(|(uid, r)| st.users.get(uid).map(|u| (u.clone(), *r)))
            .collect();
        v.sort_by(|a, b| a.0.email.cmp(&b.0.email));
        v
    }

    pub fn role_of(&self, org: &str, user_id: &str) -> Option<Role> {
        self.st.read().unwrap().members.get(org).and_then(|m| m.get(user_id)).copied()
    }

    pub async fn set_member(&self, org: &str, user_id: &str, role: Role) -> Result<()> {
        if self.org(org).is_none() {
            bail!("no such organization");
        }
        let m = Member { org: org.into(), user_id: user_id.into(), role, deleted: false };
        self.put("member", &format!("{org}/{user_id}"), &m).await?;
        self.st.write().unwrap().members.entry(org.into()).or_default().insert(user_id.into(), role);
        Ok(())
    }

    pub async fn remove_member(&self, org: &str, user_id: &str) -> Result<()> {
        let m = Member { org: org.into(), user_id: user_id.into(), role: Role::Viewer, deleted: true };
        self.put("member", &format!("{org}/{user_id}"), &m).await?;
        if let Some(ms) = self.st.write().unwrap().members.get_mut(org) {
            ms.remove(user_id);
        }
        // End their sessions in this org.
        self.revoke_sessions_where(|s| s.user_id == user_id && s.org == org).await;
        Ok(())
    }

    /// Admins in the org other than `except`; used to keep at least one.
    pub fn other_admins(&self, org: &str, except: &str) -> usize {
        self.members(org).iter().filter(|(u, r)| *r == Role::Admin && u.id != except && !u.disabled).count()
    }

    // ------------------------------------------------------------ login and sessions

    fn locked(&self, keys: &[String]) -> bool {
        let mut f = self.failures.lock().unwrap();
        f.retain(|_, (_, t)| t.elapsed() < LOCKOUT_WINDOW);
        keys.iter().any(|k| {
            let limit = if k.starts_with("ip:") { LOCKOUT_IP } else { LOCKOUT_PAIR };
            f.get(k).is_some_and(|(n, _)| *n >= limit)
        })
    }

    fn fail(&self, keys: &[String]) {
        let mut f = self.failures.lock().unwrap();
        for k in keys {
            let e = f.entry(k.clone()).or_insert((0, Instant::now()));
            e.0 += 1;
            e.1 = Instant::now();
        }
    }

    /// Check an email and password. Locks out for 15 minutes after 10
    /// failures for the email from one address, or 50 from one address.
    pub async fn login(&self, email: &str, password: &str, ip: &str, ua: &str) -> Result<(String, Principal), LoginError> {
        let email = email.trim().to_lowercase();
        let keys = [format!("pair:{email}|{ip}"), format!("ip:{ip}")];
        if self.locked(&keys) {
            return Err(LoginError::Locked);
        }
        let user = self.user_by_email(&email);
        // Verify against a dummy hash for unknown users so timing does not
        // reveal which emails exist.
        let hash = user.as_ref().and_then(|u| u.password_hash.clone()).unwrap_or_else(|| self.dummy_hash.clone());
        let ok = verify_password(password, &hash) && user.as_ref().is_some_and(|u| u.password_hash.is_some() && !u.disabled);
        if !ok {
            self.fail(&keys);
            return Err(LoginError::Invalid);
        }
        self.failures.lock().unwrap().remove(&keys[0]);
        let user = user.unwrap();
        self.start_session(user, None, ip, ua).await.map_err(LoginError::Other)
    }

    /// Create a session for a user who has proved who they are.
    pub async fn start_session(&self, mut user: User, org: Option<&str>, ip: &str, ua: &str) -> Result<(String, Principal)> {
        let orgs = self.orgs_of(&user.id);
        let org = org
            .filter(|o| orgs.iter().any(|(x, _)| x.id == *o))
            .map(String::from)
            .or_else(|| orgs.iter().find(|(o, _)| o.id == DEFAULT_ORG).or(orgs.first()).map(|(o, _)| o.id.clone()))
            .ok_or_else(|| anyhow!("your account is not a member of any organization yet; ask an admin to add you"))?;
        let token = random_token(32);
        let now = now_ms();
        let s = Session {
            hash: sha256_hex(&token),
            user_id: user.id.clone(),
            org: org.clone(),
            created_at: now,
            expires_at: now + SESSION_TTL_MS,
            ip: ip.into(),
            user_agent: ua.chars().take(300).collect(),
            revoked: false,
        };
        self.put("session", &s.hash, &s).await?;
        self.st.write().unwrap().sessions.insert(s.hash.clone(), s.clone());
        user.last_login = Some(now);
        self.save_user(user.clone()).await?;
        let p = self.principal_for_session(&s).ok_or_else(|| anyhow!("no access"))?;
        Ok((token, p))
    }

    fn principal_for_session(&self, s: &Session) -> Option<Principal> {
        let st = self.st.read().unwrap();
        let u = st.users.get(&s.user_id).filter(|u| !u.disabled)?;
        let role = st.role_in(u, &s.org)?;
        Some(Principal {
            user_id: Some(u.id.clone()),
            name: u.email.clone(),
            org: s.org.clone(),
            role,
            superadmin: u.superadmin,
            token_id: None,
            session: Some(s.hash.clone()),
        })
    }

    pub fn session(&self, token: &str) -> Option<Principal> {
        let s = self.st.read().unwrap().sessions.get(&sha256_hex(token)).cloned()?;
        if s.revoked || s.expires_at <= now_ms() {
            return None;
        }
        self.principal_for_session(&s)
    }

    pub async fn switch_org(&self, session_hash: &str, org: &str) -> Result<Principal> {
        let mut s = self.st.read().unwrap().sessions.get(session_hash).cloned().ok_or_else(|| anyhow!("not signed in"))?;
        let user = self.user(&s.user_id).ok_or_else(|| anyhow!("no such user"))?;
        if self.st.read().unwrap().role_in(&user, org).is_none() {
            bail!("you are not a member of {org}");
        }
        s.org = org.into();
        self.put("session", &s.hash, &s).await?;
        self.st.write().unwrap().sessions.insert(s.hash.clone(), s.clone());
        self.principal_for_session(&s).ok_or_else(|| anyhow!("no access"))
    }

    pub async fn logout(&self, session_hash: &str) {
        self.revoke_sessions_where(|s| s.hash == session_hash).await;
    }

    async fn revoke_sessions_where(&self, f: impl Fn(&Session) -> bool) {
        let gone: Vec<Session> = {
            let mut st = self.st.write().unwrap();
            let keys: Vec<String> = st.sessions.values().filter(|s| f(s)).map(|s| s.hash.clone()).collect();
            keys.iter().filter_map(|k| st.sessions.remove(k)).collect()
        };
        for mut s in gone {
            s.revoked = true;
            if let Err(e) = self.put("session", &s.hash.clone(), &s).await {
                warn!(error = %e, "could not save session revocation");
            }
        }
    }

    // ------------------------------------------------------------ API tokens

    /// Create a token. Returns it once; only its hash is kept.
    pub async fn create_token(&self, org: &str, name: &str, kind: TokenKind, created_by: &str, expires_days: Option<u32>) -> Result<(String, ApiToken)> {
        if name.trim().is_empty() || name.len() > 100 {
            bail!("give the token a name (up to 100 characters)");
        }
        let token = format!("tlm_{}", random_token(32));
        let t = ApiToken {
            id: uuid::Uuid::new_v4().to_string(),
            org: org.into(),
            name: name.trim().into(),
            hash: sha256_hex(&token),
            prefix: token[..12].to_string(),
            kind,
            created_by: created_by.into(),
            created_at: now_ms(),
            expires_at: expires_days.filter(|d| *d > 0).map(|d| now_ms() + d as i64 * 86_400_000),
            revoked: false,
            last_used: None,
        };
        self.put("token", &t.hash, &t).await?;
        self.st.write().unwrap().tokens.insert(t.hash.clone(), t.clone());
        Ok((token, t))
    }

    pub fn tokens(&self, org: &str) -> Vec<ApiToken> {
        let mut v: Vec<ApiToken> = self.st.read().unwrap().tokens.values().filter(|t| t.org == org && !t.revoked).cloned().collect();
        v.sort_by_key(|t| -t.created_at);
        v
    }

    pub async fn revoke_token(&self, org: &str, id: &str) -> Result<ApiToken> {
        let mut t = self
            .st
            .read()
            .unwrap()
            .tokens
            .values()
            .find(|t| t.id == id && t.org == org)
            .cloned()
            .ok_or_else(|| anyhow!("no such token"))?;
        t.revoked = true;
        self.put("token", &t.hash.clone(), &t).await?;
        self.st.write().unwrap().tokens.insert(t.hash.clone(), t.clone());
        Ok(t)
    }

    fn token(&self, token: &str) -> Option<ApiToken> {
        if !token.starts_with("tlm_") {
            return None;
        }
        let hash = sha256_hex(token);
        let mut st = self.st.write().unwrap();
        let t = st.tokens.get_mut(&hash)?;
        if t.revoked || t.expires_at.is_some_and(|e| e <= now_ms()) {
            return None;
        }
        // Kept in memory only; saving on every request would be too much.
        t.last_used = Some(now_ms());
        let t = t.clone();
        (st.orgs.get(&t.org).is_some_and(|o| !o.deleted)).then_some(t)
    }

    /// The principal for an API token, if it is valid and may use the API.
    pub fn token_principal(&self, token: &str) -> Option<Principal> {
        let t = self.token(token)?;
        Some(Principal {
            user_id: None,
            name: format!("token:{}", t.name),
            org: t.org.clone(),
            role: t.kind.role()?,
            superadmin: false,
            token_id: Some(t.id),
            session: None,
        })
    }

    /// The org a telemetry sender may write to, or None if the token is not
    /// accepted. Without TRACELUME_INGEST_TOKEN or any ingest tokens, ingestion
    /// is open and goes to the default org (as before accounts existed).
    pub fn ingest_org(&self, token: Option<&str>) -> Option<String> {
        if let Some(t) = token.filter(|t| t.starts_with("tlm_"))
            && let Some(tok) = self.token(t)
        {
            return (tok.kind == TokenKind::Ingest).then_some(tok.org);
        }
        if let Some(expected) = &self.legacy_ingest {
            return token.is_some_and(|t| constant_eq(t.as_bytes(), expected.as_bytes())).then(|| DEFAULT_ORG.to_string());
        }
        if self.open_ingest() { Some(DEFAULT_ORG.to_string()) } else { None }
    }

    /// Ingestion needs no token: no legacy token and no ingest tokens exist.
    pub fn open_ingest(&self) -> bool {
        self.legacy_ingest.is_none() && !self.st.read().unwrap().tokens.values().any(|t| t.kind == TokenKind::Ingest && !t.revoked)
    }

    // ------------------------------------------------------------ audit

    pub async fn audit(&self, org: &str, actor: &str, action: &str, target: &str, ip: &str, data: Value) {
        write_audit(&self.ch, org, actor, action, target, ip, data).await;
    }

    pub async fn audit_list(&self, org: &str, limit: u64) -> Result<Vec<Value>> {
        let r = self
            .ch
            .query(
                "SELECT toUnixTimestamp64Milli(ts) AS ts, actor, action, target, ip, data FROM audit_log \
                 WHERE org = {org:String} ORDER BY ts DESC LIMIT {limit:UInt64}",
                &[("org".into(), org.into()), ("limit".into(), limit.to_string())],
                false,
                limit,
            )
            .await?;
        Ok(r.rows
            .into_iter()
            .map(|mut row| {
                if let Some(d) = row.get("data").and_then(Value::as_str).and_then(|s| serde_json::from_str::<Value>(s).ok()) {
                    row.insert("data".into(), d);
                }
                Value::Object(row)
            })
            .collect())
    }

    /// Principal used when access control is off.
    pub fn open_principal(&self) -> Principal {
        Principal {
            user_id: None,
            name: "anonymous".into(),
            org: DEFAULT_ORG.into(),
            role: Role::Admin,
            superadmin: true,
            token_id: None,
            session: None,
        }
    }
}

/// Append a record to the org's audit log.
pub async fn write_audit(ch: &ClickHouse, org: &str, actor: &str, action: &str, target: &str, ip: &str, data: Value) {
    let now = now_ms();
    let row = json!({
        "org": org, "ts": format!("{}.{:03}", now.div_euclid(1000), now.rem_euclid(1000)),
        "actor": actor, "action": action, "target": target, "ip": ip, "data": data.to_string(),
    });
    if let Err(e) = ch.insert("audit_log", &[row]).await {
        warn!(error = %e, action, "audit record not saved");
    }
}

pub fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords() {
        let h = hash_password("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password("correct horse battery", &h));
        assert!(!verify_password("correct horse batterY", &h));
        assert!(check_password_strength("short", "a@b.c").is_err());
        assert!(check_password_strength("long enough pw", "a@b.c").is_ok());
    }

    #[test]
    fn roles_and_tokens() {
        assert!(Role::Admin > Role::Analyst && Role::Analyst > Role::Viewer);
        assert_eq!(TokenKind::parse("ingest").unwrap().role(), None);
        assert_eq!(TokenKind::parse("analyst").unwrap().role(), Some(Role::Analyst));
        assert!(TokenKind::parse("root").is_none());
        let t = random_token(32);
        assert_eq!(t.len(), 43);
        assert_ne!(t, random_token(32));
        assert!(valid_email("a.b@example.com") && !valid_email("nope") && !valid_email("a b@x.io"));
    }
}
