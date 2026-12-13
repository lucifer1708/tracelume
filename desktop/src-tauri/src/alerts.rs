//! Desktop notifications for new findings and for response actions waiting
//! for approval.
//!
//! Alerts use a read-only (viewer) API token per server, kept in the OS
//! keychain, never in the server list. Every 30 seconds the app asks each
//! server with a token for its open findings and pending actions; anything new
//! since the previous check is shown as a notification. The first check after
//! start only records what is already there, so old findings don't flood in.

use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};

use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::{AppHandle, Manager};
use tauri_plugin_notification::NotificationExt;

use crate::{AppState, servers::Server};

const KEYCHAIN_SERVICE: &str = "dev.tracelume.desktop";
const POLL: Duration = Duration::from_secs(30);
/// Findings fetched per check.
const LIMIT: usize = 200;
pub const LEVELS: &[&str] = &["low", "medium", "high", "critical"];

pub fn rank(sev: &str) -> usize {
    LEVELS.iter().position(|l| *l == sev).unwrap_or(0)
}

fn entry(server_id: &str) -> Result<keyring::Entry> {
    Ok(keyring::Entry::new(KEYCHAIN_SERVICE, server_id)?)
}

pub fn token(server_id: &str) -> Option<String> {
    entry(server_id).ok()?.get_password().ok()
}

pub fn store_token(server_id: &str, token: &str) -> Result<()> {
    entry(server_id)?.set_password(token).map_err(|e| anyhow!("could not save the token in the keychain: {e}"))
}

pub fn delete_token(server_id: &str) {
    if let Ok(e) = entry(server_id) {
        e.delete_credential().ok();
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("http client")
}

async fn get(url: &str, token: &str) -> Result<Value> {
    let res = client().get(url).bearer_auth(token).send().await?;
    match res.status().as_u16() {
        200 => Ok(res.json().await?),
        401 => bail!("the server no longer accepts this token"),
        403 => bail!("this token is not allowed to read findings"),
        s => bail!("the server answered {s}"),
    }
}

#[derive(Serialize)]
pub struct Who {
    pub name: String,
    pub org: String,
    pub role: String,
}

/// Checks a token against the server before it is saved.
pub async fn verify(server: &Server, token: &str) -> Result<Who> {
    let token = token.trim();
    if token.is_empty() {
        bail!("paste an API token");
    }
    let me = get(&format!("{}/api/auth/me", server.url), token)
        .await
        .map_err(|e| anyhow!("{}: {e}", server.url))?;
    let who = Who {
        name: me["name"].as_str().unwrap_or("").to_string(),
        org: me["org"].as_str().unwrap_or("").to_string(),
        role: me["role"].as_str().unwrap_or("").to_string(),
    };
    // An admin token on a laptop is a bigger risk than alerts are worth.
    if !matches!(who.role.as_str(), "viewer" | "analyst") {
        bail!("use a viewer token for alerts (this one is {}); create one in Settings ▸ API tokens", who.role);
    }
    get(&format!("{}/api/findings?limit=1", server.url), token).await?;
    Ok(who)
}

#[derive(Clone, Default, Serialize)]
pub struct Status {
    /// Open findings at or above the server's alert level.
    pub open: usize,
    /// The server has more open findings than one check fetches.
    pub open_more: bool,
    /// Response actions waiting for approval.
    pub pending: usize,
    pub error: Option<String>,
    pub checked_at: Option<i64>,
}

#[derive(Default)]
struct Seen {
    findings: HashSet<String>,
    actions: HashSet<String>,
    primed: bool,
    error_shown: bool,
}

pub struct Alert {
    pub title: String,
    pub body: String,
}

#[derive(Deserialize)]
struct Finding {
    id: String,
    severity: String,
    title: String,
    #[serde(default)]
    rule_name: String,
}

#[derive(Deserialize)]
struct Action {
    id: String,
    action_name: String,
    finding_title: String,
    requested_by: String,
}

/// One check of one server: returns the status and the alerts to show.
async fn check(server: &Server, token: &str, seen: &mut Seen) -> Result<(Status, Vec<Alert>)> {
    let findings: Vec<Finding> = serde_json::from_value(
        get(&format!("{}/api/findings?status=open&limit={LIMIT}", server.url), token).await?["findings"].take(),
    )?;
    let actions: Vec<Action> = serde_json::from_value(
        get(&format!("{}/api/actions?status=pending", server.url), token).await?["requests"].take(),
    )?;
    let min = rank(&server.alert_level);
    let loud: Vec<&Finding> = findings.iter().filter(|f| rank(&f.severity) >= min).collect();

    let mut alerts = vec![];
    if seen.primed {
        let new: Vec<&&Finding> = loud.iter().filter(|f| !seen.findings.contains(&f.id)).collect();
        match new.as_slice() {
            [] => {}
            [f] => alerts.push(Alert {
                title: format!("{} finding · {}", capitalize(&f.severity), server.name),
                body: if f.rule_name.is_empty() { f.title.clone() } else { format!("{}\n{}", f.title, f.rule_name) },
            }),
            many => alerts.push(Alert {
                title: format!("{} new findings · {}", many.len(), server.name),
                body: many.iter().take(3).map(|f| format!("[{}] {}", f.severity, f.title)).collect::<Vec<_>>().join("\n"),
            }),
        }
        for a in actions.iter().filter(|a| !seen.actions.contains(&a.id)) {
            alerts.push(Alert {
                title: format!("Approval needed · {}", server.name),
                body: format!("{} for \"{}\", requested by {}", a.action_name, a.finding_title, a.requested_by),
            });
        }
    }
    // The list is newest-activity first and capped, so an old finding with new
    // events can come back into it: remember every finding seen, not just the
    // ones listed now. Actions are few and leave the list once decided.
    if seen.findings.len() > 20_000 {
        seen.findings.clear();
        seen.primed = false;
    }
    seen.findings.extend(findings.iter().map(|f| f.id.clone()));
    seen.actions = actions.iter().map(|a| a.id.clone()).collect();
    seen.primed = true;
    seen.error_shown = false;
    let status = Status {
        open: loud.len(),
        open_more: findings.len() >= LIMIT,
        pending: actions.len(),
        error: None,
        checked_at: Some(now()),
    };
    Ok((status, alerts))
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
}

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Runs for the life of the app.
pub async fn run(app: AppHandle) {
    let mut seen: HashMap<String, Seen> = HashMap::new();
    let mut wake = app.state::<AppState>().alerts_wake.clone();
    loop {
        let servers: Vec<Server> = app.state::<AppState>().store.lock().unwrap().servers.clone();
        let mut statuses = HashMap::new();
        for server in servers.iter().filter(|s| s.alerts) {
            let Some(token) = token(&server.id) else { continue };
            let s = seen.entry(server.id.clone()).or_default();
            match check(server, &token, s).await {
                Ok((status, alerts)) => {
                    for a in alerts {
                        app.notification().builder().title(a.title).body(a.body).show().ok();
                    }
                    statuses.insert(server.id.clone(), status);
                }
                Err(e) => {
                    let msg = e.to_string();
                    if !s.error_shown {
                        s.error_shown = true;
                        app.notification()
                            .builder()
                            .title(format!("Alerts paused · {}", server.name))
                            .body(&msg)
                            .show()
                            .ok();
                    }
                    statuses.insert(server.id.clone(), Status { error: Some(msg), checked_at: Some(now()), ..Default::default() });
                }
            }
        }
        seen.retain(|id, _| statuses.contains_key(id));
        crate::tray::update(&app, &servers, &statuses);
        *app.state::<AppState>().alert_status.lock().unwrap() = statuses;
        // Sleep, or check again at once when alerts are turned on or changed.
        tokio::select! {
            _ = tokio::time::sleep(POLL) => {}
            _ = wake.changed() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_order() {
        assert!(rank("critical") > rank("high"));
        assert!(rank("high") > rank("medium"));
        assert_eq!(rank("unknown"), 0);
        assert_eq!(capitalize("high"), "High");
    }
}

/// Against a running server: TRACELUME_TEST_URL, TRACELUME_TEST_TOKEN (viewer)
/// and TRACELUME_TEST_ADMIN_TOKEN. Waits up to 2 minutes for a new finding,
/// so trigger one (for example a burst of failed logins) after it starts.
#[cfg(test)]
mod live {
    use super::*;

    #[tokio::test]
    #[ignore]
    async fn alerts_from_live_server() {
        let url = std::env::var("TRACELUME_TEST_URL").unwrap();
        let viewer = std::env::var("TRACELUME_TEST_TOKEN").unwrap();
        let admin = std::env::var("TRACELUME_TEST_ADMIN_TOKEN").unwrap();
        let server = Server {
            id: "t".into(),
            name: "Local".into(),
            url,
            last_opened: None,
            alerts: true,
            alert_level: "low".into(),
        };
        let who = verify(&server, &viewer).await.unwrap();
        println!("viewer ok: {} in {} as {}", who.name, who.org, who.role);
        let e = verify(&server, &admin).await.err().unwrap().to_string();
        println!("admin refused: {e}");
        assert!(e.contains("viewer token"));
        assert!(verify(&server, "tlm_nope").await.is_err());

        let mut seen = Seen::default();
        let (st, first) = check(&server, &viewer, &mut seen).await.unwrap();
        println!("baseline: {} open, {} pending, {} alerts", st.open, st.pending, first.len());
        assert!(first.is_empty(), "the first check only records what is there");
        for _ in 0..24 {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let (st, alerts) = check(&server, &viewer, &mut seen).await.unwrap();
            if !alerts.is_empty() {
                for a in &alerts {
                    println!("ALERT {} | {}", a.title, a.body.replace('\n', " / "));
                }
                println!("now: {} open, {} pending", st.open, st.pending);
                // The same findings don't alert twice.
                let (_, again) = check(&server, &viewer, &mut seen).await.unwrap();
                assert!(again.is_empty());
                return;
            }
        }
        panic!("no alert within 2 minutes");
    }
}
