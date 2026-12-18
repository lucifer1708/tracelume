//! One tenant per organization: its detector, findings, AI agent, pattern
//! miner, anomaly baselines and hunts. Telemetry, findings and everything
//! else carry an `org` column; a tenant only ever reads and writes its own.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, RwLock},
};

use anyhow::{Context, Result, bail};
use tokio::sync::Mutex as AsyncMutex;
use tracing::{info, warn};

use crate::{
    agent::{self, Agent},
    ch::ClickHouse,
    detect::{Detector, lab::Lab},
    insight::{anomaly::Baselines, hunts::Hunter, patterns::Miner},
    respond::Responder,
};

/// Tables the org's restricted SQL user may read, each limited to the org's
/// rows by a row policy. Accounts, sessions, audit records, actions and AI
/// conversations are not among them.
const SQL_TABLES: &[&str] = &[
    "logs",
    "metrics",
    "spans",
    "streams",
    "findings",
    "agent_triage",
    "incidents",
    "log_templates",
    "hunt_runs",
];

pub struct Tenant {
    pub org: String,
    pub ch: ClickHouse,
    /// ClickHouse as the org's restricted user, for SQL written by people
    /// or the AI agent. None when Tracelume cannot create ClickHouse users.
    pub sql: Option<ClickHouse>,
    pub detect: Arc<Detector>,
    pub lab: Arc<Lab>,
    pub agent: Arc<Agent>,
    pub patterns: Arc<Miner>,
    pub baselines: Arc<Baselines>,
    pub hunts: Arc<Hunter>,
    pub actions: Arc<Responder>,
}

pub struct Tenants {
    ch: ClickHouse,
    rules_dir: Option<PathBuf>,
    public_url: Option<String>,
    map: RwLock<HashMap<String, Arc<Tenant>>>,
    starting: AsyncMutex<()>,
}

impl Tenants {
    pub fn new(ch: ClickHouse, rules_dir: Option<PathBuf>, public_url: Option<String>) -> Self {
        Tenants { ch, rules_dir, public_url, map: RwLock::new(HashMap::new()), starting: AsyncMutex::new(()) }
    }

    pub fn get(&self, org: &str) -> Option<Arc<Tenant>> {
        self.map.read().unwrap().get(org).cloned()
    }

    pub fn orgs(&self) -> Vec<String> {
        let mut v: Vec<String> = self.map.read().unwrap().keys().cloned().collect();
        v.sort();
        v
    }

    pub fn all(&self) -> Vec<Arc<Tenant>> {
        self.map.read().unwrap().values().cloned().collect()
    }

    /// The org's tenant, starting it on first use.
    pub async fn get_or_start(&self, org: &str) -> Result<Arc<Tenant>> {
        if let Some(t) = self.get(org) {
            return Ok(t);
        }
        let _g = self.starting.lock().await;
        if let Some(t) = self.get(org) {
            return Ok(t);
        }
        let t = Arc::new(self.start(org).await.with_context(|| format!("start org {org}"))?);
        self.map.write().unwrap().insert(org.to_string(), t.clone());
        Ok(t)
    }

    async fn start(&self, org: &str) -> Result<Tenant> {
        let ch = self.ch.clone();
        let sql = match sql_user(&ch, org).await {
            Ok(c) => Some(c),
            Err(e) => {
                warn!(org, error = %format!("{e:#}"), "could not create the org's restricted ClickHouse user; SQL is disabled for it");
                None
            }
        };
        let detect = Detector::start(ch.clone(), org, self.rules_dir.as_deref(), self.public_url.clone()).await?;
        let lab = Lab::new(ch.clone(), org);
        let agent = Agent::start(agent::AgentConfig::from_env(), ch.clone(), org, detect.findings.clone(), sql.clone(), lab.clone()).await?;
        let patterns = Miner::start(detect.patterns.clone(), ch.clone(), org, detect.findings.clone()).await?;
        let baselines = Baselines::start(detect.anomalies.clone(), ch.clone(), org, detect.findings.clone())?;
        let hunts = Hunter::start(detect.hunts.clone(), ch.clone(), org, detect.findings.clone(), agent.clone()).await?;
        let actions = Responder::start(detect.actions.clone(), ch.clone(), org, detect.findings.clone()).await?;
        agent.offer_actions(actions.clone());
        info!(org, sql = sql.is_some(), actions = actions.specs().len(), "organization started");
        Ok(Tenant { org: org.to_string(), ch, sql, detect, lab, agent, patterns, baselines, hunts, actions })
    }
}

/// Create (or refresh) the org's restricted ClickHouse user: SELECT on the
/// telemetry tables only, a row policy per table limiting it to the org, and
/// a new random password on every start, so it never needs storing.
async fn sql_user(ch: &ClickHouse, org: &str) -> Result<ClickHouse> {
    if !valid_org_id(org) {
        bail!("invalid org id");
    }
    let user = format!("tracelume_ro_{}", org.replace('-', "_"));
    let password = crate::auth::random_token(24);
    let db = &ch.database;
    ch.exec(&format!(
        "CREATE USER IF NOT EXISTS {user} IDENTIFIED WITH sha256_password BY '{password}' \
         SETTINGS readonly = 2, max_execution_time = 30, max_memory_usage = 4000000000"
    ))
    .await?;
    ch.exec(&format!("ALTER USER {user} IDENTIFIED WITH sha256_password BY '{password}'")).await?;
    for t in SQL_TABLES {
        ch.exec(&format!("GRANT SELECT ON {db}.{t} TO {user}")).await?;
        ch.exec(&format!(
            "CREATE ROW POLICY OR REPLACE tracelume_org_{u} ON {db}.{t} USING org = '{org}' TO {user}",
            u = user.trim_start_matches("tracelume_ro_")
        ))
        .await?;
    }
    let reader = ch.as_user(&user, &password);
    // Fail now, not on the first query, if the setup did not take.
    reader.query("SELECT 1", &[], true, 1).await.context("sign in as the restricted user")?;
    Ok(reader)
}

/// Org ids: 2–40 characters, lowercase letters, digits and dashes, starting
/// with a letter. They appear in SQL identifiers and row policies.
pub fn valid_org_id(id: &str) -> bool {
    (2..=40).contains(&id.len())
        && id.starts_with(|c: char| c.is_ascii_lowercase())
        && id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

#[cfg(test)]
mod tests {
    #[test]
    fn org_ids() {
        assert!(super::valid_org_id("acme"));
        assert!(super::valid_org_id("acme-eu-2"));
        for bad in ["a", "Acme", "1acme", "acme'--", "ac me", "acme_eu", &"a".repeat(41)] {
            assert!(!super::valid_org_id(bad), "{bad}");
        }
    }
}
