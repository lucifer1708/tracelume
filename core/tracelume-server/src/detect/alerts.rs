//! Alert delivery to Slack incoming webhooks and generic JSON webhooks.

use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{Result, bail};
use serde_json::{Value, json};
use tracing::{info, warn};

use super::{
    findings::Finding,
    rules::{DestKind, DestinationSpec, Severity, expand_env},
};

/// At most this many alerts per destination per minute; the rest are counted
/// as dropped (they're still visible as findings).
const MAX_PER_MINUTE: usize = 30;

pub struct Destination {
    pub spec: DestinationSpec,
    pub sent: AtomicU64,
    pub failed: AtomicU64,
    pub dropped: AtomicU64,
    pub last_sent_ms: AtomicI64,
    pub last_error: Mutex<Option<String>>,
    recent: Mutex<VecDeque<i64>>,
}

pub struct Alerter {
    pub destinations: Vec<Arc<Destination>>,
    public_url: Option<String>,
    http: reqwest::Client,
}

impl Alerter {
    pub fn new(specs: Vec<DestinationSpec>, public_url: Option<String>) -> Arc<Self> {
        let destinations = specs
            .into_iter()
            .map(|spec| {
                Arc::new(Destination {
                    spec,
                    sent: AtomicU64::new(0),
                    failed: AtomicU64::new(0),
                    dropped: AtomicU64::new(0),
                    last_sent_ms: AtomicI64::new(0),
                    last_error: Mutex::new(None),
                    recent: Mutex::new(VecDeque::new()),
                })
            })
            .collect();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("http client");
        Arc::new(Alerter {
            destinations,
            public_url: public_url.map(|u| u.trim_end_matches('/').to_string()),
            http,
        })
    }

    fn link(&self, f: &Finding) -> Option<String> {
        self.public_url
            .as_ref()
            .map(|u| format!("{u}/findings/{}", f.id))
    }

    /// Queue alerts for a new finding. Never blocks the caller.
    pub fn notify(self: &Arc<Self>, f: &Finding) {
        let sev = Severity::parse(&f.severity).unwrap_or(Severity::Info);
        for d in &self.destinations {
            if sev < d.spec.min_severity
                || (!d.spec.rules.is_empty() && !d.spec.rules.contains(&f.rule_id))
            {
                continue;
            }
            if !d.allow() {
                d.dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let (this, d, f) = (self.clone(), d.clone(), f.clone());
            tokio::spawn(async move {
                let body = this.payload(&d.spec, &f, false);
                this.deliver(&d, body).await;
            });
        }
    }

    /// Send a test message to one destination and report the result.
    pub async fn test(&self, name: &str) -> Result<()> {
        let Some(d) = self.destinations.iter().find(|d| d.spec.name == name) else {
            bail!("no destination named {name:?}");
        };
        let now = chrono::Utc::now().timestamp_millis();
        let f = Finding {
            id: "test".into(),
            org: "default".into(),
            rule_id: "tracelume.test".into(),
            rule_name: "Test alert".into(),
            severity: "info".into(),
            category: "test".into(),
            mitre: vec![],
            title: "Tracelume test alert: this destination works".into(),
            description: "Sent from the Rules page.".into(),
            entity: Default::default(),
            stream: "default".into(),
            source: "logs".into(),
            first_seen: now,
            last_seen: now,
            count: 1,
            distinct_field: String::new(),
            distinct_count: 0,
            distinct_values: vec![],
            samples: vec![],
            query: String::new(),
            status: "open".into(),
            note: String::new(),
            created_at: now,
            updated_at: now,
        };
        let body = self.payload(&d.spec, &f, true);
        self.send(&d.spec, &body).await
    }

    fn payload(&self, spec: &DestinationSpec, f: &Finding, test: bool) -> Value {
        match spec.kind {
            DestKind::Webhook => json!({
                "event": if test { "test" } else { "finding.opened" },
                "url": self.link(f),
                "finding": f,
            }),
            DestKind::Slack => {
                let esc = |s: &str| {
                    s.replace('&', "&amp;")
                        .replace('<', "&lt;")
                        .replace('>', "&gt;")
                };
                let icon = match f.severity.as_str() {
                    "critical" => ":rotating_light:",
                    "high" => ":red_circle:",
                    "medium" => ":large_orange_circle:",
                    "low" => ":large_yellow_circle:",
                    _ => ":information_source:",
                };
                let title = match self.link(f) {
                    Some(u) => format!("<{u}|{}>", esc(&f.title)),
                    None => esc(&f.title),
                };
                let mut lines = vec![
                    format!(
                        "{icon} *{}* · {}",
                        f.severity.to_uppercase(),
                        esc(&f.rule_name)
                    ),
                    title,
                ];
                let ent: Vec<String> = f
                    .entity
                    .iter()
                    .filter(|(_, v)| !v.is_empty())
                    .map(|(k, v)| format!("`{}` {}", esc(k), esc(v)))
                    .collect();
                if !ent.is_empty() {
                    lines.push(ent.join("   "));
                }
                let mut facts = format!("{} events", f.count);
                if f.distinct_count > 0 {
                    facts += &format!(
                        " · {} distinct {}",
                        f.distinct_count,
                        esc(&f.distinct_field)
                    );
                }
                if !f.mitre.is_empty() {
                    facts += &format!(" · MITRE {}", f.mitre.join(", "));
                }
                lines.push(facts);
                json!({
                    "text": format!("[{}] {}", f.severity.to_uppercase(), f.title),
                    "blocks": [{ "type": "section", "text": { "type": "mrkdwn", "text": lines.join("\n") } }],
                })
            }
        }
    }

    async fn send(&self, spec: &DestinationSpec, body: &Value) -> Result<()> {
        let url = expand_env(&spec.url)?;
        let mut req = self.http.post(&url).json(body);
        for (k, v) in &spec.headers {
            req = req.header(k, expand_env(v)?);
        }
        let resp = req.send().await?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            bail!("HTTP {status}: {}", super::rules::truncate(&text, 200));
        }
        Ok(())
    }

    async fn deliver(&self, d: &Destination, body: Value) {
        let mut delay = Duration::from_secs(1);
        for attempt in 1..=3 {
            match self.send(&d.spec, &body).await {
                Ok(()) => {
                    d.sent.fetch_add(1, Ordering::Relaxed);
                    d.last_sent_ms
                        .store(chrono::Utc::now().timestamp_millis(), Ordering::Relaxed);
                    info!(destination = %d.spec.name, "alert sent");
                    return;
                }
                Err(e) if attempt == 3 => {
                    warn!(destination = %d.spec.name, error = %e, "alert delivery failed");
                    d.failed.fetch_add(1, Ordering::Relaxed);
                    *d.last_error.lock().unwrap() = Some(e.to_string());
                }
                Err(_) => {
                    tokio::time::sleep(delay).await;
                    delay *= 3;
                }
            }
        }
    }
}

impl Destination {
    fn allow(&self) -> bool {
        let now = chrono::Utc::now().timestamp_millis();
        let mut r = self.recent.lock().unwrap();
        while r.front().is_some_and(|t| now - t > 60_000) {
            r.pop_front();
        }
        if r.len() >= MAX_PER_MINUTE {
            return false;
        }
        r.push_back(now);
        true
    }
}
