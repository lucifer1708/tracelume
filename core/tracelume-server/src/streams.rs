//! Stream registry: named datasets per signal type with their own retention.

use std::collections::HashMap;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::ch::ClickHouse;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Logs,
    Metrics,
    Traces,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Logs => "logs",
            Kind::Metrics => "metrics",
            Kind::Traces => "traces",
        }
    }
    pub fn table(self) -> &'static str {
        match self {
            Kind::Logs => "logs",
            Kind::Metrics => "metrics",
            Kind::Traces => "spans",
        }
    }
    pub fn parse(s: &str) -> Option<Kind> {
        match s {
            "logs" => Some(Kind::Logs),
            "metrics" => Some(Kind::Metrics),
            "traces" => Some(Kind::Traces),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct StreamInfo {
    pub org: String,
    #[serde(rename = "type")]
    pub kind: Kind,
    pub name: String,
    pub retention_days: u16,
    pub description: String,
}

pub struct Streams {
    ch: ClickHouse,
    default_retention: u16,
    cache: RwLock<HashMap<(String, Kind, String), StreamInfo>>,
}

pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

impl Streams {
    pub async fn load(ch: ClickHouse, default_retention: u16) -> Result<Self> {
        let res = ch
            .query(
                "SELECT org, type, name, retention_days, description FROM streams FINAL",
                &[],
                false,
                100_000,
            )
            .await?;
        let mut cache = HashMap::new();
        for r in res.rows {
            let s = |k: &str| {
                r.get(k)
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string()
            };
            let Some(kind) = Kind::parse(&s("type")) else {
                continue;
            };
            let info = StreamInfo {
                org: s("org"),
                kind,
                name: s("name"),
                retention_days: r
                    .get("retention_days")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(30) as u16,
                description: s("description"),
            };
            cache.insert((info.org.clone(), kind, info.name.clone()), info);
        }
        Ok(Self {
            ch,
            default_retention,
            cache: RwLock::new(cache),
        })
    }

    /// Return the stream, creating it on first use.
    pub async fn ensure(&self, org: &str, kind: Kind, name: &str) -> Result<StreamInfo> {
        if !valid_name(name) {
            bail!("invalid stream name '{name}' (use 1-64 chars of [A-Za-z0-9_.-])");
        }
        let key = (org.to_string(), kind, name.to_string());
        if let Some(s) = self.cache.read().await.get(&key) {
            return Ok(s.clone());
        }
        let mut w = self.cache.write().await;
        if let Some(s) = w.get(&key) {
            return Ok(s.clone());
        }
        let info = StreamInfo {
            org: org.into(),
            kind,
            name: name.into(),
            retention_days: self.default_retention,
            description: String::new(),
        };
        self.persist(&info).await?;
        w.insert(key, info.clone());
        Ok(info)
    }

    pub async fn list(&self, org: &str, kind: Option<Kind>) -> Vec<StreamInfo> {
        let mut v: Vec<_> = self
            .cache
            .read()
            .await
            .values()
            .filter(|s| s.org == org && kind.is_none_or(|k| k == s.kind))
            .cloned()
            .collect();
        v.sort_by(|a, b| (a.kind.as_str(), &a.name).cmp(&(b.kind.as_str(), &b.name)));
        v
    }

    /// Change retention. Applies to new rows and rewrites existing rows' TTL.
    pub async fn update(
        &self,
        org: &str,
        kind: Kind,
        name: &str,
        retention_days: Option<u16>,
        description: Option<String>,
    ) -> Result<StreamInfo> {
        let mut info = self.ensure(org, kind, name).await?;
        if let Some(r) = retention_days {
            if !(1..=3650).contains(&r) {
                bail!("retention_days must be between 1 and 3650");
            }
            if r != info.retention_days {
                // Rare admin action, so a mutation is acceptable here.
                self.ch
                    .query(
                        &format!(
                            "ALTER TABLE {} UPDATE retention_days = {{r:UInt16}} \
                             WHERE org = {{org:String}} AND stream = {{s:String}}",
                            kind.table()
                        ),
                        &[
                            ("r".into(), r.to_string()),
                            ("org".into(), org.into()),
                            ("s".into(), name.into()),
                        ],
                        false,
                        0,
                    )
                    .await?;
            }
            info.retention_days = r;
        }
        if let Some(d) = description {
            info.description = d;
        }
        self.persist(&info).await?;
        self.cache
            .write()
            .await
            .insert((org.into(), kind, name.into()), info.clone());
        Ok(info)
    }

    async fn persist(&self, s: &StreamInfo) -> Result<()> {
        let ms = chrono::Utc::now().timestamp_millis();
        let now = format!("{}.{:03}", ms / 1000, ms % 1000);
        self.ch
            .insert(
                "streams",
                &[serde_json::json!({
                    "org": s.org, "type": s.kind.as_str(), "name": s.name,
                    "retention_days": s.retention_days, "description": s.description,
                    "created_at": now, "updated_at": now,
                })],
            )
            .await
    }
}
