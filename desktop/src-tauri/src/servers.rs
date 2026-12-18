//! The list of Tracelume servers the app knows, saved as JSON in the app's
//! config folder. Credentials are never stored here.

use std::{fs, path::PathBuf, time::Duration};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Server {
    pub id: String,
    pub name: String,
    /// Normalized origin plus any base path, without a trailing slash.
    pub url: String,
    #[serde(default)]
    pub last_opened: Option<i64>,
    /// Desktop notifications for this server (the token is in the keychain).
    #[serde(default)]
    pub alerts: bool,
    /// Lowest finding severity that raises a notification.
    #[serde(default = "high")]
    pub alert_level: String,
}

fn high() -> String {
    "high".into()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Store {
    #[serde(default)]
    pub servers: Vec<Server>,
    /// Id of the server opened most recently.
    #[serde(default)]
    pub last: Option<String>,
    /// Open the last server straight away when the app starts.
    #[serde(default = "yes")]
    pub reopen_last: bool,
}

fn yes() -> bool {
    true
}

impl Default for Store {
    fn default() -> Self {
        Self { servers: vec![], last: None, reopen_last: true }
    }
}

impl Store {
    pub fn load(path: &PathBuf) -> Self {
        fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &PathBuf) -> Result<()> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&Server> {
        self.servers.iter().find(|s| s.id == id)
    }

    pub fn add(&mut self, name: &str, url: &str) -> Result<Server> {
        let url = normalize(url)?;
        if let Some(s) = self.servers.iter().find(|s| s.url == url) {
            bail!("{} is already in the list as \"{}\"", url, s.name);
        }
        let name = match name.trim() {
            "" => Url::parse(&url)?.host_str().unwrap_or("Tracelume").to_string(),
            n => n.chars().take(80).collect(),
        };
        let s = Server {
            id: uuid::Uuid::new_v4().to_string(),
            name,
            url,
            last_opened: None,
            alerts: false,
            alert_level: high(),
        };
        self.servers.push(s.clone());
        Ok(s)
    }

    pub fn remove(&mut self, id: &str) {
        self.servers.retain(|s| s.id != id);
        if self.last.as_deref() == Some(id) {
            self.last = None;
        }
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut Server> {
        self.servers.iter_mut().find(|s| s.id == id)
    }

    pub fn touch(&mut self, id: &str, now: i64) {
        if let Some(s) = self.servers.iter_mut().find(|s| s.id == id) {
            s.last_opened = Some(now);
            self.last = Some(id.to_string());
        }
    }
}

/// Accepts "tracelume.example.com", "http://localhost:5080/" and the like.
/// Only http and https are allowed, and credentials in the URL are refused.
pub fn normalize(input: &str) -> Result<String> {
    let input = input.trim();
    if input.is_empty() {
        bail!("enter the server's address");
    }
    let with_scheme = if input.contains("://") {
        input.to_string()
    } else if is_local(input) {
        format!("http://{input}")
    } else {
        format!("https://{input}")
    };
    let mut u = Url::parse(&with_scheme).context("that is not a valid address")?;
    if !matches!(u.scheme(), "http" | "https") {
        bail!("only http and https addresses are supported");
    }
    if u.host_str().is_none_or(str::is_empty) {
        bail!("the address has no host");
    }
    if !u.username().is_empty() || u.password().is_some() {
        bail!("leave the user name and password out of the address; sign in on the server's page");
    }
    u.set_query(None);
    u.set_fragment(None);
    Ok(u.as_str().trim_end_matches('/').to_string())
}

fn is_local(s: &str) -> bool {
    let host = s.split(['/', ':']).next().unwrap_or("");
    host == "localhost" || host.ends_with(".localhost") || host.starts_with("127.") || host == "[::1]"
}

/// Whether traffic to this address leaves the machine unencrypted.
pub fn insecure(url: &str) -> bool {
    Url::parse(url).map(|u| u.scheme() == "http" && !is_local(u.host_str().unwrap_or(""))).unwrap_or(false)
}

#[derive(Serialize)]
pub struct Health {
    pub version: String,
    pub clickhouse: bool,
    pub insecure: bool,
}

/// Asks the server's unauthenticated health endpoint whether it is a Tracelume.
pub async fn check(url: &str) -> Result<Health> {
    let url = normalize(url)?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .redirect(reqwest::redirect::Policy::limited(3))
        .build()?;
    let res = client
        .get(format!("{url}/api/health"))
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("could not reach {url}: {}", root_cause(&e)))?;
    if !res.status().is_success() {
        bail!("{url} answered {} — is this a Tracelume server?", res.status());
    }
    let v: serde_json::Value = res
        .json()
        .await
        .map_err(|_| anyhow::anyhow!("{url} answered, but not like a Tracelume server"))?;
    if v["status"] != "ok" {
        bail!("{url} answered, but not like a Tracelume server");
    }
    Ok(Health {
        version: v["version"].as_str().unwrap_or("?").to_string(),
        clickhouse: v["clickhouse"].as_bool().unwrap_or(false),
        insecure: insecure(&url),
    })
}

fn root_cause(e: &(dyn std::error::Error + 'static)) -> String {
    let mut cur = e;
    while let Some(next) = cur.source() {
        cur = next;
    }
    cur.to_string()
}

/// Config for AI tools that read an `mcpServers` list (Claude Code's
/// `.mcp.json`, Cursor's `mcp.json`), with a placeholder for the API token.
pub fn mcp_config(server: &Server) -> String {
    let v = serde_json::json!({
        "mcpServers": {
            "tracelume": {
                "type": "http",
                "url": format!("{}/mcp", server.url),
                "headers": { "Authorization": "Bearer YOUR_API_TOKEN" }
            }
        }
    });
    serde_json::to_string_pretty(&v).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_config_points_at_the_server() {
        let mut s = Store::default();
        let server = s.add("Prod", "https://obs.example.com/tl/").unwrap();
        let v: serde_json::Value = serde_json::from_str(&mcp_config(&server)).unwrap();
        let t = &v["mcpServers"]["tracelume"];
        assert_eq!(t["url"], "https://obs.example.com/tl/mcp");
        assert_eq!(t["headers"]["Authorization"], "Bearer YOUR_API_TOKEN");
    }

    #[test]
    fn normalizes_addresses() {
        assert_eq!(normalize("localhost:5080").unwrap(), "http://localhost:5080");
        assert_eq!(normalize("127.0.0.1:5080/").unwrap(), "http://127.0.0.1:5080");
        assert_eq!(normalize("obs.example.com").unwrap(), "https://obs.example.com");
        assert_eq!(normalize(" https://obs.example.com/tl/?x=1#y ").unwrap(), "https://obs.example.com/tl");
        assert!(normalize("").is_err());
        assert!(normalize("file:///etc/passwd").is_err());
        assert!(normalize("javascript:alert(1)").is_err());
        assert!(normalize("https://user:pw@obs.example.com").is_err());
    }

    #[test]
    fn flags_plain_http_off_machine() {
        assert!(insecure("http://obs.example.com"));
        assert!(!insecure("http://localhost:5080"));
        assert!(!insecure("http://127.0.0.1:5080"));
        assert!(!insecure("https://obs.example.com"));
    }

    #[test]
    fn store_add_remove() {
        let mut s = Store::default();
        let a = s.add("", "obs.example.com").unwrap();
        assert_eq!(a.name, "obs.example.com");
        assert!(s.add("dup", "https://obs.example.com/").is_err());
        s.touch(&a.id, 5);
        assert_eq!(s.last.as_deref(), Some(a.id.as_str()));
        s.remove(&a.id);
        assert!(s.servers.is_empty() && s.last.is_none());
    }
}
