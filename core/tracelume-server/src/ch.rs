//! Minimal ClickHouse client over the HTTP interface.
//!
//! Inserts use `JSONEachRow`; reads use `FORMAT JSON` with server-side
//! query parameters (`{name:Type}` + `param_name=`) so user input is never
//! spliced into SQL text.

use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;

#[derive(Clone)]
pub struct ClickHouse {
    http: reqwest::Client,
    url: String,
    user: String,
    password: String,
    pub database: String,
}

/// Result of a read query, shaped for the API/UI.
#[derive(Debug, Serialize)]
pub struct QueryResult {
    pub columns: Vec<Column>,
    pub rows: Vec<serde_json::Map<String, Value>>,
    pub rows_read: u64,
    pub elapsed_ms: f64,
}

#[derive(Debug, Serialize)]
pub struct Column {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
}

impl ClickHouse {
    pub fn new(url: &str, user: &str, password: &str, database: &str) -> Self {
        Self {
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(60))
                .build()
                .expect("http client"),
            url: url.trim_end_matches('/').to_string(),
            user: user.into(),
            password: password.into(),
            database: database.into(),
        }
    }

    /// The same server and database, queried as another ClickHouse user.
    pub fn as_user(&self, user: &str, password: &str) -> Self {
        Self { http: self.http.clone(), url: self.url.clone(), user: user.into(), password: password.into(), database: self.database.clone() }
    }

    pub fn user(&self) -> &str {
        &self.user
    }

    fn req(&self, use_db: bool) -> reqwest::RequestBuilder {
        let mut r = self
            .http
            .post(&self.url)
            .header("X-ClickHouse-User", &self.user)
            .header("X-ClickHouse-Key", &self.password);
        if use_db {
            r = r.query(&[("database", &self.database)]);
        }
        r
    }

    /// Run a DDL/admin statement with no result.
    pub async fn exec(&self, sql: &str) -> Result<()> {
        self.exec_opts(sql, true).await
    }

    pub async fn exec_opts(&self, sql: &str, use_db: bool) -> Result<()> {
        let resp = self.req(use_db).body(sql.to_string()).send().await?;
        check(resp).await.map(|_| ())
    }

    /// Bulk insert rows as JSONEachRow.
    pub async fn insert<T: Serialize>(&self, table: &str, rows: &[T]) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut body = Vec::with_capacity(rows.len() * 256);
        for r in rows {
            serde_json::to_writer(&mut body, r)?;
            body.push(b'\n');
        }
        self.insert_raw(table, body).await
    }

    /// Insert a pre-encoded JSONEachRow body (used for spool replay).
    pub async fn insert_raw(&self, table: &str, body: Vec<u8>) -> Result<()> {
        let q = format!("INSERT INTO {table} FORMAT JSONEachRow");
        let resp = self
            .req(true)
            .query(&[
                ("query", q.as_str()),
                ("input_format_skip_unknown_fields", "1"),
            ])
            .body(body)
            .send()
            .await?;
        check(resp).await.map(|_| ())
    }

    /// Run a read query. `params` are bound as ClickHouse query parameters.
    /// `readonly` makes the server reject anything that is not a read.
    pub async fn query(
        &self,
        sql: &str,
        params: &[(String, String)],
        readonly: bool,
        max_rows: u64,
    ) -> Result<QueryResult> {
        let mut q: Vec<(String, String)> = params
            .iter()
            .map(|(k, v)| (format!("param_{k}"), v.clone()))
            .collect();
        q.push(("default_format".into(), "JSON".into()));
        q.push(("max_execution_time".into(), "30".into()));
        q.push(("max_result_rows".into(), max_rows.to_string()));
        q.push(("result_overflow_mode".into(), "break".into()));
        q.push(("output_format_json_quote_64bit_integers".into(), "0".into()));
        if readonly {
            q.push(("readonly".into(), "2".into()));
        }
        let resp = self
            .req(true)
            .query(&q)
            .body(sql.to_string())
            .send()
            .await?;
        let text = check(resp).await?;
        if text.trim().is_empty() {
            return Ok(QueryResult {
                columns: vec![],
                rows: vec![],
                rows_read: 0,
                elapsed_ms: 0.0,
            });
        }
        let v: Value = serde_json::from_str(&text).context("decode ClickHouse JSON")?;
        let columns = v["meta"]
            .as_array()
            .map(|m| {
                m.iter()
                    .map(|c| Column {
                        name: c["name"].as_str().unwrap_or_default().into(),
                        ty: c["type"].as_str().unwrap_or_default().into(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let rows = v["data"]
            .as_array()
            .map(|d| d.iter().filter_map(|r| r.as_object().cloned()).collect())
            .unwrap_or_default();
        Ok(QueryResult {
            columns,
            rows,
            rows_read: v["statistics"]["rows_read"].as_u64().unwrap_or(0),
            elapsed_ms: v["statistics"]["elapsed"].as_f64().unwrap_or(0.0) * 1000.0,
        })
    }

    /// Run a read query and stream its rows, one JSON object per item group,
    /// without holding the whole result. Dropping the stream stops the query.
    pub async fn stream_lines(
        &self,
        sql: &str,
        params: &[(String, String)],
    ) -> Result<impl futures::Stream<Item = Result<Vec<Vec<u8>>>> + use<>> {
        let mut q: Vec<(String, String)> = params.iter().map(|(k, v)| (format!("param_{k}"), v.clone())).collect();
        for (k, v) in [
            ("default_format", "JSONEachRow"),
            ("output_format_json_quote_64bit_integers", "0"),
            ("readonly", "2"),
            ("max_execution_time", "300"),
            ("cancel_http_readonly_queries_on_client_close", "1"),
        ] {
            q.push((k.into(), v.into()));
        }
        let resp = self.req(true).timeout(std::time::Duration::from_secs(300)).query(&q).body(sql.to_string()).send().await?;
        if !resp.status().is_success() {
            check(resp).await?;
            bail!("ClickHouse refused the query");
        }
        let mut body = resp.bytes_stream();
        Ok(async_stream::try_stream! {
            let mut buf: Vec<u8> = vec![];
            while let Some(chunk) = futures::StreamExt::next(&mut body).await {
                buf.extend_from_slice(&chunk.context("reading from ClickHouse")?);
                let Some(end) = buf.iter().rposition(|b| *b == b'\n') else { continue };
                let rest = buf.split_off(end + 1);
                let lines: Vec<Vec<u8>> = buf.split(|b| *b == b'\n').filter(|l| !l.is_empty()).map(<[u8]>::to_vec).collect();
                buf = rest;
                yield lines;
            }
            // An error after the first rows arrives as text in the body.
            if !buf.is_empty() {
                Err(anyhow::anyhow!("ClickHouse: {}", String::from_utf8_lossy(&buf).trim()))?;
            }
        })
    }

    pub async fn ping(&self) -> bool {
        self.http
            .get(format!("{}/ping", self.url))
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
    }
}

async fn check(resp: reqwest::Response) -> Result<String> {
    let status = resp.status();
    let text = resp.text().await?;
    if !status.is_success() {
        bail!("ClickHouse {status}: {}", text.trim());
    }
    Ok(text)
}
