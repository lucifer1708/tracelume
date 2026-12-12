//! Minimal Claude Messages API client over raw HTTP (there is no official
//! Rust SDK). Always streams, and rebuilds the response's content blocks
//! exactly as sent so they can be passed back unchanged in the next request
//! (thinking blocks and their signatures included).

use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use futures::StreamExt;
use serde_json::{Value, json};
use tracing::warn;

pub const API_VERSION: &str = "2026-10-21";
/// Progress notes between tool calls come back as short `thinking` text.
const BETA_DISPLAY_UPDATES: &str = "thinking-display-updates-2026-08-18";
/// Retry a classifier decline on the model Anthropic recommends.
const BETA_FALLBACK: &str = "server-side-fallback-2026-07-01";

pub struct Client {
    http: reqwest::Client,
    base_url: String,
    api_key: String,
    pub model: String,
    pub effort: String,
    /// Optional request features (progress display, server-side fallback,
    /// eager tool input streaming). Switched off for the rest of the process
    /// if the API rejects them, so a deployment never breaks on them.
    extras: AtomicBool,
}

#[derive(Default, Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct Usage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_input_tokens: u64,
    pub cache_creation_input_tokens: u64,
}

impl Usage {
    pub fn add(&mut self, o: &Usage) {
        self.input_tokens += o.input_tokens;
        self.output_tokens += o.output_tokens;
        self.cache_read_input_tokens += o.cache_read_input_tokens;
        self.cache_creation_input_tokens += o.cache_creation_input_tokens;
    }
    pub fn total(&self) -> u64 {
        self.input_tokens
            + self.output_tokens
            + self.cache_read_input_tokens
            + self.cache_creation_input_tokens
    }
    /// Claude Opus 5.5 list prices, USD per million tokens.
    pub fn cost_usd(&self) -> f64 {
        (self.input_tokens as f64 * 4.0
            + self.output_tokens as f64 * 20.0
            + self.cache_read_input_tokens as f64 * 0.2
            + self.cache_creation_input_tokens as f64 * 5.0)
            / 1e6
    }
}

pub struct Message {
    pub content: Vec<Value>,
    pub stop_reason: String,
    pub stop_details: Value,
    pub usage: Usage,
}

/// What the caller sees while a response streams in.
pub enum Delta<'a> {
    Text(&'a str),
    /// Progress notes / reasoning summaries (`thinking_delta`).
    Thinking(&'a str),
}

pub struct Request<'a> {
    pub system: &'a str,
    pub tools: &'a [Value],
    pub messages: &'a [Value],
    pub max_tokens: u32,
}

impl Client {
    pub fn new(base_url: &str, api_key: &str, model: &str, effort: &str) -> Self {
        Self {
            http: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(10))
                .read_timeout(Duration::from_secs(300))
                .build()
                .expect("http client"),
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key: api_key.to_string(),
            model: model.to_string(),
            effort: effort.to_string(),
            extras: AtomicBool::new(true),
        }
    }

    fn body(&self, r: &Request, extras: bool) -> Value {
        let tools: Vec<Value> = r
            .tools
            .iter()
            .map(|t| {
                let mut t = t.clone();
                if extras {
                    t["eager_input_streaming"] = json!(true);
                }
                t
            })
            .collect();
        let mut thinking = json!({ "type": "adaptive" });
        if extras {
            thinking["display"] = json!("updates");
        }
        let mut b = json!({
            "model": self.model,
            "max_tokens": r.max_tokens,
            "stream": true,
            // The system prompt and tools never change within a conversation,
            // so the whole prefix caches and earlier thinking stays valid.
            "cache_control": { "type": "ephemeral" },
            "system": [{ "type": "text", "text": r.system }],
            "thinking": thinking,
            "output_config": { "effort": self.effort },
            "tools": tools,
            "messages": r.messages,
        });
        if extras {
            b["fallbacks"] = json!("default");
        }
        b
    }

    /// Send one request, streaming deltas to `on`. Retries rate limits,
    /// overload and transient network errors before any output arrives.
    pub async fn create(
        &self,
        r: &Request<'_>,
        on: &mut (dyn FnMut(Delta) + Send),
    ) -> Result<Message> {
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let extras = self.extras.load(Ordering::Relaxed);
            let mut req = self
                .http
                .post(format!("{}/v1/messages", self.base_url))
                .header("x-api-key", &self.api_key)
                .header("anthropic-version", API_VERSION)
                .header("content-type", "application/json")
                .json(&self.body(r, extras));
            if extras {
                req = req.header(
                    "anthropic-beta",
                    format!("{BETA_DISPLAY_UPDATES},{BETA_FALLBACK}"),
                );
            }
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) if attempt < 4 => {
                    warn!(error = %e, attempt, "Claude request failed; retrying");
                    tokio::time::sleep(backoff(attempt, None)).await;
                    continue;
                }
                Err(e) => return Err(e).context("calling the Claude API"),
            };
            let status = resp.status();
            if !status.is_success() {
                let retry_after = resp
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok());
                let text = resp.text().await.unwrap_or_default();
                let msg = serde_json::from_str::<Value>(&text)
                    .ok()
                    .and_then(|v| v["error"]["message"].as_str().map(String::from))
                    .unwrap_or(text);
                if status.as_u16() == 400 && extras && mentions_extras(&msg) {
                    warn!(error = %msg, "Claude API rejected optional features; continuing without them");
                    self.extras.store(false, Ordering::Relaxed);
                    continue;
                }
                let retryable = matches!(status.as_u16(), 408 | 409 | 429 | 500..=599);
                if retryable && attempt < 4 {
                    warn!(
                        status = status.as_u16(),
                        attempt, "Claude API busy; retrying"
                    );
                    tokio::time::sleep(backoff(attempt, retry_after)).await;
                    continue;
                }
                bail!("Claude API {}: {}", status.as_u16(), msg);
            }
            return read_stream(resp, on).await;
        }
    }
}

fn mentions_extras(msg: &str) -> bool {
    let m = msg.to_lowercase();
    ["beta", "fallback", "display", "eager_input_streaming"]
        .iter()
        .any(|k| m.contains(k))
}

fn backoff(attempt: u32, retry_after: Option<u64>) -> Duration {
    match retry_after {
        Some(s) => Duration::from_secs(s.min(60)),
        None => Duration::from_millis(1000 * 2u64.pow(attempt.min(5))),
    }
}

/// Accumulates one streamed content block.
struct Block {
    v: Value,
    json_buf: String,
}

async fn read_stream(
    resp: reqwest::Response,
    on: &mut (dyn FnMut(Delta) + Send),
) -> Result<Message> {
    let mut blocks: Vec<Option<Block>> = Vec::new();
    let mut done: Vec<(usize, Value)> = Vec::new();
    let mut usage = Usage::default();
    let mut stop_reason = String::new();
    let mut stop_details = Value::Null;
    let mut buf: Vec<u8> = Vec::new();
    let mut stream = resp.bytes_stream();
    let mut finished = false;

    while let Some(chunk) = stream.next().await {
        buf.extend_from_slice(&chunk.context("reading the Claude stream")?);
        while let Some(pos) = find_event_end(&buf) {
            let raw: Vec<u8> = buf.drain(..pos.0 + pos.1).collect();
            let text = String::from_utf8_lossy(&raw[..pos.0]);
            let data: String = text
                .lines()
                .filter_map(|l| {
                    l.strip_prefix("data:")
                        .map(|d| d.strip_prefix(' ').unwrap_or(d))
                })
                .collect::<Vec<_>>()
                .join("\n");
            if data.is_empty() {
                continue;
            }
            let ev: Value =
                serde_json::from_str(&data).with_context(|| format!("bad stream event: {data}"))?;
            match ev["type"].as_str().unwrap_or_default() {
                "message_start" => read_usage(&ev["message"]["usage"], &mut usage),
                "content_block_start" => {
                    let i = ev["index"].as_u64().unwrap_or(0) as usize;
                    if blocks.len() <= i {
                        blocks.resize_with(i + 1, || None);
                    }
                    blocks[i] = Some(Block {
                        v: ev["content_block"].clone(),
                        json_buf: String::new(),
                    });
                }
                "content_block_delta" => {
                    let i = ev["index"].as_u64().unwrap_or(0) as usize;
                    let Some(Some(b)) = blocks.get_mut(i) else {
                        continue;
                    };
                    let d = &ev["delta"];
                    match d["type"].as_str().unwrap_or_default() {
                        "text_delta" => {
                            let t = d["text"].as_str().unwrap_or_default();
                            append(&mut b.v, "text", t);
                            on(Delta::Text(t));
                        }
                        "thinking_delta" => {
                            let t = d["thinking"].as_str().unwrap_or_default();
                            append(&mut b.v, "thinking", t);
                            on(Delta::Thinking(t));
                        }
                        "signature_delta" => {
                            b.v["signature"] = d["signature"].clone();
                        }
                        "input_json_delta" => b
                            .json_buf
                            .push_str(d["partial_json"].as_str().unwrap_or_default()),
                        "citations_delta" => {
                            if let Some(arr) =
                                b.v.get_mut("citations").and_then(Value::as_array_mut)
                            {
                                arr.push(d["citation"].clone());
                            } else {
                                b.v["citations"] = json!([d["citation"].clone()]);
                            }
                        }
                        _ => {}
                    }
                }
                "content_block_stop" => {
                    let i = ev["index"].as_u64().unwrap_or(0) as usize;
                    if let Some(Some(mut b)) = blocks.get_mut(i).map(Option::take) {
                        if b.v["type"] == "tool_use" || b.v["type"] == "server_tool_use" {
                            // Invalid or truncated JSON is surfaced to the tool runner, which
                            // answers with an error result instead of running the tool.
                            b.v["input"] = if b.json_buf.trim().is_empty() {
                                if b.v["input"].is_object() {
                                    b.v["input"].clone()
                                } else {
                                    json!({})
                                }
                            } else {
                                serde_json::from_str(&b.json_buf)
                                    .unwrap_or_else(|_| json!({ "__invalid_json": b.json_buf }))
                            };
                        }
                        done.push((i, b.v));
                    }
                }
                "message_delta" => {
                    if let Some(s) = ev["delta"]["stop_reason"].as_str() {
                        stop_reason = s.to_string();
                    }
                    if !ev["delta"]["stop_details"].is_null() {
                        stop_details = ev["delta"]["stop_details"].clone();
                    }
                    read_usage(&ev["usage"], &mut usage);
                }
                "message_stop" => finished = true,
                "error" => {
                    return Err(anyhow!(
                        "Claude stream error: {}",
                        ev["error"]["message"].as_str().unwrap_or("unknown")
                    ));
                }
                _ => {}
            }
        }
    }
    if !finished {
        bail!("the Claude stream ended early");
    }
    done.sort_by_key(|(i, _)| *i);
    Ok(Message {
        content: done.into_iter().map(|(_, v)| v).collect(),
        stop_reason,
        stop_details,
        usage,
    })
}

/// Returns (event length, separator length) of the first complete SSE event.
fn find_event_end(buf: &[u8]) -> Option<(usize, usize)> {
    for i in 0..buf.len() {
        if buf[i..].starts_with(b"\r\n\r\n") {
            return Some((i, 4));
        }
        if buf[i..].starts_with(b"\n\n") {
            return Some((i, 2));
        }
    }
    None
}

fn append(v: &mut Value, key: &str, s: &str) {
    let cur = v
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if let Some(o) = v.as_object_mut() {
        o.insert(key.into(), Value::String(cur + s));
    }
}

fn read_usage(u: &Value, usage: &mut Usage) {
    let get = |k: &str| u.get(k).and_then(Value::as_u64);
    // Stream usage values are cumulative; keep the largest seen.
    if let Some(v) = get("input_tokens") {
        usage.input_tokens = usage.input_tokens.max(v);
    }
    if let Some(v) = get("output_tokens") {
        usage.output_tokens = usage.output_tokens.max(v);
    }
    if let Some(v) = get("cache_read_input_tokens") {
        usage.cache_read_input_tokens = usage.cache_read_input_tokens.max(v);
    }
    if let Some(v) = get("cache_creation_input_tokens") {
        usage.cache_creation_input_tokens = usage.cache_creation_input_tokens.max(v);
    }
}
