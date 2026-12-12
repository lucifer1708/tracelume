//! Batches rows per table and flushes them to ClickHouse.
//!
//! - Size or time based flush (whichever first).
//! - Bounded queue: when full, ingest returns 503 / UNAVAILABLE so OTLP
//!   clients back off and retry instead of us buffering without limit.
//! - Batches that still fail after retries are spooled to disk as
//!   JSONEachRow files and replayed later, so a ClickHouse outage does not
//!   lose accepted data.

use std::{path::PathBuf, time::Duration};

use serde::Serialize;
use tokio::sync::mpsc;
use tracing::{error, info, warn};

use crate::ch::ClickHouse;

#[derive(Clone)]
pub struct Batcher<T> {
    tx: mpsc::Sender<Vec<T>>,
}

#[derive(Debug)]
pub struct QueueFull;

impl<T: Serialize + Send + 'static> Batcher<T> {
    pub fn spawn(
        ch: ClickHouse,
        table: &'static str,
        spool_dir: PathBuf,
        max_rows: usize,
        flush_every: Duration,
        queue_batches: usize,
    ) -> Self {
        let (tx, mut rx) = mpsc::channel::<Vec<T>>(queue_batches);
        tokio::spawn(async move {
            let mut buf: Vec<T> = Vec::with_capacity(max_rows);
            let mut tick = tokio::time::interval(flush_every);
            loop {
                tokio::select! {
                    msg = rx.recv() => match msg {
                        Some(mut rows) => {
                            buf.append(&mut rows);
                            if buf.len() >= max_rows {
                                flush(&ch, table, &spool_dir, &mut buf).await;
                            }
                        }
                        None => { flush(&ch, table, &spool_dir, &mut buf).await; break; }
                    },
                    _ = tick.tick() => {
                        if !buf.is_empty() { flush(&ch, table, &spool_dir, &mut buf).await; }
                    }
                }
            }
        });
        Self { tx }
    }

    pub fn push(&self, rows: Vec<T>) -> Result<usize, QueueFull> {
        let n = rows.len();
        if n == 0 {
            return Ok(0);
        }
        self.tx.try_send(rows).map_err(|_| QueueFull)?;
        Ok(n)
    }
}

async fn flush<T: Serialize>(ch: &ClickHouse, table: &str, spool: &PathBuf, buf: &mut Vec<T>) {
    let rows = std::mem::take(buf);
    let mut body = Vec::with_capacity(rows.len() * 256);
    for r in &rows {
        if serde_json::to_writer(&mut body, r).is_ok() {
            body.push(b'\n');
        }
    }
    let mut delay = Duration::from_millis(200);
    for attempt in 1..=3 {
        match ch.insert_raw(table, body.clone()).await {
            Ok(()) => return,
            Err(e) => {
                warn!(table, attempt, rows = rows.len(), "insert failed: {e}");
                tokio::time::sleep(delay).await;
                delay *= 4;
            }
        }
    }
    let _ = tokio::fs::create_dir_all(spool).await;
    let path = spool.join(format!("{table}-{}.jsonl", uuid::Uuid::new_v4()));
    match tokio::fs::write(&path, &body).await {
        Ok(()) => error!(table, rows = rows.len(), path = %path.display(), "spooled batch to disk"),
        Err(e) => error!(
            table,
            rows = rows.len(),
            "DROPPED batch, spool write failed: {e}"
        ),
    }
}

/// Periodically re-insert spooled batches.
pub fn spawn_spool_replayer(ch: ClickHouse, spool: PathBuf) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(if cfg!(debug_assertions) {
                5
            } else {
                30
            }))
            .await;
            let Ok(mut dir) = tokio::fs::read_dir(&spool).await else {
                continue;
            };
            while let Ok(Some(ent)) = dir.next_entry().await {
                let path = ent.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let Some((table, _)) = name.split_once('-') else {
                    continue;
                };
                if !matches!(table, "logs" | "metrics" | "spans") {
                    continue;
                }
                if !path.is_file() {
                    continue;
                }
                let Ok(body) = tokio::fs::read(&path).await else {
                    continue;
                };
                match ch.insert_raw(table, body).await {
                    Ok(()) => {
                        let _ = tokio::fs::remove_file(&path).await;
                        info!(path = %path.display(), "replayed spooled batch");
                    }
                    // ClickHouse answered but refused the data: it will never
                    // succeed, so quarantine it instead of blocking the queue.
                    Err(e)
                        if e.to_string().starts_with("ClickHouse 4")
                            || e.to_string().contains("Code: ") =>
                    {
                        let bad = spool.join("rejected");
                        let _ = tokio::fs::create_dir_all(&bad).await;
                        let _ = tokio::fs::rename(&path, bad.join(name)).await;
                        error!(path = %path.display(), "spooled batch rejected by ClickHouse, quarantined: {e}");
                    }
                    Err(e) => {
                        warn!("spool replay still failing: {e}");
                        break;
                    }
                }
            }
        }
    });
}
