//! ClickHouse schema. Data is append-only, so plain MergeTree tables with
//! per-row TTL (driven by the stream's retention) are enough.

use crate::ch::ClickHouse;
use anyhow::Result;

const TABLES: &[&str] = &[
    r#"CREATE TABLE IF NOT EXISTS logs (
        org LowCardinality(String),
        stream LowCardinality(String),
        timestamp DateTime64(9, 'UTC') CODEC(Delta, ZSTD(1)),
        observed_timestamp DateTime64(9, 'UTC') CODEC(Delta, ZSTD(1)),
        service LowCardinality(String),
        severity_text LowCardinality(String),
        severity_number UInt8,
        body String CODEC(ZSTD(3)),
        trace_id String CODEC(ZSTD(1)),
        span_id String CODEC(ZSTD(1)),
        scope_name LowCardinality(String),
        attributes Map(LowCardinality(String), String) CODEC(ZSTD(1)),
        resource_attributes Map(LowCardinality(String), String) CODEC(ZSTD(1)),
        retention_days UInt16,
        INDEX idx_body lower(body) TYPE ngrambf_v1(4, 65536, 3, 0) GRANULARITY 1,
        INDEX idx_trace trace_id TYPE bloom_filter(0.01) GRANULARITY 1,
        INDEX idx_attr_keys mapKeys(attributes) TYPE bloom_filter(0.01) GRANULARITY 1,
        INDEX idx_attr_vals mapValues(attributes) TYPE bloom_filter(0.01) GRANULARITY 1
    ) ENGINE = MergeTree
    PARTITION BY toDate(timestamp)
    ORDER BY (org, stream, service, timestamp)
    TTL toDateTime(timestamp) + toIntervalDay(retention_days)
    SETTINGS ttl_only_drop_parts = 0"#,
    r#"CREATE TABLE IF NOT EXISTS metrics (
        org LowCardinality(String),
        stream LowCardinality(String),
        timestamp DateTime64(9, 'UTC') CODEC(Delta, ZSTD(1)),
        service LowCardinality(String),
        name LowCardinality(String),
        kind LowCardinality(String),
        unit LowCardinality(String),
        value Float64 CODEC(Gorilla, ZSTD(1)),
        count UInt64,
        sum Float64,
        bucket_counts Array(UInt64),
        explicit_bounds Array(Float64),
        is_monotonic Bool,
        temporality UInt8,
        attributes Map(LowCardinality(String), String) CODEC(ZSTD(1)),
        resource_attributes Map(LowCardinality(String), String) CODEC(ZSTD(1)),
        retention_days UInt16
    ) ENGINE = MergeTree
    PARTITION BY toDate(timestamp)
    ORDER BY (org, stream, name, service, timestamp)
    TTL toDateTime(timestamp) + toIntervalDay(retention_days)"#,
    r#"CREATE TABLE IF NOT EXISTS spans (
        org LowCardinality(String),
        stream LowCardinality(String),
        timestamp DateTime64(9, 'UTC') CODEC(Delta, ZSTD(1)),
        trace_id String CODEC(ZSTD(1)),
        span_id String CODEC(ZSTD(1)),
        parent_span_id String CODEC(ZSTD(1)),
        service LowCardinality(String),
        name LowCardinality(String),
        kind LowCardinality(String),
        duration_ns UInt64 CODEC(T64, ZSTD(1)),
        status_code LowCardinality(String),
        status_message String,
        attributes Map(LowCardinality(String), String) CODEC(ZSTD(1)),
        resource_attributes Map(LowCardinality(String), String) CODEC(ZSTD(1)),
        events String CODEC(ZSTD(3)),
        retention_days UInt16,
        INDEX idx_trace trace_id TYPE bloom_filter(0.01) GRANULARITY 1
    ) ENGINE = MergeTree
    PARTITION BY toDate(timestamp)
    ORDER BY (org, stream, service, name, timestamp)
    TTL toDateTime(timestamp) + toIntervalDay(retention_days)"#,
    // Stream registry: rarely updated, ReplacingMergeTree keeps the newest row.
    r#"CREATE TABLE IF NOT EXISTS streams (
        org LowCardinality(String),
        type LowCardinality(String),
        name String,
        retention_days UInt16,
        description String,
        created_at DateTime64(3, 'UTC'),
        updated_at DateTime64(3, 'UTC')
    ) ENGINE = ReplacingMergeTree(updated_at)
    ORDER BY (org, type, name)"#,
    // Detection findings: updated in place (count, status), newest row wins.
    r#"CREATE TABLE IF NOT EXISTS findings (
        id String,
        org LowCardinality(String),
        rule_id LowCardinality(String),
        rule_name String,
        severity LowCardinality(String),
        category LowCardinality(String),
        mitre Array(String),
        title String,
        description String,
        entity Map(String, String),
        stream LowCardinality(String),
        source LowCardinality(String),
        first_seen DateTime64(3, 'UTC'),
        last_seen DateTime64(3, 'UTC'),
        count UInt64,
        distinct_field String,
        distinct_count UInt64,
        distinct_values Array(String),
        samples String CODEC(ZSTD(3)),
        query String,
        status LowCardinality(String),
        note String,
        created_at DateTime64(3, 'UTC'),
        updated_at DateTime64(6, 'UTC')
    ) ENGINE = ReplacingMergeTree(updated_at)
    ORDER BY (org, id)
    TTL toDateTime(last_seen) + INTERVAL 365 DAY"#,
    // AI agent state. Each row holds one JSON document; the newest row wins.
    r#"CREATE TABLE IF NOT EXISTS agent_triage (
        org LowCardinality(String),
        finding_id String,
        data String CODEC(ZSTD(3)),
        updated_at DateTime64(6, 'UTC')
    ) ENGINE = ReplacingMergeTree(updated_at)
    ORDER BY (org, finding_id)
    TTL toDateTime(updated_at) + INTERVAL 365 DAY"#,
    r#"CREATE TABLE IF NOT EXISTS incidents (
        org LowCardinality(String),
        id String,
        data String CODEC(ZSTD(3)),
        updated_at DateTime64(6, 'UTC')
    ) ENGINE = ReplacingMergeTree(updated_at)
    ORDER BY (org, id)
    TTL toDateTime(updated_at) + INTERVAL 365 DAY"#,
    r#"CREATE TABLE IF NOT EXISTS agent_conversations (
        org LowCardinality(String),
        id String,
        data String CODEC(ZSTD(3)),
        updated_at DateTime64(6, 'UTC')
    ) ENGINE = ReplacingMergeTree(updated_at)
    ORDER BY (org, id)
    TTL toDateTime(updated_at) + INTERVAL 90 DAY"#,
    // Log patterns mined at ingest; logs.template_id points here.
    r#"CREATE TABLE IF NOT EXISTS log_templates (
        org LowCardinality(String),
        service LowCardinality(String),
        id UInt64,
        template String,
        count UInt64,
        first_seen DateTime64(3, 'UTC'),
        last_seen DateTime64(3, 'UTC'),
        severity_number UInt8,
        level LowCardinality(String),
        example String CODEC(ZSTD(3)),
        updated_at DateTime64(6, 'UTC')
    ) ENGINE = ReplacingMergeTree(updated_at)
    ORDER BY (org, service, id)
    TTL toDateTime(last_seen) + INTERVAL 90 DAY"#,
    // One row per scheduled hunt run.
    r#"CREATE TABLE IF NOT EXISTS hunt_runs (
        org LowCardinality(String),
        hunt_id LowCardinality(String),
        started_at DateTime64(3, 'UTC'),
        data String CODEC(ZSTD(3))
    ) ENGINE = MergeTree
    ORDER BY (org, hunt_id, started_at)
    TTL toDateTime(started_at) + INTERVAL 30 DAY"#,
    // Accounts: orgs, users, memberships, API tokens and sessions. Small and
    // read into memory at startup; `data` is JSON, the newest row wins.
    r#"CREATE TABLE IF NOT EXISTS auth_objects (
        kind LowCardinality(String),
        id String,
        data String,
        updated_at DateTime64(6, 'UTC')
    ) ENGINE = ReplacingMergeTree(updated_at)
    ORDER BY (kind, id)"#,
    r#"CREATE TABLE IF NOT EXISTS audit_log (
        org LowCardinality(String),
        ts DateTime64(3, 'UTC'),
        actor String,
        action LowCardinality(String),
        target String,
        ip String,
        data String CODEC(ZSTD(3))
    ) ENGINE = MergeTree
    ORDER BY (org, ts)
    TTL toDateTime(ts) + INTERVAL 400 DAY"#,
    // Response actions proposed by people or the AI agent, with approvals.
    r#"CREATE TABLE IF NOT EXISTS response_actions (
        org LowCardinality(String),
        id String,
        data String,
        updated_at DateTime64(6, 'UTC')
    ) ENGINE = ReplacingMergeTree(updated_at)
    ORDER BY (org, id)"#,
    // Columns added after the first release.
    "ALTER TABLE logs ADD COLUMN IF NOT EXISTS template_id UInt64 DEFAULT 0",
    // AI spend per UTC day, so the daily budget survives restarts.
    r#"CREATE TABLE IF NOT EXISTS agent_usage (
        org LowCardinality(String),
        id String,
        data String,
        updated_at DateTime64(6, 'UTC')
    ) ENGINE = ReplacingMergeTree(updated_at)
    ORDER BY (org, id)
    TTL toDateTime(updated_at) + INTERVAL 400 DAY"#,
    // Detection rules saved from the UI or API; the newest row wins.
    r#"CREATE TABLE IF NOT EXISTS detection_rules (
        org LowCardinality(String),
        id String,
        yaml String CODEC(ZSTD(3)),
        updated_by String,
        deleted UInt8,
        updated_at DateTime64(6, 'UTC')
    ) ENGINE = ReplacingMergeTree(updated_at)
    ORDER BY (org, id)"#,
];

/// Tables whose rows move to cheaper storage as they age.
const TIERED: &[&str] = &["logs", "metrics", "spans"];

/// Cold storage: rows older than `after` move to the `cold` volume of the
/// ClickHouse storage policy `policy` (for example an S3 disk). Deletion
/// still follows each stream's retention.
pub async fn tier(ch: &ClickHouse, policy: &str, after: std::time::Duration) -> Result<()> {
    if policy.is_empty() || !policy.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        anyhow::bail!("TRACELUME_COLD_STORAGE_POLICY: invalid policy name {policy:?}");
    }
    let vols = ch
        .query(
            "SELECT groupArray(volume_name) AS v FROM system.storage_policies WHERE policy_name = {p:String}",
            &[("p".into(), policy.into())],
            false,
            1,
        )
        .await?;
    let volumes: Vec<String> = vols.rows.first().and_then(|r| r.get("v")).and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default();
    if volumes.is_empty() {
        anyhow::bail!("ClickHouse has no storage policy {policy:?}; add it to the server config (see deploy/clickhouse-storage.xml)");
    }
    if !volumes.iter().any(|v| v == "cold") {
        anyhow::bail!("storage policy {policy:?} needs a volume named \"cold\" (it has {volumes:?})");
    }
    let secs = after.as_secs();
    for t in TIERED {
        let info = ch
            .query(
                "SELECT storage_policy, engine_full FROM system.tables WHERE database = {db:String} AND name = {t:String}",
                &[("db".into(), ch.database.clone()), ("t".into(), t.to_string())],
                false,
                1,
            )
            .await?;
        let row = info.rows.first().ok_or_else(|| anyhow::anyhow!("table {t} is missing"))?;
        let current = row.get("storage_policy").and_then(|v| v.as_str()).unwrap_or("");
        let engine = row.get("engine_full").and_then(|v| v.as_str()).unwrap_or("");
        if current != policy {
            // ClickHouse allows this when the new policy keeps the old disks.
            ch.exec(&format!("ALTER TABLE {t} MODIFY SETTING storage_policy = '{policy}'")).await.map_err(|e| {
                anyhow::anyhow!("switch {t} to storage policy {policy:?}: {e:#} (the policy must keep the table's current volume, usually a volume named 'default' on the 'default' disk)")
            })?;
            tracing::info!(table = t, policy, "storage policy set");
        }
        let want = format!("toIntervalSecond({secs}) TO VOLUME 'cold'");
        if !engine.contains(&want) {
            ch.exec(&format!(
                "ALTER TABLE {t} MODIFY TTL toDateTime(timestamp) + toIntervalDay(retention_days), \
                 toDateTime(timestamp) + toIntervalSecond({secs}) TO VOLUME 'cold'"
            ))
            .await?;
            tracing::info!(table = t, after_secs = secs, "cold-storage move scheduled");
        }
    }
    Ok(())
}

pub async fn migrate(ch: &ClickHouse) -> Result<()> {
    ch.exec_opts(
        &format!("CREATE DATABASE IF NOT EXISTS {}", ch.database),
        false,
    )
    .await?;
    for t in TABLES {
        ch.exec(t).await?;
    }
    Ok(())
}
