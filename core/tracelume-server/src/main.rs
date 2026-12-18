mod agent;
mod api;
mod batcher;
mod ch;
mod cli;
mod convert;
mod detect;
mod access;
mod account_api;
mod auth;
mod ingest;
mod insight;
mod query_lang;
mod respond;
mod rules_api;
mod schema;
mod sso;
mod streams;
mod tenant;
mod ui;

use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use anyhow::Result;
use axum::{Router, extract::DefaultBodyLimit, routing::post};
use opentelemetry_proto::tonic::collector::{
    logs::v1::logs_service_server::LogsServiceServer,
    metrics::v1::metrics_service_server::MetricsServiceServer,
    trace::v1::trace_service_server::TraceServiceServer,
};
use tonic::codec::CompressionEncoding;
use tower_http::{cors::CorsLayer, decompression::RequestDecompressionLayer, trace::TraceLayer};
use tracing::info;

use crate::{
    batcher::Batcher,
    ch::ClickHouse,
    convert::{LogRow, MetricRow, SpanRow},
    streams::Streams,
};

pub struct Config {
    pub http_addr: SocketAddr,
    pub grpc_addr: SocketAddr,
    pub ch_url: String,
    pub ch_user: String,
    pub ch_password: String,
    pub ch_database: String,
    pub ingest_token: Option<String>,
    pub default_retention_days: u16,
    pub data_dir: PathBuf,
    pub rules_dir: Option<PathBuf>,
    pub public_url: Option<String>,
    /// TRACELUME_AUTH=off: no access control (local development only).
    pub auth_disabled: bool,
    /// Reverse proxies in front of Tracelume, for reading X-Forwarded-For.
    pub trusted_proxies: usize,
    /// ClickHouse storage policy with a `cold` volume, and when to move there.
    pub cold_policy: Option<String>,
    pub cold_after: std::time::Duration,
}

impl Config {
    fn from_env() -> Result<Self> {
        let e = |k: &str, d: &str| std::env::var(k).unwrap_or_else(|_| d.to_string());
        Ok(Self {
            http_addr: e("TRACELUME_HTTP_ADDR", "0.0.0.0:5080").parse()?,
            grpc_addr: e("TRACELUME_GRPC_ADDR", "0.0.0.0:4317").parse()?,
            ch_url: e("TRACELUME_CLICKHOUSE_URL", "http://127.0.0.1:8123"),
            ch_user: e("TRACELUME_CLICKHOUSE_USER", "default"),
            ch_password: e("TRACELUME_CLICKHOUSE_PASSWORD", ""),
            ch_database: e("TRACELUME_CLICKHOUSE_DB", "tracelume"),
            ingest_token: std::env::var("TRACELUME_INGEST_TOKEN")
                .ok()
                .filter(|s| !s.is_empty()),
            default_retention_days: e("TRACELUME_DEFAULT_RETENTION_DAYS", "30").parse()?,
            data_dir: e("TRACELUME_DATA_DIR", "./data").into(),
            rules_dir: std::env::var("TRACELUME_RULES_DIR")
                .ok()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            public_url: std::env::var("TRACELUME_PUBLIC_URL")
                .ok()
                .filter(|s| !s.is_empty()),
            auth_disabled: matches!(e("TRACELUME_AUTH", "on").to_lowercase().as_str(), "off" | "false" | "0" | "disabled"),
            trusted_proxies: e("TRACELUME_TRUSTED_PROXIES", "0").parse()?,
            cold_policy: std::env::var("TRACELUME_COLD_STORAGE_POLICY").ok().filter(|s| !s.is_empty()),
            cold_after: detect::rules::parse_duration(&e("TRACELUME_COLD_AFTER", "7d"))
                .map_err(|e| anyhow::anyhow!("TRACELUME_COLD_AFTER: {e}"))?,
        })
    }
}

pub struct AppState {
    pub cfg: Config,
    pub ch: ClickHouse,
    pub streams: Streams,
    pub logs: Batcher<LogRow>,
    pub metrics: Batcher<MetricRow>,
    pub spans: Batcher<SpanRow>,
    pub tenants: tenant::Tenants,
    pub auth: auth::Auth,
    pub sso: Option<sso::Sso>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "rules") {
        return cli::rules(&args[1..]);
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,tower_http=warn".into()),
        )
        .init();

    let cfg = Config::from_env()?;
    let ch = ClickHouse::new(
        &cfg.ch_url,
        &cfg.ch_user,
        &cfg.ch_password,
        &cfg.ch_database,
    );

    // Wait for ClickHouse (it may start after us under docker-compose).
    for i in 0.. {
        if ch.ping().await {
            break;
        }
        if i % 10 == 0 {
            info!(url = %cfg.ch_url, "waiting for ClickHouse...");
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    schema::migrate(&ch).await?;
    if let Some(p) = &cfg.cold_policy {
        schema::tier(&ch, p, cfg.cold_after).await?;
    }
    info!(db = %cfg.ch_database, "schema ready");

    let spool = cfg.data_dir.join("spool");
    let flush = Duration::from_secs(1);
    let auth = auth::Auth::load(
        ch.clone(),
        cfg.auth_disabled,
        cfg.public_url.as_deref().is_some_and(|u| u.starts_with("https://")),
        cfg.ingest_token.clone(),
    )
    .await?;
    let sso = sso::Sso::from_env(cfg.public_url.as_deref())?;
    if let Some(s) = &sso {
        if auth.org(s.org()).is_none() {
            anyhow::bail!("TRACELUME_OIDC_ORG: no organization {:?}", s.org());
        }
        tracing::info!(provider = %s.display_name, org = s.org(), "single sign-on enabled");
    }
    let tenants = tenant::Tenants::new(ch.clone(), cfg.rules_dir.clone(), cfg.public_url.clone());
    for org in auth.orgs() {
        tenants.get_or_start(&org.id).await?;
    }
    let state = Arc::new(AppState {
        tenants,
        auth,
        sso,
        streams: Streams::load(ch.clone(), cfg.default_retention_days).await?,
        logs: Batcher::spawn(ch.clone(), "logs", spool.clone(), 20_000, flush, 2048),
        metrics: Batcher::spawn(ch.clone(), "metrics", spool.clone(), 50_000, flush, 2048),
        spans: Batcher::spawn(ch.clone(), "spans", spool.clone(), 20_000, flush, 2048),
        ch: ch.clone(),
        cfg,
    });
    batcher::spawn_spool_replayer(ch, spool);

    if state.auth.disabled {
        tracing::warn!("TRACELUME_AUTH=off: access control is disabled and anyone who can reach Tracelume is an admin");
    }
    if state.auth.open_ingest() {
        tracing::warn!("no ingest tokens exist and TRACELUME_INGEST_TOKEN is not set: anyone can send telemetry to the default org");
    }

    // gRPC OTLP
    let g = ingest::Grpc(state.clone());
    let grpc_addr = state.cfg.grpc_addr;
    let grpc = tonic::transport::Server::builder()
        .add_service(
            LogsServiceServer::new(g.clone())
                .accept_compressed(CompressionEncoding::Gzip)
                .max_decoding_message_size(64 << 20),
        )
        .add_service(
            MetricsServiceServer::new(g.clone())
                .accept_compressed(CompressionEncoding::Gzip)
                .max_decoding_message_size(64 << 20),
        )
        .add_service(
            TraceServiceServer::new(g)
                .accept_compressed(CompressionEncoding::Gzip)
                .max_decoding_message_size(64 << 20),
        )
        .serve(grpc_addr);

    // HTTP: OTLP/HTTP + REST API + embedded UI
    let otlp = Router::new()
        .route("/v1/logs", post(ingest::http_logs))
        .route("/v1/metrics", post(ingest::http_metrics))
        .route("/v1/traces", post(ingest::http_traces))
        .layer(RequestDecompressionLayer::new())
        .layer(DefaultBodyLimit::max(64 << 20))
        // Browser SDKs may send telemetry cross-origin; the API may not.
        .layer(CorsLayer::permissive());
    let app = Router::new()
        .merge(otlp)
        .merge(api::router())
        .merge(account_api::router())
        .merge(sso::router())
        .merge(respond::router())
        .merge(rules_api::router())
        .fallback(ui::serve)
        .layer(TraceLayer::new_for_http())
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind(state.cfg.http_addr).await?;
    info!(http = %state.cfg.http_addr, grpc = %grpc_addr, "tracelume listening (UI + API + OTLP/HTTP on http, OTLP/gRPC on grpc)");
    tokio::select! {
        r = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()) => r?,
        r = grpc => r?,
        _ = tokio::signal::ctrl_c() => info!("shutting down"),
    }
    Ok(())
}
