//! OTLP ingestion: gRPC services and HTTP handlers share one pipeline.

use std::sync::Arc;

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use opentelemetry_proto::tonic::collector::{
    logs::v1::{
        ExportLogsServiceRequest, ExportLogsServiceResponse, logs_service_server::LogsService,
    },
    metrics::v1::{
        ExportMetricsServiceRequest, ExportMetricsServiceResponse,
        metrics_service_server::MetricsService,
    },
    trace::v1::{
        ExportTraceServiceRequest, ExportTraceServiceResponse, trace_service_server::TraceService,
    },
};
use prost::Message;
use tonic::{Request, Status};

use crate::{
    AppState,
    convert::{self, Ctx},
    streams::Kind,
};


#[derive(Debug)]
pub enum IngestError {
    Unauthorized,
    BadRequest(String),
    Busy,
    Internal(String),
}

impl IngestError {
    fn status(&self) -> StatusCode {
        match self {
            IngestError::Unauthorized => StatusCode::UNAUTHORIZED,
            IngestError::BadRequest(_) => StatusCode::BAD_REQUEST,
            IngestError::Busy => StatusCode::SERVICE_UNAVAILABLE,
            IngestError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
    fn message(&self) -> String {
        match self {
            IngestError::Unauthorized => "missing or invalid ingest token".into(),
            IngestError::BadRequest(m) | IngestError::Internal(m) => m.clone(),
            IngestError::Busy => "ingest queue full, retry later".into(),
        }
    }
}

impl From<IngestError> for Status {
    fn from(e: IngestError) -> Self {
        match e {
            IngestError::Unauthorized => Status::unauthenticated(e.message()),
            IngestError::BadRequest(_) => Status::invalid_argument(e.message()),
            IngestError::Busy => Status::unavailable(e.message()),
            IngestError::Internal(_) => Status::internal(e.message()),
        }
    }
}

impl IntoResponse for IngestError {
    fn into_response(self) -> Response {
        let mut r = (self.status(), self.message()).into_response();
        if matches!(self, IngestError::Busy) {
            r.headers_mut()
                .insert(header::RETRY_AFTER, "2".parse().unwrap());
        }
        r
    }
}

/// Headers/metadata common to both transports.
struct Meta {
    token: Option<String>,
    stream: Option<String>,
}

impl Meta {
    fn get(get: impl Fn(&str) -> Option<String>) -> Self {
        let token = get("authorization")
            .and_then(|v| v.strip_prefix("Bearer ").map(str::to_string))
            .or_else(|| get("x-tracelume-token"));
        let stream = get("x-tracelume-stream").or_else(|| get("stream-name"));
        Meta { token, stream }
    }
}

impl AppState {
    async fn ctx(&self, meta: &Meta, kind: Kind) -> Result<(Ctx, Arc<crate::tenant::Tenant>), IngestError> {
        // The token decides the organization the data belongs to.
        let org = self.auth.ingest_org(meta.token.as_deref()).ok_or(IngestError::Unauthorized)?;
        let tenant = self.tenants.get_or_start(&org).await.map_err(|e| IngestError::Internal(format!("{e:#}")))?;
        let name = meta.stream.clone().unwrap_or_else(|| "default".into());
        let s = self
            .streams
            .ensure(&org, kind, &name)
            .await
            .map_err(|e| IngestError::BadRequest(e.to_string()))?;
        Ok((
            Ctx {
                org: s.org,
                stream: s.name,
                retention_days: s.retention_days,
            },
            tenant,
        ))
    }

    async fn ingest_logs(
        &self,
        meta: Meta,
        req: ExportLogsServiceRequest,
    ) -> Result<usize, IngestError> {
        let (ctx, t) = self.ctx(&meta, Kind::Logs).await?;
        let mut rows = convert::logs(&ctx, &req);
        t.patterns.assign(&mut rows);
        t.detect.observe_logs(&rows);
        self.logs.push(rows).map_err(|_| IngestError::Busy)
    }
    async fn ingest_metrics(
        &self,
        meta: Meta,
        req: ExportMetricsServiceRequest,
    ) -> Result<usize, IngestError> {
        let (ctx, _) = self.ctx(&meta, Kind::Metrics).await?;
        self.metrics
            .push(convert::metrics(&ctx, &req))
            .map_err(|_| IngestError::Busy)
    }
    async fn ingest_traces(
        &self,
        meta: Meta,
        req: ExportTraceServiceRequest,
    ) -> Result<usize, IngestError> {
        let (ctx, t) = self.ctx(&meta, Kind::Traces).await?;
        let rows = convert::spans(&ctx, &req);
        t.detect.observe_spans(&rows);
        self.spans.push(rows).map_err(|_| IngestError::Busy)
    }
}

// ---------------- gRPC ----------------

#[derive(Clone)]
pub struct Grpc(pub Arc<AppState>);

fn grpc_meta<T>(r: &Request<T>) -> Meta {
    Meta::get(|k| {
        r.metadata()
            .get(k)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    })
}

#[tonic::async_trait]
impl LogsService for Grpc {
    async fn export(
        &self,
        r: Request<ExportLogsServiceRequest>,
    ) -> Result<tonic::Response<ExportLogsServiceResponse>, Status> {
        let meta = grpc_meta(&r);
        self.0.ingest_logs(meta, r.into_inner()).await?;
        Ok(tonic::Response::new(ExportLogsServiceResponse::default()))
    }
}

#[tonic::async_trait]
impl MetricsService for Grpc {
    async fn export(
        &self,
        r: Request<ExportMetricsServiceRequest>,
    ) -> Result<tonic::Response<ExportMetricsServiceResponse>, Status> {
        let meta = grpc_meta(&r);
        self.0.ingest_metrics(meta, r.into_inner()).await?;
        Ok(tonic::Response::new(ExportMetricsServiceResponse::default()))
    }
}

#[tonic::async_trait]
impl TraceService for Grpc {
    async fn export(
        &self,
        r: Request<ExportTraceServiceRequest>,
    ) -> Result<tonic::Response<ExportTraceServiceResponse>, Status> {
        let meta = grpc_meta(&r);
        self.0.ingest_traces(meta, r.into_inner()).await?;
        Ok(tonic::Response::new(ExportTraceServiceResponse::default()))
    }
}

// ---------------- HTTP (OTLP/HTTP, protobuf or JSON) ----------------

fn http_meta(h: &HeaderMap) -> Meta {
    Meta::get(|k| h.get(k).and_then(|v| v.to_str().ok()).map(str::to_string))
}

fn is_json(h: &HeaderMap) -> bool {
    h.get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.contains("json"))
        .unwrap_or(false)
}

fn decode<T: Message + Default + serde::de::DeserializeOwned>(
    json: bool,
    body: &Bytes,
) -> Result<T, IngestError> {
    if json {
        serde_json::from_slice(body)
            .map_err(|e| IngestError::BadRequest(format!("invalid OTLP JSON: {e}")))
    } else {
        T::decode(body.as_ref())
            .map_err(|e| IngestError::BadRequest(format!("invalid OTLP protobuf: {e}")))
    }
}

fn reply<T: Message + Default>(json: bool) -> Response {
    if json {
        ([(header::CONTENT_TYPE, "application/json")], "{}").into_response()
    } else {
        (
            [(header::CONTENT_TYPE, "application/x-protobuf")],
            T::default().encode_to_vec(),
        )
            .into_response()
    }
}

pub async fn http_logs(
    State(s): State<Arc<AppState>>,
    h: HeaderMap,
    body: Bytes,
) -> Result<Response, IngestError> {
    let json = is_json(&h);
    s.ingest_logs(http_meta(&h), decode(json, &body)?).await?;
    Ok(reply::<ExportLogsServiceResponse>(json))
}

pub async fn http_metrics(
    State(s): State<Arc<AppState>>,
    h: HeaderMap,
    body: Bytes,
) -> Result<Response, IngestError> {
    let json = is_json(&h);
    s.ingest_metrics(http_meta(&h), decode(json, &body)?)
        .await?;
    Ok(reply::<ExportMetricsServiceResponse>(json))
}

pub async fn http_traces(
    State(s): State<Arc<AppState>>,
    h: HeaderMap,
    body: Bytes,
) -> Result<Response, IngestError> {
    let json = is_json(&h);
    s.ingest_traces(http_meta(&h), decode(json, &body)?).await?;
    Ok(reply::<ExportTraceServiceResponse>(json))
}
