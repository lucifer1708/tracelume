//! OTLP protobuf messages -> flat ClickHouse rows.

use std::collections::BTreeMap;

use opentelemetry_proto::tonic::{
    collector::{
        logs::v1::ExportLogsServiceRequest, metrics::v1::ExportMetricsServiceRequest,
        trace::v1::ExportTraceServiceRequest,
    },
    common::v1::{AnyValue, KeyValue, any_value::Value as AV},
    metrics::v1::{metric::Data, number_data_point::Value as NV},
};
use serde::Serialize;

pub type Attrs = BTreeMap<String, String>;

/// ClickHouse's JSON input rejects integer nanoseconds for DateTime64(9),
/// so encode as a "seconds.nanoseconds" string (lossless).
pub fn ts_ns<S: serde::Serializer>(ns: &u64, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&format!("{}.{:09}", ns / 1_000_000_000, ns % 1_000_000_000))
}

/// Ingest context attached to every row.
#[derive(Clone)]
pub struct Ctx {
    pub org: String,
    pub stream: String,
    pub retention_days: u16,
}

#[derive(Serialize, Debug)]
pub struct LogRow {
    pub org: String,
    pub stream: String,
    #[serde(serialize_with = "ts_ns")]
    pub timestamp: u64,
    #[serde(serialize_with = "ts_ns")]
    pub observed_timestamp: u64,
    pub service: String,
    pub severity_text: String,
    pub severity_number: u8,
    pub body: String,
    pub trace_id: String,
    pub span_id: String,
    pub scope_name: String,
    pub attributes: Attrs,
    pub resource_attributes: Attrs,
    pub retention_days: u16,
    /// Log pattern id assigned at ingest (0 = none).
    pub template_id: u64,
}

#[derive(Serialize, Debug)]
pub struct MetricRow {
    pub org: String,
    pub stream: String,
    #[serde(serialize_with = "ts_ns")]
    pub timestamp: u64,
    pub service: String,
    pub name: String,
    pub kind: &'static str,
    pub unit: String,
    pub value: f64,
    pub count: u64,
    pub sum: f64,
    pub bucket_counts: Vec<u64>,
    pub explicit_bounds: Vec<f64>,
    pub is_monotonic: bool,
    pub temporality: u8,
    pub attributes: Attrs,
    pub resource_attributes: Attrs,
    pub retention_days: u16,
}

#[derive(Serialize, Debug)]
pub struct SpanRow {
    pub org: String,
    pub stream: String,
    #[serde(serialize_with = "ts_ns")]
    pub timestamp: u64,
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: String,
    pub service: String,
    pub name: String,
    pub kind: &'static str,
    pub duration_ns: u64,
    pub status_code: &'static str,
    pub status_message: String,
    pub attributes: Attrs,
    pub resource_attributes: Attrs,
    pub events: String,
    pub retention_days: u16,
}

pub fn any_to_string(v: &AnyValue) -> String {
    match &v.value {
        Some(AV::StringValue(s)) => s.clone(),
        Some(other) => any_to_json(other).to_string(),
        None => String::new(),
    }
}

fn any_to_json(v: &AV) -> serde_json::Value {
    use serde_json::Value as J;
    match v {
        AV::StringValue(s) => J::String(s.clone()),
        AV::BoolValue(b) => J::Bool(*b),
        AV::IntValue(i) => J::from(*i),
        AV::DoubleValue(d) => J::from(*d),
        AV::BytesValue(b) => J::String(hex::encode(b)),
        AV::ArrayValue(a) => J::Array(
            a.values
                .iter()
                .filter_map(|x| x.value.as_ref())
                .map(any_to_json)
                .collect(),
        ),
        AV::KvlistValue(kv) => J::Object(
            kv.values
                .iter()
                .map(|k| {
                    let v = k
                        .value
                        .as_ref()
                        .and_then(|v| v.value.as_ref())
                        .map(any_to_json);
                    (k.key.clone(), v.unwrap_or(J::Null))
                })
                .collect(),
        ),
        #[allow(unreachable_patterns)]
        _ => J::Null,
    }
}

pub fn attrs(kvs: &[KeyValue]) -> Attrs {
    kvs.iter()
        .map(|kv| {
            (
                kv.key.clone(),
                kv.value.as_ref().map(any_to_string).unwrap_or_default(),
            )
        })
        .collect()
}

fn service_of(res: &Attrs) -> String {
    res.get("service.name")
        .cloned()
        .unwrap_or_else(|| "unknown".into())
}

fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

fn severity_text(num: i32) -> &'static str {
    match num {
        1..=4 => "TRACE",
        5..=8 => "DEBUG",
        9..=12 => "INFO",
        13..=16 => "WARN",
        17..=20 => "ERROR",
        21..=24 => "FATAL",
        _ => "UNSPECIFIED",
    }
}

fn severity_number(text: &str) -> u8 {
    match text.to_ascii_uppercase().as_str() {
        "TRACE" => 1,
        "DEBUG" => 5,
        "INFO" | "INFORMATION" => 9,
        "WARN" | "WARNING" => 13,
        "ERROR" | "ERR" => 17,
        "FATAL" | "CRITICAL" => 21,
        _ => 0,
    }
}

pub fn logs(ctx: &Ctx, req: &ExportLogsServiceRequest) -> Vec<LogRow> {
    let mut out = Vec::new();
    for rl in &req.resource_logs {
        let res = rl
            .resource
            .as_ref()
            .map(|r| attrs(&r.attributes))
            .unwrap_or_default();
        let service = service_of(&res);
        for sl in &rl.scope_logs {
            let scope_name = sl
                .scope
                .as_ref()
                .map(|s| s.name.clone())
                .unwrap_or_default();
            for lr in &sl.log_records {
                let observed = if lr.observed_time_unix_nano > 0 {
                    lr.observed_time_unix_nano
                } else {
                    now_ns()
                };
                let ts = if lr.time_unix_nano > 0 {
                    lr.time_unix_nano
                } else {
                    observed
                };
                let (sev_text, sev_num) = if !lr.severity_text.is_empty() {
                    let n = if lr.severity_number > 0 {
                        lr.severity_number as u8
                    } else {
                        severity_number(&lr.severity_text)
                    };
                    (lr.severity_text.to_ascii_uppercase(), n)
                } else {
                    (
                        severity_text(lr.severity_number).to_string(),
                        lr.severity_number.max(0) as u8,
                    )
                };
                let mut a = attrs(&lr.attributes);
                if !lr.event_name.is_empty() {
                    a.insert("event.name".into(), lr.event_name.clone());
                }
                out.push(LogRow {
                    org: ctx.org.clone(),
                    stream: ctx.stream.clone(),
                    timestamp: ts,
                    observed_timestamp: observed,
                    service: service.clone(),
                    severity_text: sev_text,
                    severity_number: sev_num,
                    body: lr.body.as_ref().map(any_to_string).unwrap_or_default(),
                    trace_id: hex::encode(&lr.trace_id),
                    span_id: hex::encode(&lr.span_id),
                    scope_name: scope_name.clone(),
                    attributes: a,
                    resource_attributes: res.clone(),
                    retention_days: ctx.retention_days,
                    template_id: 0,
                });
            }
        }
    }
    out
}

pub fn metrics(ctx: &Ctx, req: &ExportMetricsServiceRequest) -> Vec<MetricRow> {
    let mut out = Vec::new();
    for rm in &req.resource_metrics {
        let res = rm
            .resource
            .as_ref()
            .map(|r| attrs(&r.attributes))
            .unwrap_or_default();
        let service = service_of(&res);
        for sm in &rm.scope_metrics {
            for m in &sm.metrics {
                let base = |ts: u64, kind: &'static str, a: Attrs| MetricRow {
                    org: ctx.org.clone(),
                    stream: ctx.stream.clone(),
                    timestamp: if ts > 0 { ts } else { now_ns() },
                    service: service.clone(),
                    name: m.name.clone(),
                    kind,
                    unit: m.unit.clone(),
                    value: 0.0,
                    count: 0,
                    sum: 0.0,
                    bucket_counts: vec![],
                    explicit_bounds: vec![],
                    is_monotonic: false,
                    temporality: 0,
                    attributes: a,
                    resource_attributes: res.clone(),
                    retention_days: ctx.retention_days,
                };
                let num = |v: &Option<NV>| match v {
                    Some(NV::AsDouble(d)) => *d,
                    Some(NV::AsInt(i)) => *i as f64,
                    None => 0.0,
                };
                match &m.data {
                    Some(Data::Gauge(g)) => {
                        for dp in &g.data_points {
                            let mut r = base(dp.time_unix_nano, "gauge", attrs(&dp.attributes));
                            r.value = num(&dp.value);
                            out.push(r);
                        }
                    }
                    Some(Data::Sum(s)) => {
                        for dp in &s.data_points {
                            let mut r = base(dp.time_unix_nano, "sum", attrs(&dp.attributes));
                            r.value = num(&dp.value);
                            r.is_monotonic = s.is_monotonic;
                            r.temporality = s.aggregation_temporality as u8;
                            out.push(r);
                        }
                    }
                    Some(Data::Histogram(h)) => {
                        for dp in &h.data_points {
                            let mut r = base(dp.time_unix_nano, "histogram", attrs(&dp.attributes));
                            r.count = dp.count;
                            r.sum = dp.sum.unwrap_or(0.0);
                            r.value = if dp.count > 0 {
                                r.sum / dp.count as f64
                            } else {
                                0.0
                            };
                            r.bucket_counts = dp.bucket_counts.clone();
                            r.explicit_bounds = dp.explicit_bounds.clone();
                            r.temporality = h.aggregation_temporality as u8;
                            out.push(r);
                        }
                    }
                    Some(Data::ExponentialHistogram(h)) => {
                        for dp in &h.data_points {
                            let mut r =
                                base(dp.time_unix_nano, "exp_histogram", attrs(&dp.attributes));
                            r.count = dp.count;
                            r.sum = dp.sum.unwrap_or(0.0);
                            r.value = if dp.count > 0 {
                                r.sum / dp.count as f64
                            } else {
                                0.0
                            };
                            r.temporality = h.aggregation_temporality as u8;
                            out.push(r);
                        }
                    }
                    Some(Data::Summary(s)) => {
                        for dp in &s.data_points {
                            let mut r = base(dp.time_unix_nano, "summary", attrs(&dp.attributes));
                            r.count = dp.count;
                            r.sum = dp.sum;
                            r.value = if dp.count > 0 {
                                dp.sum / dp.count as f64
                            } else {
                                0.0
                            };
                            out.push(r);
                        }
                    }
                    None => {}
                }
            }
        }
    }
    out
}

pub fn spans(ctx: &Ctx, req: &ExportTraceServiceRequest) -> Vec<SpanRow> {
    let mut out = Vec::new();
    for rs in &req.resource_spans {
        let res = rs
            .resource
            .as_ref()
            .map(|r| attrs(&r.attributes))
            .unwrap_or_default();
        let service = service_of(&res);
        for ss in &rs.scope_spans {
            for sp in &ss.spans {
                let (status_code, status_message) = match &sp.status {
                    Some(s) => (
                        match s.code {
                            1 => "OK",
                            2 => "ERROR",
                            _ => "UNSET",
                        },
                        s.message.clone(),
                    ),
                    None => ("UNSET", String::new()),
                };
                let events: Vec<_> = sp
                    .events
                    .iter()
                    .map(|e| {
                        serde_json::json!({
                            "name": e.name,
                            "timestamp": e.time_unix_nano,
                            "attributes": attrs(&e.attributes),
                        })
                    })
                    .collect();
                out.push(SpanRow {
                    org: ctx.org.clone(),
                    stream: ctx.stream.clone(),
                    timestamp: sp.start_time_unix_nano,
                    trace_id: hex::encode(&sp.trace_id),
                    span_id: hex::encode(&sp.span_id),
                    parent_span_id: hex::encode(&sp.parent_span_id),
                    service: service.clone(),
                    name: sp.name.clone(),
                    kind: match sp.kind {
                        1 => "INTERNAL",
                        2 => "SERVER",
                        3 => "CLIENT",
                        4 => "PRODUCER",
                        5 => "CONSUMER",
                        _ => "UNSPECIFIED",
                    },
                    duration_ns: sp
                        .end_time_unix_nano
                        .saturating_sub(sp.start_time_unix_nano),
                    status_code,
                    status_message,
                    attributes: attrs(&sp.attributes),
                    resource_attributes: res.clone(),
                    events: serde_json::to_string(&events).unwrap_or_else(|_| "[]".into()),
                    retention_days: ctx.retention_days,
                });
            }
        }
    }
    out
}
