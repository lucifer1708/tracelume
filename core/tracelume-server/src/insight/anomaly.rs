//! Anomaly baselines. Once a minute, each service's last complete minute is
//! compared with its own trailing baseline (median and MAD, a robust
//! z-score) for: log volume, error logs, going silent, span error rate and
//! p95 latency. Anomalies open (or extend) findings.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::Result;
use serde_json::{Value, json};
use tracing::{info, warn};

use crate::{
    ch::ClickHouse,
    detect::{
        findings::{FindingStore, Report},
        rules::{AnomalySpec, parse_duration},
    },
};

const MINUTE: i64 = 60_000;
/// A minute is judged once it ended this long ago (ingest and export delays).
const SETTLE_MS: i64 = 20_000;
/// Minutes of context drawn in a finding's chart.
const CHART_MINUTES: usize = 60;

#[derive(Default, Clone)]
struct Minute {
    n: f64,
    err: f64,
    p95: Option<f64>,
}

type SeriesKey = (String, String); // (stream, service)

pub struct Baselines {
    spec: AnomalySpec,
    baseline_ms: i64,
    min_history_min: usize,
    ch: ClickHouse,
    org: String,
    findings: Arc<FindingStore>,
    last: Mutex<Value>,
}

/// What one check concluded about one minute.
#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    pub median: f64,
    pub upper: f64,
    pub z: f64,
}

fn median(v: &mut [f64]) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    v.sort_by(|a, b| a.total_cmp(b));
    let n = v.len();
    if n % 2 == 1 { v[n / 2] } else { (v[n / 2 - 1] + v[n / 2]) / 2.0 }
}

/// Robust spread: MAD scaled to a standard deviation, floored so that
/// near-constant series (and small counts) do not make every wiggle huge.
fn robust(hist: &[f64], floor: f64) -> (f64, f64) {
    let mut h = hist.to_vec();
    let m = median(&mut h);
    let mut dev: Vec<f64> = hist.iter().map(|x| (x - m).abs()).collect();
    let mad = median(&mut dev);
    (m, (1.4826 * mad).max(floor))
}

/// Count series (events per minute): Poisson-style floor on the spread.
pub fn count_spike(hist: &[f64], x: f64, sensitivity: f64, min_value: f64) -> Option<Verdict> {
    let (m, s0) = robust(hist, 1.0);
    let s = s0.max(m.max(1.0).sqrt());
    let z = (x - m) / s;
    (z >= sensitivity && x >= min_value && x >= 2.0 * m.max(1.0)).then_some(Verdict { median: m, upper: m + sensitivity * s, z })
}

pub fn latency_spike(hist: &[f64], x: f64, sensitivity: f64) -> Option<Verdict> {
    let (m, s0) = robust(hist, 1.0);
    let s = s0.max(0.1 * m);
    let z = (x - m) / s;
    (z >= sensitivity && x >= 2.0 * m && x - m >= 100.0).then_some(Verdict { median: m, upper: m + sensitivity * s, z })
}

pub fn rate_spike(hist: &[f64], x: f64) -> Option<Verdict> {
    let mut h = hist.to_vec();
    let m = median(&mut h);
    let upper = (m + 0.1).max(3.0 * m);
    (x >= 0.1 && x >= upper).then_some(Verdict { median: m, upper, z: 0.0 })
}

impl Baselines {
    pub fn start(spec: AnomalySpec, ch: ClickHouse, org: &str, findings: Arc<FindingStore>) -> Result<Arc<Self>> {
        let baseline_ms = parse_duration(&spec.baseline)?.as_millis() as i64;
        let min_history_min = (parse_duration(&spec.min_history)?.as_millis() as i64 / MINUTE).max(5) as usize;
        let b = Arc::new(Baselines {
            spec,
            baseline_ms,
            min_history_min,
            ch,
            org: org.into(),
            findings,
            last: Mutex::new(json!({ "runs": 0 })),
        });
        if b.spec.enabled {
            let bb = b.clone();
            tokio::spawn(async move {
                let mut t = tokio::time::interval(Duration::from_secs(60));
                t.tick().await;
                let mut runs = 0u64;
                loop {
                    t.tick().await;
                    runs += 1;
                    let started = std::time::Instant::now();
                    let r = bb.run(chrono::Utc::now().timestamp_millis()).await;
                    let ms = started.elapsed().as_millis() as u64;
                    let status = match &r {
                        Ok((series, found)) => {
                            if *found > 0 {
                                info!(series, anomalies = found, ms, "anomaly check");
                            }
                            json!({ "runs": runs, "series": series, "anomalies": found, "took_ms": ms, "at": chrono::Utc::now().timestamp_millis() })
                        }
                        Err(e) => {
                            warn!(error = %e, "anomaly check failed");
                            json!({ "runs": runs, "error": e.to_string(), "at": chrono::Utc::now().timestamp_millis() })
                        }
                    };
                    *bb.last.lock().unwrap() = status;
                }
            });
        }
        Ok(b)
    }

    pub fn status(&self) -> Value {
        let mut v = self.last.lock().unwrap().clone();
        v["enabled"] = json!(self.spec.enabled);
        v["sensitivity"] = json!(self.spec.sensitivity);
        v["baseline"] = json!(self.spec.baseline);
        v["min_history"] = json!(self.spec.min_history);
        v
    }

    /// Check the last complete minute. Returns (series checked, anomalies).
    pub async fn run(&self, now: i64) -> Result<(usize, usize)> {
        let cur = (now - SETTLE_MS).div_euclid(MINUTE) * MINUTE - MINUTE; // start of the minute to judge
        let from = cur - self.baseline_ms;
        let to = cur + MINUTE;
        let p = vec![
            ("org".to_string(), self.org.clone()),
            ("from".to_string(), from.to_string()),
            ("to".to_string(), to.to_string()),
        ];
        let logs_sql = "SELECT stream, service, toUnixTimestamp(toStartOfMinute(timestamp)) * 1000 AS m, \
            count() AS n, countIf(severity_number >= 17) AS err FROM logs \
            WHERE org = {org:String} AND timestamp >= fromUnixTimestamp64Milli({from:Int64}) \
            AND timestamp < fromUnixTimestamp64Milli({to:Int64}) GROUP BY stream, service, m";
        let spans_sql = "SELECT stream, service, toUnixTimestamp(toStartOfMinute(timestamp)) * 1000 AS m, \
            count() AS n, countIf(status_code = 'ERROR') AS err, quantile(0.95)(duration_ns) / 1e6 AS p95 FROM spans \
            WHERE org = {org:String} AND kind = 'SERVER' AND timestamp >= fromUnixTimestamp64Milli({from:Int64}) \
            AND timestamp < fromUnixTimestamp64Milli({to:Int64}) GROUP BY stream, service, m";
        let (logs, spans) = tokio::try_join!(
            self.ch.query(logs_sql, &p, true, 500_000),
            self.ch.query(spans_sql, &p, true, 500_000)
        )?;
        let collect = |rows: Vec<serde_json::Map<String, Value>>| {
            let mut out: HashMap<SeriesKey, BTreeMap<i64, Minute>> = HashMap::new();
            for r in rows {
                let s = |k: &str| r.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
                let f = |k: &str| r.get(k).and_then(|v| v.as_f64().or_else(|| v.as_str().and_then(|x| x.parse().ok())));
                let svc = s("service");
                if self.spec.ignore_services.contains(&svc) {
                    continue;
                }
                let m = f("m").unwrap_or(0.0) as i64;
                out.entry((s("stream"), svc))
                    .or_default()
                    .insert(m, Minute { n: f("n").unwrap_or(0.0), err: f("err").unwrap_or(0.0), p95: f("p95") });
            }
            out
        };
        let logs = collect(logs.rows);
        let spans = collect(spans.rows);
        let mut found = 0;
        for ((stream, svc), mins) in &logs {
            found += self.check_logs(stream, svc, mins, cur);
        }
        for ((stream, svc), mins) in &spans {
            found += self.check_spans(stream, svc, mins, cur);
        }
        Ok((logs.len() + spans.len(), found))
    }

    /// Zero-filled history from the series' first minute up to (not including) `cur`.
    fn counts(mins: &BTreeMap<i64, Minute>, cur: i64, f: impl Fn(&Minute) -> f64) -> Vec<f64> {
        let Some(first) = mins.keys().next().copied() else { return vec![] };
        let mut out = Vec::new();
        let mut t = first;
        while t < cur {
            out.push(mins.get(&t).map(&f).unwrap_or(0.0));
            t += MINUTE;
        }
        out
    }

    fn check_logs(&self, stream: &str, svc: &str, mins: &BTreeMap<i64, Minute>, cur: i64) -> usize {
        let hist_n = Self::counts(mins, cur, |m| m.n);
        if hist_n.len() < self.min_history_min {
            return 0;
        }
        let cur_m = mins.get(&cur).cloned().unwrap_or_default();
        let mut found = 0;
        let sens = self.spec.sensitivity;

        if let Some(v) = count_spike(&hist_n, cur_m.n, sens, 30.0) {
            found += 1;
            self.report(stream, svc, "anomaly.log_volume", "Log volume spike", "low",
                format!("{svc} logged {:.0} lines in a minute (usually {:.0})", cur_m.n, v.median),
                "Log volume for this service jumped far above its recent baseline. Floods of logs often come with \
                 retries, crash loops, scans or abuse.",
                format!("service:{}", q(svc)), "log lines/min", mins, cur, |m| m.n, &v, cur_m.n);
        }
        let hist_e = Self::counts(mins, cur, |m| m.err);
        if let Some(v) = count_spike(&hist_e, cur_m.err, sens, 10.0) {
            found += 1;
            self.report(stream, svc, "anomaly.error_logs", "Error log spike", "medium",
                format!("{svc} logged {:.0} errors in a minute (usually {:.0})", cur_m.err, v.median),
                "Error-level logs for this service rose far above its recent baseline.",
                format!("service:{} level:error", q(svc)), "error logs/min", mins, cur, |m| m.err, &v, cur_m.err);
        }
        // Silent: nothing for the last three minutes from a service that usually logs.
        let recent: Vec<f64> = (0..3).map(|i| mins.get(&(cur - i * MINUTE)).map(|m| m.n).unwrap_or(0.0)).collect();
        let earlier = &hist_n[..hist_n.len().saturating_sub(2)];
        let (m, _) = robust(earlier, 0.0);
        if recent.iter().all(|x| *x == 0.0) && m >= 10.0 && earlier.len() >= self.min_history_min {
            found += 1;
            let v = Verdict { median: m, upper: m, z: 0.0 };
            self.report(stream, svc, "anomaly.service_silent", "Service stopped logging", "medium",
                format!("{svc} has sent no logs for 3 minutes (usually {m:.0}/min)"),
                "A service that normally logs steadily has gone quiet. It may be down, unable to export telemetry, \
                 or its logging may have been tampered with.",
                format!("service:{}", q(svc)), "log lines/min", mins, cur, |m| m.n, &v, 0.0);
        }
        found
    }

    fn check_spans(&self, stream: &str, svc: &str, mins: &BTreeMap<i64, Minute>, cur: i64) -> usize {
        let Some(cur_m) = mins.get(&cur).cloned() else { return 0 };
        if cur_m.n < 20.0 {
            return 0;
        }
        let hist: Vec<&Minute> = mins.range(..cur).map(|(_, m)| m).filter(|m| m.n >= 5.0).collect();
        if hist.len() < self.min_history_min / 2 {
            return 0;
        }
        let mut found = 0;
        let rates: Vec<f64> = hist.iter().map(|m| m.err / m.n).collect();
        let rate = cur_m.err / cur_m.n;
        if let Some(v) = rate_spike(&rates, rate) {
            found += 1;
            self.report(stream, svc, "anomaly.span_errors", "Request error rate spike", "medium",
                format!("{svc} failed {:.0}% of requests in a minute (usually {:.1}%)", rate * 100.0, v.median * 100.0),
                "The share of server spans with an error status rose well above this service's recent baseline.",
                format!("service:{} level:error", q(svc)), "% requests failed", mins, cur,
                |m| if m.n > 0.0 { m.err / m.n * 100.0 } else { 0.0 },
                &Verdict { median: v.median * 100.0, upper: v.upper * 100.0, z: 0.0 }, rate * 100.0);
        }
        let lat: Vec<f64> = hist.iter().filter_map(|m| m.p95).collect();
        if let Some(x) = cur_m.p95
            && let Some(v) = latency_spike(&lat, x, self.spec.sensitivity)
        {
            found += 1;
            self.report(stream, svc, "anomaly.latency", "Latency spike", "medium",
                format!("{svc} p95 latency rose to {x:.0} ms (usually {:.0} ms)", v.median),
                "The 95th percentile duration of this service's server spans rose far above its recent baseline.",
                format!("service:{}", q(svc)), "p95 ms", mins, cur, |m| m.p95.unwrap_or(0.0), &v, x);
        }
        found
    }

    #[allow(clippy::too_many_arguments)]
    fn report(
        &self,
        stream: &str,
        svc: &str,
        rule_id: &str,
        rule_name: &str,
        severity: &str,
        title: String,
        description: &str,
        query: String,
        metric: &str,
        mins: &BTreeMap<i64, Minute>,
        cur: i64,
        value_of: impl Fn(&Minute) -> f64,
        v: &Verdict,
        x: f64,
    ) {
        let start = cur - (CHART_MINUTES as i64 - 1) * MINUTE;
        let points: Vec<[f64; 2]> = (0..CHART_MINUTES as i64)
            .map(|i| start + i * MINUTE)
            .filter(|t| *t >= *mins.keys().next().unwrap_or(&cur))
            .map(|t| [t as f64, mins.get(&t).map(&value_of).unwrap_or(0.0)])
            .collect();
        let mut entity = BTreeMap::new();
        entity.insert("service".to_string(), svc.to_string());
        self.findings.report(Report {
            rule_id: rule_id.into(),
            rule_name: rule_name.into(),
            severity: severity.into(),
            category: "anomaly".into(),
            mitre: vec![],
            title: title.clone(),
            description: description.into(),
            query,
            entity,
            stream: stream.into(),
            source: "anomaly".into(),
            first_seen: cur,
            last_seen: cur + MINUTE - 1,
            count: 1,
            samples: vec![json!({
                "kind": "series", "time_ms": cur, "service": svc, "severity": "", "body": title, "trace_id": "",
                "attributes": { "metric": metric, "value": format!("{x:.1}"), "baseline_median": format!("{:.1}", v.median), "upper_bound": format!("{:.1}", v.upper) },
                "metric": metric, "value": x, "median": v.median, "upper": v.upper, "points": points,
            })],
            suppress_ms: 30 * MINUTE,
        });
    }
}

fn q(v: &str) -> String {
    if v.chars().any(|c| c.is_whitespace() || c == '"') { format!("\"{}\"", v.replace('"', "\\\"")) } else { v.to_string() }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn steady(n: usize, base: f64) -> Vec<f64> {
        (0..n).map(|i| base + [0.0, 2.0, -1.0, 1.0, -2.0][i % 5]).collect()
    }

    #[test]
    fn spikes_and_noise() {
        let h = steady(60, 50.0);
        assert!(count_spike(&h, 55.0, 6.0, 30.0).is_none(), "normal wiggle");
        assert!(count_spike(&h, 70.0, 6.0, 30.0).is_none(), "small rise");
        assert!(count_spike(&h, 400.0, 6.0, 30.0).is_some(), "8x jump");
    }

    #[test]
    fn small_counts_need_a_real_jump() {
        let h: Vec<f64> = (0..60).map(|i| if i % 7 == 0 { 1.0 } else { 0.0 }).collect();
        assert!(count_spike(&h, 4.0, 6.0, 10.0).is_none(), "below the minimum");
        assert!(count_spike(&h, 40.0, 6.0, 10.0).is_some(), "error burst from near zero");
    }

    #[test]
    fn latency_and_rates() {
        let h = steady(60, 120.0);
        assert!(latency_spike(&h, 150.0, 6.0).is_none());
        assert!(latency_spike(&h, 900.0, 6.0).is_some());
        let r = vec![0.02; 60];
        assert!(rate_spike(&r, 0.05).is_none());
        assert!(rate_spike(&r, 0.4).is_some());
    }
}
