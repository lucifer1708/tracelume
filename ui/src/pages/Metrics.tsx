import { useEffect, useState } from "react";
import { api, type MetricInfo, type Series } from "../api";
import { LineChart } from "../components/charts";
import { Empty, ErrorNote, SearchBox, StreamSelect, TimePicker } from "../components/controls";
import { rangeFor, usePref, type Preset } from "../util";

const AGGS = ["avg", "sum", "min", "max", "count", "p50", "p90", "p95", "p99", "rate"];

export default function Metrics() {
  const [stream, setStream] = usePref("metrics.stream", "default");
  const [preset, setPreset] = usePref<Preset>("metrics.range", "1h");
  const [metrics, setMetrics] = useState<MetricInfo[]>([]);
  const [name, setName] = usePref("metrics.name", "");
  const [agg, setAgg] = useState("avg");
  const [groupBy, setGroupBy] = useState<string[]>([]);
  const [q, setQ] = useState("");
  const [series, setSeries] = useState<Series[]>([]);
  const [step, setStep] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    api
      .metricNames(stream)
      .then((r) => {
        setMetrics(r.metrics);
        if (!r.metrics.some((m) => m.name === name) && r.metrics[0]) setName(r.metrics[0].name);
      })
      .catch((e: Error) => setError(e.message));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [stream]);

  const info = metrics.find((m) => m.name === name);

  // Sensible default aggregation per metric kind.
  useEffect(() => {
    if (!info) return;
    setAgg(info.kind === "sum" ? "rate" : info.kind === "histogram" ? "p95" : "avg");
    setGroupBy([]);
  }, [info?.name]); // eslint-disable-line react-hooks/exhaustive-deps

  const run = () => {
    if (!name) return;
    setLoading(true);
    setError(null);
    api
      .metricQuery({ stream, name, agg, group_by: groupBy, q, ...rangeFor(preset) })
      .then((r) => {
        setSeries(r.series);
        setStep(r.step_s);
      })
      .catch((e: Error) => setError(e.message))
      .finally(() => setLoading(false));
  };

  useEffect(run, [stream, name, agg, groupBy.join(","), preset]); // eslint-disable-line react-hooks/exhaustive-deps

  const labels = ["service", ...(info?.labels ?? [])];
  const unit = agg === "rate" ? "/s" : agg === "count" ? "" : info?.unit && !info.unit.startsWith("{") ? info.unit : "";

  return (
    <div className="page">
      <header className="toolbar">
        <StreamSelect type="metrics" value={stream} onChange={setStream} />
        <label className="field grow">
          <span>Metric</span>
          <select value={name} onChange={(e) => setName(e.target.value)}>
            {metrics.map((m) => (
              <option key={m.name} value={m.name}>
                {m.name} ({m.kind})
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span>Aggregate</span>
          <select value={agg} onChange={(e) => setAgg(e.target.value)}>
            {AGGS.map((a) => (
              <option key={a}>{a}</option>
            ))}
          </select>
        </label>
        <TimePicker value={preset} onChange={setPreset} />
      </header>
      <div className="toolbar sub">
        <div className="chips">
          <span className="muted">Group by</span>
          {labels.map((l) => (
            <button
              key={l}
              className={`chip ${groupBy.includes(l) ? "on" : ""}`}
              onClick={() => setGroupBy(groupBy.includes(l) ? groupBy.filter((g) => g !== l) : [...groupBy, l])}
            >
              {l}
            </button>
          ))}
        </div>
        <SearchBox value={q} onChange={setQ} onSubmit={run} placeholder="filter: http.route:/api/orders* service:gateway" />
      </div>
      <ErrorNote error={error} />
      <section className="panel">
        <div className="panel-head">
          <h2>
            {agg}({name || "–"})
            {groupBy.length > 0 && <span className="muted"> by {groupBy.join(", ")}</span>}
          </h2>
          <span className="muted">{loading ? "loading…" : step ? `step ${step}s · ${series.length} series` : ""}</span>
        </div>
        {metrics.length === 0 ? (
          <Empty>No metrics in the last day for stream “{stream}”.</Empty>
        ) : series.length === 0 && !loading ? (
          <Empty>No data points in this range.</Empty>
        ) : (
          <LineChart series={series} step={step} unit={unit} height={360} />
        )}
      </section>
    </div>
  );
}
