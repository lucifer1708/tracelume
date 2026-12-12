import { useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api, type Span } from "../api";
import { AttrTable, Empty, ErrorNote, SearchBox, StreamSelect, TimePicker } from "../components/controls";
import { fmtDur, fmtNs, fmtTime, levelClass, rangeFor, useAsync, usePref, type Preset } from "../util";

export function Traces() {
  const nav = useNavigate();
  const [stream, setStream] = usePref("traces.stream", "default");
  const [preset, setPreset] = usePref<Preset>("traces.range", "15m");
  const [q, setQ] = useState("");
  const [applied, setApplied] = useState("");
  const [minMs, setMinMs] = useState("");
  const [errorsOnly, setErrorsOnly] = useState(false);
  const { data, error, loading } = useAsync(
    () =>
      api.traces({
        stream,
        q: applied,
        min_duration_ms: minMs ? Number(minMs) : undefined,
        errors_only: errorsOnly,
        limit: 100,
        ...rangeFor(preset),
      }),
    [stream, applied, minMs, errorsOnly, preset],
  );
  const traces = data?.traces ?? [];
  const maxDur = Math.max(1, ...traces.map((t) => t.duration_ms));

  return (
    <div className="page">
      <header className="toolbar">
        <StreamSelect type="traces" value={stream} onChange={setStream} />
        <SearchBox value={q} onChange={setQ} onSubmit={() => setApplied(q)} placeholder="service:orders name:charge status:ERROR user.id:alice" />
        <label className="field small">
          <span>Min ms</span>
          <input inputMode="numeric" value={minMs} onChange={(e) => setMinMs(e.target.value.replace(/[^\d.]/g, ""))} />
        </label>
        <label className="toggle">
          <input type="checkbox" checked={errorsOnly} onChange={(e) => setErrorsOnly(e.target.checked)} />
          <span>Errors</span>
        </label>
        <TimePicker value={preset} onChange={setPreset} />
      </header>
      <ErrorNote error={error} />
      <section className="panel flush">
        {traces.length === 0 && !loading ? (
          <Empty>No traces match.</Empty>
        ) : (
          <table className="grid clickable">
            <thead>
              <tr>
                <th>Start</th>
                <th>Root</th>
                <th>Services</th>
                <th className="num">Spans</th>
                <th className="num">Errors</th>
                <th style={{ width: "28%" }}>Duration</th>
              </tr>
            </thead>
            <tbody>
              {traces.map((t) => (
                <tr key={t.trace_id} onClick={() => nav(`/traces/${t.trace_id}`)}>
                  <td className="mono nowrap">{fmtTime(t.start_ms)}</td>
                  <td>
                    <span className="svc">{t.root_service}</span> {t.root_name}
                  </td>
                  <td className="muted">{t.services.join(", ")}</td>
                  <td className="num">{t.spans}</td>
                  <td className={`num ${t.errors ? "text-err" : "muted"}`}>{t.errors}</td>
                  <td>
                    <div className="dur-bar">
                      <div className={t.errors ? "err" : ""} style={{ width: `${(t.duration_ms / maxDur) * 100}%` }} />
                      <span>{fmtDur(t.duration_ms)}</span>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}

interface Node extends Span {
  depth: number;
}

function order(spans: Span[]): Node[] {
  const byParent = new Map<string, Span[]>();
  const ids = new Set(spans.map((s) => s.span_id));
  for (const s of spans) {
    const p = ids.has(s.parent_span_id) ? s.parent_span_id : "";
    byParent.set(p, [...(byParent.get(p) ?? []), s]);
  }
  const out: Node[] = [];
  const walk = (p: string, depth: number) => {
    for (const s of (byParent.get(p) ?? []).sort((a, b) => a.start_ns - b.start_ns)) {
      out.push({ ...s, depth });
      walk(s.span_id, depth + 1);
    }
  };
  walk("", 0);
  return out;
}

const SVC_COLORS = ["#22c3a6", "#6c8cff", "#f2a33a", "#a86cf0", "#4fb3e8", "#ef7fb6", "#8fd16a", "#ff8a5b"];

export function TraceView() {
  const { id = "" } = useParams();
  const { data, error, loading } = useAsync(() => api.trace(id), [id]);
  const [sel, setSel] = useState<string | null>(null);

  const nodes = useMemo(() => order(data?.spans ?? []), [data]);
  const t0 = Math.min(...nodes.map((n) => n.start_ns));
  const t1 = Math.max(...nodes.map((n) => n.start_ns + n.duration_ns));
  const total = Math.max(1, t1 - t0);
  const services = Array.from(new Set(nodes.map((n) => n.service)));
  const color = (s: string) => SVC_COLORS[services.indexOf(s) % SVC_COLORS.length];
  const selected = nodes.find((n) => n.span_id === sel);

  return (
    <div className="page">
      <header className="toolbar">
        <Link className="btn" to="/traces">
          ← Traces
        </Link>
        <h1 className="mono trace-title">{id}</h1>
        {nodes.length > 0 && (
          <span className="muted">
            {nodes.length} spans · {services.length} services · {fmtDur(total / 1e6)}
          </span>
        )}
      </header>
      <ErrorNote error={error} />
      {loading && <Empty>Loading…</Empty>}
      {!loading && nodes.length === 0 && <Empty>Trace not found (it may have expired).</Empty>}
      {nodes.length > 0 && (
        <div className="trace-layout">
          <section className="panel flush waterfall">
            <div className="wf-legend">
              {services.map((s) => (
                <span key={s}>
                  <i style={{ background: color(s) }} />
                  {s}
                </span>
              ))}
            </div>
            {nodes.map((n) => {
              const left = ((n.start_ns - t0) / total) * 100;
              const width = Math.max(0.3, (n.duration_ns / total) * 100);
              return (
                <button key={n.span_id} className={`wf-row ${sel === n.span_id ? "on" : ""}`} onClick={() => setSel(n.span_id)}>
                  <span className="wf-name" style={{ paddingLeft: 8 + n.depth * 14 }}>
                    <span className="svc" style={{ color: color(n.service) }}>
                      {n.service}
                    </span>{" "}
                    {n.name}
                  </span>
                  <span className="wf-track">
                    <span
                      className={`wf-bar ${n.status_code === "ERROR" ? "err" : ""}`}
                      style={{ left: `${left}%`, width: `${width}%`, background: color(n.service) }}
                    />
                    <span
                      className={`wf-dur ${left + width > 85 ? "inside" : ""}`}
                      style={left + width > 85 ? { right: `${100 - left - width}%` } : { left: `${left + width}%` }}
                    >
                      {fmtDur(n.duration_ns / 1e6)}
                    </span>
                  </span>
                </button>
              );
            })}
          </section>
          <aside className="panel span-detail">
            {selected ? (
              <>
                <h2>{selected.name}</h2>
                <div className="kv">
                  <span>Service</span>
                  <b>{selected.service}</b>
                  <span>Kind</span>
                  <b>{selected.kind}</b>
                  <span>Duration</span>
                  <b>{fmtDur(selected.duration_ns / 1e6)}</b>
                  <span>Status</span>
                  <b className={selected.status_code === "ERROR" ? "text-err" : ""}>
                    {selected.status_code}
                    {selected.status_message && ` – ${selected.status_message}`}
                  </b>
                  <span>Span ID</span>
                  <b className="mono">{selected.span_id}</b>
                </div>
                <AttrTable title="Attributes" attrs={selected.attributes} />
                <AttrTable title="Resource" attrs={selected.resource_attributes} />
              </>
            ) : (
              <Empty>Select a span to see its attributes.</Empty>
            )}
            {(data?.logs.length ?? 0) > 0 && (
              <div className="trace-logs">
                <div className="attrs-title">Logs in this trace ({data!.logs.length})</div>
                {data!.logs.map((l, i) => (
                  <div key={i} className="mini-log">
                    <span className="mono muted">{fmtNs(l.ts_ns)}</span>
                    <span className={`lv ${levelClass(l.severity_text)}`}>{l.severity_text}</span>
                    <span className="mono">{l.body}</span>
                  </div>
                ))}
              </div>
            )}
          </aside>
        </div>
      )}
    </div>
  );
}
