import { Fragment, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api, type Hunt, type HuntRun, type LogPattern, type SeriesSample } from "../api";
import { Empty, ErrorNote, SearchBox, StreamSelect, TimePicker } from "../components/controls";
import { fmtNum, fmtTime, levelClass, rangeFor, useAsync, usePref, type Preset } from "../util";
import { ago, SevPill } from "./Security";

// ------------------------------------------------------------------ anomaly chart

/** Per-minute values of an anomaly with its baseline median and threshold. */
export function SeriesChart({ s }: { s: SeriesSample }) {
  const W = 600;
  const H = 150;
  const P = { l: 40, r: 8, t: 8, b: 20 };
  const pts = s.points;
  if (pts.length < 2) return null;
  const t0 = pts[0][0];
  const t1 = pts[pts.length - 1][0];
  const ymax = Math.max(s.upper, ...pts.map((p) => p[1])) * 1.1 || 1;
  const x = (t: number) => P.l + ((t - t0) / Math.max(1, t1 - t0)) * (W - P.l - P.r);
  const y = (v: number) => P.t + (1 - v / ymax) * (H - P.t - P.b);
  const line = pts.map((p, i) => `${i ? "L" : "M"}${x(p[0]).toFixed(1)},${y(p[1]).toFixed(1)}`).join("");
  const last = pts[pts.length - 1];
  const fmt = (v: number) => (v >= 100 ? v.toFixed(0) : v.toFixed(1));
  return (
    <figure className="series-chart">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`${s.metric}: ${fmt(s.value)}, usually ${fmt(s.median)}`}>
        <rect x={P.l} y={y(s.upper)} width={W - P.l - P.r} height={Math.max(0, y(0) - y(s.upper))} className="band" />
        <line x1={P.l} x2={W - P.r} y1={y(s.median)} y2={y(s.median)} className="median" />
        <path d={line} className="line" />
        <circle cx={x(last[0])} cy={y(last[1])} r={4} className="hot" />
        <text x={P.l - 6} y={y(ymax / 1.1) + 4} textAnchor="end">
          {fmt(ymax / 1.1)}
        </text>
        <text x={P.l - 6} y={y(0)} textAnchor="end">
          0
        </text>
        <text x={P.l} y={H - 4}>
          {new Date(t0).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
        </text>
        <text x={W - P.r} y={H - 4} textAnchor="end">
          {new Date(t1).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
        </text>
      </svg>
      <figcaption className="muted">
        <b className="hot-text">{fmt(s.value)}</b> {s.metric} · usually {fmt(s.median)} · shaded: normal range (up to {fmt(s.upper)})
      </figcaption>
    </figure>
  );
}

// ------------------------------------------------------------------ patterns

function Template({ t }: { t: string }) {
  const parts = t.split("<*>");
  return (
    <span className="mono tpl">
      {parts.map((p, i) => (
        <Fragment key={i}>
          {i > 0 && <span className="ph">∗</span>}
          {p}
        </Fragment>
      ))}
    </span>
  );
}

type Sort = "count" | "new" | "rising";

export function Patterns() {
  const [stream, setStream] = usePref("logs.stream", "default");
  const [preset, setPreset] = usePref<Preset>("patterns.range", "1h");
  const [q, setQ] = useState("");
  const [applied, setApplied] = useState("");
  const [sort, setSort] = useState<Sort>("count");
  const [service, setService] = useState("");
  const range = useMemo(() => rangeFor(preset), [preset, applied, stream]); // eslint-disable-line react-hooks/exhaustive-deps
  const { data, error, loading } = useAsync(() => api.patterns({ stream, q: applied, ...range }), [range]);

  const services = useMemo(() => [...new Set((data?.patterns ?? []).map((p) => p.service))].sort(), [data]);
  const isNew = (p: LogPattern) => p.first_seen !== null && p.first_seen >= range.start;
  const growth = (p: LogPattern) => (p.prev_count ? p.count / p.prev_count : p.count ? Infinity : 1);
  const rows = (data?.patterns ?? [])
    .filter((p) => !service || p.service === service)
    .filter((p) => sort !== "new" || isNew(p))
    .sort((a, b) => (sort === "rising" ? growth(b) - growth(a) || b.count - a.count : b.count - a.count));
  const max = Math.max(1, ...rows.map((r) => r.count));

  return (
    <div className="page">
      <header className="bar">
        <h1>Patterns</h1>
        <StreamSelect type="logs" value={stream} onChange={setStream} />
        <TimePicker value={preset} onChange={setPreset} />
        <SearchBox value={q} onChange={setQ} onSubmit={() => setApplied(q.trim())} placeholder="Filter logs first, e.g. level:error service:payments" />
      </header>
      <div className="bar sub">
        <div className="seg" role="group" aria-label="Sort patterns">
          {(
            [
              ["count", "Most frequent"],
              ["new", "New in range"],
              ["rising", "Rising"],
            ] as [Sort, string][]
          ).map(([k, l]) => (
            <button key={k} className={sort === k ? "on" : ""} onClick={() => setSort(k)}>
              {l}
            </button>
          ))}
        </div>
        <label className="field">
          <span>Service</span>
          <select value={service} onChange={(e) => setService(e.target.value)}>
            <option value="">All</option>
            {services.map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
        </label>
        {data && (
          <span className="muted">
            {fmtNum(data.total, 0)} logs in {fmtNum(data.patterns.length, 0)} patterns
            {loading ? " · loading…" : ""}
          </span>
        )}
      </div>
      <ErrorNote error={error} />
      <section className="panel flush">
        {rows.length > 0 ? (
          <div className="scroll-x tall">
            <table className="grid">
              <thead>
                <tr>
                  <th className="num">Count</th>
                  <th>Change</th>
                  <th title="The most severe level seen for this pattern">Max level</th>
                  <th>Service</th>
                  <th>Pattern</th>
                  <th>Last seen</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((p) => {
                  const g = growth(p);
                  const logs = `/logs?${new URLSearchParams({ q: `pattern:${p.id}`, stream, range: preset })}`;
                  return (
                    <tr key={p.id}>
                      <td className="num count-cell">
                        <span className="count-bar" style={{ width: `${(p.count / max) * 100}%` }} />
                        <span>{fmtNum(p.count, 0)}</span>
                      </td>
                      <td className="nowrap">
                        {isNew(p) ? (
                          <span className="pill warn">new</span>
                        ) : g === Infinity ? (
                          <span className="pill">returned</span>
                        ) : g >= 1.5 ? (
                          <span className="up">▲ {g >= 10 ? `${fmtNum(g, 0)}×` : `${fmtNum((g - 1) * 100, 0)}%`}</span>
                        ) : g <= 0.67 ? (
                          <span className="down">▼ {fmtNum((1 - g) * 100, 0)}%</span>
                        ) : (
                          <span className="muted">–</span>
                        )}
                      </td>
                      <td>
                        <span className={`lvl ${levelClass(p.level)}`}>{p.level || "–"}</span>
                      </td>
                      <td className="nowrap">{p.service}</td>
                      <td className="tpl-cell">
                        <Link to={logs} title={`Example: ${p.example}`}>
                          <Template t={p.template} />
                        </Link>
                      </td>
                      <td className="nowrap muted" title={fmtTime(p.last_ms)}>
                        {ago(p.last_ms)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          data && (
            <Empty>
              {sort === "new"
                ? "No patterns first seen in this range."
                : "No patterns yet. Tracelume groups log lines into patterns as they arrive, so logs sent before this feature existed are not grouped."}
            </Empty>
          )
        )}
      </section>
    </div>
  );
}

// ------------------------------------------------------------------ hunts

const KIND_LABEL = { query: "Query", sql: "SQL", ai: "AI" } as const;

function RunStatus({ r }: { r: HuntRun | null }) {
  if (!r) return <span className="muted">never</span>;
  if (r.status === "error")
    return (
      <span className="pill bad" title={r.error}>
        failed
      </span>
    );
  return (
    <span>
      <span className="muted">{ago(r.finished_at)} · </span>
      {r.results === 0 ? "nothing found" : `${r.results} result${r.results === 1 ? "" : "s"}`}
      {r.findings_opened > 0 && <span className="pill warn">{r.findings_opened} new</span>}
    </span>
  );
}

export function Hunts() {
  const { data, error, reload } = useAsync(() => api.hunts(), []);
  const [open, setOpen] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    const anyRunning = data?.hunts.some((h) => h.running);
    const t = setInterval(reload, anyRunning ? 2000 : 15000);
    return () => clearInterval(t);
  }, [reload, data]);

  const run = (id: string) => {
    setErr(null);
    api
      .runHunt(id)
      .then(() => setTimeout(reload, 400))
      .catch((e: Error) => setErr(e.message));
  };

  const hunts = data?.hunts ?? [];
  return (
    <div className="page">
      <header className="bar">
        <h1>Hunts</h1>
        <span className="muted">
          Scheduled searches over longer windows than rules can watch. Define them under <code>hunts:</code> in a rule file.
        </span>
      </header>
      <ErrorNote error={error ?? err} />
      <section className="panel flush">
        {hunts.length > 0 ? (
          <div className="scroll-x">
            <table className="grid">
              <thead>
                <tr>
                  <th>Hunt</th>
                  <th>Type</th>
                  <th>Severity</th>
                  <th>Schedule</th>
                  <th>Last run</th>
                  <th>Next run</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {hunts.map((h) => (
                  <Fragment key={h.id}>
                    <tr className={h.enabled ? "" : "disabled"}>
                      <td>
                        <button className="linkish strong" onClick={() => setOpen(open === h.id ? null : h.id)} aria-expanded={open === h.id}>
                          {h.name}
                        </button>
                        <div className="muted small clamp2" title={h.description}>
                          {h.description}
                        </div>
                      </td>
                      <td>
                        <span className={`pill kind-${h.kind}`}>{KIND_LABEL[h.kind]}</span>
                      </td>
                      <td>
                        <SevPill s={h.severity} />
                      </td>
                      <td className="nowrap">
                        every {h.every}
                        {h.lookback !== h.every && <span className="muted"> · looks back {h.lookback}</span>}
                      </td>
                      <td className="nowrap">{h.running ? <span className="ai-busy">running…</span> : <RunStatus r={h.last_run} />}</td>
                      <td className="nowrap muted">
                        {!h.enabled ? "off" : h.next_run ? (h.next_run <= Date.now() ? "due" : `in ${until(h.next_run)}`) : "–"}
                      </td>
                      <td className="nowrap">
                        <button
                          className="mini"
                          disabled={h.running || (h.kind === "ai" && !data?.agent_enabled)}
                          title={h.kind === "ai" && !data?.agent_enabled ? "Needs the AI agent (ANTHROPIC_API_KEY)" : undefined}
                          onClick={() => run(h.id)}
                        >
                          Run now
                        </button>{" "}
                        <Link className="mini btn" to={`/findings?rule=${encodeURIComponent(h.id)}`}>
                          Findings
                        </Link>
                      </td>
                    </tr>
                    {open === h.id && (
                      <tr className="detail-row">
                        <td colSpan={7}>
                          <HuntDetail h={h} />
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          data && <Empty>No hunts defined.</Empty>
        )}
      </section>
    </div>
  );
}

function until(t: number) {
  const s = Math.max(0, Math.round((t - Date.now()) / 1000));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.round(s / 60)}m`;
  return `${Math.round(s / 3600)}h`;
}

function HuntDetail({ h }: { h: Hunt }) {
  const { data, error } = useAsync(() => api.huntRuns(h.id), [h.id, h.last_run?.started_at]);
  return (
    <div className="hunt-detail">
      <div className="attrs-title">{h.kind === "ai" ? "Brief for Claude" : h.kind === "sql" ? "SQL" : "Query"}</div>
      <pre className="mono code-block">
        {h.ai ?? h.sql ?? h.query}
        {h.kind === "query" && h.group_by.length > 0 && `\n\ngrouped by ${h.group_by.join(", ")} · at least ${h.threshold} events per group`}
      </pre>
      <div className="muted">{h.description}</div>
      {h.mitre.length > 0 && <div className="muted small">MITRE {h.mitre.join(", ")}</div>}
      <div className="attrs-title">Recent runs</div>
      <ErrorNote error={error} />
      {data && data.runs.length === 0 && <div className="muted">No runs yet.</div>}
      {data && data.runs.length > 0 && (
        <table className="grid compact">
          <thead>
            <tr>
              <th>Started</th>
              <th>Trigger</th>
              <th>Result</th>
              <th className="num">Results</th>
              <th className="num">New findings</th>
              <th className="num">Took</th>
              {h.kind === "ai" && <th className="num">Cost</th>}
            </tr>
          </thead>
          <tbody>
            {data.runs.map((r) => (
              <tr key={r.started_at}>
                <td className="nowrap">{fmtTime(r.started_at)}</td>
                <td className="muted">{r.trigger}</td>
                <td>
                  {r.status === "ok" ? <span className="pill ok">ok</span> : <span className="pill bad">failed</span>}{" "}
                  <span className="muted">{r.error || r.summary}</span>
                </td>
                <td className="num">{r.results}</td>
                <td className="num">{r.findings_opened}</td>
                <td className="num">{fmtNum((r.finished_at - r.started_at) / 1000, 1)}s</td>
                {h.kind === "ai" && <td className="num">${r.cost_usd.toFixed(3)}</td>}
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
