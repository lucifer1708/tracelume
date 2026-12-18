import { useEffect, useState } from "react";
import { Link, useLocation, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { api, type Finding, type FindingStatus, type RuleInfo, type Severity } from "../api";
import { AttrTable, Empty, ErrorNote } from "../components/controls";
import { fmtNum, fmtTime, PRESETS, useAsync, usePref } from "../util";
import { TriageCard, TriageTag } from "./Agent";
import { FindingActions, useCan } from "./Account";
import { SeriesChart } from "./Insights";
import type { SeriesSample } from "../api";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
const STATUS_TABS: { key: string; label: string }[] = [
  { key: "open", label: "Open" },
  { key: "acknowledged", label: "Acknowledged" },
  { key: "resolved", label: "Resolved" },
  { key: "false_positive", label: "False positive" },
  { key: "", label: "All" },
];
const STATUS_LABEL: Record<FindingStatus, string> = {
  open: "Open",
  acknowledged: "Acknowledged",
  resolved: "Resolved",
  false_positive: "False positive",
};

export function ago(ms: number): string {
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

export function SevPill({ s }: { s: Severity | string }) {
  return <span className={`pill sev sev-${s}`}>{s}</span>;
}

function mitreUrl(t: string) {
  return `https://attack.mitre.org/techniques/${t.replace(".", "/")}/`;
}

/** Log search link covering the finding's time span. */
function logsLink(f: Finding) {
  const age = Date.now() - f.first_seen + 60_000;
  const preset = PRESETS.find((p) => p.ms >= age) ?? PRESETS[PRESETS.length - 1];
  const p = new URLSearchParams({ q: f.query, stream: f.stream, range: preset.label });
  return `/logs?${p}`;
}

function useTick(ms: number) {
  const [n, setN] = useState(0);
  useEffect(() => {
    const t = setInterval(() => setN((x) => x + 1), ms);
    return () => clearInterval(t);
  }, [ms]);
  return n;
}

export function Findings() {
  const { id } = useParams();
  const nav = useNavigate();
  const { search } = useLocation();
  const [params, setParams] = useSearchParams();
  const rule = params.get("rule") ?? "";
  const [status, setStatus] = usePref("findings.status", "open");
  const [sevs, setSevs] = usePref<Severity[]>("findings.sev", []);
  const [q, setQ] = useState("");
  const [applied, setApplied] = useState("");
  const tick = useTick(10_000);
  const { data, error, reload } = useAsync(
    () => api.findings({ status, severity: sevs.join(","), q: applied, rule, limit: 500 }),
    [status, sevs.join(","), applied, rule, tick],
  );
  const list = data?.findings ?? [];

  const toggleSev = (s: Severity) => setSevs(sevs.includes(s) ? sevs.filter((x) => x !== s) : [...sevs, s]);

  return (
    <div className="page">
      <header className="toolbar sub">
        <h1>Findings</h1>
        <div className="seg">
          {STATUS_TABS.map((t) => (
            <button key={t.key} className={status === t.key ? "on" : ""} onClick={() => setStatus(t.key)}>
              {t.label}
            </button>
          ))}
        </div>
        <div className="chips">
          {SEVERITIES.map((s) => (
            <button key={s} className={`chip sev-chip sev-${s} ${sevs.includes(s) ? "on" : ""}`} onClick={() => toggleSev(s)}>
              {s}
            </button>
          ))}
        </div>
        {rule && (
          <button className="chip on" onClick={() => setParams({})} title="Clear rule filter">
            rule: {rule} ✕
          </button>
        )}
        <form
          className="search"
          onSubmit={(e) => {
            e.preventDefault();
            setApplied(q.trim());
          }}
        >
          <svg viewBox="0 0 24 24" aria-hidden>
            <circle cx="11" cy="11" r="6.5" fill="none" stroke="currentColor" strokeWidth="2" />
            <path d="M16 16l4 4" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
          </svg>
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search titles, IPs, users…" aria-label="Search findings" />
        </form>
      </header>
      <ErrorNote error={error} />
      <div className={id ? "trace-layout findings-layout" : ""}>
        <section className="panel flush">
          {list.length > 0 ? (
            <div className="scroll-x tall">
              <table className="grid clickable">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Finding</th>
                    <th>Rule</th>
                    <th className="num">Events</th>
                    <th>Last seen</th>
                    <th>AI</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {list.map((f) => (
                    <tr key={f.id} className={f.id === id ? "on" : ""} onClick={() => nav(`/findings/${f.id}${search}`)}>
                      <td>
                        <SevPill s={f.severity} />
                      </td>
                      <td className="finding-title">{f.title}</td>
                      <td className="muted nowrap">{f.rule_name}</td>
                      <td className="num">{fmtNum(f.count, 0)}</td>
                      <td className="nowrap muted" title={fmtTime(f.last_seen)}>
                        {ago(f.last_seen)}
                      </td>
                      <td className="nowrap">
                        <TriageTag t={f.triage} />
                      </td>
                      <td className="nowrap">
                        <span className={`pill st-${f.status}`}>{STATUS_LABEL[f.status] ?? f.status}</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            data && (
              <Empty>
                {status === "open" ? "No open findings. Detection rules run on every log as it arrives." : "No findings match."}
              </Empty>
            )
          )}
        </section>
        {id && <FindingDetail id={id} onChange={reload} onClose={() => nav(`/findings${search}`)} />}
      </div>
    </div>
  );
}

function FindingDetail({ id, onChange, onClose }: { id: string; onChange: () => void; onClose: () => void }) {
  const { data: f, error, reload } = useAsync(() => api.finding(id), [id]);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [openSample, setOpenSample] = useState<number | null>(0);

  useEffect(() => {
    setNote(f?.note ?? "");
  }, [f?.id, f?.note]);

  const set = (s: FindingStatus) => {
    setBusy(true);
    setErr(null);
    api
      .setFindingStatus(id, s, note)
      .then(() => {
        reload();
        onChange();
        window.dispatchEvent(new Event("tracelume:findings-changed"));
      })
      .catch((e: Error) => setErr(e.message))
      .finally(() => setBusy(false));
  };

  if (error) return <ErrorNote error={error} />;
  if (!f) return <section className="panel span-detail muted">Loading…</section>;

  const entity = Object.fromEntries(Object.entries(f.entity).map(([k, v]) => [k.replace(/\|/g, " / "), v || "–"]));
  return (
    <section className="panel span-detail finding-detail">
      <div className="panel-head">
        <div className="chips">
          <SevPill s={f.severity} />
          <span className={`pill st-${f.status}`}>{STATUS_LABEL[f.status]}</span>
        </div>
        <button className="mini" onClick={onClose} aria-label="Close details">
          ✕
        </button>
      </div>
      <h2>{f.title}</h2>
      <div className="muted">{f.description}</div>
      {(f.samples[0] as unknown as SeriesSample | undefined)?.kind === "series" && (
        <SeriesChart s={f.samples[0] as unknown as SeriesSample} />
      )}
      <TriageCard findingId={f.id} />
      <FindingActions findingId={f.id} />
      <div className="kv">
        <span>Rule</span>
        <b>
          {f.rule_name} <span className="muted mono">{f.rule_id}</span>
        </b>
        {f.mitre.length > 0 && (
          <>
            <span>MITRE</span>
            <b>
              {f.mitre.map((t, i) => (
                <span key={t}>
                  {i > 0 && ", "}
                  <a href={mitreUrl(t)} target="_blank" rel="noreferrer">
                    {t}
                  </a>
                </span>
              ))}
            </b>
          </>
        )}
        <span>Events</span>
        <b>{fmtNum(f.count, 0)}</b>
        <span>First seen</span>
        <b>{fmtTime(f.first_seen)}</b>
        <span>Last seen</span>
        <b>
          {fmtTime(f.last_seen)} <span className="muted">({ago(f.last_seen)})</span>
        </b>
        <span>Stream</span>
        <b className="mono">{f.stream}</b>
      </div>
      <AttrTable title="Entity" attrs={entity} />
      {f.distinct_field && (
        <div>
          <div className="attrs-title">
            {f.distinct_count} distinct {f.distinct_field}
          </div>
          <div className="chips">
            {f.distinct_values.map((v) => (
              <span key={v} className="pill mono">
                {v}
              </span>
            ))}
            {f.distinct_count > f.distinct_values.length && <span className="muted">…</span>}
          </div>
        </div>
      )}
      <div className="detail-actions">
        <Link className="btn" to={logsLink(f)}>
          Show matching logs
        </Link>
      </div>
      <div>
        <div className="attrs-title">Triage</div>
        <textarea
          className="note"
          rows={2}
          value={note}
          onChange={(e) => setNote(e.target.value)}
          placeholder="Note (saved with the status change)"
        />
        <div className="detail-actions">
          {f.status !== "acknowledged" && f.status !== "resolved" && (
            <button className="btn" disabled={busy} onClick={() => set("acknowledged")}>
              Acknowledge
            </button>
          )}
          {f.status !== "resolved" && (
            <button className="primary" disabled={busy} onClick={() => set("resolved")}>
              Resolve
            </button>
          )}
          {f.status !== "false_positive" && (
            <button className="btn" disabled={busy} onClick={() => set("false_positive")}>
              False positive
            </button>
          )}
          {(f.status === "resolved" || f.status === "false_positive") && (
            <button className="btn" disabled={busy} onClick={() => set("open")}>
              Reopen
            </button>
          )}
        </div>
        <ErrorNote error={err} />
      </div>
      <div>
        <div className="attrs-title">Sample events ({f.samples.length})</div>
        <div className="trace-logs">
          {f.samples.map((s, i) => (
            <div key={i} className="sample">
              <button className="mini-log sample-line" onClick={() => setOpenSample(openSample === i ? null : i)}>
                <span className="mono muted">{new Date(s.time_ms).toLocaleTimeString()}</span>
                <span className="svc">{s.service}</span>
                <span className="mono body-clip">{s.body}</span>
              </button>
              {openSample === i && <AttrTable title="Attributes" attrs={s.attributes} />}
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}

function logic(r: RuleInfo) {
  const by = r.group_by.length ? ` per ${r.group_by.map((g) => g.replace(/\|/g, "/")).join(" + ")}` : "";
  if (r.type === "sequence") {
    const then = Object.entries(r.then ?? {})
      .map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : String(v)}`)
      .join(", ");
    return `≥${r.threshold} matches, then ${then}, within ${r.window}${by}`;
  }
  if (r.distinct) return `≥${r.threshold} distinct ${r.distinct} within ${r.window}${by}`;
  if (r.threshold === 1) return `any match${by}`;
  return `≥${r.threshold} events within ${r.window}${by}`;
}

export function Rules() {
  const tick = useTick(10_000);
  const { data, error, reload } = useAsync(() => api.rules(), [tick]);
  const isAdmin = useCan("admin");
  const [toggling, setToggling] = useState("");
  const [toggleErr, setToggleErr] = useState<string | null>(null);

  const toggle = (r: RuleInfo) => {
    setToggling(r.id);
    setToggleErr(null);
    api
      .saveRule(r.id, { enabled: !r.enabled })
      .then(reload)
      .catch((e: Error) => setToggleErr(e.message))
      .finally(() => setToggling(""));
  };
  const [testMsg, setTestMsg] = useState<Record<string, string>>({});

  const test = (name: string) => {
    setTestMsg((m) => ({ ...m, [name]: "Sending…" }));
    api
      .testAlert(name)
      .then(() => setTestMsg((m) => ({ ...m, [name]: "Delivered" })))
      .catch((e: Error) => setTestMsg((m) => ({ ...m, [name]: `Failed: ${e.message}` })));
  };

  return (
    <div className="page">
      <header className="toolbar sub">
        <h1>Detection rules</h1>
        {data && (
          <span className="muted">
            {fmtNum(data.stats.events, 1)} events checked · {fmtNum(data.stats.hits, 1)} matches
            {data.stats.hits_dropped > 0 && <span className="text-err"> · {fmtNum(data.stats.hits_dropped)} dropped (engine overloaded)</span>}
            {" · "}loaded from {data.sources.join(", ")}
          </span>
        )}
        <span className="grow" />
        <Link className="btn" to="/rules/import">
          Import Sigma rules
        </Link>
        <Link className="primary" to="/rules/lab">
          New rule
        </Link>
      </header>
      <ErrorNote error={error ?? toggleErr} />
      {data && data.problems.length > 0 && <ErrorNote error={`Saved rules that could not be loaded:\n${data.problems.join("\n")}`} />}
      <section className="panel flush">
        <div className="scroll-x tall">
          <table className="grid">
            <thead>
              <tr>
                <th>Rule</th>
                <th>Severity</th>
                <th>Logic</th>
                <th>MITRE</th>
                <th className="num">Matches</th>
                <th className="num">Fired</th>
                <th>Last fired</th>
                <th>On</th>
              </tr>
            </thead>
            <tbody>
              {(data?.rules ?? []).map((r) => (
                <tr key={r.id} className={r.enabled ? "" : "disabled"}>
                  <td title={r.description}>
                    <Link to={`/rules/lab?rule=${encodeURIComponent(r.id)}`}>{r.name}</Link>
                    <div className="mono muted">
                      {r.id}
                      {r.saved && " · saved here"}
                      {!r.enabled && " · disabled"}
                    </div>
                  </td>
                  <td>
                    <SevPill s={r.severity} />
                  </td>
                  <td className="muted">{logic(r)}</td>
                  <td className="mono nowrap">{r.mitre.join(", ")}</td>
                  <td className="num">{fmtNum(r.matched, 1)}</td>
                  <td className="num">
                    {r.fired > 0 ? <Link to={`/findings?rule=${r.id}`}>{fmtNum(r.fired, 0)}</Link> : 0}
                  </td>
                  <td className="muted nowrap">{r.last_fired_ms ? ago(r.last_fired_ms) : "–"}</td>
                  <td>
                    <input
                      type="checkbox"
                      checked={r.enabled}
                      disabled={!isAdmin || toggling === r.id}
                      onChange={() => toggle(r)}
                      aria-label={`${r.name} on`}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Alert destinations</h2>
          <span className="muted">Configured in rule files or with TRACELUME_SLACK_WEBHOOK_URL / TRACELUME_ALERT_WEBHOOK_URL</span>
        </div>
        {data && data.destinations.length === 0 ? (
          <div className="muted">No destinations configured, so findings only appear here.</div>
        ) : (
          <table className="grid">
            <thead>
              <tr>
                <th>Name</th>
                <th>Type</th>
                <th>Min severity</th>
                <th className="num">Sent</th>
                <th className="num">Failed</th>
                <th className="num">Rate-limited</th>
                <th>Last error</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {(data?.destinations ?? []).map((d) => (
                <tr key={d.name}>
                  <td>{d.name}</td>
                  <td>{d.type}</td>
                  <td>
                    <SevPill s={d.min_severity} />
                  </td>
                  <td className="num">{d.sent}</td>
                  <td className="num">{d.failed}</td>
                  <td className="num">{d.dropped}</td>
                  <td className="mono text-err">{d.last_error ?? ""}</td>
                  <td className="nowrap">
                    <button className="btn" onClick={() => test(d.name)}>
                      Send test
                    </button>{" "}
                    <span className="muted">{testMsg[d.name]}</span>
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

/** Sidebar badge: number of open findings, worst severity colours it. */
export function OpenBadge() {
  const tick = useTick(15_000);
  const { data, reload } = useAsync(() => api.findingSummary(), [tick]);
  useEffect(() => {
    window.addEventListener("tracelume:findings-changed", reload);
    return () => window.removeEventListener("tracelume:findings-changed", reload);
  }, [reload]);
  const bySev = data?.open_by_severity ?? {};
  const n = Object.values(bySev).reduce((a, b) => a + b, 0);
  if (!n) return null;
  const worst = SEVERITIES.find((s) => bySev[s]) ?? "info";
  return <span className={`badge sev-${worst}`}>{n > 99 ? "99+" : n}</span>;
}
