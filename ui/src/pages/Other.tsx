import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, type Stream } from "../api";
import { Empty, ErrorNote, StreamSelect, TimePicker } from "../components/controls";
import { fmtDur, fmtNum, rangeFor, useAsync, usePref, type Preset } from "../util";

export function Services() {
  const [stream, setStream] = usePref("traces.stream", "default");
  const [preset, setPreset] = usePref<Preset>("services.range", "15m");
  const { data, error, loading } = useAsync(() => api.services(stream, rangeFor(preset)), [stream, preset]);
  const rows = data?.services ?? [];
  return (
    <div className="page">
      <header className="toolbar">
        <StreamSelect type="traces" value={stream} onChange={setStream} />
        <div className="grow" />
        <TimePicker value={preset} onChange={setPreset} />
      </header>
      <ErrorNote error={error} />
      <div className="cards">
        {rows.map((s) => (
          <div key={s.service} className="card">
            <div className="card-head">
              <Link to={`/logs?q=${encodeURIComponent(`service:${s.service}`)}`}>{s.service}</Link>
              <span className={`pill ${s.error_rate > 0.05 ? "bad" : s.error_rate > 0.01 ? "warn" : "ok"}`}>
                {(s.error_rate * 100).toFixed(1)}% errors
              </span>
            </div>
            <div className="stats">
              <Stat label="Requests/s" value={fmtNum(s.rps, 2)} />
              <Stat label="p50" value={fmtDur(s.p50_ms)} />
              <Stat label="p95" value={fmtDur(s.p95_ms)} />
              <Stat label="p99" value={fmtDur(s.p99_ms)} />
            </div>
            <div className="card-foot muted">
              {fmtNum(s.requests)} requests · {fmtNum(s.errors)} errors ·{" "}
              <Link to="/traces">traces</Link>
            </div>
          </div>
        ))}
      </div>
      {!loading && rows.length === 0 && <Empty>No server spans in this range.</Empty>}
    </div>
  );
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="stat">
      <div className="stat-v">{value}</div>
      <div className="stat-l">{label}</div>
    </div>
  );
}

export function Streams() {
  const { data, error, reload } = useAsync(() => api.streams(), []);
  const [stats, setStats] = useState<Record<string, { rows: number; last: string; services: number }>>({});
  const [editing, setEditing] = useState<string | null>(null);
  const [ret, setRet] = useState("");
  const [saveErr, setSaveErr] = useState<string | null>(null);
  const key = (s: Stream) => `${s.type}/${s.name}`;

  useEffect(() => {
    for (const s of data?.streams ?? []) {
      api
        .streamStats(s.type, s.name)
        .then((st) => setStats((prev) => ({ ...prev, [key(s)]: st })))
        .catch(() => {});
    }
  }, [data]);

  const save = (s: Stream) => {
    const days = Number(ret);
    if (!Number.isInteger(days) || days < 1 || days > 3650) {
      setSaveErr("Retention must be a whole number of days between 1 and 3650");
      return;
    }
    api
      .updateStream(s.type, s.name, { retention_days: days })
      .then(() => {
        setEditing(null);
        setSaveErr(null);
        reload();
      })
      .catch((e: Error) => setSaveErr(e.message));
  };

  return (
    <div className="page">
      <header className="toolbar">
        <h1>Streams</h1>
        <span className="muted">Streams are created automatically on first ingest (header x-tracelume-stream).</span>
      </header>
      <ErrorNote error={error ?? saveErr} />
      <section className="panel flush">
        <table className="grid">
          <thead>
            <tr>
              <th>Type</th>
              <th>Name</th>
              <th className="num">Rows</th>
              <th className="num">Services</th>
              <th>Last event (UTC)</th>
              <th>Retention</th>
            </tr>
          </thead>
          <tbody>
            {(data?.streams ?? []).map((s) => {
              const st = stats[key(s)];
              return (
                <tr key={key(s)}>
                  <td>
                    <span className={`pill type-${s.type}`}>{s.type}</span>
                  </td>
                  <td className="mono">{s.name}</td>
                  <td className="num">{st ? fmtNum(Number(st.rows)) : "…"}</td>
                  <td className="num">{st?.services ?? "…"}</td>
                  <td className="mono muted">{st?.last?.slice(0, 19) ?? "…"}</td>
                  <td>
                    {editing === key(s) ? (
                      <form
                        className="inline-form"
                        onSubmit={(e) => {
                          e.preventDefault();
                          save(s);
                        }}
                      >
                        <input autoFocus value={ret} onChange={(e) => setRet(e.target.value)} inputMode="numeric" />
                        <span className="muted">days</span>
                        <button className="primary" type="submit">
                          Save
                        </button>
                        <button type="button" className="btn" onClick={() => setEditing(null)}>
                          Cancel
                        </button>
                      </form>
                    ) : (
                      <button
                        className="btn"
                        onClick={() => {
                          setEditing(key(s));
                          setRet(String(s.retention_days));
                          setSaveErr(null);
                        }}
                      >
                        {s.retention_days} days
                      </button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </section>
    </div>
  );
}

const SAMPLE = `-- Read-only SQL over tables: logs, metrics, spans, streams
SELECT attributes['source.ip'] AS ip,
       count() AS failures,
       uniqExact(attributes['user.id']) AS users
FROM logs
WHERE attributes['event.name'] = 'auth.login'
  AND attributes['event.outcome'] = 'failure'
  AND timestamp > now() - INTERVAL 1 HOUR
GROUP BY ip
ORDER BY failures DESC
LIMIT 20`;

export function Sql() {
  const [sql, setSql] = usePref("sql.text", SAMPLE);
  const [res, setRes] = useState<Awaited<ReturnType<typeof api.sql>> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const run = () => {
    setLoading(true);
    setError(null);
    api
      .sql(sql)
      .then(setRes)
      .catch((e: Error) => setError(e.message))
      .finally(() => setLoading(false));
  };
  return (
    <div className="page">
      <header className="toolbar">
        <h1>SQL</h1>
        <span className="muted">Read-only, results capped at 1,000 rows. ⌘/Ctrl+Enter to run.</span>
        <div className="grow" />
        <button className="primary" onClick={run} disabled={loading}>
          {loading ? "Running…" : "Run"}
        </button>
      </header>
      <textarea
        className="sql mono"
        value={sql}
        spellCheck={false}
        onChange={(e) => setSql(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
            e.preventDefault();
            run();
          }
        }}
      />
      <ErrorNote error={error} />
      {res && (
        <section className="panel flush">
          <div className="panel-head pad">
            <span>
              <b>{res.rows.length}</b> rows
            </span>
            <span className="muted">
              {fmtNum(res.rows_read)} rows read · {res.took_ms.toFixed(1)} ms
            </span>
          </div>
          <div className="scroll-x">
            <table className="grid">
              <thead>
                <tr>
                  {res.columns.map((c) => (
                    <th key={c.name} title={c.type}>
                      {c.name}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {res.rows.map((r, i) => (
                  <tr key={i}>
                    {res.columns.map((c) => (
                      <td key={c.name} className="mono">
                        {typeof r[c.name] === "object" ? JSON.stringify(r[c.name]) : String(r[c.name])}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
