import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, type LogHit } from "../api";
import { LogHistogram } from "../components/charts";
import { AttrTable, Empty, ErrorNote, SearchBox, StreamSelect, TimePicker } from "../components/controls";
import { fmtDate, fmtNs, fmtNum, levelClass, PRESETS, quoteVal, rangeFor, usePref, type Preset } from "../util";

const PAGE = 100;

export default function Logs() {
  const [params, setParams] = useSearchParams();
  const [stream, setStream] = usePref("logs.stream", "default");
  const [preset, setPreset] = usePref<Preset>("logs.range", "15m");
  const [q, setQ] = useState(params.get("q") ?? "");
  const [applied, setApplied] = useState(q);
  const [hits, setHits] = useState<LogHit[]>([]);
  const [total, setTotal] = useState(0);
  const [took, setTook] = useState(0);
  const [hist, setHist] = useState<{ step_s: number; buckets: { t: number; level: string; c: number }[] } | null>(null);
  const [fields, setFields] = useState<Awaited<ReturnType<typeof api.fields>> | null>(null);
  const [range, setRange] = useState(() => rangeFor(preset));
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [open, setOpen] = useState<number | null>(null);
  const [live, setLive] = useState(false);
  const seq = useRef(0);

  // Deep links (e.g. from a finding) may pick the stream and time range.
  useEffect(() => {
    const st = params.get("stream");
    const rg = params.get("range");
    if (st) setStream(st);
    if (rg && PRESETS.some((p) => p.label === rg)) setPreset(rg as Preset);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const run = useCallback(
    (query: string, offset = 0) => {
      const r = rangeFor(preset);
      const id = ++seq.current;
      setRange(r);
      setApplied(query);
      setLoading(true);
      setError(null);
      const body = { stream, q: query, ...r };
      Promise.all([
        api.searchLogs({ ...body, limit: PAGE, offset }),
        offset === 0 ? api.histogram(body) : Promise.resolve(null),
        offset === 0 ? api.fields(body) : Promise.resolve(null),
      ])
        .then(([s, h, f]) => {
          if (id !== seq.current) return;
          setHits((prev) => (offset ? [...prev, ...s.hits] : s.hits));
          setTotal(s.total);
          setTook(s.took_ms);
          if (h) setHist(h);
          if (f) setFields(f);
          if (!offset) setOpen(null);
        })
        .catch((e: Error) => id === seq.current && setError(e.message))
        .finally(() => id === seq.current && setLoading(false));
    },
    [stream, preset],
  );

  useEffect(() => {
    run(applied);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [stream, preset]);

  // Live tail: SSE stream of new rows matching the applied query.
  useEffect(() => {
    if (!live) return;
    const es = new EventSource(api.tailUrl(stream, applied));
    es.onmessage = (ev) => {
      const row = JSON.parse(ev.data) as LogHit;
      setHits((prev) => [row, ...prev].slice(0, 1000));
      setTotal((t) => t + 1);
    };
    es.addEventListener("error", (ev) => {
      const data = (ev as MessageEvent).data;
      if (data) setError(String(data));
    });
    return () => es.close();
  }, [live, stream, applied]);

  const submit = (query = q) => {
    setParams(query ? { q: query } : {}, { replace: true });
    setQ(query);
    run(query);
  };
  const addFilter = (k: string, v: string) => submit(`${q.trim()} ${k}:${quoteVal(v)}`.trim());

  return (
    <div className="page logs-page">
      <header className="toolbar">
        <StreamSelect type="logs" value={stream} onChange={setStream} />
        <SearchBox
          value={q}
          onChange={setQ}
          onSubmit={() => submit()}
          placeholder='level:error service:auth-api "login failed" -healthcheck http.response.status_code>=500'
        />
        <TimePicker value={preset} onChange={setPreset} />
        <label className="toggle">
          <input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} />
          <span>Live</span>
        </label>
      </header>
      <ErrorNote error={error} />

      <div className="logs-body">
        <aside className="facets">
          <Facet title="Level" items={fields?.level ?? []} onPick={(v) => addFilter("level", v)} />
          <Facet title="Service" items={fields?.service ?? []} onPick={(v) => addFilter("service", v)} />
          <div className="facet">
            <div className="facet-title">Attributes</div>
            {(fields?.attributes ?? []).slice(0, 40).map((a) => (
              <button key={a.key} className="facet-row" onClick={() => submit(`${q.trim()} has:${a.key}`.trim())}>
                <span className="mono">{a.key}</span>
                <span className="count">{fmtNum(a.c)}</span>
              </button>
            ))}
          </div>
        </aside>

        <section className="results">
          {hist && <LogHistogram buckets={hist.buckets} step={hist.step_s} start={range.start} end={range.end} />}
          <div className="result-meta">
            <span>
              <b>{fmtNum(total)}</b> matching logs
            </span>
            <span className="muted">{loading ? "loading…" : `${took.toFixed(0)} ms`}</span>
          </div>
          {!loading && hits.length === 0 ? (
            <Empty>No logs in this range. Widen the time range or send data to OTLP on :4317 / :5080.</Empty>
          ) : (
            <div className="log-list">
              {hits.map((h, i) => (
                <div key={`${h.ts_ns}-${i}`} className={`log-row ${open === i ? "open" : ""}`}>
                  <button className="log-line" onClick={() => setOpen(open === i ? null : i)}>
                    <span className="ts mono" title={h.time + " UTC"}>
                      <span className="muted">{fmtDate(h.ts_ns)}</span> {fmtNs(h.ts_ns)}
                    </span>
                    <span className={`lv ${levelClass(h.severity_text)}`}>{h.severity_text}</span>
                    <span className="svc">{h.service}</span>
                    <span className="body mono">{h.body}</span>
                  </button>
                  {open === i && (
                    <div className="log-detail">
                      <div className="detail-actions">
                        {h.trace_id && (
                          <Link className="btn" to={`/traces/${h.trace_id}`}>
                            View trace
                          </Link>
                        )}
                        <button className="btn" onClick={() => navigator.clipboard?.writeText(JSON.stringify(h, null, 2))}>
                          Copy JSON
                        </button>
                      </div>
                      <pre className="body-full mono">{h.body}</pre>
                      <AttrTable title="Attributes" attrs={h.attributes} onFilter={addFilter} />
                      <AttrTable title="Resource" attrs={h.resource_attributes} onFilter={addFilter} />
                    </div>
                  )}
                </div>
              ))}
              {hits.length < total && !live && (
                <button className="btn more" disabled={loading} onClick={() => run(applied, hits.length)}>
                  Load more
                </button>
              )}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

function Facet({ title, items, onPick }: { title: string; items: { value: string; c: number }[]; onPick: (v: string) => void }) {
  const max = Math.max(1, ...items.map((i) => i.c));
  return (
    <div className="facet">
      <div className="facet-title">{title}</div>
      {items.map((it) => (
        <button key={it.value} className="facet-row" onClick={() => onPick(it.value)}>
          <span className="facet-bar" style={{ width: `${(it.c / max) * 100}%` }} />
          <span className={title === "Level" ? `lv ${levelClass(it.value)}` : ""}>{it.value || "∅"}</span>
          <span className="count">{fmtNum(it.c)}</span>
        </button>
      ))}
    </div>
  );
}
