import { Fragment, useEffect, useRef, useState, type ReactNode } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  api,
  chat,
  type AgentStatus,
  type ChatItem,
  type ChatTurn,
  type Incident,
  type Triage,
  type Verdict,
} from "../api";
import { Empty, ErrorNote } from "../components/controls";
import { fmtTime, useAsync } from "../util";
import { ago, SevPill } from "./Security";

// ------------------------------------------------------------------ shared

let statusP: Promise<AgentStatus> | null = null;
/** Agent status, fetched once per page load. */
export function useAgentStatus(): [AgentStatus | null, () => void] {
  const [s, setS] = useState<AgentStatus | null>(null);
  const [n, setN] = useState(0);
  useEffect(() => {
    statusP ??= api.agentStatus().catch((e) => {
      statusP = null;
      throw e;
    });
    statusP.then(setS).catch(() => setS(null));
  }, [n]);
  const refresh = () => {
    statusP = null;
    setN((x) => x + 1);
  };
  return [s, refresh];
}

const VERDICT_LABEL: Record<Verdict, string> = {
  true_positive: "Malicious",
  benign: "Benign",
  needs_review: "Needs review",
};

export function VerdictPill({ v }: { v: Verdict | "" }) {
  if (!v) return null;
  return <span className={`pill verdict v-${v}`}>{VERDICT_LABEL[v]}</span>;
}

/** Small marker for the findings list. */
export function TriageTag({ t }: { t?: { status: string; verdict: Verdict | "" } }) {
  if (!t) return null;
  if (t.status === "done") return <VerdictPill v={t.verdict} />;
  if (t.status === "error") return <span className="pill muted">AI failed</span>;
  return <span className="pill muted ai-busy">AI…</span>;
}

const TOOL_LABEL: Record<string, string> = {
  search_logs: "Searched logs",
  aggregate_logs: "Grouped logs",
  log_timeline: "Log timeline",
  search_traces: "Searched traces",
  get_trace: "Opened trace",
  list_findings: "Listed findings",
  get_finding: "Opened finding",
  run_sql: "Ran SQL",
  submit_triage: "Recorded verdict",
  log_fields: "Listed fields",
  test_rule: "Tested rule",
  propose_rule: "Proposed rule",
};

function toolSummary(name: string, input: Record<string, unknown>): string {
  const str = (k: string) => (typeof input[k] === "string" ? (input[k] as string) : "");
  switch (name) {
    case "aggregate_logs":
      return `${str("query") || "*"} → by ${str("group_by")}`;
    case "run_sql":
      return str("sql");
    case "get_trace":
      return str("trace_id");
    case "get_finding":
      return str("id");
    case "list_findings":
      return [str("text"), str("status"), str("severity")].filter(Boolean).join(" · ") || "recent";
    case "submit_triage":
      return str("verdict");
    case "test_rule":
    case "propose_rule":
      return str("yaml").match(/^id:\s*(.+)$/m)?.[1] ?? "";
    default:
      return str("query") || "*";
  }
}

export function ToolStep({ name, input, ok, preview }: { name: string; input: Record<string, unknown>; ok: boolean | null; preview: string }) {
  const [open, setOpen] = useState(false);
  return (
    <div className={`tool-step ${ok === false ? "bad" : ""}`}>
      <button className="tool-line" onClick={() => setOpen(!open)} aria-expanded={open}>
        <span className={`dot ${ok === null ? "busy" : ok ? "ok" : "bad"}`} />
        <span className="tool-name">{TOOL_LABEL[name] ?? name}</span>
        <span className="mono muted clip">{toolSummary(name, input)}</span>
        {input.start || input.since ? <span className="muted nowrap">{String(input.start ?? input.since)}</span> : null}
      </button>
      {open && (
        <div className="tool-body">
          <pre className="mono">{JSON.stringify(input, null, 2)}</pre>
          {preview && <pre className="mono muted">{preview}</pre>}
        </div>
      )}
    </div>
  );
}

// ------------------------------------------------------------------ markdown

/** A small, safe Markdown renderer for Claude's answers (no raw HTML). */
export function Markdown({ text }: { text: string }) {
  const lines = text.replace(/\r/g, "").split("\n");
  const out: ReactNode[] = [];
  let i = 0;
  while (i < lines.length) {
    const l = lines[i];
    if (l.startsWith("```")) {
      const body: string[] = [];
      i++;
      while (i < lines.length && !lines[i].startsWith("```")) body.push(lines[i++]);
      i++;
      const code = body.join("\n");
      out.push(<pre key={out.length} className="mono md-code">{code}</pre>);
      if (/^```ya?ml/.test(l) && /^id:/m.test(code) && /^severity:/m.test(code)) {
        out.push(
          <Link key={out.length} className="btn" to="/rules/lab" state={{ yaml: code }}>
            Open in rule lab
          </Link>,
        );
      }
    } else if (/^\s*\|.*\|\s*$/.test(l) && i + 1 < lines.length && /^\s*\|[\s:|-]+\|\s*$/.test(lines[i + 1])) {
      const cells = (s: string) => s.trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
      const head = cells(l);
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length && /^\s*\|.*\|\s*$/.test(lines[i])) rows.push(cells(lines[i++]));
      out.push(
        <div key={out.length} className="scroll-x">
          <table className="grid md-table">
            <thead>
              <tr>{head.map((h, j) => <th key={j}>{inline(h)}</th>)}</tr>
            </thead>
            <tbody>
              {rows.map((r, k) => (
                <tr key={k}>{r.map((c, j) => <td key={j}>{inline(c)}</td>)}</tr>
              ))}
            </tbody>
          </table>
        </div>,
      );
    } else if (/^\s*([-*]|\d+\.)\s+/.test(l)) {
      const ordered = /^\s*\d+\./.test(l);
      const items: string[] = [];
      while (i < lines.length && /^\s*([-*]|\d+\.)\s+/.test(lines[i])) items.push(lines[i++].replace(/^\s*([-*]|\d+\.)\s+/, ""));
      const Tag = ordered ? "ol" : "ul";
      out.push(<Tag key={out.length}>{items.map((t, j) => <li key={j}>{inline(t)}</li>)}</Tag>);
    } else if (/^#{1,4}\s/.test(l)) {
      out.push(<h4 key={out.length}>{inline(l.replace(/^#+\s/, ""))}</h4>);
      i++;
    } else if (!l.trim()) {
      i++;
    } else {
      const para: string[] = [];
      while (i < lines.length && lines[i].trim() && !/^(```|#{1,4}\s|\s*([-*]|\d+\.)\s|\s*\|)/.test(lines[i])) para.push(lines[i++]);
      if (!para.length) para.push(lines[i++]);
      out.push(<p key={out.length}>{inline(para.join(" "))}</p>);
    }
  }
  return <div className="md">{out}</div>;
}

function inline(s: string): ReactNode[] {
  const parts = s.split(/(`[^`]+`|\*\*[^*]+\*\*)/g);
  return parts.map((p, i) =>
    p.startsWith("`") && p.endsWith("`") && p.length > 1 ? (
      <code key={i}>{p.slice(1, -1)}</code>
    ) : p.startsWith("**") && p.endsWith("**") && p.length > 4 ? (
      <b key={i}>{p.slice(2, -2)}</b>
    ) : (
      <Fragment key={i}>{p}</Fragment>
    ),
  );
}

// ------------------------------------------------------------------ triage card

export function TriageCard({ findingId }: { findingId: string }) {
  const [status] = useAgentStatus();
  const [t, setT] = useState<Triage | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [showSteps, setShowSteps] = useState(false);

  useEffect(() => {
    let stop = false;
    let timer: ReturnType<typeof setTimeout>;
    setLoaded(false);
    setT(null);
    const load = () =>
      api
        .triage(findingId)
        .then((r) => {
          if (stop) return;
          setT(r.triage);
          setLoaded(true);
          if (r.triage && (r.triage.status === "queued" || r.triage.status === "running")) timer = setTimeout(load, 1500);
        })
        .catch((e: Error) => !stop && setErr(e.message));
    load();
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, [findingId]);

  const run = (force: boolean) => {
    setErr(null);
    api
      .runTriage(findingId, force)
      .then((r) => {
        setT(r.triage);
        // Resume polling.
        const poll = () =>
          api.triage(findingId).then((x) => {
            setT(x.triage);
            if (x.triage && (x.triage.status === "queued" || x.triage.status === "running")) setTimeout(poll, 1500);
          });
        setTimeout(poll, 800);
      })
      .catch((e: Error) => setErr(e.message));
  };

  if (!loaded && !err) return null;
  const busy = t && (t.status === "queued" || t.status === "running");

  return (
    <div className="ai-card">
      <div className="ai-head">
        <span className="ai-mark" aria-hidden>
          ✦
        </span>
        <b>AI triage</b>
        {t?.status === "done" && (
          <>
            <VerdictPill v={t.verdict} />
            {t.confidence && <span className="muted">{t.confidence} confidence</span>}
          </>
        )}
        {busy && <span className="muted ai-busy">{t!.status === "queued" ? "Queued…" : "Investigating…"}</span>}
      </div>

      {!t && status && !status.enabled && (
        <div className="muted">
          AI triage is off. Set <code>ANTHROPIC_API_KEY</code> on the server to have Claude investigate findings.
        </div>
      )}
      {!t && status?.enabled && (
        <div className="detail-actions">
          <span className="muted">Not investigated yet.</span>
          <button className="btn" onClick={() => run(false)}>
            Investigate with AI
          </button>
        </div>
      )}

      {t?.status === "done" && (
        <>
          <p className="ai-summary">{t.summary}</p>
          {t.evidence.length > 0 && (
            <>
              <div className="attrs-title">Evidence</div>
              <ul className="ai-list">
                {t.evidence.map((e, i) => (
                  <li key={i}>{e}</li>
                ))}
              </ul>
            </>
          )}
          {t.recommended_actions.length > 0 && (
            <>
              <div className="attrs-title">Recommended actions</div>
              <ol className="ai-list">
                {t.recommended_actions.map((e, i) => (
                  <li key={i}>{e}</li>
                ))}
              </ol>
            </>
          )}
          {(t.incident_id || t.related_finding_ids.length > 0) && (
            <div className="chips">
              {t.incident_id && (
                <Link className="btn" to={`/incidents/${t.incident_id}`}>
                  Open incident
                </Link>
              )}
              {t.related_finding_ids.length > 0 && <span className="muted">Related:</span>}
              {t.related_finding_ids.map((r) => (
                <Link key={r} className="pill mono" to={`/findings/${r}`}>
                  {r.slice(0, 8)}
                </Link>
              ))}
            </div>
          )}
        </>
      )}

      {t?.status === "error" && <div className="error">{t.error}</div>}

      {busy && t!.progress.length > 0 && <div className="ai-progress">{t!.progress[t!.progress.length - 1]}</div>}

      {t && t.steps.length > 0 && (
        <div>
          <button className="linkish" onClick={() => setShowSteps(!showSteps)} aria-expanded={showSteps || !!busy}>
            {showSteps || busy ? "Hide" : "Show"} investigation ({t.steps.length} step{t.steps.length === 1 ? "" : "s"})
          </button>
          {(showSteps || busy) && (
            <div className="tool-steps">
              {t.progress.length > 0 && !busy && (
                <div className="muted ai-notes">
                  {t.progress.map((p, i) => (
                    <div key={i}>{p}</div>
                  ))}
                </div>
              )}
              {t.steps.map((s, i) => (
                <ToolStep key={i} name={s.tool} input={s.input} ok={s.preview || s.tool === "submit_triage" ? s.ok : busy ? null : s.ok} preview={s.preview} />
              ))}
            </div>
          )}
        </div>
      )}

      {t && (t.status === "done" || t.status === "error") && (
        <div className="detail-actions ai-foot">
          <span className="muted">
            {t.model} · {ago(t.updated_at)} · ${t.usage.cost_usd.toFixed(3)}
          </span>
          <button className="mini" onClick={() => run(true)}>
            Re-run
          </button>
        </div>
      )}
      <ErrorNote error={err} />
    </div>
  );
}

// ------------------------------------------------------------------ incidents

export function Incidents() {
  const { id } = useParams();
  const nav = useNavigate();
  const [tab, setTab] = useState("open");
  const { data, error, reload } = useAsync(() => api.incidents(tab), [tab]);
  useEffect(() => {
    const t = setInterval(reload, 10000);
    return () => clearInterval(t);
  }, [reload]);
  const list = data?.incidents ?? [];

  return (
    <div className="page">
      <header className="bar">
        <h1>Incidents</h1>
        <div className="seg">
          {[
            ["open", "Open"],
            ["resolved", "Resolved"],
            ["all", "All"],
          ].map(([k, l]) => (
            <button key={k} className={tab === k ? "on" : ""} onClick={() => setTab(k)}>
              {l}
            </button>
          ))}
        </div>
        <span className="muted">Groups of related findings that the AI triage judged malicious or unclear.</span>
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
                    <th>Incident</th>
                    <th className="num">Findings</th>
                    <th>Updated</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {list.map((i) => (
                    <tr key={i.id} className={i.id === id ? "on" : ""} onClick={() => nav(`/incidents/${i.id}`)}>
                      <td>
                        <SevPill s={i.severity} />
                      </td>
                      <td className="finding-title">{i.title}</td>
                      <td className="num">{i.finding_ids.length}</td>
                      <td className="nowrap muted" title={fmtTime(i.updated_at)}>
                        {ago(i.updated_at)}
                      </td>
                      <td>
                        <span className={`pill ${i.status === "open" ? "bad" : "ok"}`}>{i.status}</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            data && (
              <Empty>
                {tab === "open"
                  ? "No open incidents. When AI triage finds an attack, it opens an incident and groups related findings into it."
                  : "No incidents."}
              </Empty>
            )
          )}
        </section>
        {id && <IncidentDetail id={id} onChange={reload} onClose={() => nav("/incidents")} />}
      </div>
    </div>
  );
}

function IncidentDetail({ id, onChange, onClose }: { id: string; onChange: () => void; onClose: () => void }) {
  const { data, error, reload } = useAsync(() => api.incident(id), [id]);
  const [busy, setBusy] = useState(false);
  if (error) return <ErrorNote error={error} />;
  if (!data) return <section className="panel span-detail muted">Loading…</section>;
  const { incident: inc, findings } = data;
  const set = (s: Incident["status"]) => {
    setBusy(true);
    api
      .setIncidentStatus(id, s)
      .then(() => {
        reload();
        onChange();
      })
      .finally(() => setBusy(false));
  };
  return (
    <section className="panel span-detail finding-detail">
      <div className="panel-head">
        <div className="chips">
          <SevPill s={inc.severity} />
          <span className={`pill ${inc.status === "open" ? "bad" : "ok"}`}>{inc.status}</span>
        </div>
        <button className="mini" onClick={onClose} aria-label="Close details">
          ✕
        </button>
      </div>
      <h2>{inc.title}</h2>
      <p className="ai-summary">{inc.summary}</p>
      <div className="kv">
        <span>Opened</span>
        <b>{fmtTime(inc.created_at)}</b>
        <span>Updated</span>
        <b>
          {fmtTime(inc.updated_at)} <span className="muted">({ago(inc.updated_at)})</span>
        </b>
      </div>
      {inc.entities.length > 0 && (
        <div>
          <div className="attrs-title">Involved</div>
          <div className="chips">
            {inc.entities.map((e) => (
              <span key={e} className="pill mono">
                {e.replace(/\|/g, " / ")}
              </span>
            ))}
          </div>
        </div>
      )}
      {inc.recommended_actions.length > 0 && (
        <div>
          <div className="attrs-title">Recommended actions</div>
          <ol className="ai-list">
            {inc.recommended_actions.map((a, i) => (
              <li key={i}>{a}</li>
            ))}
          </ol>
        </div>
      )}
      <div>
        <div className="attrs-title">Findings ({findings.length})</div>
        <div className="incident-findings">
          {findings.map((f) => (
            <Link key={f.id} to={`/findings/${f.id}`} className="incident-finding">
              <div className="chips">
                <SevPill s={f.severity} />
                {f.triage && <VerdictPill v={f.triage.verdict} />}
                <b>{f.title}</b>
                <span className="muted nowrap">{ago(f.last_seen)}</span>
              </div>
              {f.triage?.summary && <div className="muted">{f.triage.summary}</div>}
            </Link>
          ))}
        </div>
      </div>
      <div className="detail-actions">
        {inc.status === "open" ? (
          <button className="primary" disabled={busy} onClick={() => set("resolved")}>
            Resolve incident
          </button>
        ) : (
          <button className="btn" disabled={busy} onClick={() => set("open")}>
            Reopen
          </button>
        )}
      </div>
    </section>
  );
}

// ------------------------------------------------------------------ ask (chat)

const SUGGESTIONS = [
  "Which IPs had the most failed logins in the last hour?",
  "Summarize the open security findings and what they have in common.",
  "Did any account log in successfully right after a burst of failures today?",
  "Which service has the highest error rate in the last 15 minutes, and why?",
];

export function Ask() {
  const { id } = useParams();
  const nav = useNavigate();
  const [status, refreshStatus] = useAgentStatus();
  const convs = useAsync(() => api.conversations(), []);
  const [turns, setTurns] = useState<ChatTurn[]>([]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const streamingId = useRef<string | null>(null);
  const endRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (id && id === streamingId.current) return;
    setErr(null);
    if (!id) {
      setTurns([]);
      return;
    }
    api
      .conversation(id)
      .then((c) => setTurns(c.turns))
      .catch((e: Error) => setErr(e.message));
  }, [id]);

  useEffect(() => {
    endRef.current?.scrollIntoView({ block: "end" });
  }, [turns]);

  const update = (f: (items: ChatItem[]) => ChatItem[]) =>
    setTurns((ts) => {
      const last = ts[ts.length - 1];
      if (!last || last.role !== "assistant") return ts;
      return [...ts.slice(0, -1), { role: "assistant", items: f(last.items) }];
    });

  const send = async (text: string) => {
    text = text.trim();
    if (!text || busy) return;
    setBusy(true);
    setErr(null);
    setInput("");
    setTurns((ts) => [...ts, { role: "user", text }, { role: "assistant", items: [] }]);
    let newTurn = false;
    try {
      await chat(text, id ?? null, (e) => {
        switch (e.type) {
          case "conversation":
            if (e.id !== id) {
              streamingId.current = e.id;
              nav(`/ask/${e.id}`, { replace: !id });
            }
            break;
          case "turn":
            newTurn = true;
            break;
          case "text":
          case "progress": {
            const kind = e.type;
            const fresh = newTurn;
            newTurn = false;
            update((items) => {
              const last = items[items.length - 1];
              if (!fresh && last && last.kind === kind) return [...items.slice(0, -1), { kind, text: last.text + e.text }];
              return [...items, { kind, text: e.text }];
            });
            break;
          }
          case "tool_call":
            update((items) => [...items, { kind: "tool", id: e.id, name: e.name, input: e.input, ok: true, preview: "" }]);
            break;
          case "tool_result":
            update((items) => items.map((it) => (it.kind === "tool" && it.id === e.id ? { ...it, ok: e.ok, preview: e.preview || " " } : it)));
            break;
          case "error":
            setErr(e.message);
            break;
          case "done":
            break;
        }
      });
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
      streamingId.current = null;
      convs.reload();
      refreshStatus();
    }
  };

  const remove = (cid: string) => {
    if (!confirm("Delete this conversation?")) return;
    api.deleteConversation(cid).then(() => {
      convs.reload();
      if (cid === id) nav("/ask");
    });
  };

  return (
    <div className="page ask">
      <header className="bar">
        <h1>Ask AI</h1>
        {status && (
          <span className="muted">
            {status.enabled
              ? `${status.model} · read-only access to your logs, traces, metrics and findings · $${status.today.usage.cost_usd.toFixed(2)} of $${status.daily_budget_usd.toFixed(0)} used today`
              : "Off: set ANTHROPIC_API_KEY on the server to enable."}
          </span>
        )}
      </header>
      <div className="ask-layout">
        <aside className="panel flush ask-list">
          <button className="btn new-chat" onClick={() => nav("/ask")}>
            + New conversation
          </button>
          {(convs.data?.conversations ?? []).map((c) => (
            <div key={c.id} className={`ask-item ${c.id === id ? "on" : ""}`}>
              <Link to={`/ask/${c.id}`} title={c.title}>
                {c.title}
              </Link>
              <span className="muted">{ago(c.updated_at)}</span>
              <button className="mini" onClick={() => remove(c.id)} aria-label={`Delete conversation ${c.title}`}>
                ✕
              </button>
            </div>
          ))}
        </aside>
        <section className="panel ask-main">
          <div className="ask-scroll">
            {turns.length === 0 && (
              <div className="ask-empty">
                <p className="muted">Ask about your systems. Claude queries your data to answer and shows each query it runs.</p>
                <div className="ask-suggest">
                  {SUGGESTIONS.map((s) => (
                    <button key={s} className="btn" disabled={busy || !status?.enabled} onClick={() => send(s)}>
                      {s}
                    </button>
                  ))}
                </div>
              </div>
            )}
            {turns.map((t, i) =>
              t.role === "user" ? (
                <div key={i} className="msg user">
                  {t.text}
                </div>
              ) : (
                <div key={i} className="msg assistant">
                  {t.items.map((it, j) =>
                    it.kind === "text" ? (
                      <Markdown key={j} text={it.text} />
                    ) : it.kind === "progress" ? (
                      <div key={j} className="ai-progress">
                        {it.text}
                      </div>
                    ) : (
                      <ToolStep key={j} name={it.name} input={it.input} ok={it.preview ? it.ok : busy && i === turns.length - 1 ? null : it.ok} preview={it.preview.trim()} />
                    ),
                  )}
                  {busy && i === turns.length - 1 && <div className="muted ai-busy">Working…</div>}
                </div>
              ),
            )}
            <ErrorNote error={err} />
            <div ref={endRef} />
          </div>
          <form
            className="ask-input"
            onSubmit={(e) => {
              e.preventDefault();
              send(input);
            }}
          >
            <textarea
              value={input}
              rows={2}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  send(input);
                }
              }}
              placeholder={status?.enabled === false ? "The AI agent is not configured" : "Ask about your logs, traces, metrics or findings…"}
              aria-label="Message"
              disabled={status?.enabled === false}
            />
            <button className="primary" disabled={busy || !input.trim() || status?.enabled === false}>
              {busy ? "Working…" : "Send"}
            </button>
          </form>
        </section>
      </div>
    </div>
  );
}
