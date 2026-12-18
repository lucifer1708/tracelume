import { useEffect, useRef, useState } from "react";
import { Link, useLocation, useNavigate, useSearchParams } from "react-router-dom";
import { api, draftRule, type ChatItem, type Finding, type RuleTest, type SigmaItem } from "../api";
import { AttrTable, Empty, ErrorNote, TimePicker } from "../components/controls";
import { fmtNum, fmtTime, rangeFor, usePref, type Preset } from "../util";
import { useCan } from "./Account";
import { Markdown, ToolStep, useAgentStatus } from "./Agent";
import { SevPill } from "./Security";

const TEMPLATE = `id: my-rule
name: My rule
description: What it finds and why that matters.
severity: medium
category: credential-access
match:
  event.name: auth.login
  event.outcome: failure
group_by: [source.ip]
threshold: 10
window: 5m
title: "{count} failed logins from {source.ip}"
`;

const NOISE = {
  quiet: ["ok", "quiet"],
  moderate: ["", "moderate"],
  noisy: ["warn", "noisy"],
  very_noisy: ["bad", "very noisy"],
} as const;

type Check = { valid: boolean; error?: string; rule?: { id: string; name: string; enabled: boolean } };

export function RuleLab() {
  const [params] = useSearchParams();
  const nav = useNavigate();
  const given = (useLocation().state as { yaml?: string } | null)?.yaml;
  const ruleId = params.get("rule");
  const canTest = useCan("analyst");
  const isAdmin = useCan("admin");

  const [yaml, setYaml] = useState(given ?? (ruleId ? "" : TEMPLATE));
  const [saved, setSaved] = useState(false);
  const [check, setCheck] = useState<Check | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let stop = false;
    setErr(null);
    setSaved(false);
    if (!ruleId || given) {
      setYaml(given ?? TEMPLATE);
      return;
    }
    api
      .rule(ruleId)
      .then((r) => {
        if (stop) return;
        setYaml(r.yaml);
        setSaved(r.saved);
      })
      .catch((e: Error) => !stop && setErr(e.message));
    return () => {
      stop = true;
    };
  }, [ruleId, given]);

  useEffect(() => {
    let stop = false;
    setCheck(null);
    if (!yaml.trim()) return;
    const t = setTimeout(() => {
      api
        .validateRule(yaml)
        .then((c) => !stop && setCheck(c))
        .catch((e: Error) => !stop && setErr(e.message));
    }, 300);
    return () => {
      stop = true;
      clearTimeout(t);
    };
  }, [yaml]);

  const edit = (text: string) => {
    setYaml(text);
    setMsg("");
  };

  const save = async (enabled: boolean) => {
    const id = check?.rule?.id;
    if (!id) return;
    setBusy(true);
    setErr(null);
    setMsg("");
    try {
      if (id !== ruleId) {
        const { rules } = await api.rules();
        if (rules.some((r) => r.id === id) && !confirm(`A rule with the id "${id}" exists. Replace it?`)) return;
      }
      const r = await api.saveRule(id, { yaml, enabled });
      setYaml(r.yaml);
      setSaved(true);
      nav(`/rules/lab?rule=${encodeURIComponent(id)}`, { replace: true });
      setMsg(enabled ? "Saved and turned on" : "Saved, turned off");
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const remove = () => {
    if (!ruleId || !confirm("Delete this saved rule? If a rule file has the same id, that version is used again.")) return;
    setErr(null);
    api
      .deleteRule(ruleId)
      .then(() => nav("/rules"))
      .catch((e: Error) => setErr(e.message));
  };

  const valid = check?.valid === true;
  return (
    <div className="page">
      <header className="toolbar sub">
        <h1>Rule lab</h1>
        <span className="muted">Write a rule, test it on stored data, then save it.</span>
        <span className="grow" />
        <Link className="btn" to="/rules">
          All rules
        </Link>
      </header>
      <ErrorNote error={err} />
      <div className="lab">
        <div className="stack">
          <Draft yaml={yaml} isTemplate={yaml === TEMPLATE} onRule={edit} canUse={canTest} />
          <section className="panel stack">
            <textarea
              className="mono sql lab-editor"
              value={yaml}
              onChange={(e) => edit(e.target.value)}
              spellCheck={false}
              aria-label="Rule YAML"
              aria-invalid={check?.valid === false}
            />
            <div role="status">
              {check?.valid === false ? (
                <ErrorNote error={check.error ?? "Not a valid rule"} />
              ) : (
                <span className="muted">
                  {check ? `Valid rule: ${check.rule?.name}` : yaml.trim() ? "Checking…" : "Empty"}
                  {msg && ` · ${msg}`}
                </span>
              )}
            </div>
            {isAdmin ? (
              <div className="detail-actions">
                <button className="primary" disabled={!valid || busy} onClick={() => save(true)}>
                  Save and turn on
                </button>
                <button className="btn" disabled={!valid || busy} onClick={() => save(false)}>
                  Save turned off
                </button>
                {saved && ruleId && (
                  <button className="btn" disabled={busy} onClick={remove}>
                    Delete
                  </button>
                )}
              </div>
            ) : (
              <span className="muted">Only admins can save rules.</span>
            )}
          </section>
        </div>
        <Tester yaml={yaml} valid={valid} canTest={canTest} />
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ AI draft

function Draft({ yaml, isTemplate, onRule, canUse }: { yaml: string; isTemplate: boolean; onRule: (y: string) => void; canUse: boolean }) {
  const [status] = useAgentStatus();
  const [text, setText] = useState("");
  const [items, setItems] = useState<ChatItem[]>([]);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const abort = useRef<AbortController | null>(null);
  useEffect(() => () => abort.current?.abort(), []);

  const off = status?.enabled === false;
  const run = async () => {
    const ctl = new AbortController();
    abort.current = ctl;
    setBusy(true);
    setErr(null);
    setItems([]);
    let fresh = true;
    try {
      await draftRule(
        text.trim(),
        isTemplate || !yaml.trim() ? undefined : yaml,
        (e) => {
          if (e.type === "turn") fresh = true;
          else if (e.type === "text" || e.type === "progress") {
            const { type: kind, text } = e;
            const start = fresh;
            fresh = false;
            setItems((v) => {
              const last = v[v.length - 1];
              if (!start && last?.kind === kind) return [...v.slice(0, -1), { kind, text: last.text + text }];
              return [...v, { kind, text }];
            });
          } else if (e.type === "tool_call") setItems((v) => [...v, { kind: "tool", id: e.id, name: e.name, input: e.input, ok: true, preview: "" }]);
          else if (e.type === "tool_result")
            setItems((v) => v.map((it) => (it.kind === "tool" && it.id === e.id ? { ...it, ok: e.ok, preview: e.preview || " " } : it)));
          else if (e.type === "rule") {
            onRule(e.yaml);
            setItems((v) => [...v, { kind: "text", text: e.summary }]);
          } else if (e.type === "error") setErr(e.message);
        },
        ctl.signal,
      );
    } catch (e) {
      if (!ctl.signal.aborted) setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <form
      className="ai-card"
      onSubmit={(e) => {
        e.preventDefault();
        if (!busy && text.trim()) run();
      }}
    >
      <div className="ai-head">
        <span className="ai-mark" aria-hidden>
          ✦
        </span>
        <b>Draft with AI</b>
        <span className="muted">
          {off ? "Off: set ANTHROPIC_API_KEY on the server to enable." : "Claude writes a rule and tests it on your data. You decide whether to save it."}
        </span>
      </div>
      <div className="lab-draft">
        <textarea
          rows={2}
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="Describe what to detect, or how to change the rule below"
          aria-label="What to detect"
          disabled={off || !canUse}
        />
        {busy ? (
          <button type="button" className="btn" onClick={() => abort.current?.abort()}>
            Stop
          </button>
        ) : (
          <button className="primary" disabled={off || !canUse || !text.trim()}>
            Draft
          </button>
        )}
      </div>
      {items.length > 0 && (
        <div className="tool-steps">
          {items.map((it, i) =>
            it.kind === "tool" ? (
              <ToolStep key={i} name={it.name} input={it.input} ok={it.preview ? it.ok : busy ? null : it.ok} preview={it.preview.trim()} />
            ) : it.kind === "progress" ? (
              <div key={i} className="ai-progress">
                {it.text}
              </div>
            ) : (
              <Markdown key={i} text={it.text} />
            ),
          )}
        </div>
      )}
      {busy && <div className="muted ai-busy">Working…</div>}
      <ErrorNote error={err} />
    </form>
  );
}

// ------------------------------------------------------------------ test

/** Value for a datetime-local input, in local time. */
const local = (ms: number) => new Date(ms - new Date(ms).getTimezoneOffset() * 60_000).toISOString().slice(0, 16);

function Tester({ yaml, valid, canTest }: { yaml: string; valid: boolean; canTest: boolean }) {
  const [preset, setPreset] = usePref<Preset>("rule-lab-range", "24h");
  const [custom, setCustom] = useState<{ start: string; end: string } | null>(null);
  const [t, setT] = useState<RuleTest | null>(null);
  const [testedYaml, setTestedYaml] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);

  const running = t?.status === "running";
  const id = t?.id;
  useEffect(() => {
    if (!id || !running) return;
    let stop = false;
    let timer: ReturnType<typeof setTimeout>;
    const poll = () =>
      api
        .ruleTest(id)
        .then((r) => {
          if (stop) return;
          setT(r);
          if (r.status === "running") timer = setTimeout(poll, 500);
        })
        .catch((e: Error) => {
          if (stop) return;
          setErr(e.message);
          setT(null);
        });
    timer = setTimeout(poll, 200);
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, [id, running]);

  const run = () => {
    const range = custom ? { start: new Date(custom.start).getTime(), end: new Date(custom.end).getTime() } : rangeFor(preset);
    if (!(range.end > range.start)) {
      setErr("The end must be after the start.");
      return;
    }
    setErr(null);
    setStarting(true);
    setTestedYaml(yaml);
    api
      .startRuleTest({ yaml, ...range })
      .then(setT)
      .catch((e: Error) => {
        setT(null);
        setErr(e.message);
      })
      .finally(() => setStarting(false));
  };
  const cancel = () => id && api.cancelRuleTest(id).catch((e: Error) => setErr(e.message));

  return (
    <section className="panel stack lab-results">
      <div className="toolbar sub">
        {custom ? (
          <>
            <input type="datetime-local" aria-label="From" value={custom.start} onChange={(e) => setCustom({ ...custom, start: e.target.value })} />
            <input type="datetime-local" aria-label="To" value={custom.end} onChange={(e) => setCustom({ ...custom, end: e.target.value })} />
          </>
        ) : (
          <TimePicker value={preset} onChange={setPreset} />
        )}
        <button
          className="btn"
          onClick={() => {
            const r = rangeFor(preset);
            setCustom(custom ? null : { start: local(r.start), end: local(r.end) });
          }}
        >
          {custom ? "Use presets" : "Custom range"}
        </button>
        {running ? (
          <button className="btn" onClick={cancel}>
            Cancel
          </button>
        ) : (
          <button className="primary" disabled={!valid || !canTest || starting} onClick={run}>
            Test rule
          </button>
        )}
      </div>
      {!canTest && <span className="muted">Testing rules needs the analyst role.</span>}
      <ErrorNote error={err} />
      {t ? (
        <Result t={t} stale={testedYaml !== yaml} />
      ) : (
        <Empty>Test the rule to see what it would have found in the stored logs or traces. Tests never open findings or send alerts.</Empty>
      )}
    </section>
  );
}

function Result({ t, stale }: { t: RuleTest; stale: boolean }) {
  const [openFinding, setOpenFinding] = useState<string | null>(null);
  const [openSample, setOpenSample] = useState<number | null>(null);
  const running = t.status === "running";
  const [cls, label] = NOISE[t.noise];
  const part = t.covered[0] !== t.range[0] || t.covered[1] !== t.range[1];
  return (
    <>
      {running && (
        <div>
          <progress className="lab-progress" max={Math.max(1, t.total)} value={t.total ? t.scanned : undefined} aria-label="Test progress" />
          <div className="muted">
            {t.total ? `Checked ${fmtNum(t.scanned, 1)} of ${fmtNum(t.total, 1)} events` : "Counting stored events…"}
          </div>
        </div>
      )}
      {t.status === "cancelled" && <div className="muted">Cancelled. These results are incomplete.</div>}
      {t.status === "error" && <ErrorNote error={t.error} />}
      {stale && !running && <div className="muted">The rule has changed since this test.</div>}
      {t.limited && (
        <div className="lab-limited">
          {t.limited}
          {part && ` Covered: ${fmtTime(t.covered[0])} to ${fmtTime(t.covered[1])}.`}
        </div>
      )}
      <div className="stats">
        <div>
          <div className="stat-v">{fmtNum(t.findings_total)}</div>
          <div className="stat-l">findings</div>
        </div>
        <div>
          <div className="stat-v">
            {fmtNum(t.per_day, 1)} {!running && <span className={`pill ${cls}`}>{label}</span>}
          </div>
          <div className="stat-l">findings per day</div>
        </div>
        <div>
          <div className="stat-v">{fmtNum(t.matches)}</div>
          <div className="stat-l">matching events</div>
        </div>
        <div>
          <div className="stat-v">{fmtNum(t.scanned)}</div>
          <div className="stat-l">events checked</div>
        </div>
      </div>
      <Bars t={t} field="matches" label="Matching events" />
      <Bars t={t} field="findings" label="Findings opened" />
      {t.findings.length > 0 && (
        <div>
          <div className="attrs-title">
            Findings{t.findings_total > t.findings.length && ` (first ${t.findings.length} of ${fmtNum(t.findings_total)})`}
          </div>
          <div className="lab-list">
            {t.findings.map((f) => (
              <FindingRow key={f.id} f={f} open={openFinding === f.id} onToggle={() => setOpenFinding(openFinding === f.id ? null : f.id)} />
            ))}
          </div>
        </div>
      )}
      {t.samples.length > 0 && (
        <div>
          <div className="attrs-title">First matching events</div>
          {t.samples.map((s, i) => (
            <div key={i}>
              <button className="mini-log sample-line" aria-expanded={openSample === i} onClick={() => setOpenSample(openSample === i ? null : i)}>
                <span className="mono muted">{fmtTime(s.time_ms)}</span>
                <span className="svc">{s.service}</span>
                <span className="mono body-clip">{s.body}</span>
              </button>
              {openSample === i && <AttrTable title="Attributes" attrs={s.attributes} />}
            </div>
          ))}
        </div>
      )}
      {t.status === "done" && t.matches === 0 && <Empty>Nothing matched in this time range.</Empty>}
    </>
  );
}

function FindingRow({ f, open, onToggle }: { f: Finding; open: boolean; onToggle: () => void }) {
  return (
    <div>
      <button className="sample-line lab-finding" onClick={onToggle} aria-expanded={open}>
        <span className="mono muted nowrap">{fmtTime(f.created_at)}</span>
        <SevPill s={f.severity} />
        <span className="body-clip">{f.title}</span>
        <span className="muted nowrap">{fmtNum(f.count)} events</span>
      </button>
      {open && (
        <>
          <AttrTable title="Entity" attrs={f.entity} />
          {f.distinct_values.length > 0 && (
            <div className="muted">
              {f.distinct_field}: {f.distinct_values.slice(0, 20).join(", ")}
              {f.distinct_count > 20 && ` and ${f.distinct_count - 20} more`}
            </div>
          )}
        </>
      )}
    </div>
  );
}

function Bars({ t, field, label }: { t: RuleTest; field: "matches" | "findings"; label: string }) {
  const [hover, setHover] = useState<number | null>(null);
  const max = Math.max(1, ...t.buckets.map((b) => b[field]));
  const b = hover === null ? null : t.buckets[hover];
  const sum = t.buckets.reduce((n, b) => n + b[field], 0);
  return (
    <div className="hist" role="img" aria-label={`${label} over time: ${sum} in total, at most ${max} per bar`}>
      <div className="panel-head">
        <span className="attrs-title">{label}</span>
        <span className="muted hist-tip">{b ? `${fmtTime(b.t)} · ${fmtNum(b[field])}` : sum ? `peak ${fmtNum(max)}` : "none"}</span>
      </div>
      <div className="hist-bars lab-bars" onMouseLeave={() => setHover(null)}>
        {t.buckets.map((b, i) => (
          <div key={b.t} className="hist-col" onMouseEnter={() => setHover(i)}>
            <div className={`bar-${field}`} style={{ height: b[field] ? `max(2px, ${(b[field] / max) * 100}%)` : 0 }} />
          </div>
        ))}
      </div>
      <div className="hist-axis">
        <span>{fmtTime(t.range[0])}</span>
        <span>{fmtTime(t.range[1])}</span>
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ Sigma import

const STATE = {
  converted: ["ok", "converted"],
  partial: ["warn", "partly converted"],
  skipped: ["", "skipped"],
} as const;

export function ImportSigma() {
  const isAdmin = useCan("admin");
  const [files, setFiles] = useState<{ name: string; content: string }[]>([]);
  const [items, setItems] = useState<SigmaItem[] | null>(null);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [enabled, setEnabled] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [msg, setMsg] = useState("");
  const [open, setOpen] = useState<number | null>(null);

  const read = async (list: FileList | null) => {
    if (!list?.length) return;
    setBusy(true);
    setErr(null);
    setMsg("");
    setOpen(null);
    try {
      const fs = await Promise.all(
        [...list].filter((f) => /\.ya?ml$/i.test(f.name)).map(async (f) => ({ name: f.webkitRelativePath || f.name, content: await f.text() })),
      );
      if (!fs.length) throw new Error("No .yml or .yaml files were chosen.");
      const r = await api.importSigma({ files: fs, save: false });
      setFiles(fs);
      setItems(r.items);
      setPicked(new Set(r.items.flatMap((i) => (i.rule_id && !i.exists ? [i.rule_id] : []))));
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const save = () => {
    setBusy(true);
    setErr(null);
    api
      .importSigma({ files, save: true, enabled, only: [...picked] })
      .then((r) => {
        setMsg(`Saved ${r.saved} rule${r.saved === 1 ? "" : "s"}, turned ${enabled ? "on" : "off"}.`);
        setItems((v) => v && v.map((i) => (i.rule_id && picked.has(i.rule_id) ? { ...i, exists: true } : i)));
        setPicked(new Set());
      })
      .catch((e: Error) => setErr(e.message))
      .finally(() => setBusy(false));
  };

  const flip = (id: string) =>
    setPicked((p) => {
      const n = new Set(p);
      if (!n.delete(id)) n.add(id);
      return n;
    });
  const count = (s: SigmaItem["state"]) => items?.filter((i) => i.state === s).length ?? 0;
  const chooser = (label: string, folder: boolean) => (
    <label className="btn lab-file">
      {label}
      <input
        type="file"
        multiple
        accept={folder ? undefined : ".yml,.yaml"}
        {...(folder ? { webkitdirectory: "" } : {})}
        disabled={busy}
        onChange={(e) => {
          const input = e.target;
          read(input.files).finally(() => (input.value = ""));
        }}
      />
    </label>
  );

  return (
    <div className="page">
      <header className="toolbar sub">
        <h1>Import Sigma rules</h1>
        <span className="muted">Nothing is saved until you have seen the report.</span>
        <span className="grow" />
        {chooser("Choose files", false)}
        {chooser("Choose a folder", true)}
        <Link className="btn" to="/rules">
          All rules
        </Link>
      </header>
      <ErrorNote error={err} />
      {!items ? (
        <section className="panel">
          <Empty>
            {busy
              ? "Converting…"
              : "Choose Sigma rule files (.yml) to convert them to Tracelume rules. Web server and authentication log sources are supported; add mapping files for others."}
          </Empty>
        </section>
      ) : (
        <>
          <div className="toolbar sub">
            <span>
              {count("converted")} converted · {count("partial")} partly converted · {count("skipped")} skipped
            </span>
            <span className="grow" />
            {msg && (
              <span role="status">
                {msg} <Link to="/rules">See rules</Link>
              </span>
            )}
            {isAdmin ? (
              <>
                <label className="toggle">
                  <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
                  Turn on right away
                </label>
                <button className="primary" disabled={busy || !picked.size} onClick={save}>
                  Save {picked.size} rule{picked.size === 1 ? "" : "s"}
                </button>
              </>
            ) : (
              <span className="muted">Only admins can save rules.</span>
            )}
          </div>
          <section className="panel flush">
            <div className="scroll-x tall">
              <table className="grid">
                <thead>
                  <tr>
                    <th />
                    <th>Rule</th>
                    <th>Result</th>
                    <th>Notes</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {items.map((i, n) => (
                    <tr key={n}>
                      <td>
                        {i.rule_id && (
                          <input type="checkbox" checked={picked.has(i.rule_id)} disabled={!isAdmin} onChange={() => flip(i.rule_id!)} aria-label={`Save ${i.title}`} />
                        )}
                      </td>
                      <td>
                        <div>{i.title || i.file}</div>
                        <div className="mono muted">{i.file}</div>
                        {open === n && <pre className="mono md-code">{i.yaml}</pre>}
                      </td>
                      <td className="nowrap">
                        <span className={`pill ${STATE[i.state][0]}`}>{STATE[i.state][1]}</span>
                      </td>
                      <td className="muted">
                        {i.notes.map((t, k) => (
                          <div key={k}>{t}</div>
                        ))}
                        {i.exists && <div>Already imported; saving replaces it.</div>}
                      </td>
                      <td className="nowrap">
                        {i.yaml && (
                          <>
                            <button className="linkish" aria-expanded={open === n} onClick={() => setOpen(open === n ? null : n)}>
                              {open === n ? "Hide YAML" : "Show YAML"}
                            </button>
                            {" · "}
                            <Link className="linkish" to="/rules/lab" state={{ yaml: i.yaml }}>
                              Open in rule lab
                            </Link>
                          </>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </div>
  );
}
