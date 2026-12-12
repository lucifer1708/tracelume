import { useEffect, useState } from "react";
import { api, type Attrs } from "../api";
import { PRESETS, type Preset } from "../util";

export function TimePicker({ value, onChange }: { value: Preset; onChange: (p: Preset) => void }) {
  return (
    <div className="seg" role="group" aria-label="Time range">
      {PRESETS.map((p) => (
        <button key={p.label} className={p.label === value ? "on" : ""} onClick={() => onChange(p.label)}>
          {p.label}
        </button>
      ))}
    </div>
  );
}

export function StreamSelect({
  type,
  value,
  onChange,
}: {
  type: "logs" | "metrics" | "traces";
  value: string;
  onChange: (s: string) => void;
}) {
  const [names, setNames] = useState<string[]>([]);
  useEffect(() => {
    api
      .streams(type)
      .then((r) => setNames(r.streams.map((s) => s.name)))
      .catch(() => setNames([]));
  }, [type]);
  const opts = names.includes(value) ? names : [value, ...names];
  return (
    <label className="field">
      <span>Stream</span>
      <select value={value} onChange={(e) => onChange(e.target.value)}>
        {opts.map((n) => (
          <option key={n}>{n}</option>
        ))}
      </select>
    </label>
  );
}

export function SearchBox({
  value,
  onChange,
  onSubmit,
  placeholder,
}: {
  value: string;
  onChange: (v: string) => void;
  onSubmit: () => void;
  placeholder?: string;
}) {
  return (
    <form
      className="search"
      onSubmit={(e) => {
        e.preventDefault();
        onSubmit();
      }}
    >
      <svg viewBox="0 0 20 20" aria-hidden>
        <circle cx="8.5" cy="8.5" r="5.5" fill="none" stroke="currentColor" strokeWidth="1.8" />
        <path d="M13 13l4 4" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
      </svg>
      <input
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        spellCheck={false}
        aria-label="Search query"
      />
      <button type="submit" className="primary">
        Run
      </button>
    </form>
  );
}

export function AttrTable({
  title,
  attrs,
  onFilter,
}: {
  title: string;
  attrs: Attrs;
  onFilter?: (k: string, v: string) => void;
}) {
  const entries = Object.entries(attrs ?? {});
  if (!entries.length) return null;
  return (
    <div className="attrs">
      <div className="attrs-title">{title}</div>
      <table>
        <tbody>
          {entries.map(([k, v]) => (
            <tr key={k}>
              <td className="k">{k}</td>
              <td className="v">
                {v}
                {onFilter && (
                  <button className="mini" title="Filter on this value" onClick={() => onFilter(k, v)}>
                    +
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function ErrorNote({ error }: { error: string | null }) {
  if (!error) return null;
  return <div className="error-note">{error}</div>;
}

export function Empty({ children }: { children: React.ReactNode }) {
  return <div className="empty">{children}</div>;
}
