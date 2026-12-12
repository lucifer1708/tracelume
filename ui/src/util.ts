import { useCallback, useEffect, useRef, useState } from "react";
import type { Range } from "./api";

export const PRESETS = [
  { label: "5m", ms: 5 * 60e3 },
  { label: "15m", ms: 15 * 60e3 },
  { label: "1h", ms: 60 * 60e3 },
  { label: "6h", ms: 6 * 3600e3 },
  { label: "24h", ms: 24 * 3600e3 },
  { label: "7d", ms: 7 * 86400e3 },
] as const;

export type Preset = (typeof PRESETS)[number]["label"];

export function rangeFor(preset: Preset): Range {
  const end = Date.now();
  const ms = PRESETS.find((p) => p.label === preset)!.ms;
  return { start: end - ms, end };
}

/** Persist a small UI preference (e.g. selected stream) per browser. */
export function usePref<T>(key: string, initial: T): [T, (v: T) => void] {
  const [v, setV] = useState<T>(() => {
    try {
      const s = localStorage.getItem(`tracelume:${key}`);
      return s ? (JSON.parse(s) as T) : initial;
    } catch {
      return initial;
    }
  });
  const set = useCallback(
    (nv: T) => {
      setV(nv);
      try {
        localStorage.setItem(`tracelume:${key}`, JSON.stringify(nv));
      } catch {
        /* storage unavailable */
      }
    },
    [key],
  );
  return [v, set];
}

/** Run an async loader, tracking loading/error, re-running when deps change. */
export function useAsync<T>(fn: () => Promise<T>, deps: unknown[]) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const seq = useRef(0);
  const run = useCallback(() => {
    const id = ++seq.current;
    setLoading(true);
    setError(null);
    fn()
      .then((d) => id === seq.current && setData(d))
      .catch((e: Error) => id === seq.current && setError(e.message))
      .finally(() => id === seq.current && setLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  useEffect(run, [run]);
  return { data, error, loading, reload: run };
}

export const fmtTime = (ms: number) =>
  new Date(ms).toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });

/** ClickHouse returns "YYYY-MM-DD hh:mm:ss.nnnnnnnnn" in UTC. */
export const fmtNs = (ns: number) => {
  const ms = Math.floor(ns / 1e6);
  const d = new Date(ms);
  const frac = String(ms % 1000).padStart(3, "0");
  return `${d.toLocaleTimeString(undefined, { hour12: false })}.${frac}`;
};

export const fmtDate = (ns: number) =>
  new Date(Math.floor(ns / 1e6)).toLocaleDateString(undefined, { month: "short", day: "2-digit" });

export function fmtNum(n: number, digits = 2): string {
  if (!isFinite(n)) return "–";
  const a = Math.abs(n);
  if (a >= 1e9) return (n / 1e9).toFixed(1) + "B";
  if (a >= 1e6) return (n / 1e6).toFixed(1) + "M";
  if (a >= 1e4) return (n / 1e3).toFixed(1) + "k";
  if (Number.isInteger(n)) return String(n);
  return n.toFixed(digits);
}

export function fmtDur(ms: number): string {
  if (ms < 1) return `${(ms * 1000).toFixed(0)}µs`;
  if (ms < 1000) return `${ms.toFixed(ms < 10 ? 2 : 1)}ms`;
  return `${(ms / 1000).toFixed(2)}s`;
}

export const levelClass = (l: string) => {
  const u = l.toUpperCase();
  if (u.startsWith("ERR") || u === "FATAL") return "lv-error";
  if (u.startsWith("WARN")) return "lv-warn";
  if (u === "DEBUG" || u === "TRACE") return "lv-debug";
  return "lv-info";
};

/** Quote a value for the search language if needed. */
export const quoteVal = (v: string) => (/[\s"]/.test(v) ? `"${v.replace(/"/g, '\\"')}"` : v);
