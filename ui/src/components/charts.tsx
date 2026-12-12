import { useEffect, useMemo, useRef, useState } from "react";
import uPlot from "uplot";
import "uplot/dist/uPlot.min.css";
import type { Series } from "../api";
import { fmtNum, fmtTime } from "../util";

const LEVEL_ORDER = ["ERROR", "FATAL", "WARN", "INFO", "DEBUG", "TRACE"];
const levelVar = (l: string) =>
  l === "ERROR" || l === "FATAL" ? "var(--err)" : l === "WARN" ? "var(--warn)" : l === "INFO" ? "var(--info)" : "var(--muted)";

/** Stacked bar histogram of log volume by level. */
export function LogHistogram({
  buckets,
  step,
  start,
  end,
}: {
  buckets: { t: number; level: string; c: number }[];
  step: number;
  start: number;
  end: number;
}) {
  const [hover, setHover] = useState<number | null>(null);
  const cols = useMemo(() => {
    const stepMs = step * 1000;
    const first = Math.floor(start / stepMs) * stepMs;
    const n = Math.max(1, Math.ceil((end - first) / stepMs));
    const m = new Map<number, Record<string, number>>();
    for (const b of buckets) {
      const row = m.get(b.t) ?? {};
      row[b.level] = (row[b.level] ?? 0) + b.c;
      m.set(b.t, row);
    }
    return Array.from({ length: n }, (_, i) => {
      const t = first + i * stepMs;
      const levels = m.get(t) ?? {};
      return { t, levels, total: Object.values(levels).reduce((a, b) => a + b, 0) };
    });
  }, [buckets, step, start, end]);
  const max = Math.max(1, ...cols.map((c) => c.total));
  const h = hover !== null ? cols[hover] : null;
  return (
    <div className="hist" onMouseLeave={() => setHover(null)}>
      <div className="hist-bars">
        {cols.map((c, i) => (
          <div key={c.t} className="hist-col" onMouseEnter={() => setHover(i)}>
            {LEVEL_ORDER.concat(Object.keys(c.levels).filter((l) => !LEVEL_ORDER.includes(l)))
              .filter((l) => c.levels[l])
              .map((l) => (
                <div key={l} style={{ height: `${(c.levels[l] / max) * 100}%`, background: levelVar(l) }} />
              ))}
          </div>
        ))}
      </div>
      <div className="hist-axis">
        <span>{fmtTime(cols[0]?.t ?? start)}</span>
        <span className="hist-tip">
          {h
            ? `${fmtTime(h.t)} · ${h.total} logs${Object.entries(h.levels)
                .map(([l, c]) => ` · ${l} ${c}`)
                .join("")}`
            : `max ${fmtNum(max)} / ${step}s`}
        </span>
        <span>{fmtTime(cols[cols.length - 1]?.t ?? end)}</span>
      </div>
    </div>
  );
}

const PALETTE = ["#22c3a6", "#6c8cff", "#f2a33a", "#e5566b", "#a86cf0", "#4fb3e8", "#c7cc4f", "#ef7fb6", "#8fd16a", "#ff8a5b"];

function cssVar(name: string) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || "#888";
}

/** Multi-series time chart (uPlot). */
export function LineChart({ series, step, height = 320, unit = "" }: { series: Series[]; step?: number; height?: number; unit?: string }) {
  const ref = useRef<HTMLDivElement>(null);
  const plot = useRef<uPlot | null>(null);

  const data = useMemo(() => {
    let ts = Array.from(new Set(series.flatMap((s) => s.points.map((p) => p[0])))).sort((a, b) => a - b);
    // Fill every step so periods without data render as gaps, not straight lines.
    if (step && ts.length > 1) {
      const st = step * 1000;
      const full: number[] = [];
      for (let t = ts[0]; t <= ts[ts.length - 1] && full.length < 20000; t += st) full.push(t);
      ts = Array.from(new Set([...full, ...ts])).sort((a, b) => a - b);
    }
    const idx = new Map(ts.map((t, i) => [t, i]));
    const ys = series.map((s) => {
      const arr: (number | null)[] = new Array(ts.length).fill(null);
      for (const [t, v] of s.points) arr[idx.get(t)!] = v;
      return arr;
    });
    return [ts.map((t) => t / 1000), ...ys] as uPlot.AlignedData;
  }, [series, step]);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const grid = cssVar("--grid");
    const text = cssVar("--muted");
    const label = (s: Series) =>
      Object.entries(s.labels)
        .map(([k, v]) => `${k}=${v || "∅"}`)
        .join(", ") || "value";
    const opts: uPlot.Options = {
      width: el.clientWidth,
      height,
      legend: { show: true },
      cursor: { points: { size: 6 } },
      scales: { x: { time: true } },
      axes: [
        { stroke: text, grid: { stroke: grid, width: 1 }, ticks: { stroke: grid } },
        {
          stroke: text,
          grid: { stroke: grid, width: 1 },
          ticks: { stroke: grid },
          size: 60,
          values: (_u, vals) => vals.map((v) => fmtNum(v) + (unit ? ` ${unit}` : "")),
        },
      ],
      series: [
        {},
        ...series.map((s, i) => ({
          label: label(s),
          stroke: PALETTE[i % PALETTE.length],
          width: 1.6,
          spanGaps: false,
          points: { show: true, size: 3 },
          value: (_u: uPlot, v: number | null) => (v == null ? "–" : fmtNum(v, 3)),
        })),
      ],
    };
    plot.current?.destroy();
    plot.current = new uPlot(opts, data, el);
    const ro = new ResizeObserver(() => plot.current?.setSize({ width: el.clientWidth, height }));
    ro.observe(el);
    return () => {
      ro.disconnect();
      plot.current?.destroy();
      plot.current = null;
    };
  }, [data, series, height, unit]);

  return <div ref={ref} className="chart" />;
}
