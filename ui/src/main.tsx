import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Navigate, NavLink, Route, Routes } from "react-router-dom";
import { api } from "./api";
import Logs from "./pages/Logs";
import Metrics from "./pages/Metrics";
import { Services, Sql, Streams } from "./pages/Other";
import { Ask, Incidents } from "./pages/Agent";
import { Actions, ActionsBadge, AuthGate, Settings, SideAccount, useMe } from "./pages/Account";
import { Hunts, Patterns } from "./pages/Insights";
import { ImportSigma, RuleLab } from "./pages/RuleLab";
import { Findings, OpenBadge, Rules } from "./pages/Security";
import { Traces, TraceView } from "./pages/Traces";
import "./styles.css";

const NAV = [
  { to: "/findings", label: "Findings", icon: "M12 3l8 3v6c0 4.5-3.4 8.2-8 9-4.6-.8-8-4.5-8-9V6zM12 8v5M12 16v.5" },
  { to: "/incidents", label: "Incidents", icon: "M12 4l9 16H3zM12 10v4M12 17v.5" },
  { to: "/ask", label: "Ask AI", icon: "M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8zM19 16l.8 2.2L22 19l-2.2.8L19 22l-.8-2.2L16 19l2.2-.8z" },
  { to: "/logs", label: "Logs", icon: "M4 6h16M4 12h10M4 18h13" },
  { to: "/patterns", label: "Patterns", icon: "M4 7h4M10 7h10M4 12h10M16 12h4M4 17h6M12 17h8" },
  { to: "/metrics", label: "Metrics", icon: "M4 18l5-6 4 3 7-9" },
  { to: "/traces", label: "Traces", icon: "M4 6h8M8 12h9M6 18h12" },
  { to: "/services", label: "Services", icon: "M5 5h6v6H5zM13 13h6v6h-6zM11 8h4v5" },
  { to: "/streams", label: "Streams", icon: "M4 7c4-3 12-3 16 0M4 12c4-3 12-3 16 0M4 17c4-3 12-3 16 0" },
  { to: "/sql", label: "SQL", icon: "M8 7l-4 5 4 5M16 7l4 5-4 5" },
  { to: "/rules", label: "Rules", icon: "M9 6h11M9 12h11M9 18h11M4 6h.01M4 12h.01M4 18h.01" },
  { to: "/hunts", label: "Hunts", icon: "M11 4a7 7 0 100 14 7 7 0 000-14zM16 16l4 4M11 8v6M8 11h6" },
  { to: "/actions", label: "Actions", icon: "M13 3L5 13h6l-1 8 8-10h-6z" },
  { to: "/settings", label: "Settings", icon: "M12 9a3 3 0 100 6 3 3 0 000-6zM4 12h2M18 12h2M12 4v2M12 18v2M6.3 6.3l1.4 1.4M16.3 16.3l1.4 1.4M6.3 17.7l1.4-1.4M16.3 7.7l1.4-1.4" },
];

function Health() {
  const [ok, setOk] = useState<boolean | null>(null);
  useEffect(() => {
    const check = () =>
      api
        .health()
        .then((h) => setOk(h.clickhouse))
        .catch(() => setOk(false));
    check();
    const t = setInterval(check, 15000);
    return () => clearInterval(t);
  }, []);
  return (
    <div className={`health ${ok === null ? "" : ok ? "ok" : "bad"}`} title="Server and ClickHouse status">
      <i />
      {ok === null ? "checking" : ok ? "connected" : "storage down"}
    </div>
  );
}

function App() {
  return (
    <BrowserRouter>
      <AuthGate>
        <Shell />
      </AuthGate>
    </BrowserRouter>
  );
}

function Shell() {
  // Remount the pages when the organization changes, so nothing stale shows.
  const org = useMe()?.me.org;
  return (
    <>
      <div className="shell">
        <nav className="side">
          <div className="brand">
            <svg viewBox="0 0 32 32" aria-hidden>
              <circle cx="16" cy="16" r="12" fill="none" stroke="currentColor" strokeWidth="2.5" />
              <circle cx="16" cy="16" r="4.5" fill="currentColor" />
            </svg>
            <span>Tracelume</span>
          </div>
          {NAV.map((n) => (
            <NavLink key={n.to} to={n.to} className={({ isActive }) => (isActive ? "on" : "")}>
              <svg viewBox="0 0 24 24" aria-hidden>
                <path d={n.icon} fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
              <span>{n.label}</span>
              {n.to === "/findings" && <OpenBadge key={org} />}
              {n.to === "/actions" && <ActionsBadge key={org} />}
            </NavLink>
          ))}
          <div className="side-foot">
            <SideAccount />
            <Health />
          </div>
        </nav>
        <main>
          <Routes key={org}>
            <Route path="/" element={<Navigate to="/findings" replace />} />
            <Route path="/login" element={<Navigate to="/findings" replace />} />
            <Route path="/actions" element={<Actions />} />
            <Route path="/settings" element={<Navigate to="/settings/account" replace />} />
            <Route path="/settings/:tab" element={<Settings />} />
            <Route path="/logs" element={<Logs />} />
            <Route path="/metrics" element={<Metrics />} />
            <Route path="/traces" element={<Traces />} />
            <Route path="/traces/:id" element={<TraceView />} />
            <Route path="/services" element={<Services />} />
            <Route path="/streams" element={<Streams />} />
            <Route path="/sql" element={<Sql />} />
            <Route path="/findings" element={<Findings />} />
            <Route path="/findings/:id" element={<Findings />} />
            <Route path="/rules" element={<Rules />} />
            <Route path="/rules/lab" element={<RuleLab />} />
            <Route path="/rules/import" element={<ImportSigma />} />
            <Route path="/incidents" element={<Incidents />} />
            <Route path="/incidents/:id" element={<Incidents />} />
            <Route path="/ask" element={<Ask />} />
            <Route path="/patterns" element={<Patterns />} />
            <Route path="/hunts" element={<Hunts />} />
            <Route path="/ask/:id" element={<Ask />} />
            <Route path="*" element={<Navigate to="/logs" replace />} />
          </Routes>
        </main>
      </div>
    </>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
