import { createContext, useContext, useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Link, NavLink, useNavigate, useParams } from "react-router-dom";
import {
  actions,
  auth,
  type ActionRequest,
  type ActionStatus,
  type AuthConfig,
  type Me,
  type Role,
} from "../api";
import { Empty, ErrorNote } from "../components/controls";
import { fmtNum, fmtTime, useAsync } from "../util";

// ---------------------------------------------------------------- who am I

const MeCtx = createContext<{ me: Me; config: AuthConfig; refresh: () => void } | null>(null);

export function useMe() {
  return useContext(MeCtx);
}

const RANK: Record<Role, number> = { viewer: 0, analyst: 1, admin: 2 };

/** True when the signed-in person has at least `role` in the current org. */
export function useCan(role: Role) {
  const m = useMe();
  return !!m && RANK[m.me.role] >= RANK[role];
}

const ago = (ms: number) => {
  const s = Math.max(0, (Date.now() - ms) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
};

const fmtBytes = (b: number) =>
  b >= 1e9 ? `${(b / 1e9).toFixed(2)} GB` : b >= 1e6 ? `${(b / 1e6).toFixed(1)} MB` : `${(b / 1e3).toFixed(0)} kB`;

/** Shows the sign-in or setup screen until there is a session. */
export function AuthGate({ children }: { children: ReactNode }) {
  const [config, setConfig] = useState<AuthConfig | null>(null);
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  const [err, setErr] = useState<string | null>(null);

  const refresh = () => {
    auth
      .config()
      .then((c) => {
        setConfig(c);
        if (c.setup_required) return setMe(null);
        return auth
          .me()
          .then(setMe)
          .catch(() => setMe(null));
      })
      .catch((e: Error) => setErr(e.message));
  };
  useEffect(refresh, []);
  useEffect(() => {
    const out = () => setMe(null);
    window.addEventListener("tracelume:signed-out", out);
    return () => window.removeEventListener("tracelume:signed-out", out);
  }, []);

  if (err)
    return (
      <div className="auth-wrap">
        <ErrorNote error={`Tracelume is unreachable: ${err}`} />
      </div>
    );
  if (!config || me === undefined) return <div className="auth-wrap muted">Loading…</div>;
  if (config.setup_required) return <Setup onDone={refresh} />;
  if (!me) return <Login config={config} onDone={refresh} />;
  return <MeCtx.Provider value={{ me, config, refresh }}>{children}</MeCtx.Provider>;
}

function Brand() {
  return (
    <div className="auth-brand">
      <svg viewBox="0 0 32 32" aria-hidden>
        <circle cx="16" cy="16" r="12" fill="none" stroke="currentColor" strokeWidth="2.5" />
        <circle cx="16" cy="16" r="4.5" fill="currentColor" />
      </svg>
      <span>Tracelume</span>
    </div>
  );
}

function Login({ config, onDone }: { config: AuthConfig; onDone: () => void }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(() => new URLSearchParams(location.search).get("error"));

  const submit = (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    auth
      .login(email, password)
      .then(() => {
        if (location.pathname === "/login") history.replaceState(null, "", "/");
        onDone();
      })
      .catch((e: Error) => setErr(e.message))
      .finally(() => setBusy(false));
  };

  return (
    <div className="auth-wrap">
      <form className="auth-card" onSubmit={submit}>
        <Brand />
        <h1>Sign in</h1>
        {config.sso && (
          <a className="btn sso-btn" href="/api/auth/sso/start">
            Continue with {config.sso.name}
          </a>
        )}
        {config.sso && config.password_login && <div className="or">or</div>}
        {config.password_login && (
          <>
            <label className="field">
              <span>Email</span>
              <input type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required autoFocus />
            </label>
            <label className="field">
              <span>Password</span>
              <input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
            </label>
            <button className="primary" disabled={busy}>
              {busy ? "Signing in…" : "Sign in"}
            </button>
          </>
        )}
        <ErrorNote error={err} />
      </form>
    </div>
  );
}

function Setup({ onDone }: { onDone: () => void }) {
  const [f, setF] = useState({ code: "", email: "", name: "", password: "" });
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement>) => setF({ ...f, [k]: e.target.value });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    auth
      .setup(f)
      .then(onDone)
      .catch((e: Error) => setErr(e.message))
      .finally(() => setBusy(false));
  };
  return (
    <div className="auth-wrap">
      <form className="auth-card" onSubmit={submit}>
        <Brand />
        <h1>Create the first admin</h1>
        <p className="muted">
          Tracelume printed a one-time setup code in its log when it started. You become a super-admin, who can also
          create organizations.
        </p>
        <label className="field">
          <span>Setup code</span>
          <input className="mono" value={f.code} onChange={set("code")} required autoFocus />
        </label>
        <label className="field">
          <span>Your name</span>
          <input value={f.name} onChange={set("name")} autoComplete="name" />
        </label>
        <label className="field">
          <span>Email</span>
          <input type="email" value={f.email} onChange={set("email")} autoComplete="username" required />
        </label>
        <label className="field">
          <span>Password (10 characters or more)</span>
          <input type="password" value={f.password} onChange={set("password")} autoComplete="new-password" minLength={10} required />
        </label>
        <button className="primary" disabled={busy}>
          Create account
        </button>
        <ErrorNote error={err} />
      </form>
    </div>
  );
}

/** Organization switcher, the signed-in person, and sign out. */
export function SideAccount() {
  const m = useMe();
  const nav = useNavigate();
  if (!m) return null;
  const { me, config, refresh } = m;
  const switchOrg = (org: string) =>
    auth.switchOrg(org).then(() => {
      refresh();
      nav("/findings");
      window.dispatchEvent(new Event("tracelume:findings-changed"));
    });
  return (
    <div className="side-account">
      {me.orgs.length > 1 ? (
        <select value={me.org} onChange={(e) => switchOrg(e.target.value)} aria-label="Organization">
          {me.orgs.map((o) => (
            <option key={o.id} value={o.id}>
              {o.name}
            </option>
          ))}
        </select>
      ) : (
        <div className="org-name">{me.orgs[0]?.name ?? me.org}</div>
      )}
      <div className="who" title={me.name}>
        <span className="ellip">{me.user?.name || me.name}</span>
        <span className={`pill role-${me.role}`}>{me.role}</span>
      </div>
      {config.auth_enabled && me.user && (
        <button
          className="link"
          onClick={() =>
            auth.logout().finally(() => {
              history.replaceState(null, "", "/");
              refresh();
            })
          }
        >
          Sign out
        </button>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- settings

const TABS: { key: string; label: string; need?: Role; superadmin?: boolean }[] = [
  { key: "account", label: "My account" },
  { key: "members", label: "Members", need: "admin" },
  { key: "tokens", label: "API tokens", need: "admin" },
  { key: "audit", label: "Audit log", need: "admin" },
  { key: "orgs", label: "Organizations", superadmin: true },
  { key: "storage", label: "Storage", superadmin: true },
];

export function Settings() {
  const { tab = "account" } = useParams();
  const m = useMe();
  if (!m) return null;
  const visible = TABS.filter((t) => (t.superadmin ? m.me.superadmin : !t.need || RANK[m.me.role] >= RANK[t.need]));
  return (
    <div className="page">
      <div className="tabs">
        {visible.map((t) => (
          <NavLink key={t.key} to={`/settings/${t.key}`} className={tab === t.key ? "on" : ""}>
            {t.label}
          </NavLink>
        ))}
      </div>
      {tab === "account" && <MyAccount />}
      {tab === "members" && <Members />}
      {tab === "tokens" && <Tokens />}
      {tab === "audit" && <Audit />}
      {tab === "orgs" && <Orgs />}
      {tab === "storage" && <Storage />}
    </div>
  );
}

function MyAccount() {
  const m = useMe()!;
  const [cur, setCur] = useState("");
  const [next, setNext] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const u = m.me.user;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setErr(null);
    setMsg(null);
    auth
      .changePassword(cur, next)
      .then(() => {
        setMsg("Password changed. Other sessions were signed out.");
        setCur("");
        setNext("");
      })
      .catch((e: Error) => setErr(e.message));
  };
  return (
    <section className="panel narrow">
      <div className="kv">
        <span>Name</span>
        <b>{u?.name ?? m.me.name}</b>
        <span>Email</span>
        <b>{u?.email ?? "–"}</b>
        <span>Organization</span>
        <b>{m.me.org}</b>
        <span>Role</span>
        <b>
          {m.me.role}
          {m.me.superadmin && " · super-admin"}
        </b>
        <span>Sign-in</span>
        <b>{u?.sso ? "single sign-on" : "password"}</b>
      </div>
      {u && (
        <form className="stack" onSubmit={submit}>
          <h2>Change password</h2>
          {!u.sso && (
            <label className="field">
              <span>Current password</span>
              <input type="password" value={cur} onChange={(e) => setCur(e.target.value)} autoComplete="current-password" required />
            </label>
          )}
          <label className="field">
            <span>New password</span>
            <input type="password" value={next} onChange={(e) => setNext(e.target.value)} autoComplete="new-password" minLength={10} required />
          </label>
          <div>
            <button className="primary">Change password</button> <span className="muted">{msg}</span>
          </div>
          <ErrorNote error={err} />
        </form>
      )}
    </section>
  );
}

function Members() {
  const m = useMe()!;
  const { data, error, reload } = useAsync(() => auth.members(), [m.me.org]);
  const [f, setF] = useState({ email: "", name: "", role: "viewer" as Role, password: "" });
  const [err, setErr] = useState<string | null>(null);
  const run = (p: Promise<unknown>) =>
    p
      .then(() => {
        setErr(null);
        reload();
      })
      .catch((e: Error) => setErr(e.message));
  const add = (e: FormEvent) => {
    e.preventDefault();
    run(auth.addMember({ ...f, password: f.password || undefined }).then(() => setF({ email: "", name: "", role: "viewer", password: "" })));
  };
  const reset = (id: string, email: string) => {
    const pw = prompt(`New password for ${email} (10 characters or more). They will be signed out.`);
    if (pw) run(auth.resetPassword(id, pw));
  };
  return (
    <>
      <section className="panel">
        <div className="panel-head">
          <h2>Members of {m.me.org}</h2>
          <span className="muted">Viewers read; analysts also triage, hunt, run SQL and request actions; admins manage access and approve actions.</span>
        </div>
        <ErrorNote error={error} />
        <table className="grid">
          <thead>
            <tr>
              <th>Email</th>
              <th>Name</th>
              <th>Role</th>
              <th>Sign-in</th>
              <th>Last sign-in</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {(data?.members ?? []).map((u) => (
              <tr key={u.id}>
                <td>{u.email}</td>
                <td>{u.name}</td>
                <td>
                  <select value={u.role} onChange={(e) => run(auth.setRole(u.id, e.target.value as Role))} disabled={u.id === m.me.user?.id}>
                    <option value="viewer">viewer</option>
                    <option value="analyst">analyst</option>
                    <option value="admin">admin</option>
                  </select>
                </td>
                <td className="muted">{[u.sso && "SSO", u.password && "password"].filter(Boolean).join(", ") || "–"}</td>
                <td className="muted nowrap">{u.last_login ? ago(u.last_login) : "never"}</td>
                <td className="nowrap">
                  {u.id !== m.me.user?.id && (
                    <>
                      {u.password && (
                        <button className="mini" onClick={() => reset(u.id, u.email)}>
                          Reset password
                        </button>
                      )}{" "}
                      <button className="mini" onClick={() => confirm(`Remove ${u.email} from ${m.me.org}?`) && run(auth.removeMember(u.id))}>
                        Remove
                      </button>
                    </>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
      <section className="panel">
        <h2>Add a member</h2>
        <form className="toolbar" onSubmit={add}>
          <label className="field">
            <span>Email</span>
            <input type="email" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} required />
          </label>
          <label className="field">
            <span>Name</span>
            <input value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />
          </label>
          <label className="field">
            <span>Role</span>
            <select value={f.role} onChange={(e) => setF({ ...f, role: e.target.value as Role })}>
              <option value="viewer">viewer</option>
              <option value="analyst">analyst</option>
              <option value="admin">admin</option>
            </select>
          </label>
          <label className="field">
            <span>Initial password {m.config.sso ? "(optional with SSO)" : ""}</span>
            <input type="password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} autoComplete="new-password" />
          </label>
          <button className="primary">Add</button>
        </form>
        <div className="muted small">Existing Tracelume users keep their password; new users need one unless they sign in with single sign-on.</div>
        <ErrorNote error={err} />
      </section>
    </>
  );
}

function Tokens() {
  const m = useMe()!;
  const { data, error, reload } = useAsync(() => auth.tokens(), [m.me.org]);
  const [f, setF] = useState({ name: "", kind: "ingest", expires_days: "" });
  const [made, setMade] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const create = (e: FormEvent) => {
    e.preventDefault();
    setErr(null);
    auth
      .createToken({ name: f.name, kind: f.kind, expires_days: f.expires_days ? Number(f.expires_days) : undefined })
      .then((r) => {
        setMade(r.token);
        setF({ name: "", kind: "ingest", expires_days: "" });
        reload();
      })
      .catch((e: Error) => setErr(e.message));
  };
  return (
    <>
      <section className="panel">
        <h2>New token</h2>
        <form className="toolbar" onSubmit={create}>
          <label className="field">
            <span>Name</span>
            <input value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="checkout-service" required />
          </label>
          <label className="field">
            <span>Allows</span>
            <select value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value })}>
              <option value="ingest">sending telemetry (SDKs, collectors)</option>
              <option value="viewer">API as viewer</option>
              <option value="analyst">API as analyst</option>
              <option value="admin">API as admin</option>
            </select>
          </label>
          <label className="field">
            <span>Expires in days</span>
            <input type="number" min={1} value={f.expires_days} onChange={(e) => setF({ ...f, expires_days: e.target.value })} placeholder="never" />
          </label>
          <button className="primary">Create</button>
        </form>
        {made && (
          <div className="token-made">
            <div>Copy this token now. Tracelume keeps only a hash and cannot show it again.</div>
            <code className="mono">{made}</code>
            <button className="mini" onClick={() => navigator.clipboard.writeText(made)}>
              Copy
            </button>
          </div>
        )}
        <ErrorNote error={err} />
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Tokens for {m.me.org}</h2>
          <span className="muted">SDKs send them as Authorization: Bearer; the token decides which organization the data joins.</span>
        </div>
        <ErrorNote error={error} />
        {data && data.tokens.length === 0 ? (
          <Empty>No tokens yet.</Empty>
        ) : (
          <table className="grid">
            <thead>
              <tr>
                <th>Name</th>
                <th>Token</th>
                <th>Allows</th>
                <th>Created</th>
                <th>Expires</th>
                <th>Last used</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {(data?.tokens ?? []).map((t) => (
                <tr key={t.id}>
                  <td>{t.name}</td>
                  <td className="mono">{t.prefix}…</td>
                  <td>{t.kind === "ingest" ? "telemetry" : `API (${t.kind})`}</td>
                  <td className="muted nowrap">
                    {fmtTime(t.created_at)} by {t.created_by}
                  </td>
                  <td className="muted nowrap">{t.expires_at ? fmtTime(t.expires_at) : "never"}</td>
                  <td className="muted nowrap">{t.last_used ? ago(t.last_used) : "not since restart"}</td>
                  <td>
                    <button
                      className="mini"
                      onClick={() =>
                        confirm(`Revoke ${t.name}? Anything using it stops working.`) &&
                        auth
                          .revokeToken(t.id)
                          .then(reload)
                          .catch((e: Error) => setErr(e.message))
                      }
                    >
                      Revoke
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </>
  );
}

function Audit() {
  const m = useMe()!;
  const { data, error } = useAsync(() => auth.audit(), [m.me.org]);
  const [q, setQ] = useState("");
  const rows = (data?.events ?? []).filter((e) => !q || `${e.actor} ${e.action} ${e.target}`.toLowerCase().includes(q.toLowerCase()));
  return (
    <section className="panel">
      <div className="panel-head">
        <h2>Audit log</h2>
        <input className="filter" placeholder="Filter" value={q} onChange={(e) => setQ(e.target.value)} />
      </div>
      <ErrorNote error={error} />
      <table className="grid">
        <thead>
          <tr>
            <th>Time</th>
            <th>Who</th>
            <th>Action</th>
            <th>Target</th>
            <th>Address</th>
            <th>Details</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((e, i) => (
            <tr key={i}>
              <td className="nowrap muted">{fmtTime(e.ts)}</td>
              <td>{e.actor}</td>
              <td className="mono">{e.action}</td>
              <td className="ellip">{e.target}</td>
              <td className="mono muted">{e.ip}</td>
              <td className="mono muted small ellip" title={JSON.stringify(e.data)}>
                {Object.keys(e.data).length ? JSON.stringify(e.data) : ""}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

function Orgs() {
  const m = useMe()!;
  const { data, error, reload } = useAsync(() => auth.orgs(), []);
  const [f, setF] = useState({ id: "", name: "" });
  const [err, setErr] = useState<string | null>(null);
  const create = (e: FormEvent) => {
    e.preventDefault();
    auth
      .createOrg(f.id, f.name)
      .then(() => {
        setF({ id: "", name: "" });
        setErr(null);
        reload();
        m.refresh();
      })
      .catch((e: Error) => setErr(e.message));
  };
  return (
    <>
      <section className="panel">
        <div className="panel-head">
          <h2>Organizations</h2>
          <span className="muted">Each has its own data, members, tokens, findings, AI agent and rules (rules dir/orgs/&lt;id&gt;/).</span>
        </div>
        <ErrorNote error={error} />
        <table className="grid">
          <thead>
            <tr>
              <th>Id</th>
              <th>Name</th>
              <th className="num">Members</th>
              <th>Created</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {(data?.orgs ?? []).map((o) => (
              <tr key={o.id}>
                <td className="mono">{o.id}</td>
                <td>{o.name}</td>
                <td className="num">{o.members}</td>
                <td className="muted">{fmtTime(o.created_at)}</td>
                <td>{o.running ? <span className="pill st-resolved">running</span> : <span className="pill">stopped</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
      <section className="panel">
        <h2>New organization</h2>
        <form className="toolbar" onSubmit={create}>
          <label className="field">
            <span>Id (lowercase letters, digits, dashes)</span>
            <input className="mono" value={f.id} onChange={(e) => setF({ ...f, id: e.target.value })} pattern="[a-z][a-z0-9-]{1,39}" required />
          </label>
          <label className="field">
            <span>Name</span>
            <input value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />
          </label>
          <button className="primary">Create</button>
        </form>
        <div className="muted small">You become its admin. Then switch to it, add members and create an ingest token for its services.</div>
        <ErrorNote error={err} />
      </section>
    </>
  );
}

function Storage() {
  const { data, error } = useAsync(() => auth.storage(), []);
  const plural = (n: number, unit: string) => `${n} ${unit}${n === 1 ? "" : "s"}`;
  const days = (s: number) => (s % 86400 === 0 ? plural(s / 86400, "day") : s % 3600 === 0 ? plural(s / 3600, "hour") : plural(s, "second"));
  return (
    <section className="panel">
      <div className="panel-head">
        <h2>Storage</h2>
        <span className="muted">
          {data?.policy
            ? `Policy ${data.policy}: data older than ${days(data.cold_after_secs ?? 0)} moves to the cold volume.`
            : "Cold storage is off. Set TRACELUME_COLD_STORAGE_POLICY to move older data to S3."}
        </span>
      </div>
      <ErrorNote error={error} />
      <table className="grid">
        <thead>
          <tr>
            <th>Table</th>
            <th>Disk</th>
            <th className="num">Rows</th>
            <th className="num">Size</th>
            <th className="num">Parts</th>
            <th>Oldest</th>
            <th>Newest</th>
          </tr>
        </thead>
        <tbody>
          {(data?.parts ?? []).map((p) => (
            <tr key={p.table + p.disk}>
              <td>{p.table}</td>
              <td className="mono">{p.disk}</td>
              <td className="num">{fmtNum(p.rows, 0)}</td>
              <td className="num">{fmtBytes(p.bytes)}</td>
              <td className="num">{p.parts}</td>
              <td className="muted nowrap">{fmtTime(p.oldest * 1000)}</td>
              <td className="muted nowrap">{fmtTime(p.newest * 1000)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

// ---------------------------------------------------------------- response actions

const STATUS_TEXT: Record<ActionStatus, string> = {
  pending: "waiting for approval",
  approved: "running",
  rejected: "rejected",
  expired: "expired",
  executed: "done",
  failed: "failed",
};

function ActionStatusPill({ s }: { s: ActionStatus }) {
  return <span className={`pill act-${s}`}>{STATUS_TEXT[s]}</span>;
}

function ActionCard({ a, onChange, showFinding }: { a: ActionRequest; onChange: () => void; showFinding?: boolean }) {
  const m = useMe();
  const isAdmin = useCan("admin");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const mine = a.requested_by === m?.me.name;
  const approvedByMe = a.approvals.some((d) => d.by === m?.me.name);
  const decide = (p: Promise<unknown>) => {
    setBusy(true);
    setErr(null);
    p.then(onChange)
      .catch((e: Error) => setErr(e.message))
      .finally(() => setBusy(false));
  };
  return (
    <div className={`action-card act-${a.status}`}>
      <div className="action-head">
        <b>{a.action_name}</b>
        <span className="mono">{Object.values(a.params).join(", ")}</span>
        <ActionStatusPill s={a.status} />
      </div>
      {showFinding && (
        <div className="small">
          For <Link to={`/findings/${a.finding_id}`}>{a.finding_title}</Link>
        </div>
      )}
      <div className="small">
        <span className="muted">Requested by</span> {a.requested_by === "ai-agent" ? "the AI agent" : a.requested_by}{" "}
        <span className="muted">{ago(a.requested_at)}:</span> {a.reason}
      </div>
      {a.approvals.length > 0 && (
        <div className="small">
          <span className="muted">Approved by</span>{" "}
          {a.approvals.map((d) => `${d.by}${d.note ? ` (“${d.note}”)` : ""}`).join(", ")}
        </div>
      )}
      {a.rejected && (
        <div className="small">
          <span className="muted">Rejected by</span> {a.rejected.by}
          {a.rejected.note && `: ${a.rejected.note}`}
        </div>
      )}
      {a.result && <div className={`mono small ${a.status === "failed" ? "text-err" : "muted"}`}>{a.result}</div>}
      {a.status === "pending" && (
        <div className="small muted">
          {a.approvals.length} of {a.approvals_needed} approvals · expires {fmtTime(a.expires_at)}
        </div>
      )}
      {a.status === "pending" && isAdmin && (
        <div className="detail-actions">
          <input className="grow" placeholder="Note (optional)" value={note} onChange={(e) => setNote(e.target.value)} />
          <button
            className="primary"
            disabled={busy || mine || approvedByMe}
            title={mine ? "You requested this; another admin must approve it" : approvedByMe ? "You already approved" : ""}
            onClick={() => decide(actions.approve(a.id, note))}
          >
            {a.approvals.length + 1 >= a.approvals_needed ? "Approve and run" : "Approve"}
          </button>
          <button className="btn" disabled={busy} onClick={() => decide(actions.reject(a.id, note))}>
            Reject
          </button>
        </div>
      )}
      <ErrorNote error={err} />
    </div>
  );
}

/** Response actions for one finding: past requests and a way to ask for one. */
export function FindingActions({ findingId }: { findingId: string }) {
  const canRequest = useCan("analyst");
  const { data: cat } = useAsync(() => actions.catalog(findingId), [findingId]);
  const { data, reload } = useAsync(() => actions.list({ finding: findingId }), [findingId]);
  const [pick, setPick] = useState("");
  const [reason, setReason] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const available = cat?.actions ?? [];
  const requests = data?.requests ?? [];
  if (available.length === 0 && requests.length === 0) return null;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setErr(null);
    actions
      .request(findingId, pick || available[0].id, reason)
      .then(() => {
        setReason("");
        reload();
        window.dispatchEvent(new Event("tracelume:actions-changed"));
      })
      .catch((e: Error) => setErr(e.message));
  };
  return (
    <div>
      <div className="attrs-title">Response actions</div>
      <div className="stack">
        {requests.map((a) => (
          <ActionCard
            key={a.id}
            a={a}
            onChange={() => {
              reload();
              window.dispatchEvent(new Event("tracelume:actions-changed"));
            }}
          />
        ))}
        {canRequest && available.length > 0 && (
          <form className="detail-actions" onSubmit={submit}>
            <select value={pick || available[0].id} onChange={(e) => setPick(e.target.value)}>
              {available.map((s) => (
                <option key={s.id} value={s.id} title={s.description}>
                  {s.name}
                  {s.approvals > 1 ? ` (${s.approvals} approvals)` : ""}
                </option>
              ))}
            </select>
            <input className="grow" placeholder="Why is this needed?" value={reason} onChange={(e) => setReason(e.target.value)} required />
            <button className="btn">Request</button>
          </form>
        )}
        <ErrorNote error={err} />
      </div>
    </div>
  );
}

export function Actions() {
  const [tab, setTab] = useState<"pending" | "all">("pending");
  const { data, error, reload } = useAsync(() => actions.list(tab === "pending" ? { status: "pending" } : {}), [tab]);
  const changed = () => {
    reload();
    window.dispatchEvent(new Event("tracelume:actions-changed"));
  };
  return (
    <div className="page">
      <div className="toolbar">
        <div className="seg">
          <button className={tab === "pending" ? "on" : ""} onClick={() => setTab("pending")}>
            Waiting for approval
          </button>
          <button className={tab === "all" ? "on" : ""} onClick={() => setTab("all")}>
            All
          </button>
        </div>
        <span className="muted">
          Actions run only after an admin other than the requester approves. Every request and decision is in the audit log.
        </span>
      </div>
      <ErrorNote error={error} />
      {data && data.requests.length === 0 ? (
        <Empty>{tab === "pending" ? "Nothing waiting for approval." : "No actions requested yet. Request them from a finding."}</Empty>
      ) : (
        <div className="cards">
          {(data?.requests ?? []).map((a) => (
            <ActionCard key={a.id} a={a} onChange={changed} showFinding />
          ))}
        </div>
      )}
    </div>
  );
}

export function ActionsBadge() {
  const [n, setN] = useState(0);
  useEffect(() => {
    const load = () =>
      actions
        .list({ status: "pending" })
        .then((r) => setN(r.pending))
        .catch(() => {});
    load();
    const t = setInterval(load, 30000);
    window.addEventListener("tracelume:actions-changed", load);
    return () => {
      clearInterval(t);
      window.removeEventListener("tracelume:actions-changed", load);
    };
  }, []);
  return n > 0 ? (
    <span className="badge" style={{ ["--sev" as string]: "var(--warn)" }}>
      {n}
    </span>
  ) : null;
}
