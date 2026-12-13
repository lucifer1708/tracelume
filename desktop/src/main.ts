import { invoke } from "@tauri-apps/api/core";

type Server = { id: string; name: string; url: string; last_opened: number | null; alerts: boolean; alert_level: string };
type AlertStatus = { open: number; open_more: boolean; pending: number; error: string | null; checked_at: number | null };
type Who = { name: string; org: string; role: string };
const LEVELS = ["low", "medium", "high", "critical"];
type ServerList = { servers: Server[]; last: string | null; reopen_last: boolean };
type Health = { version: string; clickhouse: boolean; insecure: boolean };

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const list = $<HTMLUListElement>("servers");
const status = $<HTMLParagraphElement>("status");
const urlInput = $<HTMLInputElement>("url");
const nameInput = $<HTMLInputElement>("name");
const reopen = $<HTMLInputElement>("reopen");

function say(text: string, kind: "" | "ok" | "warn" | "err" = "") {
  status.textContent = text;
  status.className = `status ${kind}`;
}

const message = (e: unknown) => (typeof e === "string" ? e : e instanceof Error ? e.message : String(e));
const insecure = (url: string) => {
  try {
    const u = new URL(url);
    return u.protocol === "http:" && !/^(localhost|127\.|\[::1\]$)|\.localhost$/.test(u.hostname);
  } catch {
    return false;
  }
};

async function open(id: string) {
  say("Opening…");
  try {
    await invoke("open_server", { id });
  } catch (e) {
    say(message(e), "err");
  }
}

function render(data: ServerList, statuses: Record<string, AlertStatus> = {}) {
  list.replaceChildren();
  const sorted = [...data.servers].sort((a, b) => (b.last_opened ?? 0) - (a.last_opened ?? 0));
  for (const s of sorted) {
    const li = document.createElement("li");
    li.className = "server";
    const btn = document.createElement("button");
    btn.className = "open";
    btn.title = `Open ${s.url}`;
    const name = document.createElement("span");
    name.className = "name";
    name.textContent = s.name;
    if (insecure(s.url)) {
      const tag = document.createElement("span");
      tag.className = "tag";
      tag.textContent = "not encrypted";
      tag.title = "Traffic to this server, including your password, is sent unencrypted. Use https.";
      name.append(tag);
    }
    const url = document.createElement("span");
    url.className = "url";
    url.textContent = s.url;
    btn.append(name, url);
    btn.onclick = () => open(s.id);
    const rm = document.createElement("button");
    rm.className = "remove";
    rm.textContent = "Remove";
    rm.onclick = async () => {
      if (!confirm(`Remove ${s.name} from the list? You can add it again later.`)) return;
      await invoke("remove_server", { id: s.id });
      await refresh();
    };
    const alerts = document.createElement("button");
    alerts.className = "remove";
    alerts.textContent = s.alerts ? "Alerts on" : "Alerts";
    alerts.title = "Desktop notifications for new findings and approvals";
    const panel = alertPanel(s);
    panel.hidden = true;
    alerts.onclick = () => (panel.hidden = !panel.hidden);
    const row = document.createElement("div");
    row.className = "server-row";
    row.append(btn, alerts, rm);
    li.append(row, panel);
    if (s.alerts) li.append(alertLine(statuses[s.id]));
    list.append(li);
  }
  $("empty").hidden = data.servers.length > 0;
  reopen.checked = data.reopen_last;
}

async function refresh() {
  const [data, statuses] = await Promise.all([
    invoke<ServerList>("list_servers"),
    invoke<Record<string, AlertStatus>>("alert_status"),
  ]);
  render(data, statuses);
  return data;
}

function alertLine(st: AlertStatus | undefined) {
  const p = document.createElement("p");
  p.className = "alert-line";
  if (!st) p.textContent = "Alerts on · checking…";
  else if (st.error) {
    p.textContent = `Alerts paused: ${st.error}`;
    p.classList.add("err");
  } else {
    const parts = [`${st.open}${st.open_more ? "+" : ""} open`];
    if (st.pending) parts.push(`${st.pending} awaiting approval`);
    p.textContent = `Alerts on · ${parts.join(" · ")}`;
  }
  return p;
}

function levelSelect(value: string) {
  const sel = document.createElement("select");
  for (const l of LEVELS) {
    const o = document.createElement("option");
    o.value = l;
    o.textContent = `${l} and above`;
    sel.append(o);
  }
  sel.value = value;
  return sel;
}

function alertPanel(s: Server) {
  const box = document.createElement("div");
  box.className = "alert-panel";
  const msg = document.createElement("p");
  msg.className = "status";
  const level = levelSelect(s.alert_level);
  const levelLabel = document.createElement("label");
  levelLabel.append(Object.assign(document.createElement("span"), { textContent: "Notify for findings" }), level);
  if (s.alerts) {
    const off = Object.assign(document.createElement("button"), { type: "button", className: "secondary", textContent: "Turn off alerts" });
    level.onchange = async () => {
      await invoke("set_alert_level", { id: s.id, level: level.value });
      msg.textContent = "Saved.";
      msg.className = "status ok";
    };
    off.onclick = async () => {
      await invoke("disable_alerts", { id: s.id });
      await refresh();
    };
    const note = Object.assign(document.createElement("p"), {
      className: "muted small",
      textContent: "The token is kept in your system keychain. Approval requests always notify.",
    });
    box.append(levelLabel, note, msg, Object.assign(document.createElement("div"), { className: "row" }));
    box.lastElementChild!.append(off);
    return box;
  }
  const intro = Object.assign(document.createElement("p"), {
    className: "muted small",
    textContent:
      "Get a desktop notification for new findings and for actions waiting for approval. Paste a viewer API token from Settings ▸ API tokens on this server. It is stored in your system keychain.",
  });
  const tokenInput = Object.assign(document.createElement("input"), { type: "password", placeholder: "tlm_…", spellcheck: false });
  tokenInput.autocomplete = "off";
  const tokenLabel = document.createElement("label");
  tokenLabel.append(Object.assign(document.createElement("span"), { textContent: "Viewer token" }), tokenInput);
  const on = Object.assign(document.createElement("button"), { type: "button", textContent: "Turn on alerts" });
  on.onclick = async () => {
    on.disabled = true;
    msg.textContent = "Checking the token…";
    msg.className = "status";
    try {
      const who = await invoke<Who>("enable_alerts", { id: s.id, token: tokenInput.value, level: level.value });
      tokenInput.value = "";
      msg.textContent = `Alerts on for ${who.org} as ${who.name}.`;
      msg.className = "status ok";
      setTimeout(() => void refresh(), 800);
    } catch (e) {
      msg.textContent = message(e);
      msg.className = "status err";
    } finally {
      on.disabled = false;
    }
  };
  const row = Object.assign(document.createElement("div"), { className: "row" });
  row.append(on);
  box.append(intro, tokenLabel, levelLabel, msg, row);
  return box;
}

async function check(): Promise<Health | null> {
  say("Connecting…");
  try {
    const h = await invoke<Health>("check_server", { url: urlInput.value });
    const parts = [`Tracelume ${h.version} answered.`];
    if (!h.clickhouse) parts.push("Its database is not reachable right now.");
    if (h.insecure) parts.push("The connection is not encrypted; use https for a server on another machine.");
    say(parts.join(" "), h.insecure || !h.clickhouse ? "warn" : "ok");
    return h;
  } catch (e) {
    say(message(e), "err");
    return null;
  }
}

$("check").onclick = () => void check();

$<HTMLFormElement>("add").onsubmit = async (ev) => {
  ev.preventDefault();
  const buttons = document.querySelectorAll<HTMLButtonElement>("form button");
  buttons.forEach((b) => (b.disabled = true));
  try {
    if (!(await check())) return;
    const s = await invoke<Server>("add_server", { name: nameInput.value, url: urlInput.value });
    urlInput.value = nameInput.value = "";
    await open(s.id);
  } catch (e) {
    say(message(e), "err");
  } finally {
    buttons.forEach((b) => (b.disabled = false));
  }
};

reopen.onchange = () => void invoke("set_reopen_last", { on: reopen.checked });

async function start() {
  const data = await refresh();
  setInterval(() => {
    // Keep alert counts fresh, but never rebuild a row the user is typing in.
    if (!document.querySelector(".alert-panel:not([hidden])")) void refresh();
  }, 15000);
  // ?stay means the user came back on purpose (Server ▸ Switch Server).
  const stay = new URLSearchParams(location.search).has("stay");
  if (!stay && data.reopen_last && data.last && data.servers.some((s) => s.id === data.last)) {
    await open(data.last);
  } else {
    (data.servers.length ? list.querySelector<HTMLButtonElement>("button.open") : urlInput)?.focus();
  }
}

start().catch((e) => say(message(e), "err"));
