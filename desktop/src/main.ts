import { invoke } from "@tauri-apps/api/core";

type Server = { id: string; name: string; url: string; last_opened: number | null };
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

function render(data: ServerList) {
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
      render(await invoke<ServerList>("list_servers"));
    };
    li.append(btn, rm);
    list.append(li);
  }
  $("empty").hidden = data.servers.length > 0;
  reopen.checked = data.reopen_last;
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
  const data = await invoke<ServerList>("list_servers");
  render(data);
  // ?stay means the user came back on purpose (Server ▸ Switch Server).
  const stay = new URLSearchParams(location.search).has("stay");
  if (!stay && data.reopen_last && data.last && data.servers.some((s) => s.id === data.last)) {
    await open(data.last);
  } else {
    (data.servers.length ? list.querySelector<HTMLButtonElement>("button.open") : urlInput)?.focus();
  }
}

start().catch((e) => say(message(e), "err"));
