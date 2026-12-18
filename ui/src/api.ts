// Typed client for the Tracelume REST API.

export type Attrs = Record<string, string>;

export interface LogHit {
  ts_ns: number;
  time: string;
  service: string;
  severity_text: string;
  body: string;
  trace_id: string;
  span_id: string;
  attributes: Attrs;
  resource_attributes: Attrs;
}

export interface Stream {
  org: string;
  type: "logs" | "metrics" | "traces";
  name: string;
  retention_days: number;
  description: string;
}

export interface MetricInfo {
  name: string;
  kind: string;
  unit: string;
  services: string[];
  labels: string[];
}

export interface Series {
  labels: Record<string, string>;
  points: [number, number][];
}

export interface TraceSummary {
  trace_id: string;
  start_ms: number;
  duration_ms: number;
  spans: number;
  errors: number;
  root_name: string;
  root_service: string;
  services: string[];
}

export interface Span {
  span_id: string;
  parent_span_id: string;
  service: string;
  name: string;
  kind: string;
  start_ns: number;
  duration_ns: number;
  status_code: string;
  status_message: string;
  attributes: Attrs;
  resource_attributes: Attrs;
  events: string;
}

export interface ServiceRed {
  service: string;
  requests: number;
  errors: number;
  rps: number;
  error_rate: number;
  p50_ms: number;
  p95_ms: number;
  p99_ms: number;
}

export interface Range {
  start: number;
  end: number;
}

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type FindingStatus = "open" | "acknowledged" | "resolved" | "false_positive";

export interface Finding {
  id: string;
  rule_id: string;
  rule_name: string;
  severity: Severity;
  category: string;
  mitre: string[];
  title: string;
  description: string;
  entity: Record<string, string>;
  stream: string;
  source: string;
  first_seen: number;
  last_seen: number;
  count: number;
  distinct_field: string;
  distinct_count: number;
  distinct_values: string[];
  samples: { time_ms: number; service: string; severity: string; body: string; trace_id: string; attributes: Attrs }[];
  query: string;
  status: FindingStatus;
  note: string;
  created_at: number;
  updated_at: number;
  /** Present in list results once the AI agent has looked at the finding. */
  triage?: { status: TriageStatus; verdict: Verdict | "" };
}

export interface LogPattern {
  id: string;
  service: string;
  count: number;
  prev_count: number;
  last_ms: number;
  template: string;
  level: string;
  severity_number: number;
  first_seen: number | null;
  example: string;
}

export interface HuntRun {
  hunt_id: string;
  started_at: number;
  finished_at: number;
  status: "ok" | "error";
  range: [number, number];
  results: number;
  findings_opened: number;
  findings_updated: number;
  error: string;
  summary: string;
  cost_usd: number;
  preview: { entity: Record<string, string>; count: number; title: string | null }[];
  trigger: string;
}

export interface Hunt {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  severity: Severity;
  category: string;
  mitre: string[];
  every: string;
  lookback: string;
  kind: "query" | "sql" | "ai";
  query: string | null;
  sql: string | null;
  ai: string | null;
  stream: string | null;
  group_by: string[];
  threshold: number;
  running: boolean;
  next_run: number | null;
  last_run: HuntRun | null;
}

/** An anomaly finding's sample: a per-minute series with its baseline. */
export interface SeriesSample {
  kind: "series";
  metric: string;
  value: number;
  median: number;
  upper: number;
  points: [number, number][];
}

export type TriageStatus = "queued" | "running" | "done" | "error";
export type Verdict = "true_positive" | "benign" | "needs_review";

export interface Usage {
  input_tokens: number;
  output_tokens: number;
  cache_read_input_tokens: number;
  cache_creation_input_tokens: number;
  cost_usd: number;
}

export interface Triage {
  finding_id: string;
  status: TriageStatus;
  verdict: Verdict | "";
  confidence: "low" | "medium" | "high" | "";
  summary: string;
  evidence: string[];
  recommended_actions: string[];
  related_finding_ids: string[];
  incident_id: string;
  progress: string[];
  steps: { tool: string; input: Record<string, unknown>; ok: boolean; preview: string }[];
  error: string;
  model: string;
  usage: Usage;
  created_at: number;
  updated_at: number;
}

export interface Incident {
  id: string;
  title: string;
  severity: Severity;
  status: "open" | "resolved";
  summary: string;
  finding_ids: string[];
  entities: string[];
  notes: { finding_id: string; verdict: Verdict; summary: string; at: number }[];
  recommended_actions: string[];
  created_at: number;
  updated_at: number;
}

export interface AgentStatus {
  enabled: boolean;
  model: string;
  effort: string;
  auto_triage: string | null;
  daily_budget_usd: number;
  today: { usage: Usage; requests: number };
  triage: { running: number; queued: number };
}

export type ChatItem =
  | { kind: "text"; text: string }
  | { kind: "progress"; text: string }
  | { kind: "tool"; id: string; name: string; input: Record<string, unknown>; ok: boolean; preview: string };

export type ChatTurn = { role: "user"; text: string } | { role: "assistant"; items: ChatItem[] };

export type ChatEvent =
  | { type: "conversation"; id: string }
  | { type: "turn" }
  | { type: "text"; text: string }
  | { type: "progress"; text: string }
  | { type: "tool_call"; id: string; name: string; input: Record<string, unknown> }
  | { type: "tool_result"; id: string; name: string; ok: boolean; preview: string }
  | { type: "rule"; yaml: string; summary: string }
  | { type: "done"; stop_reason: string; usage: Usage }
  | { type: "error"; message: string };

export interface RuleInfo {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  severity: Severity;
  category: string;
  mitre: string[];
  source: string;
  type: "threshold" | "sequence";
  group_by: string[];
  distinct: string | null;
  then: Record<string, unknown> | null;
  threshold: number;
  window: string;
  matched: number;
  fired: number;
  last_fired_ms: number | null;
  /** Saved in this organization, rather than read from a file. */
  saved: boolean;
}

/** The result of testing a rule on stored data. */
export interface RuleTest {
  id: string;
  status: "running" | "done" | "cancelled" | "error";
  error: string;
  rule_id: string;
  range: [number, number];
  covered: [number, number];
  limited: string;
  total: number;
  scanned: number;
  matches: number;
  findings_total: number;
  per_day: number;
  noise: "quiet" | "moderate" | "noisy" | "very_noisy";
  step_ms: number;
  buckets: { t: number; matches: number; findings: number }[];
  findings: Finding[];
  samples: Finding["samples"];
  took_ms: number;
}

export interface SigmaItem {
  file: string;
  title: string;
  sigma_id: string;
  state: "converted" | "partial" | "skipped";
  notes: string[];
  rule_id?: string;
  yaml?: string;
  exists?: boolean;
}

export interface DestinationInfo {
  name: string;
  type: "slack" | "webhook";
  min_severity: Severity;
  rules: string[];
  sent: number;
  failed: number;
  dropped: number;
  last_sent_ms: number | null;
  last_error: string | null;
}

export class ApiError extends Error {}

async function req<T>(method: string, path: string, body?: unknown): Promise<T> {
  const r = await fetch(path, {
    method,
    headers: body ? { "content-type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await r.text();
  let data: unknown;
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    throw new ApiError(text || r.statusText);
  }
  if (r.status === 401 && !path.startsWith("/api/auth/")) window.dispatchEvent(new Event("tracelume:signed-out"));
  if (!r.ok) throw new ApiError((data as { error?: string }).error ?? r.statusText);
  return data as T;
}

const qs = (o: Record<string, string | number | undefined>) =>
  new URLSearchParams(
    Object.entries(o)
      .filter(([, v]) => v !== undefined && v !== "")
      .map(([k, v]) => [k, String(v)]),
  ).toString();

// ---------------- accounts, organizations, response actions

export type Role = "viewer" | "analyst" | "admin";

export interface AuthConfig {
  auth_enabled: boolean;
  setup_required: boolean;
  sso: { name: string } | null;
  password_login: boolean;
}

export interface Me {
  user: { id: string; email: string; name: string; superadmin: boolean; sso: boolean } | null;
  name: string;
  org: string;
  role: Role;
  superadmin: boolean;
  orgs: { id: string; name: string; role: Role }[];
}

export interface Member {
  id: string;
  email: string;
  name: string;
  role: Role;
  sso: boolean;
  password: boolean;
  disabled: boolean;
  last_login: number | null;
}

export interface ApiToken {
  id: string;
  name: string;
  prefix: string;
  kind: "ingest" | Role;
  created_by: string;
  created_at: number;
  expires_at: number | null;
  last_used: number | null;
}

export interface AuditEvent {
  ts: number;
  actor: string;
  action: string;
  target: string;
  ip: string;
  data: Record<string, unknown>;
}

export interface OrgInfo {
  id: string;
  name: string;
  created_at: number;
  members: number;
  running: boolean;
}

export interface StoragePart {
  table: string;
  disk: string;
  bytes: number;
  rows: number;
  parts: number;
  oldest: number;
  newest: number;
}

export interface ActionSpec {
  id: string;
  name: string;
  description: string;
  requires: string[];
  rules: string[];
  approvals: number;
  expires: string;
}

export interface Decision {
  by: string;
  at: number;
  note: string;
}

export type ActionStatus = "pending" | "approved" | "rejected" | "expired" | "executed" | "failed";

export interface ActionRequest {
  id: string;
  action_id: string;
  action_name: string;
  finding_id: string;
  finding_title: string;
  rule_id: string;
  params: Record<string, string>;
  reason: string;
  requested_by: string;
  requested_at: number;
  expires_at: number;
  approvals_needed: number;
  approvals: Decision[];
  status: ActionStatus;
  rejected: Decision | null;
  executed_at: number | null;
  result: string;
}

export const auth = {
  config: () => req<AuthConfig>("GET", "/api/auth/config"),
  me: () => req<Me>("GET", "/api/auth/me"),
  setup: (b: { code: string; email: string; name: string; password: string }) => req<Me>("POST", "/api/auth/setup", b),
  login: (email: string, password: string) => req<Me>("POST", "/api/auth/login", { email, password }),
  logout: () => req<{ ok: boolean }>("POST", "/api/auth/logout"),
  switchOrg: (org: string) => req<Me>("POST", "/api/auth/org", { org }),
  changePassword: (current: string, next: string) => req<{ ok: boolean }>("POST", "/api/auth/password", { current, new: next }),
  members: () => req<{ members: Member[] }>("GET", "/api/org/members"),
  addMember: (b: { email: string; name?: string; role: Role; password?: string }) =>
    req<{ id: string; created: boolean }>("POST", "/api/org/members", b),
  setRole: (id: string, role: Role) => req<{ ok: boolean }>("PUT", `/api/org/members/${id}`, { role }),
  removeMember: (id: string) => req<{ ok: boolean }>("DELETE", `/api/org/members/${id}`),
  resetPassword: (id: string, password: string) => req<{ ok: boolean }>("POST", `/api/org/members/${id}/password`, { password }),
  tokens: () => req<{ tokens: ApiToken[] }>("GET", "/api/org/tokens"),
  createToken: (b: { name: string; kind: string; expires_days?: number }) =>
    req<{ token: string; info: ApiToken }>("POST", "/api/org/tokens", b),
  revokeToken: (id: string) => req<{ ok: boolean }>("DELETE", `/api/org/tokens/${id}`),
  audit: (limit = 300) => req<{ events: AuditEvent[] }>("GET", `/api/org/audit?limit=${limit}`),
  orgs: () => req<{ orgs: OrgInfo[] }>("GET", "/api/admin/orgs"),
  createOrg: (id: string, name: string) => req<OrgInfo>("POST", "/api/admin/orgs", { id, name }),
  storage: () => req<{ policy: string | null; cold_after_secs: number | null; parts: StoragePart[] }>("GET", "/api/admin/storage"),
};

export const actions = {
  catalog: (finding?: string) =>
    req<{ actions: ActionSpec[] }>("GET", `/api/actions/catalog${finding ? `?finding=${encodeURIComponent(finding)}` : ""}`),
  list: (o: { status?: string; finding?: string } = {}) =>
    req<{ requests: ActionRequest[]; pending: number }>("GET", `/api/actions?${qs(o)}`),
  request: (finding_id: string, action_id: string, reason: string) =>
    req<{ request: ActionRequest; created: boolean }>("POST", "/api/actions", { finding_id, action_id, reason }),
  approve: (id: string, note: string) => req<{ request: ActionRequest }>("POST", `/api/actions/${id}/approve`, { note }),
  reject: (id: string, note: string) => req<{ request: ActionRequest }>("POST", `/api/actions/${id}/reject`, { note }),
};

export const api = {
  health: () => req<{ status: string; clickhouse: boolean; version: string }>("GET", "/api/health"),
  streams: (type?: string) => req<{ streams: Stream[] }>("GET", `/api/streams?${qs({ type })}`),
  updateStream: (type: string, name: string, body: { retention_days?: number; description?: string }) =>
    req<Stream>("PUT", `/api/streams/${type}/${encodeURIComponent(name)}`, body),
  streamStats: (type: string, name: string) =>
    req<{ rows: number; first: string; last: string; services: number }>(
      "GET",
      `/api/streams/${type}/${encodeURIComponent(name)}/stats`,
    ),

  searchLogs: (b: { stream: string; q: string; limit?: number; offset?: number } & Range) =>
    req<{ hits: LogHit[]; total: number; took_ms: number }>("POST", "/api/logs/search", b),
  histogram: (b: { stream: string; q: string } & Range) =>
    req<{ step_s: number; buckets: { t: number; level: string; c: number }[] }>("POST", "/api/logs/histogram", b),
  fields: (b: { stream: string; q: string } & Range) =>
    req<{
      attributes: { key: string; c: number }[];
      service: { value: string; c: number }[];
      level: { value: string; c: number }[];
    }>("POST", "/api/logs/fields", b),
  tailUrl: (stream: string, q: string) => `/api/logs/tail?${qs({ stream, q })}`,

  metricNames: (stream: string) => req<{ metrics: MetricInfo[] }>("GET", `/api/metrics/names?${qs({ stream })}`),
  metricQuery: (b: { stream: string; name: string; agg: string; group_by: string[]; q: string; step_s?: number } & Range) =>
    req<{ step_s: number; series: Series[] }>("POST", "/api/metrics/query", b),

  traces: (b: { stream: string; q: string; min_duration_ms?: number; errors_only?: boolean; limit?: number } & Range) =>
    req<{ traces: TraceSummary[]; took_ms: number }>("POST", "/api/traces", b),
  trace: (id: string) => req<{ trace_id: string; spans: Span[]; logs: LogHit[] }>("GET", `/api/traces/${id}`),
  services: (stream: string, r: Range) =>
    req<{ services: ServiceRed[] }>("GET", `/api/services?${qs({ stream, start: r.start, end: r.end })}`),

  findings: (f: { status?: string; severity?: string; rule?: string; q?: string; start?: number; limit?: number }) =>
    req<{ findings: Finding[] }>("GET", `/api/findings?${qs(f)}`),
  findingSummary: () =>
    req<{ by_status: Record<string, number>; open_by_severity: Record<string, number> }>("GET", "/api/findings/summary"),
  finding: (id: string) => req<Finding>("GET", `/api/findings/${encodeURIComponent(id)}`),
  setFindingStatus: (id: string, status: FindingStatus, note?: string) =>
    req<Finding>("POST", `/api/findings/${encodeURIComponent(id)}/status`, { status, note }),
  rules: () =>
    req<{
      rules: RuleInfo[];
      destinations: DestinationInfo[];
      sources: string[];
      problems: string[];
      stats: { events: number; hits: number; hits_dropped: number; groups_dropped: number };
    }>("GET", "/api/rules"),
  rule: (id: string) => req<{ id: string; yaml: string; saved: boolean }>("GET", `/api/rules/${encodeURIComponent(id)}`),
  validateRule: (yaml: string) =>
    req<{ valid: boolean; error?: string; rule?: { id: string; name: string; enabled: boolean } }>("POST", "/api/rules/validate", { yaml }),
  saveRule: (id: string, b: { yaml?: string; enabled?: boolean }) =>
    req<{ id: string; yaml: string; enabled: boolean }>("PUT", `/api/rules/${encodeURIComponent(id)}`, b),
  deleteRule: (id: string) => req<{ ok: boolean }>("DELETE", `/api/rules/${encodeURIComponent(id)}`),
  startRuleTest: (b: { yaml: string } & Range) => req<RuleTest>("POST", "/api/rules/test", b),
  ruleTest: (id: string) => req<RuleTest>("GET", `/api/rules/test/${id}`),
  cancelRuleTest: (id: string) => req<{ ok: boolean }>("DELETE", `/api/rules/test/${id}`),
  importSigma: (b: { files: { name: string; content: string }[]; save: boolean; enabled?: boolean; only?: string[] }) =>
    req<{ items: SigmaItem[]; saved: number }>("POST", "/api/rules/import-sigma", b),
  testAlert: (destination: string) => req<{ ok: boolean }>("POST", "/api/alerts/test", { destination }),

  agentStatus: () => req<AgentStatus>("GET", "/api/agent/status"),
  triage: (id: string) => req<{ triage: Triage | null }>("GET", `/api/findings/${encodeURIComponent(id)}/triage`),
  runTriage: (id: string, force = false) =>
    req<{ triage: Triage }>("POST", `/api/findings/${encodeURIComponent(id)}/triage`, { force }),
  incidents: (status?: string) => req<{ incidents: Incident[] }>("GET", `/api/incidents?${qs({ status })}`),
  incident: (id: string) =>
    req<{ incident: Incident; findings: (Finding & { triage: Triage | null })[] }>("GET", `/api/incidents/${encodeURIComponent(id)}`),
  setIncidentStatus: (id: string, status: "open" | "resolved") =>
    req<Incident>("POST", `/api/incidents/${encodeURIComponent(id)}/status`, { status }),
  conversations: () =>
    req<{ conversations: { id: string; title: string; updated_at: number; usage: Usage }[] }>("GET", "/api/agent/conversations"),
  conversation: (id: string) =>
    req<{ id: string; title: string; busy: boolean; usage: Usage; turns: ChatTurn[] }>(
      "GET",
      `/api/agent/conversations/${encodeURIComponent(id)}`,
    ),
  deleteConversation: (id: string) => req<{ ok: boolean }>("DELETE", `/api/agent/conversations/${encodeURIComponent(id)}`),

  patterns: (b: { stream: string; q: string; start: number; end: number }) =>
    req<{ patterns: LogPattern[]; total: number; unpatterned: number; range: [number, number] }>("POST", "/api/patterns", b),
  hunts: () => req<{ hunts: Hunt[]; agent_enabled: boolean }>("GET", "/api/hunts"),
  huntRuns: (id: string) => req<{ runs: HuntRun[] }>("GET", `/api/hunts/${encodeURIComponent(id)}/runs`),
  runHunt: (id: string) => req<{ ok: boolean }>("POST", `/api/hunts/${encodeURIComponent(id)}/run`),
  insights: () =>
    req<{ anomalies: Record<string, unknown>; patterns: { enabled: boolean; patterns: number; services: number } }>(
      "GET",
      "/api/insights/status",
    ),

  sql: (sql: string, limit = 1000) =>
    req<{ columns: { name: string; type: string }[]; rows: Record<string, unknown>[]; rows_read: number; took_ms: number }>(
      "POST",
      "/api/sql",
      { sql, limit },
    ),
};

/** Send a chat message; `on` receives each streamed event. Resolves when the turn ends. */
export const chat = (message: string, conversationId: string | null, on: (e: ChatEvent) => void, signal?: AbortSignal) =>
  stream("/api/agent/chat", { message, conversation_id: conversationId }, on, signal);

/** Have the AI agent draft a rule, or change the given one. Aborting stops the agent. */
export const draftRule = (description: string, yaml: string | undefined, on: (e: ChatEvent) => void, signal?: AbortSignal) =>
  stream("/api/rules/draft", { description, yaml }, on, signal);

async function stream(path: string, body: unknown, on: (e: ChatEvent) => void, signal?: AbortSignal): Promise<void> {
  const r = await fetch(path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (!r.ok || !r.body) throw new ApiError((await r.text()) || r.statusText);
  const reader = r.body.pipeThrough(new TextDecoderStream()).getReader();
  let buf = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += value;
    let i;
    while ((i = buf.indexOf("\n\n")) >= 0) {
      const raw = buf.slice(0, i);
      buf = buf.slice(i + 2);
      const data = raw
        .split("\n")
        .filter((l) => l.startsWith("data:"))
        .map((l) => l.slice(5).replace(/^ /, ""))
        .join("\n");
      if (data) on(JSON.parse(data) as ChatEvent);
    }
  }
}
