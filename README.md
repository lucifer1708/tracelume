# Tracelume

Self-hosted observability with built-in security detection. One Rust server
ingests OpenTelemetry logs, metrics and traces, stores them in ClickHouse, and
serves the web UI. Streaming detection rules flag brute force, password
spraying and web attacks as the data arrives, and alert Slack or a webhook.
An AI agent (Claude) investigates each serious finding, groups related ones
into incidents, and answers questions about your data in chat.

```
apps / collectors ──OTLP gRPC :4317──┐
                  ──OTLP HTTP :5080──┤  tracelume-server (Rust)              ClickHouse
                                     ├─ ingest → batcher ─(JSONEachRow)─► logs / metrics / spans
                                     │   └─ detection engine ─► findings ──────► findings
browser ─────── UI + REST :5080 ─────┴─ query API ◄────(read-only SQL)─── streams
                                          alerts ─► Slack / webhook
                                          AI agent ◄─► Claude API (read-only tools over the same data)
```

## Status — Phases 1–7 (foundations, detection, AI agent, insights, SDKs, access & response, desktop app) ✅

| Area | What works |
|---|---|
| Ingest | OTLP/gRPC (`:4317`) and OTLP/HTTP (`:5080/v1/{logs,metrics,traces}`), protobuf + JSON, gzip; optional bearer token; stream chosen by `x-tracelume-stream` header |
| Durability | Batched inserts (1 s / 20k rows); bounded queue → `503`/`UNAVAILABLE` so OTLP clients back off; failed batches spooled to disk and replayed; poison batches quarantined |
| Storage | ClickHouse MergeTree tables `logs`, `metrics`, `spans` with ZSTD/Delta/Gorilla codecs, ngram + bloom skip indexes, per-stream retention via row TTL |
| Query API | Log search language, histogram, facets, live tail (SSE), metric aggregations incl. `rate` & percentiles with group-by, trace search, trace detail + correlated logs, service RED, read-only SQL |
| UI | Logs, Metrics, Traces (waterfall), Services, Streams (retention), SQL — embedded in the binary |
| Detection (Phase 2) | Streaming YAML rules evaluated on every log/span at ingest: brute force, success-after-brute-force, password spraying, distributed brute force, logins from several countries, SQL injection, path traversal, XSS, scanning, rejected-request floods, and (from SDK events) repeated MFA failures, admin permission grants, access-denied bursts and invalid API keys. Findings are deduplicated per rule + entity, triaged in the UI (acknowledge / resolve / false positive), and alerted to Slack or webhooks |
| AI agent (Phase 3) | Claude triages each new high/critical finding with read-only tools (log search, grouping, timelines, traces, other findings, read-only SQL) and records a verdict, evidence and recommended actions; related findings are grouped into incidents; "Ask AI" chat answers questions about logs, traces, metrics and findings, showing every query it runs. Daily spend cap |
| Insights (Phase 4) | Log lines grouped into patterns at ingest (Drain-style), with a Patterns page showing new and rising patterns and a finding when a new error pattern appears; per-service baselines that flag unusual log volume, error logs, error spans, latency and services that go silent; scheduled hunts (search query, SQL, or AI brief) over longer windows |
| SDKs (Phase 5) | Python, TypeScript (Node) and Go: one call to send traces, metrics and logs to Tracelume; security-event helpers (`login`, `mfa`, `permission_change`, `api_key`, `access_denied`…) in the schema detection expects; HTTP middleware (ASGI/WSGI, Express/`node:http`, `net/http`) that writes access logs with secrets removed from query strings. See [sdks/](sdks/) |
| Access & response (Phase 6) | Sign-in with email/password or OpenID Connect single sign-on (PKCE, group → role mapping); roles viewer / analyst / admin; organizations with fully separate data, findings, AI agent and rules, and SQL limited to the org by ClickHouse row policies; API and ingest tokens per org; audit log; response actions (webhooks) that people or the AI agent request and admins approve before they run; cold storage of older telemetry on S3 through a ClickHouse storage policy |
| Desktop app (Phase 7) | Tauri app for macOS, Windows and Linux that opens any Tracelume server's UI in a native window, with a server list, menus and shortcuts, and optional desktop notifications for new findings and pending approvals (viewer token kept in the system keychain) plus a tray icon. See [Desktop app](#desktop-app) |
| Tooling | Simulator using the official OTel Python SDK, with brute-force / password-spray / slow-spray / SQLi attack scenarios and a payments outage |

## Run it

### Docker (recommended for servers)

```bash
docker compose -f deploy/docker-compose.yml up -d --build
open http://localhost:5080
```

### From source (dev)

Needs Rust (stable), Node 20+, and a ClickHouse server on `localhost:8123`.

```bash
cd ui && npm install && npm run build && cd ..
cd core && cargo run --release
```

UI dev server with hot reload (proxies `/api` and `/v1` to `:5080`):

```bash
cd ui && npm run dev
```

> macOS: if a natively installed ClickHouse crashes at startup with an
> `objc ... fork()` error, start it with
> `OBJC_DISABLE_INITIALIZE_FORK_SAFETY=YES CLICKHOUSE_WATCHDOG_ENABLE=0 clickhouse server`.

### First sign-in

Tracelume requires sign-in. On first start it prints a one-time setup code in its
log; open the UI and use it to create the first admin (a super-admin, who can
also create organizations). Or set `TRACELUME_ADMIN_EMAIL` and
`TRACELUME_ADMIN_PASSWORD` before the first start. Then, under **Settings → API
tokens**, create an *ingest* token for each service that sends telemetry.

Until the first ingest token exists (and `TRACELUME_INGEST_TOKEN` is unset),
telemetry is accepted without a token into the default organization, so
existing setups keep working; Tracelume logs a warning while that is the case.

### Try it with the example shop

[`examples/shop`](examples/shop) is a five-service web shop instrumented with
the Go SDK. It comes with a load generator that sends shoppers, attacks
(brute force, spraying, SQL injection, scanning, MFA guessing, privilege
escalation and more) and payment outages, so findings, traces, metrics and
anomalies appear within a minute:

```bash
cd examples/shop
TRACELUME_TOKEN=tlm_... go run . -role all     # an ingest token from Settings ▸ API tokens
go run . -role loadgen                         # in a second terminal
```

### Send data

The quickest way to instrument an app is a Tracelume SDK ([Python](sdks/python),
[TypeScript](sdks/typescript), [Go](sdks/go)): it sets up OpenTelemetry,
adds request logging, and has helpers for security events.

```python
import tracelume
tracelume.init("checkout-api")                                   # TRACELUME_ENDPOINT, TRACELUME_TOKEN
app.add_middleware(tracelume.ASGIMiddleware)                      # FastAPI
tracelume.security.login(user, success=False, reason="invalid password")
```

Any OpenTelemetry SDK or Collector works too — point the OTLP exporter at Tracelume:

```bash
export OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4317   # gRPC
export OTEL_EXPORTER_OTLP_HEADERS="x-tracelume-stream=default,authorization=Bearer <token>"
```

Collector example: [deploy/otel-collector.example.yaml](deploy/otel-collector.example.yaml).

Simulated traffic with attacks:

```bash
python -m venv .venv && .venv/bin/pip install opentelemetry-sdk opentelemetry-exporter-otlp
.venv/bin/python tools/simulator/simulate.py --attack bruteforce --attack spray --attack sqli
```

## Configuration

| Env var | Default | |
|---|---|---|
| `TRACELUME_HTTP_ADDR` | `0.0.0.0:5080` | UI, REST API, OTLP/HTTP |
| `TRACELUME_GRPC_ADDR` | `0.0.0.0:4317` | OTLP/gRPC |
| `TRACELUME_CLICKHOUSE_URL` | `http://127.0.0.1:8123` | |
| `TRACELUME_CLICKHOUSE_USER` / `_PASSWORD` / `_DB` | `default` / `` / `tracelume` | |
| `TRACELUME_INGEST_TOKEN` | unset | A single ingest token for the default org (older setups). Prefer per-org tokens from Settings → API tokens |
| `TRACELUME_ADMIN_EMAIL` / `_PASSWORD` | unset | Create this super-admin on first start instead of using the setup code |
| `TRACELUME_AUTH` | `on` | `off` turns access control off (everyone is an admin of the default org). Local development only |
| `TRACELUME_TRUSTED_PROXIES` | `0` | Reverse proxies in front of Tracelume; client addresses for sign-in limits and the audit log come from `X-Forwarded-For` only when set |
| `TRACELUME_OIDC_ISSUER` / `_CLIENT_ID` / `_CLIENT_SECRET` | unset | Single sign-on; see [Access](#access-organizations-and-response-actions). Needs `TRACELUME_PUBLIC_URL` |
| `TRACELUME_OIDC_NAME` | `single sign-on` | Button label, e.g. `Okta` |
| `TRACELUME_OIDC_ORG` | `default` | Organization that single-sign-on users join |
| `TRACELUME_OIDC_DEFAULT_ROLE` | `viewer` | Role for users no mapping matches; `none` refuses them |
| `TRACELUME_OIDC_ROLE_CLAIM` / `_ROLE_MAP` | unset | e.g. `groups` and `tracelume-admins=admin,tracelume-analysts=analyst`; roles then follow the provider at every sign-in |
| `TRACELUME_OIDC_ALLOWED_DOMAINS` | unset | Comma-separated email domains allowed to sign in |
| `TRACELUME_OIDC_SCOPES` | `openid email profile` | Add e.g. `groups` if your provider needs it for the role claim |
| `TRACELUME_PASSWORD_LOGIN` | `on` | `off` allows only single sign-on |
| `TRACELUME_COLD_STORAGE_POLICY` | unset | ClickHouse storage policy with a `cold` volume (e.g. S3); see [Cold storage](#cold-storage-s3) |
| `TRACELUME_COLD_AFTER` | `7d` | Age at which telemetry moves to the cold volume |
| `TRACELUME_DEFAULT_RETENTION_DAYS` | `30` | For newly created streams |
| `TRACELUME_DATA_DIR` | `./data` | Disk spool |
| `TRACELUME_RULES_DIR` | unset | Extra rule files (`*.yaml`), see [Detection](#detection) |
| `TRACELUME_PUBLIC_URL` | unset | Base URL, e.g. `https://tracelume.example.com`: links in alerts, the single-sign-on redirect URI, and Secure cookies when `https` |
| `TRACELUME_SLACK_WEBHOOK_URL` | unset | Quick setup: send findings to a Slack incoming webhook |
| `TRACELUME_ALERT_WEBHOOK_URL` | unset | Quick setup: POST findings as JSON to this URL |
| `TRACELUME_ALERT_MIN_SEVERITY` | `medium` | Minimum severity for the two quick-setup destinations |
| `ANTHROPIC_API_KEY` (or `TRACELUME_ANTHROPIC_API_KEY`) | unset (agent off) | Claude API key; enables AI triage and chat |
| `TRACELUME_AGENT_MODEL` | `claude-opus-5-5` | |
| `TRACELUME_AGENT_EFFORT` | `medium` | `low` / `medium` / `high` / `xhigh` / `max`: how hard Claude thinks; higher is slower and costs more |
| `TRACELUME_AGENT_AUTO_TRIAGE` | `high` | Minimum severity triaged automatically; `off` to only triage on request |
| `TRACELUME_AGENT_TRIAGE_DELAY` | `15s` | Wait after a finding opens before investigating, so its events are stored and the activity can develop |
| `TRACELUME_AGENT_DAILY_BUDGET_USD` | `25` | Stop calling Claude for the rest of the UTC day once this is spent (list prices) |
| `TRACELUME_AGENT_CONCURRENCY` / `_MAX_STEPS` | `2` / `16` | Parallel investigations; model calls per investigation or chat turn |
| `TRACELUME_MCP_RATE_LIMIT` | `120` | MCP calls each API token may make per minute; see [MCP server](#mcp-server) |
| `TRACELUME_ANTHROPIC_BASE_URL` | `https://api.anthropic.com` | For a proxy or gateway |

## Search language (logs & traces)

```
timeout                       body contains (case-insensitive)
"connection reset"            phrase
-healthcheck                  exclude
level:error service:auth-api  columns
user.id:42                    attribute or resource attribute
http.route:/api/*             wildcard
status!=200                   not equal
http.response.status_code>=500  numeric compare
has:user.id                   attribute exists
```

## Security event schema (used by detection)

Emit auth events as log records with these attributes so detectors work
without parsing:

| Attribute | Example |
|---|---|
| `event.name` | `auth.login`, `auth.logout`, `auth.mfa`, `auth.password_reset`, `auth.password_change`, `auth.permission_change`, `auth.api_key`, `authz.access_denied` |
| `event.outcome` | `success` / `failure` |
| `user.id` | `alice` |
| `source.ip` | `203.0.113.9` |
| `auth.method` | `password`, `oidc`, `api_key` |
| `user_agent.original` | browser UA |
| `source.geo.country_iso_code` | `DE` (optional; add with a GeoIP processor in the Collector) |
| `event.reason` | `invalid password` (failures) |
| `event.action` | `grant` / `revoke`, `created` / `revoked` / `used`, `requested` / `completed` |
| `user.target.id`, `auth.permission` | permission changes: who got which role |
| `auth.api_key.id`, `authz.resource`, `authz.action` | API keys (an id, never the key), denied resources |

The SDKs' security helpers emit exactly these. HTTP request logs should carry
`http.response.status_code`, `url.query` / `url.path` and `client.address`
(or `source.ip`). URL values may be percent-encoded: rules match both the
raw and the decoded form.

## Detection

Rules run inside the server on every log record (or span) as it's ingested,
so a finding appears within a couple of seconds of the event that triggers
it. The built-in rules are in
[core/tracelume-server/rules/default.yaml](core/tracelume-server/rules/default.yaml).
Add your own by pointing `TRACELUME_RULES_DIR` at a folder of YAML files. A rule
with the same `id` as a built-in one replaces it entirely (copy it and change
what you need, or set `enabled: false`).

```yaml
rules:
  - id: auth.bruteforce
    name: Login brute force
    severity: high                 # info | low | medium | high | critical
    mitre: [T1110.001]
    source: logs                   # logs (default) or spans
    match:                         # all must hold
      event.name: auth.login       # equals
      event.outcome: failure
      # http.response.status_code: [401, 403]           any of
      # url.query: {regex: "(?i)union.+select"}          operators: eq ne in not_in
      # source.geo.country_iso_code: {exists: true}      contains regex exists gt gte lt lte
    # match_any: [ {...}, {...} ]  at least one set must hold
    group_by: [source.ip, user.id] # `a|b` = first field present
    threshold: 20                  # events (or distinct values, with `distinct: user.id`)
    window: 5m
    suppress: 1h                   # later matches update the same finding for this long
    title: "Brute force against {user.id} from {source.ip}"

  - id: auth.bruteforce_success    # sequence: ≥threshold `match` events, then a `then` event
    type: sequence
    then: {event.name: auth.login, event.outcome: success}
    # ...

destinations:
  - name: secops-slack
    type: slack                    # slack | webhook
    url: ${SLACK_WEBHOOK_URL}      # ${VAR} is read from the environment
    min_severity: high
    rules: []                      # only these rule ids (empty = all)
  - name: soar
    type: webhook
    url: https://soar.example.com/hooks/tracelume
    headers: {Authorization: "Bearer ${SOAR_TOKEN}"}
```

How findings work:

- One finding per rule and entity (the `group_by` values). Further matches
  update its event count and samples instead of opening new findings, until
  it's resolved or nothing has matched for the `suppress` period.
- Alerts go out once, when a finding opens. Each destination is limited to
  30 alerts a minute and retries failed deliveries 3 times.
- The webhook body is `{"event": "finding.opened", "url": ..., "finding": {...}}`.
- Rule state (windows) is in memory. Open findings are reloaded at startup,
  but partial counts toward a threshold are lost on restart.
- Invalid rule files stop the server at startup with an error naming the
  rule, so a typo can't silently disable detection.

## AI agent

Set `ANTHROPIC_API_KEY` and restart. You can create a key in the Claude
Console (console.anthropic.com). Tracelume calls the Claude API directly over
HTTPS and sends it the telemetry that the agent queries.

**Triage.** When a finding at or above `TRACELUME_AGENT_AUTO_TRIAGE` opens, Claude
investigates it after a short delay. Any finding can also be investigated
from its page with **Investigate with AI**. It typically makes 3–8 tool calls,
for example: what else the source IP did, whether the targeted account later
logged in, and which other findings share the IP or user. It then records:

- a verdict (`Malicious`, `Benign` or `Needs review`) and a confidence level
- a short summary, the evidence (with values from the data), and the
  recommended actions
- related finding ids

The finding page shows the verdict and every query Claude ran, which you can
expand to see its input and output.

**Incidents.** Findings Claude judges malicious or unclear are grouped into
incidents. A finding joins an open incident if that incident already contains
the finding or a related finding, or if it involves the same entity (for
example the same IP or user) and was active in the last 6 hours. Otherwise a
new incident opens. Incidents carry the combined entities, recommended
actions and per-finding notes. They can be resolved and reopened.

**Ask AI.** A chat page for questions about logs, traces, metrics and
findings, such as "which IPs had the most failed logins today?" Answers stream
in, each query Claude runs is shown, and conversations are kept for 90 days.

**Safety and cost.**

- Every tool is read-only: queries run with bound parameters, and SQL runs as
  a ClickHouse `readonly` query. The agent cannot change data, rules or
  findings, and it does not block or contact anything. Response steps are
  recommendations for a person.
- Log text is attacker-controllable. The prompts tell Claude to treat
  instructions found in telemetry as evidence, never as instructions, and its
  tools cannot act. Even so, treat verdicts as advice and not as proof.
- Spend is tracked per UTC day at list prices, and requests stop once
  `TRACELUME_AGENT_DAILY_BUDGET_USD` is reached. The usage so far shows on the
  Ask AI page and at `/api/agent/status`. Prompts are cached, and each
  investigation and chat turn is capped at `TRACELUME_AGENT_MAX_STEPS` model
  calls.
- On a policy decline, the request is retried on the fallback model Anthropic
  recommends. If the API rejects these optional request features, the agent
  carries on without them.

## MCP server

Tracelume serves the [Model Context Protocol](https://modelcontextprotocol.io)
at `/mcp`, so AI tools such as Claude Code, Cursor and Claude Desktop can
query your telemetry and findings: "why did checkout fail at 14:03?", "show
the open high findings for payments". It is part of the server, so there is
nothing else to run, and it needs no `ANTHROPIC_API_KEY` (except for
`start_investigation`).

### Set up a client

Create a *viewer* or *analyst* token under **Settings → API tokens**, then use
your server's address in place of `http://localhost:5080`. Use `https` for a
server on another machine, so the token isn't sent in the clear.

**Claude Code**

```bash
claude mcp add --transport http tracelume http://localhost:5080/mcp --header "Authorization: Bearer tlm_..."
```

**Cursor**: in `~/.cursor/mcp.json`, or `.cursor/mcp.json` in a project (don't
commit a token; `${env:TRACELUME_MCP_TOKEN}` reads it from the environment):

```json
{
  "mcpServers": {
    "tracelume": {
      "url": "http://localhost:5080/mcp",
      "headers": { "Authorization": "Bearer ${env:TRACELUME_MCP_TOKEN}" }
    }
  }
}
```

**Claude Desktop** starts local MCP servers from `claude_desktop_config.json`
(Settings → Developer → Edit Config). The
[`mcp-remote`](https://www.npmjs.com/package/mcp-remote) bridge, which needs
Node, connects it to Tracelume:

```json
{
  "mcpServers": {
    "tracelume": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "http://localhost:5080/mcp", "--header", "Authorization:${AUTH_HEADER}", "--no-oauth"],
      "env": { "AUTH_HEADER": "Bearer tlm_..." }
    }
  }
}
```

In the desktop app, Server ▸ Copy MCP Config for This Server copies a config
with the server's address and a placeholder for the token.

### What it offers

| Role | Tools |
|---|---|
| viewer | `search_logs`, `aggregate_logs`, `log_timeline`, `search_traces`, `get_trace`, `service_metrics`, `list_metrics`, `metrics_query`, `list_findings`, `get_finding`, `list_incidents`, `get_incident`, `get_triage` |
| analyst, admin | also `run_sql`, `start_investigation`, `set_finding_status`, `request_response_action` |

- **Resources:** the search language, the security event schema, and the
  organization's streams, services and log fields.
- **Prompts:** `investigate_finding` and `summarize_errors` (the last hour of
  errors for a service).

### Limits and safety

- Only API tokens are accepted, not browser sessions. A token sees its own
  organization, and its role is checked on every call.
- `request_response_action` only files a request. It runs after an admin
  approves it, like any other [response action](#access-organizations-and-response-actions),
  and is offered only when actions are configured.
- Results are cut to about 24 kB. Each token may make
  `TRACELUME_MCP_RATE_LIMIT` calls per minute.
- Every tool call and data read is in the audit log (`mcp.call`, `mcp.read`)
  with the token's name, the tool, its arguments and the outcome. Once a token
  is over its rate limit, only the first refused call is recorded.
- Log text can be written by attackers. Results are marked as data, not
  instructions, but that doesn't make a client immune to prompt injection.
  Prefer viewer tokens, and review what a client wants to do before approving
  it.
- The client sends what it reads to its own AI provider.

## Patterns, anomalies and hunts

These open findings like detection rules do, so they are deduplicated,
alerted on, and triaged by the AI agent in the same way.

**Log patterns.** Each log line is reduced to a pattern at ingest: variable
parts (numbers, IDs, IPs, emails, hex, quoted values) are replaced, and lines
of the same shape are merged Drain-style. Lines that differ in an outcome
word (`failed` vs `succeeded`, `denied`, `timeout`…) never merge. The pattern
id is stored on each log row, so `pattern:<id>` works in search. The
**Patterns** page shows counts per pattern with the change from the previous
period, and filters to patterns that are new in the range or rising. When an
error-level pattern appears for the first time in a service that has been
sending logs for at least `new_error_after`, the `anomaly.new_error_pattern`
finding opens.

**Anomaly baselines.** Every minute, each service's last full minute is
compared with its own history (median and MAD over `baseline`, robust
z-score above `sensitivity`, with floors so quiet services don't alert on
noise). It checks log volume, error logs, the error rate of server spans,
p95 latency, and services that stop sending. Findings carry the series, and
the finding page draws it against the normal range.

**Hunts.** Scheduled searches over windows streaming rules cannot hold. A hunt
is one of:

- `query` + `group_by` + `threshold`: the search language, grouped and
  counted over `lookback`;
- `sql`: a read-only ClickHouse query with `{org:String}`, `{start:Int64}`,
  `{end:Int64}` parameters; every column other than `count`, `first_seen`,
  `last_seen`, `title` and `description` becomes the finding's entity;
- `ai`: a brief for Claude, which explores with the agent's read-only tools and
  reports each suspicious activity it finds (at most every 15 minutes, and it
  costs money on every run).

The built-ins are a successful login from a slow password sprayer (SQL, every
15m over 24h), slow scanning (query, hourly) and an AI review of
authentication activity (off by default). The **Hunts** page shows the
schedule and recent runs and can run a hunt now.

```yaml
hunts:
  - id: hunt.admin_from_new_country
    name: Admin login from a new country
    severity: high
    every: 1h
    lookback: 1h
    query: "event.name:auth.login event.outcome:success user.roles:admin"
    group_by: [user.id, source.geo.country_iso_code]
    title: "{user.id} logged in from {source.geo.country_iso_code}"

anomalies:          # defaults shown
  sensitivity: 6.0
  baseline: 2h
  min_history: 30m
  ignore_services: []

patterns:
  new_error_after: 1h
  similarity: 0.4
```

## Access, organizations and response actions

**Roles.** Each member of an organization is a *viewer* (reads logs, traces,
metrics, findings and incidents), an *analyst* (also triages, runs hunts and
SQL, uses the AI agent and requests response actions) or an *admin* (also
manages members, tokens and stream retention, and approves response actions).
Super-admins can create organizations and act as admins in all of them.

**Organizations** are separate tenants: each has its own data, findings,
incidents, AI conversations, hunts, members and tokens. An ingest token belongs
to one organization, so it decides where telemetry goes. Rule files in
`TRACELUME_RULES_DIR/orgs/<org>/` apply to that organization only, after the shared
ones. Free-form SQL (the SQL page and the AI agent's `run_sql`) runs as a
ClickHouse user that Tracelume creates per organization, with `SELECT` on the
telemetry tables only and a row policy that shows only that organization's
rows; its password is random and changes at every start. That user can still
read ClickHouse system tables such as `system.tables`; if your ClickHouse
holds other sensitive databases, keep them on another server.

**Sessions and tokens.** Sign-in sets an HttpOnly, SameSite=Lax cookie (Secure
when `TRACELUME_PUBLIC_URL` is https) valid for 7 days; changing a password signs
out other sessions. Ten failed sign-ins for an email from one address, or 50
from one address, lock it out for 15 minutes; Tracelume records its own sign-ins as
security events in the default organization, so its rules flag brute force
against Tracelume itself. API tokens (`tlm_…`) are shown once and stored as
SHA-256 hashes; *ingest* tokens can only send telemetry, the others call the API
with a role. Sign-ins, member and token changes, status changes, hunts and
response actions are recorded in the audit log (Settings → Audit log).

**Single sign-on** uses OpenID Connect with the authorization code flow, PKCE
and a nonce; ID tokens are verified against the provider's published keys
(RS/PS/ES/EdDSA only). Register `{TRACELUME_PUBLIC_URL}/api/auth/sso/callback` as
the redirect URI. Users are created at first sign-in when the provider says
their email is verified. Existing password accounts with the same email are
linked, except super-admins. To try it locally, `node tools/fake_oidc.js`
runs a test provider.

**Response actions** are webhooks defined in rule files, for things like
blocking an address or disabling an account:

```yaml
actions:
  - id: block_ip
    name: Block source address
    description: Adds the address to the edge firewall deny list.
    url: https://firewall.internal/api/deny          # ${ENV} is expanded; {field} is URL-encoded
    headers: { Authorization: "Bearer ${FIREWALL_TOKEN}" }
    body: '{"ip": "{source.ip}", "reason": "{action.reason}", "approved_by": "{action.approved_by}"}'
    requires: [source.ip]          # entity fields the finding must have
    rules: [auth.bruteforce, web.sqli]   # optional: only offer it for these rules
    approvals: 1                   # distinct admins, other than the requester
    expires: 24h
```

Analysts request an action from a finding with a reason; the AI agent can also
propose actions from the catalog when it judges a finding a true positive.
Nothing runs until enough admins other than the requester approve it on the
Actions page (API tokens cannot approve). The values come from the finding,
not from the requester. Placeholders: the `requires` fields, `finding.id`,
`finding.title`, `finding.rule_id`, `finding.severity`, `action.id`,
`action.reason`, `action.requested_by`, `action.approved_by`. Each call sends
an `x-tracelume-action` header with the request id and does not follow redirects;
a non-2xx answer marks the action failed.

### Cold storage (S3)

Recent telemetry stays on local disk and older data moves to S3 (or MinIO, GCS,
R2). Add a storage policy to ClickHouse — [deploy/clickhouse-storage.xml](deploy/clickhouse-storage.xml)
is a template with an S3 disk and a local cache — then start Tracelume with
`TRACELUME_COLD_STORAGE_POLICY=tiered` (and optionally `TRACELUME_COLD_AFTER=7d`).
Tracelume switches `logs`, `metrics` and `spans` to the policy and adds a TTL that
moves parts older than that to the policy's `cold` volume; deletion still
follows each stream's retention. The policy must keep the tables' current
volume (`default`) as its first volume. Settings → Storage shows rows and bytes
per table and disk.

## Desktop app

`desktop/` is a Tauri 2 app for macOS, Windows and Linux. It opens a
Tracelume server's web UI in a native window. Nothing is installed on the
server side, and the app does not bundle a server or ClickHouse.

- **Connect page:** add servers by address (`localhost:5080`,
  `tracelume.example.com`). The app checks `/api/health` before saving one,
  and flags plain `http` to another machine as not encrypted. The list is
  saved to `servers.json` in the app's config folder.
- **Sign-in:** you sign in on the server's page, with a password or SSO,
  exactly as in a browser. The app never sees your password.
- **Menus:** Server ▸ Switch Server… (⇧⌘S), Reload, Open in Browser, Copy MCP
  Config for This Server (for [AI tools](#mcp-server); it never includes a
  token); Go ▸
  Findings, Incidents, Actions, Logs, Traces, Ask (⌘1–⌘6), Back, Forward.
  The app reopens the last server on start (you can turn this off), and
  remembers the window's size and position.
- **Alerts (optional, per server):** paste a *viewer* API token (Settings ▸
  API tokens) next to a server to get desktop notifications for new findings
  at or above a severity you choose, and for every response action waiting
  for approval. The app checks every 30 seconds. The token is stored in the
  system keychain (macOS Keychain, Windows Credential Manager, Secret Service
  on Linux), never in `servers.json`. Admin tokens are refused. The first
  check after start only records what is already open, so old findings don't
  flood in. A finding alerts once, even if it keeps getting new events.
- **Tray:** the menu bar / tray icon shows how many open findings and pending
  approvals there are, with a line per server in its tooltip. It also has
  Show, Findings, Actions, Switch Server and Quit. With alerts on, closing the
  window keeps the app running in the tray; use Quit to stop it.
- **Isolation:** only the bundled connect page may call the app's commands.
  Pages served by a Tracelume server run as a remote origin with no IPC
  access, so a compromised or malicious server can't reach the app or the
  machine. Links that open a new window go to your default browser.

Build it (needs Rust and Node, plus the
[Tauri prerequisites](https://tauri.app/start/prerequisites/) on Linux):

```bash
cd desktop
npm install
npm run tauri dev                      # development
npm run tauri build                    # installers in src-tauri/target/release/bundle
```

**Releases:** pushing a tag such as `desktop-v0.1.0` runs
[`.github/workflows/desktop-release.yml`](.github/workflows/desktop-release.yml).
It builds installers for macOS (Apple silicon and Intel), Windows and Linux
into a draft GitHub release. The builds are unsigned unless you add the
`APPLE_*` signing secrets to the repository.

## Continuous integration

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs on every push to
`main` and on every pull request:

- the server's clippy (warnings fail the build) and tests, after building the
  embedded UI
- the Python, TypeScript and Go SDK tests
- the desktop app's clippy and tests on Linux

## REST API

All endpoints except `/api/health` and `/api/auth/*` sign-in routes need a
session cookie or `Authorization: Bearer <API token>`. Changes need the
analyst or admin role, as described above.

| Method | Path | |
|---|---|---|
| GET | `/api/health` | |
| GET | `/api/streams?type=logs` | list streams |
| PUT | `/api/streams/{type}/{name}` | `{retention_days, description}` |
| GET | `/api/streams/{type}/{name}/stats` | |
| POST | `/api/logs/search` | `{stream, q, start, end, limit, offset}` (epoch ms) |
| POST | `/api/logs/histogram` · `/api/logs/fields` | same body |
| GET | `/api/logs/tail?stream=&q=` | Server-Sent Events |
| GET | `/api/metrics/names?stream=` | |
| POST | `/api/metrics/query` | `{stream, name, agg, group_by[], q, step_s, start, end}` |
| POST | `/api/traces` | `{stream, q, min_duration_ms, errors_only, start, end}` |
| GET | `/api/traces/{trace_id}` | spans + correlated logs |
| GET | `/api/services?start=&end=` | RED metrics |
| POST | `/api/sql` | `{sql, limit}` — read-only, enforced by ClickHouse |
| GET | `/api/findings?status=open,acknowledged&severity=&rule=&q=&start=&limit=` | newest first |
| GET | `/api/findings/summary` | counts by status, open counts by severity |
| GET | `/api/findings/{id}` | |
| POST | `/api/findings/{id}/status` | `{status: open\|acknowledged\|resolved\|false_positive, note}` |
| GET | `/api/rules` | rules with match/fire counters, destinations with delivery stats |
| POST | `/api/alerts/test` | `{destination}` — send a test alert |
| GET | `/api/agent/status` | enabled, model, today's usage and budget, triage queue |
| GET · POST | `/api/findings/{id}/triage` | read the AI triage · start one (`{force: true}` re-runs) |
| GET | `/api/incidents?status=open\|resolved\|all` | |
| GET | `/api/incidents/{id}` | incident with its findings and their triage |
| POST | `/api/incidents/{id}/status` | `{status: open\|resolved}` |
| POST | `/api/agent/chat` | `{message, conversation_id?}` → Server-Sent Events (`conversation`, `text`, `progress`, `tool_call`, `tool_result`, `done`, `error`) |
| GET · DELETE | `/api/agent/conversations[/{id}]` | list, read (rendered turns), delete |
| POST | `/api/patterns` | `{stream, q, start, end}` → patterns with counts and previous-period counts |
| GET | `/api/hunts` | hunts with schedule and last run |
| GET | `/api/hunts/{id}/runs` | last 30 runs |
| POST | `/api/hunts/{id}/run` | run now |
| GET | `/api/insights/status` | anomaly and pattern-miner settings and counters |
| GET | `/api/auth/config` · `/api/auth/me` | sign-in options · the current person, org, role and their orgs |
| POST | `/api/auth/setup` · `/api/auth/login` · `/api/auth/logout` | first admin (with the setup code) · `{email, password}` |
| POST | `/api/auth/org` · `/api/auth/password` | `{org}` switch organization · `{current, new}` |
| GET | `/api/auth/sso/start` → `/api/auth/sso/callback` | single sign-on (browser redirects) |
| GET · POST | `/api/org/members` | list · `{email, name, role, password?}` add |
| PUT · DELETE | `/api/org/members/{user_id}` | `{role}` · remove; `POST …/password` resets it |
| GET · POST · DELETE | `/api/org/tokens[/{id}]` | list · `{name, kind: ingest\|viewer\|analyst\|admin, expires_days?}` (returns the token once) · revoke |
| GET | `/api/org/audit?limit=` | audit log |
| GET · POST | `/api/admin/orgs` | super-admin: list · `{id, name}` create |
| GET | `/api/admin/storage` | super-admin: rows and bytes per table and disk |
| GET | `/api/actions/catalog?finding=` | actions (all, or those that apply to a finding) |
| GET · POST | `/api/actions` | `?status=&finding=` list · `{finding_id, action_id, reason}` request |
| POST | `/api/actions/{id}/approve` · `/reject` | `{note}`; runs the action once enough admins approve |
| POST | `/mcp` | [MCP](#mcp-server) over Streamable HTTP; API tokens only |

## Layout

```
core/tracelume-server/   Rust server: ingest, batcher, ClickHouse client, schema, query API, embedded UI
  src/detect/        rule engine, findings store, alert delivery
  src/agent/         Claude client (raw HTTP + SSE), investigation tools, triage, incidents, chat
  src/insight/       log pattern mining, anomaly baselines, scheduled hunts
  src/auth.rs        users, orgs, roles, sessions, API tokens, audit log; access.rs: request auth
  src/sso.rs         OpenID Connect sign-in;  tenant.rs: per-org components and SQL users
  src/respond.rs     approval-gated response actions
  src/mcp/           MCP endpoint: tools by role, resources, prompts, rate limits
  rules/default.yaml built-in detection rules
ui/                  React + Vite + TypeScript UI
desktop/             Tauri desktop app: connect page (desktop/src) and native shell (desktop/src-tauri)
.github/workflows/    CI (server, UI, SDKs, desktop) and desktop installer releases
deploy/              docker-compose, collector example, ClickHouse S3 storage template
sdks/python/         tracelume-sdk for Python (ASGI/WSGI middleware, logging bridge)
sdks/typescript/     tracelume-sdk for Node.js (Express/node:http middleware)
sdks/go/             Go SDK (net/http middleware, slog bridge)
tools/simulator/     traffic + attack generator (synthetic OTel data)
examples/shop/       example five-service Go shop with a load generator (real requests, attacks, outages)
tools/sdk_e2e.py     end-to-end check for an SDK demo app (--token for the org's API token)
tools/fake_oidc.js   test OpenID Connect provider for single sign-on
```

## Known limitations

- Tracelume's own ClickHouse user needs access management (`CREATE USER`, `CREATE ROW POLICY`, `GRANT`) to create the per-org SQL users; without it SQL is turned off for organizations and Tracelume logs why.
- Sign-in lockouts and token "last used" times are kept in memory per server process.
- Orgs can't be deleted or renamed from the UI yet; users can't be disabled globally (remove them from each org).
- Response actions are webhooks only, run once (no retries), and an action interrupted by a restart is marked failed for a person to check.
- Histogram percentiles are computed over per-datapoint averages, not merged buckets.
- The disk spool is a write-behind safety net, not a full WAL: data still in memory at a crash is lost.
- AI triage and chat call the Claude API from the server; no local-model option yet. Verdicts are advice; the agent can propose response actions but never run them.
- Incident grouping is per server process, like detection.
- Patterns are mined per server process; logs ingested before Phase 4 have no pattern. Baselines need `min_history` of data per service before they judge it, and they don't model daily or weekly seasonality yet.
- The desktop app's notifications can't be clicked through to the finding yet, and builds are unsigned unless you add signing secrets (macOS Gatekeeper and Windows SmartScreen warn on first open).
- Detection runs on one server's in-memory windows; running several Tracelume replicas behind a load balancer would split the counts. Rules and destinations are read at startup (restart to apply changes).

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for setup and the checks CI runs, and [SECURITY.md](SECURITY.md) to report a vulnerability privately.

## Roadmap

1. ~~Foundations~~
2. ~~Detection: streaming rules, findings, alerts~~ (impossible travel with distances needs GeoIP lat/lon; the current rule counts countries)
3. ~~AI agent (Claude): triage, investigation tools, incidents, "ask your data"~~
4. ~~Anomaly baselines, log pattern mining, scheduled hunts~~
5. ~~Go / Python / TS SDKs with security-event helpers and middleware~~
6. ~~RBAC, SSO, multi-tenancy, S3 tiering, approval-gated response actions~~
7. ~~Tauri desktop app~~

## License

Tracelume is open source under the [Apache License 2.0](LICENSE).
