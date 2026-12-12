# Tracelume SDKs

Thin layers over the official OpenTelemetry SDKs. Each one:

- **Sets up export** with one call: traces, metrics and logs go to Tracelume over
  OTLP/HTTP, with the ingest token and stream headers. Settings come from
  arguments or `TRACELUME_ENDPOINT`, `TRACELUME_TOKEN`, `TRACELUME_STREAM`,
  `OTEL_SERVICE_NAME` and `TRACELUME_ENVIRONMENT`. Other OpenTelemetry
  instrumentation in the process reports to Tracelume too. `TRACELUME_TOKEN` is an
  *ingest* token from Settings → API tokens; it also decides which
  organization the data belongs to.
- **Records security events** in the schema Tracelume's detection rules use. Inside
  a request, the client address and user agent are filled in, and the event
  is linked to the request's trace.
- **Instruments HTTP servers**: per request, a server span (continuing an
  incoming `traceparent`), an access log, and an `http.server.request.duration`
  metric. Values of query parameters that look secret (`password`, `token`,
  `api_key`, `session`, `code`…) are replaced with `[REDACTED]`. The client
  address is read from `X-Forwarded-For` only for the number of proxies you
  configure, because clients can forge the header.

| | Python | TypeScript (Node ≥ 18) | Go (≥ 1.26) |
|---|---|---|---|
| Set up | `tracelume.init("svc")` | `tracelume.init({ serviceName: "svc" })` | `tracelume.Init(ctx, tracelume.Config{ServiceName: "svc"})` |
| Middleware | `ASGIMiddleware`, `WSGIMiddleware` | `middleware()` (Express, Connect), `wrapHandler()` (`node:http`) | `Middleware(handler, opts)` (`net/http`) |
| Who is calling | `tracelume.set_user("alice")` | `tracelume.setUser("alice")` | `tracelume.SetUser(ctx, "alice")` |
| App logs | `init(capture_logging=True)` (stdlib `logging`) | `tracelume.log.info(...)` | `tracelume.Logger("name")` (`log/slog`) |

## Security events

| Helper (Python / TS / Go) | `event.name` | Detection that uses it |
|---|---|---|
| `login` / `login` / `Login` | `auth.login` | brute force, success after brute force, password spray, distributed brute force, logins from several countries, the spray-then-success hunt |
| `logout` / `logout` / `Logout` | `auth.logout` | |
| `mfa` / `mfa` / `MFA` | `auth.mfa` | repeated MFA failures |
| `password_reset` / `passwordReset` / `PasswordReset` | `auth.password_reset` | |
| `password_change` / `passwordChange` / `PasswordChange` | `auth.password_change` | |
| `permission_change` / `permissionChange` / `PermissionChange` | `auth.permission_change` | admin permission granted |
| `api_key` / `apiKey` / `APIKey` | `auth.api_key` | invalid API key attempts |
| `access_denied` / `accessDenied` / `AccessDenied` | `authz.access_denied` | access-denied bursts |
| `event` / `event` / `Event` | anything | your own rules |

Record failed attempts as well as successes, and use the name the client
tried as the user even when no such account exists: the brute-force and
spraying rules depend on it. Never pass passwords, tokens or API keys to the
helpers; `api_key` takes a key id or prefix.

## Demo apps and end-to-end check

Each SDK has a small login service in `examples/` with the same routes. With
Tracelume running:

```bash
python tools/sdk_e2e.py --app http://127.0.0.1:8000 --service python-demo
```

It sends normal traffic and attacks (brute force followed by a successful
login, URL-encoded SQL injection, MFA guessing, an admin grant, repeated
access-denied responses, a crashing request). Then it checks in Tracelume that
access logs and security events arrived, linked to traces and with passwords
redacted, and that each expected finding opened.
