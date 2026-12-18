# Tracelume search language

Terms are separated by spaces and all must match. An empty query matches
everything.

| Term | Matches |
|---|---|
| `timeout` | log body (or span name) contains it, ignoring case |
| `"connection reset"` | contains the phrase |
| `-healthcheck` | does not contain it |
| `level:error` | field equals |
| `user.id:42` | attribute or resource attribute equals |
| `url.path:/api/*` | prefix or wildcard |
| `http.response.status_code!=200` | not equal |
| `http.response.status_code>=500` | numeric compare: `>` `>=` `<` `<=` |
| `has:user.id` | the attribute exists |
| `pattern:123` | logs of one mined log pattern |

Built-in fields:

- Logs: `service`, `level`, `body`, `trace_id`, `span_id`, `scope`, `pattern`
- Spans: `service`, `name`, `kind`, `status` (`ERROR`, `OK`, `UNSET`),
  `trace_id`, `span_id`, `parent_span_id`

Any other field name is an attribute key.

Examples:

- `level:error service:payments "card network"`
- `event.name:auth.login event.outcome:failure source.ip:203.0.113.*`
- For traces: `service:orders status:ERROR`
