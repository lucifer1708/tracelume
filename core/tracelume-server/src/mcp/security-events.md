# Security event schema

Applications send authentication and authorization events as log records with
these attributes. Detection rules use them, and you can search on them.

| Attribute | Values |
|---|---|
| `event.name` | `auth.login`, `auth.logout`, `auth.mfa`, `auth.password_reset`, `auth.password_change`, `auth.permission_change`, `auth.api_key`, `authz.access_denied` |
| `event.outcome` | `success`, `failure` |
| `event.reason` | why it failed, e.g. `invalid password` |
| `event.action` | `grant`, `revoke`; `created`, `revoked`, `used`; `requested`, `completed` |
| `user.id` | who; for failed logins, the name that was tried |
| `source.ip` | client address |
| `source.geo.country_iso_code` | client country, if the collector adds it |
| `user_agent.original` | browser or client |
| `auth.method` | `password`, `oidc`, `api_key` |
| `user.target.id`, `auth.permission` | permission changes: who got which role |
| `auth.api_key.id` | the key's id, never the key |
| `authz.resource`, `authz.action` | what access was denied to |

HTTP request logs carry `http.response.status_code`, `url.path`, `url.query`
and `client.address` (or `source.ip`).

Example: failed logins by address: `aggregate_logs` with query
`event.name:auth.login event.outcome:failure`, grouped by `source.ip`.
