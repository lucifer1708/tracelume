# Lumen Mart — an example shop to try Tracelume with

Five small Go services that make up a web shop, instrumented with the
[Tracelume Go SDK](../../sdks/go), plus a load generator. The generator sends
ordinary shoppers, attacks and outages, so every part of Tracelume has
something real to show: logs, metrics, distributed traces, detection
findings, AI triage, anomaly baselines and response actions.

```
                       ┌──────────┐
 load generator ─────► │ gateway  │ :8080  public API, storefront, session check
 (plays the proxy)     └────┬─────┘
          ┌─────────────────┼──────────────────┐
     ┌────▼───┐        ┌────▼────┐        ┌────▼───┐       ┌──────────┐
     │ auth   │ :8081  │ catalog │ :8082  │ orders │ :8083 │ payments │ :8084
     │        │        │         │ ◄──────┤        ├─────► │          │
     └────────┘        └─────────┘        └────────┘       └──────────┘
```

| Service | Does | Sends to Tracelume |
|---|---|---|
| gateway | Routes `/api/*`, checks sessions with auth, serves the storefront | Access logs, server spans, client spans to each service |
| auth | Login, MFA (admins), sessions, role changes, API keys | `auth.login`, `auth.mfa`, `auth.permission_change`, `auth.api_key`, `authz.access_denied`; `shop.logins`, `shop.sessions.active` |
| catalog | Products, search, stock | Database spans with the SQL; a search that pastes your text into SQL (a quote breaks it: 500 + error log); low-stock warnings; `shop.inventory.units`, `shop.search.results` |
| orders | Checkout: reserve stock → charge → save | `order placed` logs; `shop.orders` (by outcome, payment method), `shop.order.value`, `shop.order.items`; access denied when reading someone else's order |
| payments | Card charges with a fraud check | `payments.charge.duration`, `payments.provider.errors`; declines; switchable slowness and outages |

Every service also reports Go runtime metrics. Each one runs as its own
process, so traces cross real process boundaries with W3C trace context.

## Run it

Tracelume must be running (see the main [README](../../README.md#run-it)).
Create an **ingest** token in Tracelume under Settings ▸ API tokens, then:

```bash
cd examples/shop
export TRACELUME_TOKEN=tlm_...                # your ingest token
export TRACELUME_ENDPOINT=http://localhost:5080
go run . -role all                            # starts the five services
```

In a second terminal:

```bash
cd examples/shop
go run . -role loadgen                        # shoppers, plus an attack every 45s
```

Open the storefront at http://127.0.0.1:8080. Tracelume's Findings, Logs,
Traces and Metrics pages fill up within a minute.

## Load generator

```bash
go run . -role loadgen -plan demo                     # default: shoppers + a different attack every 45s, until Ctrl-C
go run . -role loadgen -plan normal -rps 10           # shoppers only, 10 visits per second
go run . -role loadgen -plan attacks                  # every attack once, back to back, then stop
go run . -role loadgen -plan attacks -attacks sqli,scan
go run . -role loadgen -plan demo -every 2m -duration 30m
```

A shopper visit browses products, sometimes searches, and about half the
time signs in and checks out with card, PayPal or Apple Pay. Some shoppers
mistype their password first. Alongside them, a reporting client uses its
API key every 30 seconds, and the admin signs in with MFA now and then.

| Scenario | What happens | What Tracelume should show |
|---|---|---|
| `bruteforce` | One address guesses `dara`'s password 40 times, then gets in | **Brute force** and **Successful login after brute force** findings |
| `spray` | One address tries `Welcome1!` against 25 accounts | **Password spraying** |
| `distributed` | 30 addresses try passwords for `alice` | **Distributed brute force** |
| `sqli` | sqlmap-style payloads in search | **SQL injection attempt**; 500s and SQL error logs from catalog |
| `traversal` | `../../etc/passwd` and encoded variants | **Path traversal attempt** |
| `xss` | `<script>` and `onerror=` payloads in search | **Cross-site scripting attempt** |
| `scan` | A scanner requests 80 paths that don't exist | **Web scanning** (many 404s) |
| `mfa` | The right admin password, then 12 wrong MFA codes | **MFA brute force** |
| `privesc` | A customer tries 13 times to make themselves and others admin, then reads 25 other people's orders | **Access-denied burst** |
| `apikey` | 25 guessed API keys against the export endpoint | **API key failures** |
| `outage` | The card network times out on most charges for 90 s | 503s and error logs from payments, 502s at checkout, failed spans; anomaly baselines flag the error rate and latency once they have history |
| `slow` | Payments get about ten times slower for 90 s | Latency anomaly on payments and orders |

Shoppers come from `198.18.0.0/15`. Attackers come from the documentation
ranges `203.0.113.0/24` and `198.51.100.0/24`, so findings name addresses you
can recognize. The generator acts as the one reverse proxy the gateway trusts,
and sets `X-Forwarded-For` to each visitor's address.

If you set up response actions (for example `block_ip`), the AI agent can
propose them for the attack findings, and they appear on the Actions page and
as desktop notifications in the [desktop app](../../README.md#desktop-app).

## Accounts

Demo accounts and passwords are in [`common.go`](common.go). `alice` is the
admin and needs MFA code `424242`; `bruno` is staff; the rest are customers.
These exist only inside this example.

## Flags

| Flag | Default | |
|---|---|---|
| `-role` | `all` | `all`, `loadgen`, or one service |
| `-base-port` | `8080` | Gateway port; the others use the next four |
| `-target` | gateway URL | Where the load generator sends traffic |
| `-plan` | `demo` | `demo`, `normal` or `attacks` |
| `-attacks` | `all` | Comma-separated scenarios for `demo` and `attacks` |
| `-rps` | `4` | New shopper visits per second |
| `-every` | `45s` | Time between attacks in `demo` |
| `-duration` | `0` | Stop the load generator after this long (0: run until Ctrl-C) |

The services read the SDK's usual variables: `TRACELUME_ENDPOINT`,
`TRACELUME_TOKEN` and `TRACELUME_STREAM`.
