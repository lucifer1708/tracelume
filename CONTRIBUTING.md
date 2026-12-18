# Contributing to Tracelume

Thanks for helping out. Bug reports, fixes, new detection rules, SDK
improvements and docs are all welcome.

## Before you start

- For anything bigger than a small fix, open an issue first so we can agree on
  the approach before you spend time on it.
- Security problems: please don't open a public issue. See [SECURITY.md](SECURITY.md).

## Project layout

| Folder | What it is | Language |
|---|---|---|
| `core/` | The server: ingest, storage, detection, AI agent, REST API | Rust |
| `ui/` | Web UI, embedded into the server binary at build time | React + TypeScript |
| `sdks/python`, `sdks/typescript`, `sdks/go` | Client SDKs | Python, TypeScript, Go |
| `desktop/` | Desktop app that opens a Tracelume server in a native window | Tauri (Rust + TypeScript) |
| `examples/shop/` | Demo shop and load generator for trying Tracelume | Go |
| `deploy/` | Docker Compose and ClickHouse config | |
| `tools/` | Test helpers (fake OIDC provider, SDK end-to-end check) | |

## Development setup

You need Rust (stable), Node 20+, Go 1.26+, Python 3.9+ and a ClickHouse server
on `localhost:8123`. The quickest way to get ClickHouse is
`docker compose -f deploy/docker-compose.yml up -d clickhouse`.

```bash
cd ui && npm ci && npm run build && cd ..   # the server embeds ui/dist
cd core && cargo run
```

Then open http://localhost:5080. To see data flowing, run the example shop
(see [examples/shop/README.md](examples/shop/README.md)).

## Checks to run before a pull request

CI runs the same commands, and a pull request needs them all passing.

```bash
# Server (build the UI first, as above)
cd core && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked

# Python SDK
cd sdks/python && pip install -e . && python -m unittest discover -s tests -v

# TypeScript SDK
cd sdks/typescript && npm ci && npm test

# Go SDK and example shop
cd sdks/go && go vet ./... && go test ./...
cd examples/shop && go vet ./... && go build ./...

# Desktop app
cd desktop && npm ci && npm run build
cd desktop/src-tauri && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked
```

The MCP endpoint also has an end-to-end test, which needs a running server with
data from the example shop. CI doesn't run it; run it when you change
`src/mcp/`. See [core/tracelume-server/tests/mcp.rs](core/tracelume-server/tests/mcp.rs).

## Pull requests

- Keep each pull request to one change, with a description of what it does and
  how you tested it.
- Add or update tests for behaviour you change.
- Update the README when you change configuration, the API, or user-visible
  behaviour.
- New detection rules go in `core/tracelume-server/rules/`; add a test that shows them firing.

## License

By contributing, you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE), the same license as the project.
