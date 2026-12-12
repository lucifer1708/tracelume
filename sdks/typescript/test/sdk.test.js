// Run with: npm test (compiles, then runs node --test)
const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const { context, logs, trace, propagation, SpanKind, SpanStatusCode } = require("@opentelemetry/api");
const { AsyncLocalStorageContextManager } = require("@opentelemetry/context-async-hooks");
const { W3CTraceContextPropagator } = require("@opentelemetry/core");
const { TracerProvider, SimpleSpanProcessor, InMemorySpanExporter } = require("@opentelemetry/sdk-trace");
const { LoggerProvider, SimpleLogRecordProcessor, InMemoryLogRecordExporter } = require("@opentelemetry/sdk-logs");

const tracelume = require("../dist");

const spans = new InMemorySpanExporter();
const logExp = new InMemoryLogRecordExporter();
context.setGlobalContextManager(new AsyncLocalStorageContextManager().enable());
propagation.setGlobalPropagator(new W3CTraceContextPropagator());
trace.setGlobalTracerProvider(new TracerProvider({ spanProcessors: [new SimpleSpanProcessor({ exporter: spans })] }));
logs.setGlobalLoggerProvider(new LoggerProvider({ processors: [new SimpleLogRecordProcessor({ exporter: logExp })] }));

const records = () => logExp.getFinishedLogRecords();
const byEvent = (n) => records().filter((r) => r.attributes["event.name"] === n);
const access = () => records().filter((r) => "http.response.status_code" in r.attributes);
const traceIdOf = (r) => r.spanContext?.traceId;
const reset = () => {
  spans.reset();
  logExp.reset();
};

test("redactQuery keeps payloads and hides secrets", () => {
  assert.equal(tracelume.redactQuery("id=7&password=hunter2"), "id=7&password=[REDACTED]");
  assert.equal(tracelume.redactQuery("access_token=a&Api-Key=b&q=1"), "access_token=[REDACTED]&Api-Key=[REDACTED]&q=1");
  assert.equal(tracelume.redactQuery("id=1%27%20OR%201%3D1&token=t"), "id=1%27%20OR%201%3D1&token=[REDACTED]");
  assert.equal(tracelume.redactQuery("monkey=1"), "monkey=1");
});

test("clientIp trusts only the configured proxy hops", () => {
  assert.equal(tracelume.clientIp("10.0.0.2", "1.2.3.4", 0), "10.0.0.2");
  assert.equal(tracelume.clientIp("10.0.0.2", "6.6.6.6, 1.2.3.4", 1), "1.2.3.4");
  assert.equal(tracelume.clientIp("::ffff:127.0.0.1", undefined, 1), "127.0.0.1");
});

test("security helpers", () => {
  reset();
  tracelume.security.login("alice", false, { reason: "invalid password", ip: "203.0.113.9" });
  tracelume.security.permissionChange("root", "mallory", "admin");
  tracelume.security.apiKey("svc", "used", { keyId: "vk_1", success: false });
  tracelume.security.accessDenied("eve", "/invoices/1");
  const [l] = byEvent("auth.login");
  assert.equal(l.body, "login failed for user alice: invalid password");
  assert.equal(l.severityText, "WARN");
  assert.deepEqual(
    [l.attributes["event.outcome"], l.attributes["user.id"], l.attributes["source.ip"], l.attributes["auth.method"]],
    ["failure", "alice", "203.0.113.9", "password"],
  );
  const [p] = byEvent("auth.permission_change");
  assert.equal(p.body, "root granted admin to mallory");
  assert.equal(p.attributes["user.target.id"], "mallory");
  assert.equal(byEvent("auth.api_key")[0].attributes["event.outcome"], "failure");
  assert.equal(byEvent("authz.access_denied")[0].severityText, "WARN");
  assert.throws(() => tracelume.security.apiKey("svc", "deleted"));
});

function serve(handler) {
  return new Promise((resolve) => {
    const srv = http.createServer(handler);
    srv.listen(0, "127.0.0.1", () => resolve(srv));
  });
}

async function get(srv, path, headers = {}) {
  const { port } = srv.address();
  const r = await fetch(`http://127.0.0.1:${port}${path}`, { method: "POST", headers });
  await r.text();
  return r.status;
}

const until = async (cond) => {
  for (let i = 0; i < 100 && !cond(); i++) await new Promise((r) => setTimeout(r, 10));
};

test("express-style middleware records the request", async () => {
  reset();
  const mw = tracelume.middleware({ proxies: 1 });
  const srv = await serve((req, res) =>
    mw(req, res, async () => {
      await new Promise((r) => setTimeout(r, 5)); // context must survive awaits
      tracelume.setUser("alice", { "tenant.id": "acme" });
      tracelume.security.login("alice", false, { reason: "invalid password" });
      req.route = { path: "/login" }; // what Express sets once a route matches
      res.statusCode = 401;
      res.end("no");
    }),
  );
  const status = await get(srv, "/login?next=%2Fhome&password=hunter2&id=1%27%20OR%20%271%27%3D%271", {
    "user-agent": "Mozilla/5.0",
    "x-forwarded-for": "6.6.6.6, 198.51.100.7",
    traceparent: "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
  });
  srv.close();
  assert.equal(status, 401);
  await until(() => access().length > 0);

  const [a] = access();
  assert.equal(a.attributes["http.response.status_code"], 401);
  assert.equal(a.attributes["client.address"], "198.51.100.7");
  assert.equal(a.attributes["user.id"], "alice");
  assert.equal(a.attributes["tenant.id"], "acme");
  assert.equal(a.attributes["http.route"], "/login");
  assert.equal(a.attributes["url.query"], "next=/home&password=[REDACTED]&id=1' OR '1'='1");
  assert.ok(!JSON.stringify(a.attributes).includes("hunter2"));
  assert.equal(a.severityText, "WARN");
  assert.match(a.body, /^POST \/login -> 401 in /);

  const [s] = spans.getFinishedSpans();
  assert.equal(s.kind, SpanKind.SERVER);
  assert.equal(s.name, "POST /login");
  assert.equal(s.spanContext().traceId, "0af7651916cd43dd8448eb211c80319c");
  assert.equal(s.attributes["user.id"], "alice");

  const [ev] = byEvent("auth.login");
  assert.equal(ev.attributes["source.ip"], "198.51.100.7");
  assert.equal(ev.attributes["user_agent.original"], "Mozilla/5.0");
  assert.equal(traceIdOf(ev), "0af7651916cd43dd8448eb211c80319c");
});

test("wrapHandler records async errors as 500", async () => {
  reset();
  const srv = await serve(
    tracelume.wrapHandler(async (req) => {
      if (req.url === "/healthz") return;
      throw new TypeError("payment provider unreachable");
    }),
  );
  assert.equal(await get(srv, "/crash"), 500);
  srv.close();
  await until(() => access().length > 0);
  const [a] = access();
  assert.equal(a.severityText, "ERROR");
  assert.equal(a.attributes["http.response.status_code"], 500);
  assert.equal(a.attributes["exception.type"], "TypeError");
  assert.equal(a.attributes["client.address"], "127.0.0.1");
  assert.equal(spans.getFinishedSpans()[0].status.code, SpanStatusCode.ERROR);
});

test("log helper links to the active span", () => {
  reset();
  trace.getTracer("t").startActiveSpan("work", (span) => {
    tracelume.log.error("charge failed", new Error("boom"), { "order.id": "o1" });
    span.end();
  });
  const [r] = records();
  assert.equal(r.severityText, "ERROR");
  assert.equal(r.attributes["exception.message"], "boom");
  assert.equal(r.attributes["order.id"], "o1");
  assert.equal(traceIdOf(r), spans.getFinishedSpans()[0].spanContext().traceId);
});
