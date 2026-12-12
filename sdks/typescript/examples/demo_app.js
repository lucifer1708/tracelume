// A tiny login service instrumented with the Tracelume SDK (node:http only).
//   npm run build && TRACELUME_ENDPOINT=http://localhost:5080 node examples/demo_app.js
// With Express, use `app.use(tracelume.middleware({ proxies: 1 }))` instead of wrapHandler.
const http = require("node:http");
const tracelume = require("../dist");

const handle = tracelume.init({ serviceName: process.env.OTEL_SERVICE_NAME ?? "node-demo" });
const PASSWORDS = { alice: "correct-horse", bob: "battery-staple" };
const ADMINS = new Set(["alice"]);

async function app(req, res) {
  const url = new URL(req.url, "http://x");
  const q = Object.fromEntries(url.searchParams);
  const reply = (status, text) => {
    res.writeHead(status, { "content-type": "text/plain" });
    res.end(text + "\n");
  };

  switch (url.pathname) {
    case "/login": {
      if (!(q.user in PASSWORDS)) {
        tracelume.security.login(q.user ?? "", false, { reason: "unknown user" });
        return reply(401, "invalid credentials");
      }
      if (PASSWORDS[q.user] !== q.password) {
        tracelume.security.login(q.user, false, { reason: "invalid password" });
        return reply(401, "invalid credentials");
      }
      tracelume.setUser(q.user);
      tracelume.security.login(q.user, true);
      return reply(200, `welcome ${q.user}`);
    }
    case "/mfa": {
      const ok = q.code === "123456";
      tracelume.security.mfa(q.user ?? "", ok, { reason: ok ? undefined : "wrong code" });
      return reply(ok ? 200 : 401, ok ? "ok" : "wrong code");
    }
    case "/admin/grant": {
      tracelume.setUser(q.as ?? "");
      if (!ADMINS.has(q.as)) {
        tracelume.security.accessDenied(q.as, "/admin/grant", { action: "grant" });
        return reply(403, "forbidden");
      }
      tracelume.security.permissionChange(q.as, q.user, q.role);
      return reply(200, `granted ${q.role} to ${q.user}`);
    }
    case "/products":
      tracelume.log.info("product lookup", { "product.id": q.id });
      return reply(200, "[]");
    case "/crash":
      throw new Error("payment provider unreachable");
    default:
      return reply(404, "not found");
  }
}

const port = Number(process.env.PORT ?? 8001);
const server = http.createServer(tracelume.wrapHandler(app, { proxies: 1 }));
server.listen(port, "127.0.0.1", () => console.log(`listening on http://127.0.0.1:${port}`));
process.on("SIGTERM", () => server.close(() => handle.shutdown().then(() => process.exit(0))));
