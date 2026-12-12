# tracelume-sdk (Node.js)

Send traces, metrics, logs and security events from a Node.js app to Tracelume.
Node 18+, OpenTelemetry JS 3.x. See [../README.md](../README.md) for what the
SDKs do and the list of security events.

```bash
npm install ./sdks/typescript        # from this repository (runs on the built dist/)
```

```ts
import * as tracelume from "tracelume-sdk";

const telemetry = tracelume.init({ serviceName: "checkout-api", environment: "prod" });
process.on("SIGTERM", () => telemetry.shutdown());
```

Call `init` before creating your server, as early as possible.

## Middleware

```ts
// Express / Connect: register before your routes
app.use(tracelume.middleware({ proxies: 1 }));

// node:http
http.createServer(tracelume.wrapHandler(handler, { proxies: 1 }));
```

`proxies` is the number of reverse proxies in front of the app (0 by
default: X-Forwarded-For is ignored). Express routes appear as `http.route`.

## Security events

```ts
app.post("/login", async (req, res) => {
  const user = await users.find(req.body.username);
  if (!user || !(await user.checkPassword(req.body.password))) {
    tracelume.security.login(req.body.username, false, { reason: user ? "invalid password" : "unknown user" });
    return res.status(401).end();
  }
  tracelume.setUser(user.id);
  tracelume.security.login(user.id, true);
  res.json({ ok: true });
});

tracelume.security.mfa("alice", false, { method: "totp", reason: "wrong code" });
tracelume.security.permissionChange("alice", "bob", "admin");
tracelume.security.apiKey("svc-billing", "used", { keyId: "vk_3f9a", success: false, reason: "revoked" });
tracelume.security.accessDenied("bob", "/invoices/42", { action: "read" });
tracelume.security.event("payment.refund", { success: true, attributes: { amount: 120 } });
```

## Logs

`tracelume.log.info / warn / error(message, attributes)` sends structured logs
linked to the active trace. For pino or winston, add the OpenTelemetry
instrumentation for that library; it reports through the providers `init`
installs.

## Tests

```bash
npm install && npm test
node examples/demo_app.js            # then: python ../../tools/sdk_e2e.py --app http://127.0.0.1:8001 --service node-demo
```
