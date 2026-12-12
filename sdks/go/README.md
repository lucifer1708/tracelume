# Tracelume SDK for Go

Send traces, metrics, logs and security events from a Go service to Tracelume.
Go 1.26+, OpenTelemetry Go 1.48+. See [../README.md](../README.md) for what
the SDKs do and the list of security events.

The module path is `tracelume/sdk`. Until it is published under a host, use a
`replace` directive:

```
require tracelume/sdk v0.0.0
replace tracelume/sdk => ../path/to/sdks/go
```

```go
v, err := tracelume.Init(ctx, tracelume.Config{ServiceName: "checkout-api", Environment: "prod"})
if err != nil {
	log.Fatal(err)
}
defer v.Shutdown(context.Background())

srv := &http.Server{Addr: ":8080", Handler: tracelume.Middleware(mux, tracelume.MiddlewareOptions{Proxies: 1})}
```

`Proxies` is the number of reverse proxies in front of the service (0 by
default: X-Forwarded-For is ignored). `http.ServeMux` patterns (Go 1.22+)
appear as `http.route`. A panicking handler is recorded as a 500 and the
panic continues to `net/http`, as it would without the middleware.

## Security events

Pass the request's context so events carry the client address and link to
the request's trace.

```go
func login(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user, err := users.Check(ctx, name, password)
	if err != nil {
		tracelume.Login(ctx, name, false, tracelume.WithReason("invalid password"))
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}
	tracelume.SetUser(ctx, user.ID)
	tracelume.Login(ctx, user.ID, true)
}

tracelume.MFA(ctx, "alice", false, tracelume.WithMethod("totp"), tracelume.WithReason("wrong code"))
tracelume.PermissionChange(ctx, "alice", "bob", "admin", true)
tracelume.APIKey(ctx, "svc-billing", "used", tracelume.WithKeyID("vk_3f9a"), tracelume.WithSuccess(false), tracelume.WithReason("revoked"))
tracelume.AccessDenied(ctx, "bob", "/invoices/42", tracelume.WithAction("read"))
tracelume.Event(ctx, "payment.refund", tracelume.WithSuccess(true), tracelume.WithAttributes(attribute.Int("amount", 120)))
```

## Logs

`tracelume.Logger("name")` returns a `*slog.Logger` that sends to Tracelume. Use
`InfoContext(r.Context(), ...)` and the other `*Context` methods so records
link to the request's trace.

## Tests

```bash
go test ./...
go run ./examples/demo               # then: python ../../tools/sdk_e2e.py --app http://127.0.0.1:8002 --service go-demo
```
