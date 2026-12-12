# tracelume-sdk (Python)

Send traces, metrics, logs and security events from a Python app to Tracelume.
Python 3.9+, OpenTelemetry 1.27+. See [../README.md](../README.md) for what
the SDKs do and the list of security events.

```bash
pip install ./sdks/python            # from this repository
```

```python
import tracelume

tracelume.init("checkout-api", environment="prod")   # or set TRACELUME_ENDPOINT / TRACELUME_TOKEN / OTEL_SERVICE_NAME
```

## Web frameworks

```python
# FastAPI / Starlette
app.add_middleware(tracelume.ASGIMiddleware, proxies=1)

# Flask
app.wsgi_app = tracelume.WSGIMiddleware(app.wsgi_app, proxies=1)

# Django (wsgi.py or asgi.py)
application = tracelume.WSGIMiddleware(get_wsgi_application(), proxies=1)
```

`proxies` is the number of reverse proxies in front of the app (0 by
default: X-Forwarded-For is ignored). FastAPI and Starlette routes appear as
`http.route`; with WSGI the span is named after the path.

## Security events

```python
@app.post("/login")
def login(form: LoginForm):
    user = users.get(form.username)
    if user is None or not user.check_password(form.password):
        tracelume.security.login(form.username, success=False,
                             reason="unknown user" if user is None else "invalid password")
        raise HTTPException(401)
    tracelume.set_user(user.id)                          # access log + span get user.id
    tracelume.security.login(user.id, success=True)

tracelume.security.mfa("alice", success=False, method="totp", reason="wrong code")
tracelume.security.permission_change(actor="alice", target="bob", permission="admin")
tracelume.security.api_key("svc-billing", "used", key_id="vk_3f9a", success=False, reason="revoked")
tracelume.security.access_denied("bob", "/invoices/42", action="read")
tracelume.security.event("payment.refund", success=True, attributes={"amount": 120})
```

## Logs

`tracelume.init(..., capture_logging=True)` forwards records from the standard
`logging` module (INFO and above by default) with their trace context.
`extra={...}` values become attributes.

## Shut down

`init` returns a handle. Call `handle.shutdown()` before exit (for example in
a FastAPI lifespan handler) so buffered data is sent.

## Tests

```bash
python -m unittest discover tests
python examples/demo_app.py          # then: python ../../tools/sdk_e2e.py --app http://127.0.0.1:8000 --service python-demo
```
