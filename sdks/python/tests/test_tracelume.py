"""Unit tests with in-memory exporters. Run: python -m unittest discover tests"""

import asyncio
import logging
import unittest
import warnings

from opentelemetry import metrics, trace
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

import tracelume
from tracelume import _compat
from tracelume._context import client_ip, redact_query
from tracelume._logging import TracelumeHandler

with warnings.catch_warnings():
    warnings.simplefilter("ignore", DeprecationWarning)
    try:
        from opentelemetry.sdk.logs.export import InMemoryLogRecordExporter, SimpleLogRecordProcessor
    except ImportError:
        from opentelemetry.sdk._logs.export import InMemoryLogRecordExporter, SimpleLogRecordProcessor

SPANS = InMemorySpanExporter()
LOGS = InMemoryLogRecordExporter()
METRICS = InMemoryMetricReader()

_tp = TracerProvider()
_tp.add_span_processor(SimpleSpanProcessor(SPANS))
trace.set_tracer_provider(_tp)
_lp = _compat.LoggerProvider()
_lp.add_log_record_processor(SimpleLogRecordProcessor(LOGS))
_compat.set_logger_provider(_lp)
metrics.set_meter_provider(MeterProvider(metric_readers=[METRICS]))


def records():
    out = []
    for d in LOGS.get_finished_logs():
        r = getattr(d, "log_record", d)
        out.append(r)
    return out


def by_event(name):
    return [r for r in records() if (r.attributes or {}).get("event.name") == name]


def access_logs():
    return [r for r in records() if "http.response.status_code" in (r.attributes or {})]


class Base(unittest.TestCase):
    def setUp(self):
        SPANS.clear()
        LOGS.clear()


class Helpers(Base):
    def test_redact_query(self):
        self.assertEqual(redact_query("id=7&password=hunter2"), "id=7&password=[REDACTED]")
        self.assertEqual(redact_query("access_token=abc&Api-Key=x&q=1"), "access_token=[REDACTED]&Api-Key=[REDACTED]&q=1")
        # Payloads are kept exactly as sent.
        self.assertEqual(redact_query("id=1%27%20OR%20%271%27%3D%271&token=t"), "id=1%27%20OR%20%271%27%3D%271&token=[REDACTED]")
        self.assertEqual(redact_query("monkey=1&keyboard=2"), "monkey=1&keyboard=2")
        self.assertEqual(redact_query(""), "")

    def test_client_ip(self):
        self.assertEqual(client_ip("10.0.0.2", "1.2.3.4", 0), "10.0.0.2")  # untrusted header ignored
        self.assertEqual(client_ip("10.0.0.2", "6.6.6.6, 1.2.3.4", 1), "1.2.3.4")  # forged entry skipped
        self.assertEqual(client_ip("10.0.0.2", "6.6.6.6, 1.2.3.4, 10.0.0.9", 2), "1.2.3.4")
        self.assertEqual(client_ip("10.0.0.2", None, 1), "10.0.0.2")


class Security(Base):
    def test_login_failure(self):
        tracelume.security.login("alice", success=False, reason="invalid password", ip="203.0.113.9", user_agent="curl/8")
        (r,) = by_event("auth.login")
        a = dict(r.attributes)
        self.assertEqual(a["event.outcome"], "failure")
        self.assertEqual(a["user.id"], "alice")
        self.assertEqual(a["source.ip"], "203.0.113.9")
        self.assertEqual(a["auth.method"], "password")
        self.assertEqual(a["event.reason"], "invalid password")
        self.assertEqual(r.severity_text, "WARN")
        self.assertEqual(r.body, "login failed for user alice: invalid password")

    def test_other_events(self):
        tracelume.security.mfa("bob", success=True, method="webauthn")
        tracelume.security.permission_change("root", "mallory", "admin")
        tracelume.security.api_key("svc", "used", key_id="vk_12ab", success=False, reason="revoked")
        tracelume.security.access_denied("eve", "/invoices/42", action="read")
        tracelume.security.password_reset("carol", "completed")
        self.assertEqual(by_event("auth.mfa")[0].severity_text, "INFO")
        pc = dict(by_event("auth.permission_change")[0].attributes)
        self.assertEqual((pc["user.id"], pc["user.target.id"], pc["auth.permission"], pc["event.action"]), ("root", "mallory", "admin", "grant"))
        self.assertEqual(by_event("auth.permission_change")[0].body, "root granted admin to mallory")
        ak = dict(by_event("auth.api_key")[0].attributes)
        self.assertEqual((ak["event.outcome"], ak["auth.api_key.id"]), ("failure", "vk_12ab"))
        ad = by_event("authz.access_denied")[0]
        self.assertEqual(ad.severity_text, "WARN")
        self.assertEqual(dict(ad.attributes)["authz.resource"], "/invoices/42")
        self.assertEqual(dict(by_event("auth.password_reset")[0].attributes)["event.action"], "completed")
        with self.assertRaises(ValueError):
            tracelume.security.api_key("svc", "deleted")

    def test_event_inside_span_is_linked(self):
        with trace.get_tracer("t").start_as_current_span("work") as span:
            tracelume.security.logout("dave")
        (r,) = by_event("auth.logout")
        self.assertEqual(r.trace_id, span.get_span_context().trace_id)


async def asgi_app(scope, receive, send):
    if scope["path"] == "/boom":
        raise RuntimeError("database is down")
    tracelume.set_user("alice", tenant__id="acme")
    tracelume.security.login("alice", success=False, reason="invalid password")
    await send({"type": "http.response.start", "status": 401, "headers": []})
    await send({"type": "http.response.body", "body": b"no"})


def call_asgi(app, path, query=b"", headers=(), client=("10.1.1.1", 5555)):
    scope = {
        "type": "http",
        "method": "POST",
        "path": path,
        "query_string": query,
        "headers": [(k.encode(), v.encode()) for k, v in headers],
        "client": client,
    }
    sent = []

    async def receive():
        return {"type": "http.request", "body": b""}

    async def send(m):
        sent.append(m)

    asyncio.run(app(scope, receive, send))
    return sent


class ASGI(Base):
    def test_request(self):
        app = tracelume.ASGIMiddleware(asgi_app, proxies=1)
        parent = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
        call_asgi(
            app,
            "/login",
            b"next=%2Fhome&password=hunter2&id=1%27%20OR%20%271%27%3D%271",
            headers=[("user-agent", "Mozilla/5.0"), ("x-forwarded-for", "6.6.6.6, 198.51.100.7"), ("traceparent", parent)],
        )
        (log,) = access_logs()
        a = dict(log.attributes)
        self.assertEqual(a["http.response.status_code"], 401)
        self.assertEqual(a["client.address"], "198.51.100.7")
        self.assertEqual(a["user.id"], "alice")
        self.assertEqual(a["tenant.id"], "acme")
        self.assertEqual(a["url.query"], "next=/home&password=[REDACTED]&id=1' OR '1'='1")
        self.assertNotIn("hunter2", str(a))
        self.assertEqual(log.severity_text, "WARN")
        self.assertTrue(log.body.startswith("POST /login -> 401 in "))

        (span,) = SPANS.get_finished_spans()
        self.assertEqual(span.kind, trace.SpanKind.SERVER)
        self.assertEqual(format(span.context.trace_id, "032x"), "0af7651916cd43dd8448eb211c80319c")
        self.assertEqual(span.attributes["user.id"], "alice")

        # The security event picked up the request's address and agent, and its trace.
        (ev,) = by_event("auth.login")
        self.assertEqual(dict(ev.attributes)["source.ip"], "198.51.100.7")
        self.assertEqual(dict(ev.attributes)["user_agent.original"], "Mozilla/5.0")
        self.assertEqual(ev.trace_id, span.context.trace_id)

    def test_error_and_ignored(self):
        app = tracelume.ASGIMiddleware(asgi_app)
        with self.assertRaises(RuntimeError):
            call_asgi(app, "/boom")
        (log,) = access_logs()
        self.assertEqual(log.severity_text, "ERROR")
        self.assertEqual(dict(log.attributes)["http.response.status_code"], 500)
        self.assertEqual(dict(log.attributes)["client.address"], "10.1.1.1")
        self.assertEqual(SPANS.get_finished_spans()[0].status.status_code, trace.StatusCode.ERROR)
        LOGS.clear()
        call_asgi(app, "/healthz")
        self.assertEqual(access_logs(), [])


def wsgi_app(environ, start_response):
    if environ["PATH_INFO"] == "/admin":
        tracelume.security.access_denied("eve", "/admin")
        start_response("403 Forbidden", [("content-type", "text/plain")])
        return [b"no"]
    start_response("200 OK", [("content-type", "text/plain")])
    return iter([b"a", b"b"])


class WSGI(Base):
    def test_request(self):
        app = tracelume.WSGIMiddleware(wsgi_app)
        environ = {"REQUEST_METHOD": "GET", "PATH_INFO": "/admin", "QUERY_STRING": "", "REMOTE_ADDR": "192.0.2.4", "HTTP_USER_AGENT": "x"}
        body = app(environ, lambda s, h, e=None: None)
        self.assertEqual(access_logs(), [], "logged only once the body is sent")
        self.assertEqual(b"".join(body), b"no")
        body.close()
        (log,) = access_logs()
        self.assertEqual(dict(log.attributes)["http.response.status_code"], 403)
        self.assertEqual(dict(by_event("authz.access_denied")[0].attributes)["source.ip"], "192.0.2.4")


class Logging(Base):
    def test_handler(self):
        lg = logging.getLogger("app.test")
        lg.propagate = False
        h = TracelumeHandler(logger_provider=_lp)
        lg.addHandler(h)
        lg.setLevel(logging.INFO)
        try:
            lg.warning("disk %s%% full", 91, extra={"volume": "/data"})
            try:
                raise ValueError("bad")
            except ValueError:
                lg.exception("failed")
        finally:
            lg.removeHandler(h)
        recs = [r for r in records() if (r.attributes or {}).get("logger.name") == "app.test"]
        self.assertEqual(recs[0].body, "disk 91% full")
        self.assertEqual(recs[0].severity_text, "WARN")
        self.assertEqual(dict(recs[0].attributes)["volume"], "/data")
        self.assertEqual(recs[1].severity_text, "ERROR")
        self.assertEqual(dict(recs[1].attributes)["exception.type"], "ValueError")


if __name__ == "__main__":
    unittest.main()
