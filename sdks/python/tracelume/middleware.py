"""HTTP middleware: one server span, one access log and one duration metric
per request, with the attributes Tracelume's web detection rules use.

ASGI (FastAPI, Starlette, Django async)::

    app.add_middleware(tracelume.ASGIMiddleware)          # FastAPI / Starlette
    app = tracelume.ASGIMiddleware(app)                   # any ASGI app

WSGI (Flask, Django)::

    app.wsgi_app = tracelume.WSGIMiddleware(app.wsgi_app) # Flask
    application = tracelume.WSGIMiddleware(application)   # Django wsgi.py

Set ``proxies`` to the number of reverse proxies in front of the app (load
balancer, ingress…) so the client address is read from X-Forwarded-For.
Leave it at 0 when clients connect directly, or they can forge their
address.
"""

from __future__ import annotations

import time
from urllib.parse import unquote_plus
from typing import Iterable, Optional, Sequence

from opentelemetry import context as otel_context
from opentelemetry import metrics, propagate, trace
from opentelemetry.trace import SpanKind, Status, StatusCode

from ._compat import SeverityNumber, emit, get_logger
from ._context import Request, _current, client_ip, redact_query

__all__ = ["ASGIMiddleware", "WSGIMiddleware"]

DEFAULT_IGNORE = ("/health", "/healthz", "/livez", "/readyz", "/metrics", "/favicon.ico")


class _Recorder:
    def __init__(self, ignore_paths: Sequence[str], log_requests: bool):
        self.ignore = tuple(ignore_paths)
        self.log_requests = log_requests
        self.tracer = trace.get_tracer("tracelume.http")
        self.logger = get_logger("tracelume.http")
        self.duration = metrics.get_meter("tracelume.http").create_histogram(
            "http.server.request.duration", unit="s", description="Duration of HTTP server requests"
        )

    def ignored(self, path: str) -> bool:
        return path in self.ignore

    def start(self, method: str, path: str, headers: dict, req: Request):
        parent = propagate.extract(headers)
        span = self.tracer.start_span(
            f"{method} {path}"[:200],
            context=parent,
            kind=SpanKind.SERVER,
            attributes={
                "http.request.method": method,
                "url.path": path,
                **({"client.address": req.client_ip} if req.client_ip else {}),
                **({"user_agent.original": req.user_agent} if req.user_agent else {}),
            },
        )
        return span, trace.set_span_in_context(span, parent)

    def finish(
        self,
        span,
        ctx,
        req: Request,
        method: str,
        path: str,
        query: str,
        status: int,
        seconds: float,
        route: Optional[str] = None,
        error: Optional[BaseException] = None,
    ) -> None:
        q = unquote_plus(redact_query(query))
        attrs = {
            "http.request.method": method,
            "url.path": path,
            "http.response.status_code": status,
            "duration_ms": round(seconds * 1000, 1),
        }
        if q:
            attrs["url.query"] = q
        if route:
            attrs["http.route"] = route
            span.update_name(f"{method} {route}")
        if req.client_ip:
            attrs["client.address"] = req.client_ip
        if req.user_agent:
            attrs["user_agent.original"] = req.user_agent
        if req.user_id:
            attrs["user.id"] = req.user_id
        attrs.update(req.attributes)

        span.set_attribute("http.response.status_code", status)
        if q:
            span.set_attribute("url.query", q)
        if route:
            span.set_attribute("http.route", route)
        if error is not None:
            span.record_exception(error)
        if status >= 500 or error is not None:
            span.set_status(Status(StatusCode.ERROR, type(error).__name__ if error else f"HTTP {status}"))

        if self.log_requests:
            if status >= 500 or error is not None:
                num, text = SeverityNumber.ERROR, "ERROR"
            elif status >= 400:
                num, text = SeverityNumber.WARN, "WARN"
            else:
                num, text = SeverityNumber.INFO, "INFO"
            body = f"{method} {path} -> {status} in {seconds * 1000:.1f}ms"
            if error is not None:
                attrs["exception.type"] = type(error).__name__
                attrs["exception.message"] = str(error)[:2000]
                body += f" ({type(error).__name__}: {str(error)[:200]})"
            emit(self.logger, context=ctx, severity_number=num, severity_text=text, body=body, attributes=attrs)

        m = {"http.request.method": method, "http.response.status_code": status}
        if route:
            m["http.route"] = route
        self.duration.record(seconds, m)
        span.end()


class ASGIMiddleware:
    """Tracelume middleware for ASGI apps."""

    def __init__(
        self,
        app,
        *,
        proxies: int = 0,
        ignore_paths: Sequence[str] = DEFAULT_IGNORE,
        log_requests: bool = True,
    ):
        self.app = app
        self.proxies = proxies
        self._rec = _Recorder(ignore_paths, log_requests)

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            return await self.app(scope, receive, send)
        path = scope.get("path") or "/"
        if self._rec.ignored(path):
            return await self.app(scope, receive, send)

        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers") or []}
        peer = (scope.get("client") or (None,))[0]
        req = Request(
            client_ip=client_ip(peer, headers.get("x-forwarded-for"), self.proxies),
            user_agent=headers.get("user-agent"),
        )
        method = scope.get("method", "GET")
        query = (scope.get("query_string") or b"").decode("latin-1")
        span, ctx = self._rec.start(method, path, headers, req)
        status = {"code": 500}

        async def send_wrapper(message):
            if message.get("type") == "http.response.start":
                status["code"] = int(message.get("status", 500))
            await send(message)

        token = _current.set(req)
        ctx_token = otel_context.attach(ctx)
        start = time.perf_counter()
        error = None
        try:
            await self.app(scope, receive, send_wrapper)
        except BaseException as e:
            error = e
            raise
        finally:
            otel_context.detach(ctx_token)
            _current.reset(token)
            self._rec.finish(
                span, ctx, req, method, path, query, status["code"], time.perf_counter() - start, _route(scope), error
            )


def _route(scope) -> Optional[str]:
    # Starlette / FastAPI put the matched route in the scope.
    r = scope.get("route")
    p = getattr(r, "path", None) or getattr(r, "path_format", None)
    return p if isinstance(p, str) else None


class WSGIMiddleware:
    """Tracelume middleware for WSGI apps."""

    def __init__(
        self,
        app,
        *,
        proxies: int = 0,
        ignore_paths: Sequence[str] = DEFAULT_IGNORE,
        log_requests: bool = True,
    ):
        self.app = app
        self.proxies = proxies
        self._rec = _Recorder(ignore_paths, log_requests)

    def __call__(self, environ, start_response):
        path = environ.get("PATH_INFO") or "/"
        if self._rec.ignored(path):
            return self.app(environ, start_response)

        headers = {k[5:].replace("_", "-").lower(): v for k, v in environ.items() if k.startswith("HTTP_")}
        req = Request(
            client_ip=client_ip(environ.get("REMOTE_ADDR"), headers.get("x-forwarded-for"), self.proxies),
            user_agent=headers.get("user-agent"),
        )
        method = environ.get("REQUEST_METHOD", "GET")
        query = environ.get("QUERY_STRING", "")
        span, ctx = self._rec.start(method, path, headers, req)
        status = {"code": 500}

        def sr(status_line, response_headers, exc_info=None):
            try:
                status["code"] = int(str(status_line).split(" ", 1)[0])
            except ValueError:
                pass
            return start_response(status_line, response_headers, exc_info)

        start = time.perf_counter()
        token = _current.set(req)
        ctx_token = otel_context.attach(ctx)
        try:
            body = self.app(environ, sr)
        except BaseException as e:
            otel_context.detach(ctx_token)
            _current.reset(token)
            self._rec.finish(span, ctx, req, method, path, query, 500, time.perf_counter() - start, None, e)
            raise
        otel_context.detach(ctx_token)
        _current.reset(token)

        def done(error=None):
            self._rec.finish(span, ctx, req, method, path, query, status["code"], time.perf_counter() - start, None, error)

        return _ClosingIterable(body, done)


class _ClosingIterable:
    """Finishes the request record once the server has sent the whole body."""

    def __init__(self, body: Iterable[bytes], done):
        self._body = body
        self._done = done
        self._finished = False

    def __iter__(self):
        try:
            yield from self._body
        except BaseException as e:
            self._finish(e)
            raise

    def _finish(self, error=None):
        if not self._finished:
            self._finished = True
            self._done(error)

    def close(self):
        try:
            close = getattr(self._body, "close", None)
            if close:
                close()
        finally:
            self._finish()
