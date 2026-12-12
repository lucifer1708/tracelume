"""A tiny login service instrumented with the Tracelume SDK (standard library only).

    TRACELUME_ENDPOINT=http://localhost:5080 python examples/demo_app.py

Then try:
    curl -X POST 'localhost:8000/login?user=alice&password=wrong'
    curl -X POST 'localhost:8000/login?user=alice&password=correct-horse'
    curl 'localhost:8000/products?id=1%27%20OR%20%271%27%3D%271'
"""

import logging
import os
from urllib.parse import parse_qs
from wsgiref.simple_server import WSGIRequestHandler, make_server

import tracelume

PASSWORDS = {"alice": "correct-horse", "bob": "battery-staple"}
ADMINS = {"alice"}
log = logging.getLogger("demo")


def app(environ, start_response):
    path = environ["PATH_INFO"]
    q = {k: v[0] for k, v in parse_qs(environ.get("QUERY_STRING", "")).items()}

    def reply(status, text):
        start_response(status, [("content-type", "text/plain")])
        return [text.encode() + b"\n"]

    if path == "/login":
        user, password = q.get("user", ""), q.get("password", "")
        if user not in PASSWORDS:
            tracelume.security.login(user, success=False, reason="unknown user")
            return reply("401 Unauthorized", "invalid credentials")
        if PASSWORDS[user] != password:
            tracelume.security.login(user, success=False, reason="invalid password")
            return reply("401 Unauthorized", "invalid credentials")
        tracelume.set_user(user)
        tracelume.security.login(user, success=True)
        return reply("200 OK", f"welcome {user}")

    if path == "/mfa":
        user, ok = q.get("user", ""), q.get("code") == "123456"
        tracelume.security.mfa(user, success=ok, reason=None if ok else "wrong code")
        return reply("200 OK" if ok else "401 Unauthorized", "ok" if ok else "wrong code")

    if path == "/admin/grant":
        actor, target, role = q.get("as", ""), q.get("user", ""), q.get("role", "")
        tracelume.set_user(actor)
        if actor not in ADMINS:
            tracelume.security.access_denied(actor, "/admin/grant", action="grant")
            return reply("403 Forbidden", "forbidden")
        tracelume.security.permission_change(actor, target, role, granted=True)
        return reply("200 OK", f"granted {role} to {target}")

    if path == "/products":
        log.info("product lookup", extra={"product.id": q.get("id", "")})
        return reply("200 OK", "[]")

    if path == "/crash":
        raise RuntimeError("payment provider unreachable")

    return reply("404 Not Found", "not found")


class Quiet(WSGIRequestHandler):
    def log_message(self, *a):
        pass


def main():
    handle = tracelume.init("python-demo", capture_logging=True)
    port = int(os.environ.get("PORT", "8000"))
    # proxies=1: trust one X-Forwarded-For hop, as if behind a load balancer.
    with make_server("127.0.0.1", port, tracelume.WSGIMiddleware(app, proxies=1), handler_class=Quiet) as srv:
        print(f"listening on http://127.0.0.1:{port}")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
    handle.shutdown()


if __name__ == "__main__":
    main()
