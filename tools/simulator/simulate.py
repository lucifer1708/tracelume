"""Telemetry + attack simulator for Tracelume.

Emits realistic logs, metrics and traces for a small shop (gateway -> auth /
orders -> payments) through the official OpenTelemetry Python SDK, plus
optional attack scenarios used to test detection (Phase 2).

    python simulate.py                         # normal traffic, gRPC, forever
    python simulate.py --protocol http --duration 60
    python simulate.py --attack bruteforce --attack spray --attack sqli

Auth events follow Tracelume's security schema:
    event.name=auth.login  user.id  source.ip  event.outcome  auth.method
"""
from __future__ import annotations

import argparse
import random
import time
from dataclasses import dataclass

from opentelemetry import trace
from opentelemetry.logs import SeverityNumber
from opentelemetry.sdk.logs import LoggerProvider
from opentelemetry.sdk.logs.export import BatchLogRecordProcessor
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.trace import SpanKind, Status, StatusCode

USERS = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi"]
GOOD_IPS = ["10.0.0.%d" % i for i in range(10, 40)]
ROUTES = [("GET", "/api/products"), ("GET", "/api/products/{id}"), ("POST", "/api/orders"),
          ("GET", "/api/orders/{id}"), ("POST", "/api/login")]
SEV = {"INFO": SeverityNumber.INFO, "WARN": SeverityNumber.WARN, "ERROR": SeverityNumber.ERROR}


@dataclass
class Svc:
    name: str
    tracer: trace.Tracer
    logger: object
    req_counter: object
    duration: object
    lp: LoggerProvider
    tp: TracerProvider
    mp: MeterProvider


def make_service(name: str, args) -> Svc:
    headers = {"x-tracelume-stream": args.stream}
    if args.token:
        headers["authorization"] = f"Bearer {args.token}"
    if args.protocol == "grpc":
        from opentelemetry.exporter.otlp.proto.grpc._log_exporter import OTLPLogExporter
        from opentelemetry.exporter.otlp.proto.grpc.metric_exporter import OTLPMetricExporter
        from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
        kw = dict(endpoint=args.grpc_endpoint, insecure=True, headers=tuple(headers.items()))
        log_exp, met_exp, span_exp = OTLPLogExporter(**kw), OTLPMetricExporter(**kw), OTLPSpanExporter(**kw)
    else:
        from opentelemetry.exporter.otlp.proto.http._log_exporter import OTLPLogExporter
        from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        base = args.http_endpoint.rstrip("/")
        log_exp = OTLPLogExporter(endpoint=f"{base}/v1/logs", headers=headers)
        met_exp = OTLPMetricExporter(endpoint=f"{base}/v1/metrics", headers=headers)
        span_exp = OTLPSpanExporter(endpoint=f"{base}/v1/traces", headers=headers)

    res = Resource.create({"service.name": name, "service.version": "1.4.2",
                           "deployment.environment": "demo", "host.name": f"{name}-0"})
    tp = TracerProvider(resource=res)
    tp.add_span_processor(BatchSpanProcessor(span_exp, schedule_delay_millis=1000))
    lp = LoggerProvider(resource=res)
    lp.add_log_record_processor(BatchLogRecordProcessor(log_exp, schedule_delay_millis=1000))
    mp = MeterProvider(resource=res, metric_readers=[PeriodicExportingMetricReader(met_exp, export_interval_millis=5000)])
    meter = mp.get_meter("simulator")

    def cpu_cb(_opts):
        from opentelemetry.metrics import Observation
        base_load = 0.35 + 0.15 * random.random()
        return [Observation(base_load, {"cpu": "total"})]

    meter.create_observable_gauge("system.cpu.utilization", callbacks=[cpu_cb], unit="1")
    return Svc(
        name=name,
        tracer=tp.get_tracer("simulator"),
        logger=lp.get_logger("simulator"),
        req_counter=meter.create_counter("http.server.requests", unit="{request}"),
        duration=meter.create_histogram("http.server.request.duration", unit="ms"),
        lp=lp, tp=tp, mp=mp,
    )


def log(svc: Svc, level: str, body: str, **attrs):
    svc.logger.emit(severity_text=level, severity_number=SEV[level], body=body,
                    attributes={k.replace("__", "."): v for k, v in attrs.items()})


def handle(svc: Svc, method: str, route: str, status: int, ms: float, ip: str):
    a = {"http.request.method": method, "http.route": route, "http.response.status_code": status}
    svc.req_counter.add(1, a)
    svc.duration.record(ms, a)
    lvl = "ERROR" if status >= 500 else "WARN" if status >= 400 else "INFO"
    log(svc, lvl, f"{method} {route} -> {status} in {ms:.1f}ms",
        http__request__method=method, http__route=route, http__response__status_code=status,
        client__address=ip, duration_ms=round(ms, 1))


def login_event(auth: Svc, user: str, ip: str, ok: bool, reason: str = ""):
    log(auth, "INFO" if ok else "WARN",
        f"login {'succeeded' if ok else 'failed'} for user {user}" + (f": {reason}" if reason else ""),
        event__name="auth.login", user__id=user, source__ip=ip,
        event__outcome="success" if ok else "failure", auth__method="password",
        user_agent__original="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5)")


def normal_request(s: dict[str, Svc]):
    gw, auth, orders, pay = s["gateway"], s["auth-api"], s["orders"], s["payments"]
    method, route = random.choice(ROUTES)
    ip = random.choice(GOOD_IPS)
    t0 = time.time()
    with gw.tracer.start_as_current_span(f"{method} {route}", kind=SpanKind.SERVER,
                                         attributes={"http.request.method": method, "http.route": route,
                                                     "client.address": ip}) as root:
        status = 200
        if route == "/api/login":
            with auth.tracer.start_as_current_span("POST /login", kind=SpanKind.SERVER) as sp:
                time.sleep(random.uniform(0.005, 0.02))
                user = random.choice(USERS)
                ok = random.random() > 0.08  # occasional typo
                login_event(auth, user, ip, ok, "" if ok else "invalid password")
                status = 200 if ok else 401
                sp.set_attribute("user.id", user)
        elif route.startswith("/api/orders"):
            with orders.tracer.start_as_current_span(f"{method} {route}", kind=SpanKind.SERVER) as sp:
                with orders.tracer.start_as_current_span("SELECT orders", kind=SpanKind.CLIENT,
                                                         attributes={"db.system": "postgresql"}):
                    time.sleep(random.uniform(0.002, 0.015))
                if method == "POST":
                    with pay.tracer.start_as_current_span("charge", kind=SpanKind.SERVER) as ps:
                        time.sleep(random.uniform(0.02, 0.06))
                        if OUTAGE["on"] and random.random() < 0.7:
                            time.sleep(random.uniform(0.3, 0.6))
                            ps.set_status(Status(StatusCode.ERROR, "provider timeout"))
                            log(pay, "ERROR", f"payment provider timeout after {random.randint(3000, 3100)}ms (provider=stripe-eu, attempt {random.randint(1, 3)})",
                                order__id=random.randint(1000, 9999))
                            sp.set_status(Status(StatusCode.ERROR, "payment failed"))
                            status = 504
                        elif random.random() < 0.03:
                            ps.set_status(Status(StatusCode.ERROR, "card declined by issuer"))
                            log(pay, "ERROR", "payment failed: card declined by issuer", order__id=random.randint(1000, 9999))
                            sp.set_status(Status(StatusCode.ERROR, "payment failed"))
                            status = 502
        else:
            time.sleep(random.uniform(0.001, 0.01))
            if random.random() < 0.01:
                status = 500
                log(gw, "ERROR", "upstream timeout talking to catalog", upstream="catalog:8080")
        root.set_attribute("http.response.status_code", status)
        if status >= 500:
            root.set_status(Status(StatusCode.ERROR))
        handle(gw, method, route, status, (time.time() - t0) * 1000, ip)


# ---------------- attack scenarios ----------------

def attack_bruteforce(s, n=40):
    """Many failed logins for one user from one IP, then a success."""
    ip, user = "185.220.101.%d" % random.randint(2, 250), random.choice(USERS)
    for _ in range(n):
        login_event(s["auth-api"], user, ip, False, "invalid password")
        handle(s["gateway"], "POST", "/api/login", 401, random.uniform(5, 15), ip)
    login_event(s["auth-api"], user, ip, True)


def attack_spray(s):
    """One IP trying a common password against many accounts."""
    ip = "45.155.205.%d" % random.randint(2, 250)
    for u in USERS + [f"user{i}" for i in range(30)]:
        login_event(s["auth-api"], u, ip, False, "invalid password")


def attack_sqli(s):
    ip = "89.248.165.%d" % random.randint(2, 250)
    for payload in ["' OR '1'='1", "1; DROP TABLE users--", "1 UNION SELECT password FROM users", "../../etc/passwd"]:
        log(s["gateway"], "WARN", f"GET /api/products?id={payload} -> 400",
            http__request__method="GET", http__route="/api/products", url__query=f"id={payload}",
            http__response__status_code=400, client__address=ip)


def attack_stuffing(s):
    """Low-and-slow spray: a few failures across accounts, then one works.
    Too few per 5 minutes for the streaming spray rule; the spray_then_success hunt finds it."""
    ip = "103.75.190.%d" % random.randint(2, 250)
    victims = random.sample(USERS, min(len(USERS), 6)) + [f"user{i}" for i in range(2)]
    for u in victims:
        login_event(s["auth-api"], u, ip, False, "invalid password")
    login_event(s["auth-api"], random.choice(USERS), ip, True)


ATTACKS = {"bruteforce": attack_bruteforce, "spray": attack_spray, "sqli": attack_sqli, "stuffing": attack_stuffing}

# Set while an --outage is in progress: payments fails and slows down.
OUTAGE = {"on": False}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--protocol", choices=["grpc", "http"], default="grpc")
    ap.add_argument("--grpc-endpoint", default="localhost:4317")
    ap.add_argument("--http-endpoint", default="http://localhost:5080")
    ap.add_argument("--stream", default="default")
    ap.add_argument("--token", default="")
    ap.add_argument("--rps", type=float, default=20)
    ap.add_argument("--duration", type=float, default=0, help="seconds; 0 = forever")
    ap.add_argument("--attack", action="append", choices=list(ATTACKS), default=[])
    ap.add_argument("--attack-every", type=float, default=30, help="seconds between attack bursts")
    ap.add_argument("--outage-at", type=float, default=0, help="seconds after start to begin a payments outage (0 = never)")
    ap.add_argument("--outage-for", type=float, default=120, help="outage length in seconds")
    args = ap.parse_args()

    svcs = {n: make_service(n, args) for n in ["gateway", "auth-api", "orders", "payments"]}
    print(f"sending to {args.protocol} ({args.grpc_endpoint if args.protocol == 'grpc' else args.http_endpoint}), "
          f"stream={args.stream}, rps={args.rps}, attacks={args.attack or 'none'}")
    start = last_attack = time.time()
    sent = 0
    try:
        while not args.duration or time.time() - start < args.duration:
            if args.outage_at:
                el = time.time() - start
                on = args.outage_at <= el < args.outage_at + args.outage_for
                if on != OUTAGE["on"]:
                    OUTAGE["on"] = on
                    print(f"[{time.strftime('%H:%M:%S')}] payments outage {'started' if on else 'ended'}")
            normal_request(svcs)
            sent += 1
            if args.attack and time.time() - last_attack >= args.attack_every:
                for a in args.attack:
                    ATTACKS[a](svcs)
                    print(f"[{time.strftime('%H:%M:%S')}] attack burst: {a}")
                last_attack = time.time()
            time.sleep(max(0.0, 1 / args.rps - 0.005))
    except KeyboardInterrupt:
        pass
    finally:
        for s in svcs.values():
            s.tp.shutdown(); s.lp.shutdown(); s.mp.shutdown()
        print(f"done, {sent} requests simulated")


if __name__ == "__main__":
    main()
