"""End-to-end check for an SDK demo app (sdks/*/examples).

Sends normal and attack traffic to a running demo app, then asks Tracelume which
findings opened and whether the logs, spans and trace links arrived.

    python tools/sdk_e2e.py --app http://127.0.0.1:8000 --service python-demo
"""

import argparse
import os
import json
import random
import sys
import time
import urllib.error
import urllib.request

EXPECTED = [
    "auth.bruteforce",
    "auth.bruteforce_success",
    "web.sqli",
    "auth.mfa_bruteforce",
    "auth.admin_grant",
    "authz.access_denied_burst",
]


def hit(app, path, ip, method="POST"):
    req = urllib.request.Request(app + path, method=method, headers={"X-Forwarded-For": ip, "User-Agent": "sdk-e2e/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except (ConnectionError, urllib.error.URLError):
        # Go's net/http drops the connection when a handler panics.
        return 0


TOKEN = os.environ.get("TRACELUME_API_TOKEN", "")


def tracelume(base, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"content-type": "application/json"}
    if TOKEN:
        headers["authorization"] = f"Bearer {TOKEN}"
    req = urllib.request.Request(base + path, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.load(r)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", required=True)
    ap.add_argument("--service", required=True)
    ap.add_argument("--tracelume", default="http://localhost:5080")
    ap.add_argument("--wait", type=float, default=12)
    ap.add_argument("--token", default=os.environ.get("TRACELUME_API_TOKEN", ""),
                    help="Tracelume API token (viewer or higher) for the org the app sends to; or set TRACELUME_API_TOKEN")
    a = ap.parse_args()
    global TOKEN
    TOKEN = a.token

    start = int(time.time() * 1000) - 1000
    ip = f"198.51.100.{random.randint(2, 254)}"
    good = f"10.20.0.{random.randint(2, 254)}"
    user2 = f"bob{random.randint(100, 999)}"
    target = f"mallory{random.randint(100, 999)}"
    statuses = {}

    def go(path, src, method="POST"):
        s = hit(a.app, path, src, method)
        statuses[s] = statuses.get(s, 0) + 1
        return s

    for _ in range(5):
        go("/products?id=7", good, "GET")
    go("/login?user=alice&password=correct-horse", good)
    for _ in range(21):
        go("/login?user=alice&password=guess", ip)
    assert go("/login?user=alice&password=correct-horse", ip) == 200
    go("/products?id=1%27%20OR%20%271%27%3D%271", ip, "GET")
    for _ in range(6):
        go(f"/mfa?user={user2}&code=000000", ip)
    go(f"/admin/grant?as=alice&user={target}&role=admin", good)
    for _ in range(22):
        go(f"/admin/grant?as={user2}&user={user2}&role=admin", ip)
    go("/crash", good, "GET")
    print(f"sent traffic from {ip}: status counts {statuses}")

    time.sleep(a.wait)
    ok = True

    logs = tracelume(a.tracelume, "/api/logs/search", {"stream": "default", "q": f"service:{a.service}", "start": start, "end": int(time.time() * 1000), "limit": 500})
    hits = logs["hits"]
    access = [h for h in hits if "http.response.status_code" in h["attributes"]]
    events = [h for h in hits if "event.name" in h["attributes"]]
    linked = [h for h in events if h.get("trace_id")]
    redacted = [h for h in access if "[REDACTED]" in h["attributes"].get("url.query", "")]
    leaked = [h for h in hits if "correct-horse" in json.dumps(h)]
    print(f"logs: {logs['total']} total, {len(access)} access logs, {len(events)} security events, {len(linked)} linked to a trace")
    if not access or not events or len(linked) != len(events):
        ok = False
        print("  FAIL: expected access logs and security events, all linked to traces")
    if len(redacted) == 0 or leaked:
        ok = False
        print(f"  FAIL: password query values must be redacted ({len(redacted)} redacted, {len(leaked)} leaked)")
    else:
        print(f"  passwords redacted in {len(redacted)} access logs, none leaked")
    crash = [h for h in access if h["attributes"].get("http.response.status_code") in (500, "500")]
    if not crash or crash[0]["severity_text"] != "ERROR":
        ok = False
        print("  FAIL: the /crash request should be an ERROR access log with status 500")

    tr = tracelume(a.tracelume, "/api/traces", {"stream": "default", "q": f"service:{a.service}", "start": start, "end": int(time.time() * 1000)})
    spans = tr.get("traces", [])
    print(f"traces: {len(spans)}")
    if not spans:
        ok = False
        print("  FAIL: no traces")

    findings = tracelume(a.tracelume, "/api/findings?limit=500&status=open,acknowledged,resolved,false_positive")["findings"]
    mine = [f for f in findings if f["last_seen"] >= start and (ip in json.dumps(f["entity"]) or user2 in json.dumps(f["entity"]) or target in json.dumps(f["entity"]))]
    got = sorted({f["rule_id"] for f in mine})
    print("findings:", ", ".join(got) or "none")
    for r in EXPECTED:
        if r not in got:
            ok = False
            print(f"  FAIL: missing {r}")
    print("PASS" if ok else "FAILED")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
