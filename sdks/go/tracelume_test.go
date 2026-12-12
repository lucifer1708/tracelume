package tracelume

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/log/global"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

type rec struct {
	body, sev string
	trace     trace.TraceID
	attrs     map[string]string
}

type memLogs struct {
	mu   sync.Mutex
	recs []rec
}

func (m *memLogs) Export(_ context.Context, rs []sdklog.Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range rs {
		r := rs[i].Clone()
		a := map[string]string{}
		r.WalkAttributes(func(kv attribute.KeyValue) bool { a[string(kv.Key)] = kv.Value.Emit(); return true })
		m.recs = append(m.recs, rec{r.Body().AsString(), r.SeverityText(), r.TraceID(), a})
	}
	return nil
}
func (m *memLogs) Shutdown(context.Context) error   { return nil }
func (m *memLogs) ForceFlush(context.Context) error { return nil }
func (m *memLogs) reset()                           { m.mu.Lock(); m.recs = nil; m.mu.Unlock() }
func (m *memLogs) where(k, v string) []rec {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []rec
	for _, r := range m.recs {
		if _, ok := r.attrs[k]; ok && (v == "" || r.attrs[k] == v) {
			out = append(out, r)
		}
	}
	return out
}

var (
	spans = tracetest.NewInMemoryExporter()
	logs  = &memLogs{}
)

func TestMain(m *testing.M) {
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSyncer(spans)))
	otel.SetTextMapPropagator(propagation.TraceContext{})
	global.SetLoggerProvider(sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewSimpleProcessor(logs))))
	m.Run()
}

func reset() { spans.Reset(); logs.reset() }

func TestRedactQuery(t *testing.T) {
	cases := map[string]string{
		"id=7&password=hunter2":        "id=7&password=[REDACTED]",
		"access_token=a&Api-Key=b&q=1": "access_token=[REDACTED]&Api-Key=[REDACTED]&q=1",
		"id=1%27%20OR%201%3D1&token=t": "id=1%27%20OR%201%3D1&token=[REDACTED]",
		"monkey=1":                     "monkey=1",
	}
	for in, want := range cases {
		if got := RedactQuery(in); got != want {
			t.Errorf("RedactQuery(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClientIP(t *testing.T) {
	for _, c := range []struct {
		remote, xff string
		proxies     int
		want        string
	}{
		{"10.0.0.2:5000", "1.2.3.4", 0, "10.0.0.2"},
		{"10.0.0.2:5000", "6.6.6.6, 1.2.3.4", 1, "1.2.3.4"},
		{"10.0.0.2:5000", "6.6.6.6, 1.2.3.4, 10.0.0.9", 2, "1.2.3.4"},
		{"[::1]:80", "", 1, "::1"},
	} {
		if got := ClientIP(c.remote, c.xff, c.proxies); got != c.want {
			t.Errorf("ClientIP(%q, %q, %d) = %q, want %q", c.remote, c.xff, c.proxies, got, c.want)
		}
	}
}

func TestSecurityHelpers(t *testing.T) {
	reset()
	ctx := context.Background()
	Login(ctx, "alice", false, WithReason("invalid password"), WithIP("203.0.113.9"), WithMethod("oidc"))
	PermissionChange(ctx, "root", "mallory", "admin", true)
	APIKey(ctx, "svc", "used", WithKeyID("vk_1"), WithSuccess(false), WithReason("revoked"))
	AccessDenied(ctx, "eve", "/invoices/1", WithAction("read"))

	l := logs.where("event.name", "auth.login")[0]
	if l.body != "login failed for user alice: invalid password" || l.sev != "WARN" {
		t.Errorf("login record: %+v", l)
	}
	if l.attrs["event.outcome"] != "failure" || l.attrs["source.ip"] != "203.0.113.9" || l.attrs["auth.method"] != "oidc" {
		t.Errorf("login attrs: %v", l.attrs)
	}
	p := logs.where("event.name", "auth.permission_change")[0]
	if p.body != "root granted admin to mallory" || p.attrs["user.target.id"] != "mallory" || p.attrs["event.action"] != "grant" {
		t.Errorf("permission record: %+v", p)
	}
	k := logs.where("event.name", "auth.api_key")[0]
	if k.attrs["event.outcome"] != "failure" || k.attrs["auth.api_key.id"] != "vk_1" || k.body != "api key used for user svc (failed: revoked)" {
		t.Errorf("api key record: %+v", k)
	}
	if a := logs.where("event.name", "authz.access_denied")[0]; a.sev != "WARN" || a.attrs["authz.action"] != "read" {
		t.Errorf("access denied record: %+v", a)
	}
}

func TestMiddleware(t *testing.T) {
	reset()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		SetUser(r.Context(), "alice", "tenant.id", "acme")
		Login(r.Context(), "alice", false, WithReason("invalid password"))
		w.WriteHeader(http.StatusUnauthorized)
	})
	mux.HandleFunc("/boom", func(w http.ResponseWriter, r *http.Request) { panic(errors.New("database is down")) })
	h := Middleware(mux, MiddlewareOptions{Proxies: 1})

	req := httptest.NewRequest("POST", "/login?next=%2Fhome&password=hunter2&id=1%27%20OR%20%271%27%3D%271", nil)
	req.RemoteAddr = "10.1.1.1:5555"
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("X-Forwarded-For", "6.6.6.6, 198.51.100.7")
	req.Header.Set("Traceparent", "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != 401 {
		t.Fatalf("status %d", rr.Code)
	}

	acc := logs.where("http.response.status_code", "")
	if len(acc) != 1 {
		t.Fatalf("want 1 access log, got %d", len(acc))
	}
	a := acc[0]
	want := map[string]string{
		"http.response.status_code": "401",
		"client.address":            "198.51.100.7",
		"user.id":                   "alice",
		"tenant.id":                 "acme",
		"http.route":                "/login",
		"url.query":                 "next=/home&password=[REDACTED]&id=1' OR '1'='1",
	}
	for k, v := range want {
		if a.attrs[k] != v {
			t.Errorf("access log %s = %q, want %q", k, a.attrs[k], v)
		}
	}
	if strings.Contains(a.body+strings.Join(mapValues(a.attrs), " "), "hunter2") {
		t.Error("password leaked")
	}
	if a.sev != "WARN" || !strings.HasPrefix(a.body, "POST /login -> 401 in ") {
		t.Errorf("access log: %+v", a)
	}

	ss := spans.GetSpans()
	if len(ss) != 1 || ss[0].Name != "POST /login" || ss[0].SpanKind != trace.SpanKindServer {
		t.Fatalf("spans: %+v", ss)
	}
	if ss[0].SpanContext.TraceID().String() != "0af7651916cd43dd8448eb211c80319c" {
		t.Errorf("parent trace not continued: %s", ss[0].SpanContext.TraceID())
	}
	ev := logs.where("event.name", "auth.login")[0]
	if ev.attrs["source.ip"] != "198.51.100.7" || ev.attrs["user_agent.original"] != "Mozilla/5.0" || ev.trace != ss[0].SpanContext.TraceID() {
		t.Errorf("login event not tied to the request: %+v", ev)
	}

	// A panic is recorded as a 500 and re-raised.
	reset()
	func() {
		defer func() {
			if recover() == nil {
				t.Error("panic was swallowed")
			}
		}()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/boom", nil))
	}()
	b := logs.where("http.response.status_code", "500")
	if len(b) != 1 || b[0].sev != "ERROR" {
		t.Errorf("panic access log: %+v", b)
	}
	if s := spans.GetSpans(); len(s) != 1 || s[0].Status.Code != codes.Error {
		t.Errorf("panic span: %+v", s)
	}

	// Ignored paths are not recorded.
	reset()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/healthz", nil))
	if len(logs.where("http.response.status_code", "")) != 0 {
		t.Error("health check was logged")
	}
}

func mapValues(m map[string]string) []string {
	var out []string
	for _, v := range m {
		out = append(out, v)
	}
	return out
}
