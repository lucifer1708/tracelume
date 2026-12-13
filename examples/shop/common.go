package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"runtime"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
	tracelume "tracelume/sdk"
)

// A shop account. Passwords are demo values the load generator also knows.
type account struct {
	password string
	role     string // customer, staff, admin
	mfa      string // TOTP-like code; admins must pass it
}

var accounts = map[string]account{
	"alice":   {"lantern-river-42", "admin", "424242"},
	"bruno":   {"quiet-maple-17", "staff", ""},
	"chen":    {"copper-kite-08", "customer", ""},
	"dara":    {"amber-fjord-33", "customer", ""},
	"emeka":   {"velvet-orbit-91", "customer", ""},
	"farah":   {"cinder-moss-26", "customer", ""},
	"gus":     {"tidal-sprout-55", "customer", ""},
	"hana":    {"marble-heron-70", "customer", ""},
	"ivo":     {"frost-pepper-12", "customer", ""},
	"jules":   {"sable-comet-64", "customer", ""},
	"kemal":   {"ochre-willow-39", "customer", ""},
	"lena":    {"pixel-harbor-81", "customer", ""},
	"svc-bot": {"", "staff", ""}, // API-key only
}

// API keys for the reporting export endpoint.
var apiKeys = map[string]string{"lm_live_7f3c9a1e5b": "svc-bot"}

type service struct {
	name   string
	cfg    config
	log    *slog.Logger
	tracer trace.Tracer
	meter  metric.Meter
	client *http.Client
}

// serve starts one service: Tracelume SDK, its routes, the HTTP server.
func serve(ctx context.Context, c config) {
	t, err := tracelume.Init(ctx, tracelume.Config{
		ServiceName:    c.role,
		ServiceVersion: "1.4.2",
		Environment:    "demo",
		MetricInterval: 5 * time.Second,
		ResourceAttributes: map[string]string{
			"service.namespace": "lumen-mart",
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		t.Shutdown(sctx)
	}()

	s := &service{
		name:   c.role,
		cfg:    c,
		log:    tracelume.Logger(c.role),
		tracer: otel.Tracer("lumen-mart/" + c.role),
		meter:  otel.Meter("lumen-mart/" + c.role),
		client: &http.Client{Timeout: 5 * time.Second},
	}
	s.runtimeMetrics()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	// The gateway is the edge: it reads the client address from the one
	// proxy in front of it (the load generator plays that proxy). Internal
	// services trust the gateway, which forwards the client address.
	proxies := 1
	switch c.role {
	case "gateway":
		s.gatewayRoutes(mux)
	case "auth":
		s.authRoutes(mux)
	case "catalog":
		s.catalogRoutes(ctx, mux)
	case "orders":
		s.ordersRoutes(mux)
	case "payments":
		s.paymentsRoutes(mux)
	}

	srv := &http.Server{
		Addr:              fmt.Sprintf("127.0.0.1:%d", c.port(c.role)),
		Handler:           tracelume.Middleware(mux, tracelume.MiddlewareOptions{Proxies: proxies}),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	s.log.Info("service started", "addr", srv.Addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func (s *service) runtimeMetrics() {
	g, _ := s.meter.Int64ObservableGauge("process.runtime.go.goroutines", metric.WithDescription("Live goroutines"))
	h, _ := s.meter.Int64ObservableGauge("process.runtime.go.mem.heap_alloc", metric.WithUnit("By"))
	s.meter.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		o.ObserveInt64(g, int64(runtime.NumGoroutine()))
		o.ObserveInt64(h, int64(m.HeapAlloc))
		return nil
	}, g, h)
}

// call makes a traced request to another service, carrying the trace
// context and the original client address.
func (s *service) call(ctx context.Context, method, url, clientIP string, hdr http.Header, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return 0, err
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	if in != nil {
		req.Header.Set("content-type", "application/json")
	}
	if clientIP != "" {
		req.Header.Set("X-Forwarded-For", clientIP)
	}
	ctx, span := s.tracer.Start(ctx, method+" "+req.URL.Path, trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(attribute.String("http.request.method", method), attribute.String("url.full", url),
			attribute.String("server.address", req.URL.Host)))
	defer span.End()
	otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(req.Header))
	res, err := s.client.Do(req.WithContext(ctx))
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return 0, err
	}
	defer res.Body.Close()
	span.SetAttributes(attribute.Int("http.response.status_code", res.StatusCode))
	if res.StatusCode >= 500 {
		span.SetStatus(codes.Error, res.Status)
	}
	if out != nil {
		json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(out)
	}
	return res.StatusCode, nil
}

func clientIP(r *http.Request) string {
	return tracelume.ClientIP(r.RemoteAddr, r.Header.Get("X-Forwarded-For"), 1)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func readJSON(r *http.Request, v any) error {
	return json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(v)
}

// work simulates a step that takes time, as a child span.
func (s *service) work(ctx context.Context, name string, mean time.Duration, attrs ...attribute.KeyValue) {
	_, span := s.tracer.Start(ctx, name, trace.WithAttributes(attrs...))
	sleepAbout(mean)
	span.End()
}

// sleepAbout sleeps for a skewed random time around mean, like real latency.
func sleepAbout(mean time.Duration) {
	f := rand.ExpFloat64()*0.6 + 0.5
	time.Sleep(time.Duration(float64(mean) * f))
}

func injectTrace(ctx context.Context, req *http.Request) {
	otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(req.Header))
}
