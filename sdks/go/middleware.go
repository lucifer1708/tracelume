package tracelume

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

// MiddlewareOptions configures Middleware.
type MiddlewareOptions struct {
	// Proxies is the number of trusted reverse proxies in front of the app,
	// so the client address is read from X-Forwarded-For. Leave it at 0 when
	// clients connect directly, or they can forge their address.
	Proxies int
	// IgnorePaths are not recorded. Default: health and metrics endpoints.
	IgnorePaths []string
	// NoAccessLog turns off the per-request access log.
	NoAccessLog bool
}

var defaultIgnore = []string{"/health", "/healthz", "/livez", "/readyz", "/metrics", "/favicon.ico"}

var (
	histOnce sync.Once
	hist     metric.Float64Histogram
)

func duration() metric.Float64Histogram {
	// Created on first use so it binds to the provider Init installs.
	histOnce.Do(func() {
		hist, _ = otel.Meter("tracelume.http").Float64Histogram("http.server.request.duration",
			metric.WithUnit("s"), metric.WithDescription("Duration of HTTP server requests"))
	})
	return hist
}

type recorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (r *recorder) WriteHeader(code int) {
	if !r.wrote {
		r.status, r.wrote = code, true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	if !r.wrote {
		r.status, r.wrote = http.StatusOK, true
	}
	return r.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach Flush, Hijack and deadlines.
func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// Middleware records one server span, one access log and one duration metric
// per request, with the attributes Tracelume's web detection rules use. Wrap your
// mux (or router) with it.
func Middleware(next http.Handler, o MiddlewareOptions) http.Handler {
	ignore := o.IgnorePaths
	if ignore == nil {
		ignore = defaultIgnore
	}
	tracer := otel.Tracer("tracelume.http")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		for _, p := range ignore {
			if p == path {
				next.ServeHTTP(w, r)
				return
			}
		}
		info := &requestInfo{
			clientIP:  ClientIP(r.RemoteAddr, strings.Join(r.Header.Values("X-Forwarded-For"), ","), o.Proxies),
			userAgent: r.UserAgent(),
			attrs:     map[string]string{},
		}
		ctx := otel.GetTextMapPropagator().Extract(r.Context(), propagation.HeaderCarrier(r.Header))
		attrs := []attribute.KeyValue{
			attribute.String("http.request.method", r.Method),
			attribute.String("url.path", path),
		}
		if info.clientIP != "" {
			attrs = append(attrs, attribute.String("client.address", info.clientIP))
		}
		if info.userAgent != "" {
			attrs = append(attrs, attribute.String("user_agent.original", info.userAgent))
		}
		name := r.Method + " " + path
		if len(name) > 200 {
			name = name[:200]
		}
		ctx, span := tracer.Start(ctx, name, trace.WithSpanKind(trace.SpanKindServer), trace.WithAttributes(attrs...))
		ctx = context.WithValue(ctx, ctxKey{}, info)
		r2 := r.WithContext(ctx)
		rec := &recorder{ResponseWriter: w, status: http.StatusOK}
		start := time.Now()

		defer func() {
			p := recover()
			status := rec.status
			var err error
			if p != nil {
				status = http.StatusInternalServerError
				err = fmt.Errorf("panic: %v", p)
				if !rec.wrote {
					w.WriteHeader(status)
				}
			}
			finish(ctx, span, r2, info, status, time.Since(start), err, o)
			if p != nil && p != http.ErrAbortHandler {
				panic(p)
			}
		}()
		next.ServeHTTP(rec, r2)
	})
}

func finish(ctx context.Context, span trace.Span, r *http.Request, info *requestInfo, status int, d time.Duration, err error, o MiddlewareOptions) {
	ip, ua, user, extra := info.snapshot()
	method, path := r.Method, r.URL.Path
	q := decodeQuery(RedactQuery(r.URL.RawQuery))
	route := r.Pattern // set by http.ServeMux (Go 1.22+)
	if _, p, ok := strings.Cut(route, " "); ok {
		route = p // drop the method from "POST /login"
	}
	if i := strings.Index(route, "/"); i > 0 {
		route = route[i:] // drop a host from "example.com/login"
	}

	attrs := []attribute.KeyValue{
		attribute.String("http.request.method", method),
		attribute.String("url.path", path),
		attribute.Int("http.response.status_code", status),
		attribute.Float64("duration_ms", float64(d.Microseconds())/1000),
	}
	if q != "" {
		attrs = append(attrs, attribute.String("url.query", q))
	}
	if route != "" {
		attrs = append(attrs, attribute.String("http.route", route))
		span.SetName(method + " " + route)
		span.SetAttributes(attribute.String("http.route", route))
	}
	if ip != "" {
		attrs = append(attrs, attribute.String("client.address", ip))
	}
	if ua != "" {
		attrs = append(attrs, attribute.String("user_agent.original", ua))
	}
	if user != "" {
		attrs = append(attrs, attribute.String("user.id", user))
	}
	for k, v := range extra {
		attrs = append(attrs, attribute.String(k, v))
	}

	span.SetAttributes(attribute.Int("http.response.status_code", status))
	if q != "" {
		span.SetAttributes(attribute.String("url.query", q))
	}
	if err != nil {
		span.RecordError(err)
	}
	if status >= 500 {
		msg := fmt.Sprintf("HTTP %d", status)
		if err != nil {
			msg = err.Error()
		}
		span.SetStatus(codes.Error, msg)
	}

	if !o.NoAccessLog {
		sev, text := otellog.SeverityInfo, "INFO"
		if status >= 500 {
			sev, text = otellog.SeverityError, "ERROR"
		} else if status >= 400 {
			sev, text = otellog.SeverityWarn, "WARN"
		}
		body := fmt.Sprintf("%s %s -> %d in %.1fms", method, path, status, float64(d.Microseconds())/1000)
		if err != nil {
			attrs = append(attrs, attribute.String("exception.message", err.Error()))
			body += " (" + truncate(err.Error(), 200) + ")"
		}
		emit(ctx, "tracelume.http", sev, text, body, attrs)
	}
	m := []attribute.KeyValue{attribute.String("http.request.method", method), attribute.Int("http.response.status_code", status)}
	if route != "" {
		m = append(m, attribute.String("http.route", route))
	}
	if h := duration(); h != nil {
		h.Record(ctx, d.Seconds(), metric.WithAttributes(m...))
	}
	span.End()
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
