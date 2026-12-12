// Package tracelume sends a Go service's traces, metrics and logs to Tracelume and
// adds security-event helpers and HTTP middleware.
//
//	v, err := tracelume.Init(ctx, tracelume.Config{ServiceName: "checkout-api"})
//	if err != nil { log.Fatal(err) }
//	defer v.Shutdown(context.Background())
//
//	http.ListenAndServe(":8080", tracelume.Middleware(mux, tracelume.MiddlewareOptions{}))
//
//	tracelume.Login(r.Context(), "alice", false, tracelume.WithReason("invalid password"))
package tracelume

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/log/global"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// Version of this SDK.
const Version = "0.1.0"

// Config for Init. Empty fields fall back to environment variables.
type Config struct {
	// ServiceName defaults to OTEL_SERVICE_NAME, then "unknown_service".
	ServiceName string
	// Endpoint is Tracelume's base URL. Defaults to TRACELUME_ENDPOINT, then
	// http://localhost:5080.
	Endpoint string
	// Token is Tracelume's ingest token (TRACELUME_INGEST_TOKEN on the server).
	// Defaults to TRACELUME_TOKEN.
	Token string
	// Stream to write to. Defaults to TRACELUME_STREAM, then "default".
	Stream string
	// Environment defaults to TRACELUME_ENVIRONMENT.
	Environment        string
	ServiceVersion     string
	ResourceAttributes map[string]string
	// Disable individual signals.
	NoTraces, NoMetrics, NoLogs bool
	// MetricInterval defaults to 10s.
	MetricInterval time.Duration
	Headers        map[string]string
}

// Tracelume is returned by Init. Call Shutdown before the process exits.
type Tracelume struct {
	TracerProvider *sdktrace.TracerProvider
	MeterProvider  *sdkmetric.MeterProvider
	LoggerProvider *sdklog.LoggerProvider
	once           sync.Once
}

func env(v, key, def string) string {
	if v != "" {
		return v
	}
	if e := os.Getenv(key); e != "" {
		return e
	}
	return def
}

// Init sends this process's telemetry to Tracelume over OTLP/HTTP. The providers
// are installed globally, so other OpenTelemetry instrumentation in the
// process reports to Tracelume too.
func Init(ctx context.Context, c Config) (*Tracelume, error) {
	endpoint := strings.TrimRight(env(c.Endpoint, "TRACELUME_ENDPOINT", "http://localhost:5080"), "/")
	token := env(c.Token, "TRACELUME_TOKEN", "")
	stream := env(c.Stream, "TRACELUME_STREAM", "")
	environment := env(c.Environment, "TRACELUME_ENVIRONMENT", "")

	headers := map[string]string{}
	for k, v := range c.Headers {
		headers[k] = v
	}
	if token != "" {
		headers["Authorization"] = "Bearer " + token
	}
	if stream != "" {
		headers["x-tracelume-stream"] = stream
	}

	attrs := []attribute.KeyValue{
		attribute.String("service.name", env(c.ServiceName, "OTEL_SERVICE_NAME", "unknown_service")),
		attribute.String("telemetry.sdk.wrapper", "tracelume-sdk-go"),
	}
	if c.ServiceVersion != "" {
		attrs = append(attrs, attribute.String("service.version", c.ServiceVersion))
	}
	if environment != "" {
		attrs = append(attrs, attribute.String("deployment.environment.name", environment))
	}
	for k, v := range c.ResourceAttributes {
		attrs = append(attrs, attribute.String(k, v))
	}
	res, err := resource.Merge(resource.Default(), resource.NewSchemaless(attrs...))
	if err != nil {
		return nil, err
	}

	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))
	v := &Tracelume{}

	if !c.NoTraces {
		exp, err := otlptracehttp.New(ctx, otlptracehttp.WithEndpointURL(endpoint+"/v1/traces"), otlptracehttp.WithHeaders(headers))
		if err != nil {
			return nil, err
		}
		v.TracerProvider = sdktrace.NewTracerProvider(sdktrace.WithResource(res), sdktrace.WithBatcher(exp))
		otel.SetTracerProvider(v.TracerProvider)
	}
	if !c.NoMetrics {
		exp, err := otlpmetrichttp.New(ctx, otlpmetrichttp.WithEndpointURL(endpoint+"/v1/metrics"), otlpmetrichttp.WithHeaders(headers))
		if err != nil {
			return nil, err
		}
		interval := c.MetricInterval
		if interval <= 0 {
			interval = 10 * time.Second
		}
		v.MeterProvider = sdkmetric.NewMeterProvider(
			sdkmetric.WithResource(res),
			sdkmetric.WithReader(sdkmetric.NewPeriodicReader(exp, sdkmetric.WithInterval(interval))),
		)
		otel.SetMeterProvider(v.MeterProvider)
	}
	if !c.NoLogs {
		exp, err := otlploghttp.New(ctx, otlploghttp.WithEndpointURL(endpoint+"/v1/logs"), otlploghttp.WithHeaders(headers))
		if err != nil {
			return nil, err
		}
		v.LoggerProvider = sdklog.NewLoggerProvider(sdklog.WithResource(res), sdklog.WithProcessor(sdklog.NewBatchProcessor(exp)))
		global.SetLoggerProvider(v.LoggerProvider)
	}
	return v, nil
}

// Flush sends everything buffered so far.
func (v *Tracelume) Flush(ctx context.Context) error {
	var errs []error
	if v.TracerProvider != nil {
		errs = append(errs, v.TracerProvider.ForceFlush(ctx))
	}
	if v.MeterProvider != nil {
		errs = append(errs, v.MeterProvider.ForceFlush(ctx))
	}
	if v.LoggerProvider != nil {
		errs = append(errs, v.LoggerProvider.ForceFlush(ctx))
	}
	return errors.Join(errs...)
}

// Shutdown flushes and stops exporting. Safe to call more than once.
func (v *Tracelume) Shutdown(ctx context.Context) error {
	var err error
	v.once.Do(func() {
		var errs []error
		if v.TracerProvider != nil {
			errs = append(errs, v.TracerProvider.Shutdown(ctx))
		}
		if v.MeterProvider != nil {
			errs = append(errs, v.MeterProvider.Shutdown(ctx))
		}
		if v.LoggerProvider != nil {
			errs = append(errs, v.LoggerProvider.Shutdown(ctx))
		}
		err = errors.Join(errs...)
	})
	return err
}
