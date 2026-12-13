package main

import (
	"fmt"
	"math/rand/v2"
	"net/http"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

// Chaos modes, switched by the load generator through /internal/chaos.
type chaos struct {
	mu    sync.Mutex
	mode  string // "", "slow", "errors"
	until time.Time
}

func (c *chaos) current() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Now().After(c.until) {
		c.mode = ""
	}
	return c.mode
}

func (s *service) paymentsRoutes(mux *http.ServeMux) {
	ch := &chaos{}
	dur, _ := s.meter.Float64Histogram("payments.charge.duration", metric.WithUnit("ms"), metric.WithDescription("Time to charge, by outcome"))
	failures, _ := s.meter.Int64Counter("payments.provider.errors", metric.WithDescription("Card network errors"))

	mux.HandleFunc("POST /internal/charge", func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		start := time.Now()
		var in struct {
			Amount   float64
			Currency string
			Method   string
			User     string
		}
		if readJSON(r, &in) != nil || in.Amount <= 0 {
			fail(w, http.StatusBadRequest, "bad charge")
			return
		}
		mode := ch.current()
		outcome := "approved"
		defer func() {
			dur.Record(ctx, float64(time.Since(start).Milliseconds()), metric.WithAttributes(attribute.String("outcome", outcome)))
		}()

		s.work(ctx, "fraud score", 15*time.Millisecond, attribute.String("fraud.model", "gbm-v7"))
		_, span := s.tracer.Start(ctx, "POST card-network/authorize", trace.WithSpanKind(trace.SpanKindClient),
			trace.WithAttributes(attribute.String("server.address", "api.cardnet.example"), attribute.Float64("payment.amount", in.Amount)))
		switch {
		case mode == "errors" && rand.Float64() < 0.65:
			time.Sleep(time.Duration(1500+rand.IntN(1000)) * time.Millisecond)
			span.SetStatus(codes.Error, "upstream timeout")
			span.End()
			failures.Add(ctx, 1, metric.WithAttributes(attribute.String("error.type", "timeout")))
			outcome = "error"
			s.log.ErrorContext(ctx, "card network timeout", "amount", in.Amount, "provider", "cardnet", "error.type", "timeout")
			fail(w, http.StatusServiceUnavailable, "card network timeout")
			return
		case mode == "slow":
			sleepAbout(900 * time.Millisecond)
		default:
			sleepAbout(70 * time.Millisecond)
		}
		span.End()

		if rand.Float64() < 0.04 {
			outcome = "declined"
			s.log.WarnContext(ctx, "card declined", "amount", in.Amount, "decline.code", "insufficient_funds")
			fail(w, http.StatusPaymentRequired, "declined")
			return
		}
		id := fmt.Sprintf("ch_%08x", rand.Uint32())
		s.log.InfoContext(ctx, "charge approved", "payment.id", id, "amount", in.Amount, "currency", in.Currency)
		writeJSON(w, http.StatusOK, map[string]string{"id": id})
	})

	mux.HandleFunc("POST /internal/chaos", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Mode    string
			Seconds int
		}
		readJSON(r, &in)
		if in.Mode != "" && in.Mode != "slow" && in.Mode != "errors" {
			fail(w, http.StatusBadRequest, "mode is slow, errors or empty")
			return
		}
		ch.mu.Lock()
		ch.mode, ch.until = in.Mode, time.Now().Add(time.Duration(in.Seconds)*time.Second)
		ch.mu.Unlock()
		s.log.Warn("chaos mode changed", "mode", in.Mode, "seconds", in.Seconds)
		writeJSON(w, http.StatusOK, map[string]any{"mode": in.Mode, "seconds": in.Seconds})
	})
}
