package main

import (
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	tracelume "tracelume/sdk"
)

type lineItem struct {
	ID  int `json:"id"`
	Qty int `json:"qty"`
}

type order struct {
	ID     string     `json:"id"`
	User   string     `json:"user"`
	Items  []lineItem `json:"items"`
	Total  float64    `json:"total"`
	Method string     `json:"payment_method"`
	Status string     `json:"status"`
	At     time.Time  `json:"created_at"`
}

func (s *service) ordersRoutes(mux *http.ServeMux) {
	var (
		mu     sync.Mutex
		orders = map[string]order{}
		seq    atomic.Int64
	)
	seq.Store(10400)
	placed, _ := s.meter.Int64Counter("shop.orders", metric.WithDescription("Checkouts by outcome and payment method"))
	value, _ := s.meter.Float64Histogram("shop.order.value", metric.WithUnit("USD"), metric.WithDescription("Order totals"))
	size, _ := s.meter.Int64Histogram("shop.order.items", metric.WithDescription("Units per order"))

	mux.HandleFunc("POST /api/checkout", func(w http.ResponseWriter, r *http.Request) {
		ctx, ip := r.Context(), clientIP(r)
		user := r.Header.Get("X-Shop-User")
		tracelume.SetUser(ctx, user)
		var in struct {
			Items  []lineItem `json:"items"`
			Method string     `json:"payment_method"`
		}
		if readJSON(r, &in) != nil || len(in.Items) == 0 {
			fail(w, http.StatusBadRequest, "empty cart")
			return
		}
		if in.Method == "" {
			in.Method = "card"
		}
		count := func(outcome string) {
			placed.Add(ctx, 1, metric.WithAttributes(attribute.String("outcome", outcome), attribute.String("payment.method", in.Method)))
		}

		var res struct{ Total float64 }
		status, err := s.call(ctx, "POST", s.cfg.url("catalog")+"/internal/reserve", ip, nil, map[string]any{"items": in.Items}, &res)
		if err != nil || status != http.StatusOK {
			count("out_of_stock")
			s.log.WarnContext(ctx, "checkout failed: could not reserve stock", "status", status)
			fail(w, http.StatusConflict, "some items are out of stock")
			return
		}

		var charge struct {
			ID    string `json:"id"`
			Error string `json:"error"`
		}
		status, err = s.call(ctx, "POST", s.cfg.url("payments")+"/internal/charge", ip, nil,
			map[string]any{"amount": res.Total, "currency": "USD", "method": in.Method, "user": user}, &charge)
		switch {
		case err != nil || status >= 500:
			count("payment_error")
			s.log.ErrorContext(ctx, "checkout failed: payment service error", "status", status, "amount", res.Total, "error", fmt.Sprint(err, charge.Error))
			fail(w, http.StatusBadGateway, "payment failed, please try again")
			return
		case status == http.StatusPaymentRequired:
			count("declined")
			s.log.WarnContext(ctx, "payment declined", "amount", res.Total, "payment.method", in.Method)
			fail(w, http.StatusPaymentRequired, "payment declined")
			return
		}

		s.work(ctx, "INSERT orders", 9*time.Millisecond, attribute.String("db.system.name", "postgresql"))
		o := order{ID: fmt.Sprintf("LM-%d", seq.Add(1)), User: user, Items: in.Items, Total: res.Total,
			Method: in.Method, Status: "paid", At: time.Now().UTC()}
		mu.Lock()
		orders[o.ID] = o
		mu.Unlock()
		units := 0
		for _, it := range in.Items {
			units += it.Qty
		}
		count("placed")
		value.Record(ctx, o.Total, metric.WithAttributes(attribute.String("payment.method", in.Method)))
		size.Record(ctx, int64(units))
		s.log.InfoContext(ctx, "order placed", "order.id", o.ID, "amount", o.Total, "items", units, "payment.id", charge.ID)
		writeJSON(w, http.StatusCreated, o)
	})

	mux.HandleFunc("GET /api/orders", func(w http.ResponseWriter, r *http.Request) {
		user := r.Header.Get("X-Shop-User")
		tracelume.SetUser(r.Context(), user)
		s.work(r.Context(), "SELECT orders", 7*time.Millisecond, attribute.String("db.system.name", "postgresql"))
		mu.Lock()
		out := []order{}
		for _, o := range orders {
			if o.User == user {
				out = append(out, o)
			}
		}
		mu.Unlock()
		writeJSON(w, http.StatusOK, out)
	})

	// One order. Other people's orders are refused, and the refusal logged:
	// someone walking order numbers shows up as an access-denied burst.
	mux.HandleFunc("GET /api/orders/{id}", func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		user, role := r.Header.Get("X-Shop-User"), r.Header.Get("X-Shop-Role")
		tracelume.SetUser(ctx, user)
		s.work(ctx, "SELECT orders", 5*time.Millisecond, attribute.String("db.system.name", "postgresql"))
		mu.Lock()
		o, ok := orders[r.PathValue("id")]
		mu.Unlock()
		if !ok {
			fail(w, http.StatusNotFound, "no such order")
			return
		}
		if o.User != user && role == "customer" {
			tracelume.AccessDenied(ctx, user, "/api/orders/{id}", tracelume.WithAction("read"), tracelume.WithReason("not the owner"))
			fail(w, http.StatusForbidden, "not your order")
			return
		}
		writeJSON(w, http.StatusOK, o)
	})
}
