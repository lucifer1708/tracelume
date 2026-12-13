package main

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

type product struct {
	ID    int     `json:"id"`
	Name  string  `json:"name"`
	Price float64 `json:"price"`
	Stock int     `json:"stock"`
}

var products = []product{
	{1, "Lumen desk lamp", 48.00, 40}, {2, "Cedar notebook", 12.50, 120}, {3, "Brass pen", 22.00, 80},
	{4, "Wool throw", 69.00, 25}, {5, "Ceramic mug", 16.00, 150}, {6, "Linen apron", 34.00, 45},
	{7, "Walnut tray", 41.00, 30}, {8, "Pour-over kettle", 58.00, 20}, {9, "Tea sampler", 19.50, 90},
	{10, "Canvas tote", 24.00, 110}, {11, "Glass carafe", 29.00, 60}, {12, "Desk plant", 18.00, 70},
	{13, "Reading light", 64.00, 18}, {14, "Cork board", 26.00, 55}, {15, "Field watch", 145.00, 12},
	{16, "Wireless charger", 39.00, 65}, {17, "Leather wallet", 52.00, 35}, {18, "Bamboo cutlery", 14.00, 140},
	{19, "Travel journal", 21.00, 75}, {20, "Copper bottle", 33.00, 50},
}

type catalogState struct {
	mu    sync.Mutex
	items map[int]*product
}

func (s *service) catalogRoutes(ctx context.Context, mux *http.ServeMux) {
	st := &catalogState{items: map[int]*product{}}
	for i := range products {
		p := products[i]
		st.items[p.ID] = &p
	}
	stock, _ := s.meter.Int64ObservableGauge("shop.inventory.units", metric.WithDescription("Units in stock per product"))
	s.meter.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		st.mu.Lock()
		defer st.mu.Unlock()
		for _, p := range st.items {
			o.ObserveInt64(stock, int64(p.Stock), metric.WithAttributes(attribute.String("product", p.Name)))
		}
		return nil
	}, stock)
	results, _ := s.meter.Int64Histogram("shop.search.results", metric.WithDescription("Products returned per search"))

	// The warehouse restocks low items every so often.
	go func() {
		t := time.NewTicker(20 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				st.mu.Lock()
				for _, p := range st.items {
					if p.Stock < 10 {
						p.Stock += 40
						s.log.Info("restocked product", "product.id", p.ID, "product", p.Name, "stock", p.Stock)
					}
				}
				st.mu.Unlock()
			}
		}
	}()

	mux.HandleFunc("GET /api/products", func(w http.ResponseWriter, r *http.Request) {
		s.query(r.Context(), "SELECT id, name, price, stock FROM products ORDER BY id", 8*time.Millisecond)
		writeJSON(w, http.StatusOK, st.list())
	})

	mux.HandleFunc("GET /api/products/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.Atoi(r.PathValue("id"))
		s.query(r.Context(), "SELECT * FROM products WHERE id = ?", 4*time.Millisecond)
		st.mu.Lock()
		p, ok := st.items[id]
		var out product
		if ok {
			out = *p
		}
		st.mu.Unlock()
		if err != nil || !ok {
			fail(w, http.StatusNotFound, "no such product")
			return
		}
		writeJSON(w, http.StatusOK, out)
	})

	// Search builds its SQL by pasting the search text in: the classic bug.
	// A quote in the text breaks the query, which shows up as a 500, an
	// error log with the SQL error, and a failed database span.
	mux.HandleFunc("GET /api/search", func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		q := r.URL.Query().Get("q")
		sql := fmt.Sprintf("SELECT id, name, price FROM products WHERE name LIKE '%%%s%%'", q)
		if strings.Count(q, "'")%2 == 1 || strings.Contains(strings.ToLower(q), "union") {
			_, span := s.tracer.Start(ctx, "SELECT products", trace.WithSpanKind(trace.SpanKindClient),
				trace.WithAttributes(attribute.String("db.system.name", "postgresql"), attribute.String("db.query.text", sql)))
			sleepAbout(6 * time.Millisecond)
			msg := `syntax error at or near "'"`
			span.SetStatus(codes.Error, msg)
			span.End()
			s.log.ErrorContext(ctx, "search query failed", "error", msg, "db.query.text", sql)
			fail(w, http.StatusInternalServerError, "search failed")
			return
		}
		s.query(ctx, sql, 12*time.Millisecond)
		var out []product
		for _, p := range st.list() {
			if strings.Contains(strings.ToLower(p.Name), strings.ToLower(q)) {
				out = append(out, p)
			}
		}
		results.Record(ctx, int64(len(out)))
		writeJSON(w, http.StatusOK, out)
	})

	// Orders reserve stock here before charging.
	mux.HandleFunc("POST /internal/reserve", func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		var in struct{ Items []lineItem }
		if readJSON(r, &in) != nil || len(in.Items) == 0 {
			fail(w, http.StatusBadRequest, "no items")
			return
		}
		s.query(ctx, "UPDATE products SET stock = stock - $1 WHERE id = $2 AND stock >= $1", 10*time.Millisecond)
		st.mu.Lock()
		defer st.mu.Unlock()
		total := 0.0
		for _, it := range in.Items {
			p, ok := st.items[it.ID]
			if !ok {
				fail(w, http.StatusNotFound, fmt.Sprintf("no product %d", it.ID))
				return
			}
			if p.Stock < it.Qty {
				s.log.WarnContext(ctx, "out of stock", "product.id", p.ID, "product", p.Name, "wanted", it.Qty, "stock", p.Stock)
				fail(w, http.StatusConflict, p.Name+" is out of stock")
				return
			}
		}
		for _, it := range in.Items {
			p := st.items[it.ID]
			p.Stock -= it.Qty
			total += p.Price * float64(it.Qty)
			if p.Stock < 10 {
				s.log.WarnContext(ctx, "low stock", "product.id", p.ID, "product", p.Name, "stock", p.Stock)
			}
		}
		writeJSON(w, http.StatusOK, map[string]float64{"total": total})
	})
}

func (st *catalogState) list() []product {
	st.mu.Lock()
	defer st.mu.Unlock()
	out := make([]product, 0, len(st.items))
	for i := 1; i <= len(products); i++ {
		out = append(out, *st.items[i])
	}
	return out
}

// query records a database call as a client span.
func (s *service) query(ctx context.Context, sql string, mean time.Duration) {
	op := strings.SplitN(sql, " ", 2)[0]
	_, span := s.tracer.Start(ctx, op+" products", trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(attribute.String("db.system.name", "postgresql"), attribute.String("db.query.text", sql)))
	sleepAbout(mean)
	if rand.Float64() < 0.002 {
		span.SetStatus(codes.Error, "connection reset by peer")
		s.log.WarnContext(ctx, "database connection reset, retried", "db.operation.name", op)
		sleepAbout(mean)
	}
	span.End()
}
