package main

import (
	"embed"
	"io"
	"io/fs"
	"net/http"
	"path"
	"strings"

	"go.opentelemetry.io/otel/attribute"
	tracelume "tracelume/sdk"
)

//go:embed static
var staticFiles embed.FS

// gatewayRoutes: the public API. It checks sessions with auth, then hands
// each request to the service that owns it.
func (s *service) gatewayRoutes(mux *http.ServeMux) {
	auth, catalog, orders := s.cfg.url("auth"), s.cfg.url("catalog"), s.cfg.url("orders")

	// Public routes, passed through as they are.
	for _, p := range []struct{ pattern, to string }{
		{"POST /api/login", auth},
		{"POST /api/mfa", auth},
		{"POST /api/logout", auth},
		{"GET /api/export", auth},
		{"GET /api/products", catalog},
		{"GET /api/products/{id}", catalog},
		{"GET /api/search", catalog},
	} {
		mux.HandleFunc(p.pattern, s.forward(p.to, false))
	}
	// Routes that need a signed-in user.
	for _, p := range []struct{ pattern, to string }{
		{"POST /api/checkout", orders},
		{"GET /api/orders", orders},
		{"GET /api/orders/{id}", orders},
		{"POST /api/admin/users/{user}/role", auth},
	} {
		mux.HandleFunc(p.pattern, s.forward(p.to, true))
	}

	mux.HandleFunc("GET /", s.static)
}

type session struct {
	User string `json:"user"`
	Role string `json:"role"`
}

// forward sends the request on to another service. With needUser, the
// bearer session is checked with auth first and passed on as X-Shop-User.
func (s *service) forward(to string, needUser bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, ip := r.Context(), clientIP(r)
		hdr := http.Header{}
		if a := r.Header.Get("Authorization"); a != "" {
			hdr.Set("Authorization", a)
		}
		if ua := r.UserAgent(); ua != "" {
			hdr.Set("User-Agent", ua)
		}
		if needUser {
			var sess session
			status, err := s.call(ctx, "GET", s.cfg.url("auth")+"/internal/session", ip, hdr, nil, &sess)
			if err != nil {
				s.log.ErrorContext(ctx, "auth service unreachable", "error", err)
				fail(w, http.StatusBadGateway, "sign-in service unavailable")
				return
			}
			if status != http.StatusOK || sess.User == "" {
				fail(w, http.StatusUnauthorized, "sign in first")
				return
			}
			tracelume.SetUser(ctx, sess.User, "user.roles", sess.Role)
			hdr.Set("X-Shop-User", sess.User)
			hdr.Set("X-Shop-Role", sess.Role)
		}

		url := to + r.URL.Path
		if r.URL.RawQuery != "" {
			url += "?" + r.URL.RawQuery
		}
		req, err := http.NewRequestWithContext(ctx, r.Method, url, r.Body)
		if err != nil {
			fail(w, http.StatusBadRequest, "bad request")
			return
		}
		req.Header = hdr
		req.Header.Set("content-type", r.Header.Get("content-type"))
		res, err := s.proxy(req, ip)
		if err != nil {
			s.log.ErrorContext(ctx, "upstream request failed", "upstream", to, "path", r.URL.Path, "error", err)
			fail(w, http.StatusBadGateway, "upstream unavailable")
			return
		}
		defer res.Body.Close()
		for _, k := range []string{"content-type"} {
			w.Header().Set(k, res.Header.Get(k))
		}
		w.WriteHeader(res.StatusCode)
		io.Copy(w, res.Body)
	}
}

// proxy is call() for a request built elsewhere: traced, context propagated.
func (s *service) proxy(req *http.Request, ip string) (*http.Response, error) {
	ctx, span := s.tracer.Start(req.Context(), req.Method+" "+req.URL.Path)
	defer span.End()
	req.Header.Set("X-Forwarded-For", ip)
	injectTrace(ctx, req)
	res, err := s.client.Do(req.WithContext(ctx))
	if err == nil {
		span.SetAttributes(attribute.Int("http.response.status_code", res.StatusCode))
	}
	return res, err
}

// static serves the storefront files. The path is cleaned and served from
// an embedded file system, so ../ tricks get nowhere; they are logged.
func (s *service) static(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	raw := r.URL.Path
	if strings.Contains(raw, "..") || strings.Contains(strings.ToLower(r.URL.RawQuery), "..") {
		s.log.WarnContext(ctx, "rejected path outside the web root", "url.path", raw, "client.address", clientIP(r))
		fail(w, http.StatusBadRequest, "bad path")
		return
	}
	name := strings.TrimPrefix(path.Clean(raw), "/")
	if name == "" {
		name = "index.html"
	}
	b, err := fs.ReadFile(staticFiles, "static/"+name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	switch path.Ext(name) {
	case ".html":
		w.Header().Set("content-type", "text/html; charset=utf-8")
	case ".css":
		w.Header().Set("content-type", "text/css")
	}
	w.Write(b)
}
