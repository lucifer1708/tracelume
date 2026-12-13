package main

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	tracelume "tracelume/sdk"
)

type authState struct {
	mu       sync.Mutex
	sessions map[string]session // token -> user
	pending  map[string]string  // MFA challenge -> user
	roles    map[string]string
}

func token() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *service) authRoutes(mux *http.ServeMux) {
	st := &authState{sessions: map[string]session{}, pending: map[string]string{}, roles: map[string]string{}}
	for u, a := range accounts {
		st.roles[u] = a.role
	}
	active, _ := s.meter.Int64UpDownCounter("shop.sessions.active", metric.WithDescription("Signed-in sessions"))
	logins, _ := s.meter.Int64Counter("shop.logins", metric.WithDescription("Login attempts by outcome"))
	countLogin := func(r *http.Request, outcome string) {
		logins.Add(r.Context(), 1, metric.WithAttributes(attribute.String("outcome", outcome)))
	}

	mux.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		var in struct{ User, Password string }
		if readJSON(r, &in) != nil || in.User == "" {
			fail(w, http.StatusBadRequest, "user and password required")
			return
		}
		s.work(ctx, "verify password hash", 35*time.Millisecond, attribute.String("hash.algorithm", "argon2id"))
		acct, ok := accounts[in.User]
		switch {
		case !ok:
			tracelume.Login(ctx, in.User, false, tracelume.WithReason("unknown user"))
			countLogin(r, "failure")
			fail(w, http.StatusUnauthorized, "invalid credentials")
			return
		case acct.password == "" || acct.password != in.Password:
			tracelume.Login(ctx, in.User, false, tracelume.WithReason("invalid password"))
			countLogin(r, "failure")
			fail(w, http.StatusUnauthorized, "invalid credentials")
			return
		}
		if acct.mfa != "" {
			ch := token()
			st.mu.Lock()
			st.pending[ch] = in.User
			st.mu.Unlock()
			s.log.InfoContext(ctx, "password accepted, second factor required", "user.id", in.User)
			writeJSON(w, http.StatusOK, map[string]any{"mfa_required": true, "challenge": ch})
			return
		}
		tracelume.SetUser(ctx, in.User)
		tracelume.Login(ctx, in.User, true)
		countLogin(r, "success")
		active.Add(ctx, 1)
		writeJSON(w, http.StatusOK, map[string]string{"token": st.start(in.User)})
	})

	mux.HandleFunc("POST /api/mfa", func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		var in struct{ Challenge, Code string }
		readJSON(r, &in)
		st.mu.Lock()
		user := st.pending[in.Challenge]
		st.mu.Unlock()
		if user == "" {
			fail(w, http.StatusUnauthorized, "challenge expired")
			return
		}
		if in.Code != accounts[user].mfa {
			tracelume.MFA(ctx, user, false, tracelume.WithReason("wrong code"))
			fail(w, http.StatusUnauthorized, "wrong code")
			return
		}
		st.mu.Lock()
		delete(st.pending, in.Challenge)
		st.mu.Unlock()
		tracelume.SetUser(ctx, user)
		tracelume.MFA(ctx, user, true)
		tracelume.Login(ctx, user, true, tracelume.WithMethod("password+totp"))
		countLogin(r, "success")
		active.Add(ctx, 1)
		writeJSON(w, http.StatusOK, map[string]string{"token": st.start(user)})
	})

	mux.HandleFunc("POST /api/logout", func(w http.ResponseWriter, r *http.Request) {
		if sess, ok := st.end(bearer(r)); ok {
			tracelume.Logout(r.Context(), sess.User)
			active.Add(r.Context(), -1)
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("GET /internal/session", func(w http.ResponseWriter, r *http.Request) {
		s.work(r.Context(), "session lookup", 3*time.Millisecond, attribute.String("db.system", "redis"))
		sess, ok := st.get(bearer(r))
		if !ok {
			fail(w, http.StatusUnauthorized, "no session")
			return
		}
		writeJSON(w, http.StatusOK, sess)
	})

	// Admins change other users' roles. Anyone else is refused, and that is logged.
	mux.HandleFunc("POST /api/admin/users/{user}/role", func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		actor, actorRole := r.Header.Get("X-Shop-User"), r.Header.Get("X-Shop-Role")
		tracelume.SetUser(ctx, actor, "user.roles", actorRole)
		target := r.PathValue("user")
		if actorRole != "admin" {
			tracelume.AccessDenied(ctx, actor, "/api/admin/users/{user}/role", tracelume.WithAction("change_role"),
				tracelume.WithReason("requires admin"))
			fail(w, http.StatusForbidden, "admins only")
			return
		}
		var in struct{ Role string }
		readJSON(r, &in)
		if _, ok := accounts[target]; !ok || !strings.Contains("customer staff admin", in.Role) || in.Role == "" {
			fail(w, http.StatusBadRequest, "unknown user or role")
			return
		}
		st.mu.Lock()
		st.roles[target] = in.Role
		st.mu.Unlock()
		tracelume.PermissionChange(ctx, actor, target, "role:"+in.Role, true)
		writeJSON(w, http.StatusOK, map[string]string{"user": target, "role": in.Role})
	})

	// Reporting export for API clients.
	mux.HandleFunc("GET /api/export", func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		key := r.Header.Get("X-Api-Key")
		if key == "" {
			key = r.URL.Query().Get("api_key")
		}
		id := key
		if len(id) > 10 {
			id = id[:10]
		}
		user, ok := apiKeys[key]
		if !ok {
			tracelume.APIKey(ctx, "", "used", tracelume.WithSuccess(false), tracelume.WithKeyID(id), tracelume.WithReason("unknown key"))
			fail(w, http.StatusUnauthorized, "invalid API key")
			return
		}
		tracelume.SetUser(ctx, user)
		tracelume.APIKey(ctx, user, "used", tracelume.WithKeyID(id))
		s.work(ctx, "build sales report", 180*time.Millisecond, attribute.String("report", "daily_sales"))
		writeJSON(w, http.StatusOK, map[string]any{"report": "daily_sales", "rows": 42})
	})
}

func bearer(r *http.Request) string {
	return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
}

func (st *authState) start(user string) string {
	t := token()
	st.mu.Lock()
	st.sessions[t] = session{User: user, Role: st.roles[user]}
	st.mu.Unlock()
	return t
}

func (st *authState) get(t string) (session, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	s, ok := st.sessions[t]
	if ok {
		s.Role = st.roles[s.User]
	}
	return s, ok
}

func (st *authState) end(t string) (session, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	s, ok := st.sessions[t]
	delete(st.sessions, t)
	return s, ok
}
