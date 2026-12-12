// A tiny login service instrumented with the Tracelume SDK.
//
//	TRACELUME_ENDPOINT=http://localhost:5080 go run ./examples/demo
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	tracelume "tracelume/sdk"
)

var (
	passwords = map[string]string{"alice": "correct-horse", "bob": "battery-staple"}
	admins    = map[string]bool{"alice": true}
	logger    = tracelume.Logger("demo")
)

func reply(w http.ResponseWriter, status int, text string) {
	w.Header().Set("content-type", "text/plain")
	w.WriteHeader(status)
	fmt.Fprintln(w, text)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	name := os.Getenv("OTEL_SERVICE_NAME")
	if name == "" {
		name = "go-demo"
	}
	v, err := tracelume.Init(ctx, tracelume.Config{ServiceName: name})
	if err != nil {
		log.Fatal(err)
	}
	defer v.Shutdown(context.Background())

	mux := http.NewServeMux()
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		user, pw := r.URL.Query().Get("user"), r.URL.Query().Get("password")
		want, ok := passwords[user]
		switch {
		case !ok:
			tracelume.Login(r.Context(), user, false, tracelume.WithReason("unknown user"))
			reply(w, 401, "invalid credentials")
		case pw != want:
			tracelume.Login(r.Context(), user, false, tracelume.WithReason("invalid password"))
			reply(w, 401, "invalid credentials")
		default:
			tracelume.SetUser(r.Context(), user)
			tracelume.Login(r.Context(), user, true)
			reply(w, 200, "welcome "+user)
		}
	})
	mux.HandleFunc("POST /mfa", func(w http.ResponseWriter, r *http.Request) {
		ok := r.URL.Query().Get("code") == "123456"
		opts := []tracelume.EventOption{}
		if !ok {
			opts = append(opts, tracelume.WithReason("wrong code"))
		}
		tracelume.MFA(r.Context(), r.URL.Query().Get("user"), ok, opts...)
		if ok {
			reply(w, 200, "ok")
		} else {
			reply(w, 401, "wrong code")
		}
	})
	mux.HandleFunc("POST /admin/grant", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		actor := q.Get("as")
		tracelume.SetUser(r.Context(), actor)
		if !admins[actor] {
			tracelume.AccessDenied(r.Context(), actor, "/admin/grant", tracelume.WithAction("grant"))
			reply(w, 403, "forbidden")
			return
		}
		tracelume.PermissionChange(r.Context(), actor, q.Get("user"), q.Get("role"), true)
		reply(w, 200, "granted")
	})
	mux.HandleFunc("GET /products", func(w http.ResponseWriter, r *http.Request) {
		logger.InfoContext(r.Context(), "product lookup", "product.id", r.URL.Query().Get("id"))
		reply(w, 200, "[]")
	})
	mux.HandleFunc("GET /crash", func(w http.ResponseWriter, r *http.Request) {
		panic(errors.New("payment provider unreachable"))
	})

	port := os.Getenv("PORT")
	if port == "" {
		port = "8002"
	}
	srv := &http.Server{Addr: "127.0.0.1:" + port, Handler: tracelume.Middleware(mux, tracelume.MiddlewareOptions{Proxies: 1})}
	go func() {
		<-ctx.Done()
		srv.Shutdown(context.Background())
	}()
	log.Printf("listening on http://%s", srv.Addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
