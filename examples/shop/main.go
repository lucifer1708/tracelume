// Lumen Mart: an example web shop made of five small services, instrumented
// with the Tracelume Go SDK, and a load generator that sends it ordinary
// shoppers, attacks and outages. Use it to see Tracelume work end to end.
//
//	go run . -role all                       # start the five services
//	go run . -role loadgen -plan demo        # shoppers, plus an attack every 45s
//
// Services (ports from -base-port, default 8080):
//
//	gateway  :8080  public API, static files, session check, routes to the others
//	auth     :8081  login, MFA, sessions, roles, API keys
//	catalog  :8082  products, search (a deliberately naive "SQL" query), stock
//	orders   :8083  checkout: reserve stock, charge, record the order
//	payments :8084  card charges, with switchable slowness and failures
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

var roles = []string{"gateway", "auth", "catalog", "orders", "payments"}

type config struct {
	role     string
	basePort int
	// load generator
	target   string
	plan     string
	attacks  string
	rps      float64
	duration time.Duration
	every    time.Duration
}

func (c config) port(role string) int {
	for i, r := range roles {
		if r == role {
			return c.basePort + i
		}
	}
	return 0
}

func (c config) url(role string) string {
	return fmt.Sprintf("http://127.0.0.1:%d", c.port(role))
}

func main() {
	var c config
	flag.StringVar(&c.role, "role", "all", "all, loadgen, or one service: "+strings.Join(roles, ", "))
	flag.IntVar(&c.basePort, "base-port", 8080, "gateway port; the other services use the next four")
	flag.StringVar(&c.target, "target", "", "loadgen: gateway URL (default http://127.0.0.1:<base-port>)")
	flag.StringVar(&c.plan, "plan", "demo", "loadgen: demo (shoppers + an attack every -every), normal (shoppers only), attacks (run -attacks once, then stop)")
	flag.StringVar(&c.attacks, "attacks", "all", "loadgen: comma-separated scenarios, or all: "+strings.Join(scenarioNames(), ", "))
	flag.Float64Var(&c.rps, "rps", 4, "loadgen: new shopper visits per second")
	flag.DurationVar(&c.duration, "duration", 0, "loadgen: stop after this long (0 = until Ctrl-C)")
	flag.DurationVar(&c.every, "every", 45*time.Second, "loadgen: time between attacks in the demo plan")
	flag.Parse()
	if c.target == "" {
		c.target = c.url("gateway")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch c.role {
	case "all":
		supervise(ctx, c)
	case "loadgen":
		loadgen(ctx, c)
	case "gateway", "auth", "catalog", "orders", "payments":
		serve(ctx, c)
	default:
		log.Fatalf("unknown role %q", c.role)
	}
}

// supervise runs each service as its own process, so each reports to
// Tracelume under its own service.name, and prefixes their output.
func supervise(ctx context.Context, c config) {
	self, err := os.Executable()
	if err != nil {
		log.Fatal(err)
	}
	var wg sync.WaitGroup
	for _, r := range roles {
		cmd := exec.CommandContext(ctx, self, "-role", r, "-base-port", fmt.Sprint(c.basePort))
		cmd.Stdout = prefixWriter(r)
		cmd.Stderr = prefixWriter(r)
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = 5 * time.Second
		if err := cmd.Start(); err != nil {
			log.Fatalf("start %s: %v", r, err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := cmd.Wait(); err != nil && ctx.Err() == nil {
				log.Printf("%s exited: %v", r, err)
			}
		}()
	}
	log.Printf("Lumen Mart is up: %s (send traffic with: go run . -role loadgen)", c.url("gateway"))
	wg.Wait()
}

type prefixed struct {
	mu     sync.Mutex
	prefix string
	buf    []byte
}

var outMu sync.Mutex

func prefixWriter(name string) *prefixed {
	return &prefixed{prefix: fmt.Sprintf("%-8s | ", name)}
}

func (p *prefixed) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.buf = append(p.buf, b...)
	for {
		i := strings.IndexByte(string(p.buf), '\n')
		if i < 0 {
			break
		}
		outMu.Lock()
		fmt.Fprint(os.Stdout, p.prefix+string(p.buf[:i+1]))
		outMu.Unlock()
		p.buf = p.buf[i+1:]
	}
	return len(b), nil
}
