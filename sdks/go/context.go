package tracelume

import (
	"context"
	"net"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// requestInfo is shared by the middleware and the security helpers.
type requestInfo struct {
	mu        sync.Mutex
	clientIP  string
	userAgent string
	userID    string
	attrs     map[string]string
}

type ctxKey struct{}

func requestFrom(ctx context.Context) *requestInfo {
	r, _ := ctx.Value(ctxKey{}).(*requestInfo)
	return r
}

func (r *requestInfo) snapshot() (ip, ua, user string, attrs map[string]string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	attrs = make(map[string]string, len(r.attrs))
	for k, v := range r.attrs {
		attrs[k] = v
	}
	return r.clientIP, r.userAgent, r.userID, attrs
}

// SetUser records who is making the request in ctx. The request's access log
// and span carry user.id; extra attributes (key, value pairs) are added to
// the access log.
func SetUser(ctx context.Context, userID string, attrs ...string) {
	if r := requestFrom(ctx); r != nil {
		r.mu.Lock()
		r.userID = userID
		for i := 0; i+1 < len(attrs); i += 2 {
			r.attrs[attrs[i]] = attrs[i+1]
		}
		r.mu.Unlock()
	}
	trace.SpanFromContext(ctx).SetAttributes(attribute.String("user.id", userID))
}

var secretKey = regexp.MustCompile(`(?i)pass|secret|token|api[-_]?key|auth|session|signature|credential|^sig$|^code$|^key$`)

// Redacted replaces the values of sensitive query parameters.
const Redacted = "[REDACTED]"

const maxQuery = 2048

// RedactQuery hides the values of sensitive query parameters and keeps
// everything else exactly as sent, so detection still sees attack payloads.
func RedactQuery(query string) string {
	if query == "" {
		return ""
	}
	parts := strings.Split(query, "&")
	for i, p := range parts {
		k, _, ok := strings.Cut(p, "=")
		if !ok {
			continue
		}
		dk, err := url.QueryUnescape(k)
		if err != nil {
			dk = k
		}
		if secretKey.MatchString(dk) {
			parts[i] = k + "=" + Redacted
		}
	}
	q := strings.Join(parts, "&")
	if len(q) > maxQuery {
		q = q[:maxQuery]
	}
	return q
}

func decodeQuery(q string) string {
	if d, err := url.QueryUnescape(q); err == nil {
		return d
	}
	return q
}

// ClientIP returns the client address, trusting X-Forwarded-For for the given
// number of proxy hops only. Each trusted proxy appends the address it got
// the request from, so with N proxies the client is the N-th entry from the
// right; entries further left are written by the client and can be forged.
func ClientIP(remoteAddr, forwardedFor string, proxies int) string {
	if proxies > 0 && forwardedFor != "" {
		var hops []string
		for _, h := range strings.Split(forwardedFor, ",") {
			if h = strings.TrimSpace(h); h != "" {
				hops = append(hops, h)
			}
		}
		if len(hops) >= proxies {
			return hops[len(hops)-proxies]
		}
		if len(hops) > 0 {
			return hops[0]
		}
	}
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}
