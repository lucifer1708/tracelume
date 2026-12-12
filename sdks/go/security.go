package tracelume

// Security events in the shape Tracelume's detection rules expect. Each helper
// emits one log record with event.name, event.outcome, user.id and source.ip
// and a readable body. When ctx comes from a request handled by Middleware,
// the client address and user agent are filled in and the record is linked
// to the request's trace.
//
// Never pass passwords, tokens or other secrets to these functions.

import (
	"context"
	"fmt"

	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
)

type eventConfig struct {
	success   *bool
	user      string
	ip        string
	userAgent string
	reason    string
	body      string
	warn      *bool
	method    string
	attrs     []attribute.KeyValue
}

// EventOption customizes a security event.
type EventOption func(*eventConfig)

// WithReason explains a failure, e.g. "invalid password".
func WithReason(reason string) EventOption { return func(c *eventConfig) { c.reason = reason } }

// WithIP sets source.ip when ctx is not from a request handled by Middleware.
func WithIP(ip string) EventOption { return func(c *eventConfig) { c.ip = ip } }

// WithUserAgent sets user_agent.original.
func WithUserAgent(ua string) EventOption { return func(c *eventConfig) { c.userAgent = ua } }

// WithUser sets user.id on a generic Event.
func WithUser(user string) EventOption { return func(c *eventConfig) { c.user = user } }

// WithSuccess sets event.outcome on a generic Event.
func WithSuccess(ok bool) EventOption { return func(c *eventConfig) { c.success = &ok } }

// WithBody replaces the generated log message.
func WithBody(body string) EventOption { return func(c *eventConfig) { c.body = body } }

// WithWarn logs the event at WARN (the default for failures).
func WithWarn(warn bool) EventOption { return func(c *eventConfig) { c.warn = &warn } }

// WithAttributes adds attributes, e.g. attribute.String("tenant.id", "acme").
func WithAttributes(attrs ...attribute.KeyValue) EventOption {
	return func(c *eventConfig) { c.attrs = append(c.attrs, attrs...) }
}

func withAttr(k, v string) EventOption {
	return func(c *eventConfig) {
		if v != "" {
			c.attrs = append(c.attrs, attribute.String(k, v))
		}
	}
}

// WithMethod sets auth.method, e.g. "password", "oidc", "webauthn".
func WithMethod(m string) EventOption { return func(c *eventConfig) { c.method = m } }

// WithKeyID identifies an API key (an id or prefix, never the key itself).
func WithKeyID(id string) EventOption { return withAttr("auth.api_key.id", id) }

// WithAction sets authz.action on AccessDenied, e.g. "read".
func WithAction(a string) EventOption { return withAttr("authz.action", a) }

// Event emits any security event; the other helpers are shortcuts for it.
func Event(ctx context.Context, name string, opts ...EventOption) {
	c := &eventConfig{}
	for _, o := range opts {
		o(c)
	}
	rip, rua, ruser, _ := requestFrom(ctx).snapshot()

	attrs := []attribute.KeyValue{attribute.String("event.name", name)}
	outcome := ""
	if c.success != nil {
		outcome = "failure"
		if *c.success {
			outcome = "success"
		}
		attrs = append(attrs, attribute.String("event.outcome", outcome))
	}
	user := first(c.user, ruser)
	if user != "" {
		attrs = append(attrs, attribute.String("user.id", user))
	}
	if ip := first(c.ip, rip); ip != "" {
		attrs = append(attrs, attribute.String("source.ip", ip))
	}
	if ua := first(c.userAgent, rua); ua != "" {
		attrs = append(attrs, attribute.String("user_agent.original", ua))
	}
	if c.reason != "" {
		attrs = append(attrs, attribute.String("event.reason", c.reason))
	}
	if c.method != "" {
		attrs = append(attrs, attribute.String("auth.method", c.method))
	}
	attrs = append(attrs, c.attrs...)

	body := c.body
	if body == "" {
		body = name
		if outcome != "" {
			body += " " + outcome
		}
		if user != "" {
			body += " for user " + user
		}
		if c.reason != "" {
			body += ": " + c.reason
		}
	}
	warn := c.success != nil && !*c.success
	if c.warn != nil {
		warn = *c.warn
	}
	sev, text := otellog.SeverityInfo, "INFO"
	if warn {
		sev, text = otellog.SeverityWarn, "WARN"
	}
	emit(ctx, "tracelume.security", sev, text, body, attrs)
}

func first(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func outcomeWord(ok bool, yes, no string) string {
	if ok {
		return yes
	}
	return no
}

func reasonSuffix(opts []EventOption) string {
	c := &eventConfig{}
	for _, o := range opts {
		o(c)
	}
	if c.reason != "" {
		return ": " + c.reason
	}
	return ""
}

// Login records a login attempt (auth.login). Record failures as well as
// successes: the brute-force, spraying and success-after-failures rules need
// both. Use the name the client tried as user, even if no such account exists.
func Login(ctx context.Context, user string, success bool, opts ...EventOption) {
	base := []EventOption{WithMethod("password")}
	Event(ctx, "auth.login", append(append(base, opts...), WithUser(user), WithSuccess(success),
		WithBody(fmt.Sprintf("login %s for user %s%s", outcomeWord(success, "succeeded", "failed"), user, reasonSuffix(opts))))...)
}

// Logout records a sign-out (auth.logout).
func Logout(ctx context.Context, user string, opts ...EventOption) {
	Event(ctx, "auth.logout", append(opts, WithUser(user), WithSuccess(true), WithBody("logout for user "+user))...)
}

// MFA records a second-factor check (auth.mfa).
func MFA(ctx context.Context, user string, success bool, opts ...EventOption) {
	base := []EventOption{WithMethod("totp")}
	Event(ctx, "auth.mfa", append(append(base, opts...), WithUser(user), WithSuccess(success),
		WithBody(fmt.Sprintf("mfa %s for user %s%s", outcomeWord(success, "succeeded", "failed"), user, reasonSuffix(opts))))...)
}

// PasswordReset records that a reset was "requested" or "completed"
// (auth.password_reset).
func PasswordReset(ctx context.Context, user, stage string, opts ...EventOption) {
	if stage != "requested" && stage != "completed" {
		panic(`tracelume: PasswordReset stage must be "requested" or "completed"`)
	}
	Event(ctx, "auth.password_reset", append([]EventOption{WithSuccess(true)}, append(opts, WithUser(user),
		withAttr("event.action", stage), WithBody(fmt.Sprintf("password reset %s for user %s", stage, user)))...)...)
}

// PasswordChange records a signed-in user changing their password
// (auth.password_change).
func PasswordChange(ctx context.Context, user string, success bool, opts ...EventOption) {
	Event(ctx, "auth.password_change", append(opts, WithUser(user), WithSuccess(success),
		WithBody(fmt.Sprintf("password change %s for user %s", outcomeWord(success, "succeeded", "failed"), user)))...)
}

// PermissionChange records that actor granted or revoked permission (a role,
// scope or group) for target (auth.permission_change).
func PermissionChange(ctx context.Context, actor, target, permission string, granted bool, opts ...EventOption) {
	body := fmt.Sprintf("%s %s %s %s %s", actor, outcomeWord(granted, "granted", "revoked"), permission, outcomeWord(granted, "to", "from"), target)
	Event(ctx, "auth.permission_change", append(opts, WithUser(actor), WithSuccess(true), WithBody(body),
		withAttr("event.action", outcomeWord(granted, "grant", "revoke")),
		withAttr("user.target.id", target), withAttr("auth.permission", permission))...)
}

// APIKey records that an API key was "created", "revoked" or "used"
// (auth.api_key). Pass WithSuccess(false) for a rejected key.
func APIKey(ctx context.Context, user, action string, opts ...EventOption) {
	if action != "created" && action != "revoked" && action != "used" {
		panic(`tracelume: APIKey action must be "created", "revoked" or "used"`)
	}
	c := &eventConfig{}
	for _, o := range opts {
		o(c)
	}
	ok := c.success == nil || *c.success
	body := fmt.Sprintf("api key %s for user %s", action, user)
	if !ok {
		body += " (failed" + reasonSuffix(opts) + ")"
	}
	Event(ctx, "auth.api_key", append([]EventOption{WithSuccess(true)}, append(opts, WithUser(user), WithBody(body),
		withAttr("event.action", action), WithMethod("api_key"))...)...)
}

// AccessDenied records that a user was refused access to resource
// (authz.access_denied).
func AccessDenied(ctx context.Context, user, resource string, opts ...EventOption) {
	who := first(user, "anonymous")
	Event(ctx, "authz.access_denied", append(opts, WithUser(user), WithSuccess(false),
		WithBody(fmt.Sprintf("access denied for user %s to %s%s", who, resource, reasonSuffix(opts))),
		withAttr("authz.resource", resource))...)
}
