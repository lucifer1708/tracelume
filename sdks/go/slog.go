package tracelume

import (
	"log/slog"

	"go.opentelemetry.io/contrib/bridges/otelslog"
)

// Logger returns a log/slog logger that sends to Tracelume. Use the *Context
// methods (InfoContext, ErrorContext…) with a request's context so records
// are linked to its trace.
func Logger(name string) *slog.Logger {
	return otelslog.NewLogger(name)
}
