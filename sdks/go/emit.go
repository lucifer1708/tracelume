package tracelume

import (
	"context"
	"time"

	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/log/global"
)

func emit(ctx context.Context, scope string, sev otellog.Severity, text, body string, attrs []attribute.KeyValue) {
	var rec otellog.Record
	now := time.Now()
	rec.SetTimestamp(now)
	rec.SetObservedTimestamp(now)
	rec.SetSeverity(sev)
	rec.SetSeverityText(text)
	rec.SetBody(attribute.StringValue(body))
	rec.AddAttributes(attrs...)
	// The context carries the active span, which links the record to its trace.
	global.GetLoggerProvider().Logger(scope, otellog.WithInstrumentationVersion(Version)).Emit(ctx, rec)
}
