import { context, logs, metrics, propagation, trace } from "@opentelemetry/api";
import { AsyncLocalStorageContextManager } from "@opentelemetry/context-async-hooks";
import { CompositePropagator, W3CBaggagePropagator, W3CTraceContextPropagator } from "@opentelemetry/core";
import { OTLPLogExporter } from "@opentelemetry/exporter-logs-otlp-proto";
import { OTLPMetricExporter } from "@opentelemetry/exporter-metrics-otlp-proto";
import { OTLPTraceExporter } from "@opentelemetry/exporter-trace-otlp-proto";
import { resourceFromAttributes } from "@opentelemetry/resources";
import { BatchLogRecordProcessor, LoggerProvider } from "@opentelemetry/sdk-logs";
import { MeterProvider, PeriodicExportingMetricReader } from "@opentelemetry/sdk-metrics";
import { BatchSpanProcessor, TracerProvider } from "@opentelemetry/sdk-trace";

export interface InitOptions {
  /** Defaults to `OTEL_SERVICE_NAME`, then `unknown_service`. */
  serviceName?: string;
  /** Tracelume's base URL. Defaults to `TRACELUME_ENDPOINT`, then `http://localhost:5080`. */
  endpoint?: string;
  /** Ingest token (Tracelume's `TRACELUME_INGEST_TOKEN`). Defaults to `TRACELUME_TOKEN`. */
  token?: string;
  /** Stream to write to. Defaults to `TRACELUME_STREAM`, then `default`. */
  stream?: string;
  /** Defaults to `TRACELUME_ENVIRONMENT`. */
  environment?: string;
  serviceVersion?: string;
  resourceAttributes?: Record<string, string>;
  traces?: boolean;
  metrics?: boolean;
  logs?: boolean;
  metricIntervalMs?: number;
  headers?: Record<string, string>;
}

export interface Tracelume {
  tracerProvider?: TracerProvider;
  meterProvider?: MeterProvider;
  loggerProvider?: LoggerProvider;
  /** Send everything buffered so far. */
  flush(): Promise<void>;
  /** Flush and stop exporting. Call before the process exits. */
  shutdown(): Promise<void>;
}

let active: Tracelume | undefined;

/**
 * Send this process's traces, metrics and logs to Tracelume over OTLP/HTTP. The
 * providers are installed globally, so other OpenTelemetry instrumentation
 * in the process reports to Tracelume too.
 */
export function init(opts: InitOptions = {}): Tracelume {
  const env = process.env;
  const endpoint = (opts.endpoint ?? env.TRACELUME_ENDPOINT ?? "http://localhost:5080").replace(/\/+$/, "");
  const token = opts.token ?? env.TRACELUME_TOKEN;
  const stream = opts.stream ?? env.TRACELUME_STREAM;
  const environment = opts.environment ?? env.TRACELUME_ENVIRONMENT;
  const headers: Record<string, string> = { ...(opts.headers ?? {}) };
  if (token) headers.Authorization = `Bearer ${token}`;
  if (stream) headers["x-tracelume-stream"] = stream;

  const attrs: Record<string, string> = {
    "service.name": opts.serviceName ?? env.OTEL_SERVICE_NAME ?? "unknown_service",
    "telemetry.sdk.wrapper": "tracelume-sdk-node",
  };
  if (opts.serviceVersion) attrs["service.version"] = opts.serviceVersion;
  if (environment) attrs["deployment.environment.name"] = environment;
  Object.assign(attrs, opts.resourceAttributes ?? {});
  const resource = resourceFromAttributes(attrs);

  if (active) void active.shutdown();

  context.disable();
  propagation.disable();
  context.setGlobalContextManager(new AsyncLocalStorageContextManager().enable());
  propagation.setGlobalPropagator(
    new CompositePropagator({ propagators: [new W3CTraceContextPropagator(), new W3CBaggagePropagator()] }),
  );

  const v: Tracelume = {
    async flush() {
      await Promise.all([v.tracerProvider?.forceFlush(), v.meterProvider?.forceFlush(), v.loggerProvider?.forceFlush()]);
    },
    async shutdown() {
      if (active === v) active = undefined;
      await Promise.allSettled([v.tracerProvider?.shutdown(), v.meterProvider?.shutdown(), v.loggerProvider?.shutdown()]);
    },
  };

  if (opts.traces !== false) {
    v.tracerProvider = new TracerProvider({
      resource,
      spanProcessors: [new BatchSpanProcessor({ exporter: new OTLPTraceExporter({ url: `${endpoint}/v1/traces`, headers }) })],
    });
    trace.disable();
    trace.setGlobalTracerProvider(v.tracerProvider);
  }
  if (opts.metrics !== false) {
    v.meterProvider = new MeterProvider({
      resource,
      readers: [
        new PeriodicExportingMetricReader({
          exporter: new OTLPMetricExporter({ url: `${endpoint}/v1/metrics`, headers }),
          exportIntervalMillis: opts.metricIntervalMs ?? 10_000,
        }),
      ],
    });
    metrics.disable();
    metrics.setGlobalMeterProvider(v.meterProvider);
  }
  if (opts.logs !== false) {
    v.loggerProvider = new LoggerProvider({
      resource,
      processors: [new BatchLogRecordProcessor({ exporter: new OTLPLogExporter({ url: `${endpoint}/v1/logs`, headers }) })],
    });
    logs.disable();
    logs.setGlobalLoggerProvider(v.loggerProvider);
  }
  active = v;
  return v;
}
