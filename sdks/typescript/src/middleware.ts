/**
 * HTTP middleware: one server span, one access log and one duration metric
 * per request, with the attributes Tracelume's web detection rules use.
 *
 *     app.use(tracelume.middleware());                       // Express, Connect
 *     http.createServer(tracelume.wrapHandler(handler));      // node:http
 *
 * Set `proxies` to the number of reverse proxies in front of the app so the
 * client address is read from X-Forwarded-For. Leave it at 0 when clients
 * connect directly, or they can forge their address.
 */
import type { IncomingMessage, ServerResponse } from "node:http";
import {
  context,
  logs,
  metrics,
  propagation,
  SeverityNumber,
  SpanKind,
  SpanStatusCode,
  trace,
  type AttributeValue,
  type Histogram,
} from "@opentelemetry/api";
import { clientIp, decodeQuery, redactQuery, requestStore, type RequestInfo } from "./context";

export interface MiddlewareOptions {
  /** Number of trusted reverse proxies in front of the app. Default 0. */
  proxies?: number;
  /** Paths not recorded. Default: health and metrics endpoints. */
  ignorePaths?: string[];
  /** Write an access log per request. Default true. */
  logRequests?: boolean;
}

const DEFAULT_IGNORE = ["/health", "/healthz", "/livez", "/readyz", "/metrics", "/favicon.ico"];

type Req = IncomingMessage & { originalUrl?: string; baseUrl?: string; route?: { path?: unknown } };

let histogram: Histogram | undefined;
function duration(): Histogram {
  // Created lazily so it binds to the provider `init` installs.
  histogram ??= metrics
    .getMeter("tracelume.http")
    .createHistogram("http.server.request.duration", { unit: "s", description: "Duration of HTTP server requests" });
  return histogram;
}

function routeOf(req: Req): string | undefined {
  const p = req.route?.path;
  return typeof p === "string" ? `${req.baseUrl ?? ""}${p}` : undefined;
}

/** Instrument one request; `run` calls the next handler. */
function instrument(req: Req, res: ServerResponse, o: MiddlewareOptions, run: (fail: (e: unknown) => void) => void): void {
  const url = req.originalUrl ?? req.url ?? "/";
  const qi = url.indexOf("?");
  const path = qi < 0 ? url : url.slice(0, qi);
  const query = qi < 0 ? "" : url.slice(qi + 1);
  if ((o.ignorePaths ?? DEFAULT_IGNORE).includes(path)) return run(() => {});

  const method = req.method ?? "GET";
  const info: RequestInfo = {
    clientIp: clientIp(req.socket?.remoteAddress, req.headers["x-forwarded-for"], o.proxies ?? 0),
    userAgent: req.headers["user-agent"],
    attributes: {},
  };
  const parent = propagation.extract(context.active(), req.headers);
  const span = trace.getTracer("tracelume.http").startSpan(
    `${method} ${path}`.slice(0, 200),
    {
      kind: SpanKind.SERVER,
      attributes: {
        "http.request.method": method,
        "url.path": path,
        ...(info.clientIp ? { "client.address": info.clientIp } : {}),
        ...(info.userAgent ? { "user_agent.original": info.userAgent } : {}),
      },
    },
    parent,
  );
  const ctx = trace.setSpan(parent, span);
  const start = process.hrtime.bigint();
  let finished = false;
  let failure: unknown;

  const finish = (thrown?: unknown) => {
    if (finished) return;
    finished = true;
    const error = thrown ?? failure;
    const seconds = Number(process.hrtime.bigint() - start) / 1e9;
    // The client hung up before a response was sent.
    const aborted = !res.writableFinished && !error && !res.headersSent;
    const status = error ? 500 : aborted ? 499 : res.statusCode;
    const route = routeOf(req);
    const q = decodeQuery(redactQuery(query));

    const attrs: Record<string, AttributeValue> = {
      "http.request.method": method,
      "url.path": path,
      "http.response.status_code": status,
      duration_ms: Math.round(seconds * 10000) / 10,
    };
    if (q) attrs["url.query"] = q;
    if (route) attrs["http.route"] = route;
    if (info.clientIp) attrs["client.address"] = info.clientIp;
    if (info.userAgent) attrs["user_agent.original"] = info.userAgent;
    if (info.userId) attrs["user.id"] = info.userId;
    Object.assign(attrs, info.attributes);

    span.setAttribute("http.response.status_code", status);
    if (q) span.setAttribute("url.query", q);
    if (route) {
      span.setAttribute("http.route", route);
      span.updateName(`${method} ${route}`);
    }
    if (error instanceof Error) span.recordException(error);
    if (status >= 500) span.setStatus({ code: SpanStatusCode.ERROR, message: error instanceof Error ? error.name : `HTTP ${status}` });

    if (o.logRequests !== false) {
      const [num, text] =
        status >= 500 ? [SeverityNumber.ERROR, "ERROR"] : status >= 400 ? [SeverityNumber.WARN, "WARN"] : [SeverityNumber.INFO, "INFO"];
      let body = `${method} ${path} -> ${status} in ${(seconds * 1000).toFixed(1)}ms`;
      if (error instanceof Error) {
        attrs["exception.type"] = error.name;
        attrs["exception.message"] = error.message.slice(0, 2000);
        body += ` (${error.name}: ${error.message.slice(0, 200)})`;
      }
      logs.getLogger("tracelume.http").emit({ context: ctx, severityNumber: num, severityText: text, body, attributes: attrs });
    }
    duration().record(seconds, {
      "http.request.method": method,
      "http.response.status_code": status,
      ...(route ? { "http.route": route } : {}),
    });
    span.end();
  };

  res.once("finish", () => finish());
  res.once("close", () => finish());
  try {
    context.with(ctx, () => requestStore.run(info, () => run((e) => (failure = e))));
  } catch (e) {
    finish(e);
    throw e;
  }
}

/** Express / Connect middleware. Register it before your routes. */
export function middleware(o: MiddlewareOptions = {}) {
  return (req: IncomingMessage, res: ServerResponse, next: (err?: unknown) => void): void => {
    instrument(req as Req, res, o, () => next());
  };
}

/** Wrap a `node:http` request handler (sync or async). */
export function wrapHandler(
  handler: (req: IncomingMessage, res: ServerResponse) => void | Promise<void>,
  o: MiddlewareOptions = {},
) {
  return (req: IncomingMessage, res: ServerResponse): void => {
    instrument(req as Req, res, o, (fail) => {
      const r = handler(req, res);
      if (r && typeof (r as Promise<void>).catch === "function") {
        (r as Promise<void>).catch((e) => {
          // Recorded as a 500 with the error when the response closes.
          fail(e);
          if (!res.headersSent) res.statusCode = 500;
          if (!res.writableEnded) res.end();
        });
      }
    });
  };
}
