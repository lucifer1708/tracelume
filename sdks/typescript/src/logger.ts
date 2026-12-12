import { context, logs, SeverityNumber, type AttributeValue } from "@opentelemetry/api";
import { currentRequest } from "./context";

type Level = "debug" | "info" | "warn" | "error";
const LEVELS: Record<Level, [SeverityNumber, string]> = {
  debug: [SeverityNumber.DEBUG, "DEBUG"],
  info: [SeverityNumber.INFO, "INFO"],
  warn: [SeverityNumber.WARN, "WARN"],
  error: [SeverityNumber.ERROR, "ERROR"],
};

function emit(level: Level, message: string, attributes: Record<string, AttributeValue | undefined> = {}, err?: unknown) {
  const attrs: Record<string, AttributeValue> = {};
  for (const [k, v] of Object.entries(attributes)) if (v !== undefined) attrs[k] = v;
  const req = currentRequest();
  if (req?.clientIp && !("client.address" in attrs)) attrs["client.address"] = req.clientIp;
  if (req?.userId && !("user.id" in attrs)) attrs["user.id"] = req.userId;
  if (err instanceof Error) {
    attrs["exception.type"] = err.name;
    attrs["exception.message"] = err.message;
    if (err.stack) attrs["exception.stacktrace"] = err.stack;
  }
  const [num, text] = LEVELS[level];
  logs.getLogger("tracelume.app").emit({ context: context.active(), severityNumber: num, severityText: text, body: message, attributes: attrs });
}

/**
 * A minimal structured logger that sends to Tracelume, linked to the active
 * trace. For pino or winston, use the OpenTelemetry instrumentation for
 * those libraries instead; it reports through the providers `init` installs.
 */
export const log = {
  debug: (msg: string, attrs?: Record<string, AttributeValue | undefined>) => emit("debug", msg, attrs),
  info: (msg: string, attrs?: Record<string, AttributeValue | undefined>) => emit("info", msg, attrs),
  warn: (msg: string, attrs?: Record<string, AttributeValue | undefined>) => emit("warn", msg, attrs),
  error: (msg: string, err?: unknown, attrs?: Record<string, AttributeValue | undefined>) => emit("error", msg, attrs, err),
};
