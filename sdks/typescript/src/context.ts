import { AsyncLocalStorage } from "node:async_hooks";
import { trace, type AttributeValue } from "@opentelemetry/api";

/** Per-request details shared by the middleware and the security helpers. */
export interface RequestInfo {
  clientIp?: string;
  userAgent?: string;
  userId?: string;
  attributes: Record<string, AttributeValue>;
}

export const requestStore = new AsyncLocalStorage<RequestInfo>();

export function currentRequest(): RequestInfo | undefined {
  return requestStore.getStore();
}

/**
 * Record who is making the current request. The request's access log and
 * span carry `user.id`; extra attributes are added to the access log.
 */
export function setUser(userId: string, attributes: Record<string, AttributeValue> = {}): void {
  const req = requestStore.getStore();
  if (req) {
    req.userId = userId;
    Object.assign(req.attributes, attributes);
  }
  trace.getActiveSpan()?.setAttribute("user.id", userId);
}

const SECRET = /pass|secret|token|api[-_]?key|auth|session|signature|credential|^sig$|^code$|^key$/i;
export const REDACTED = "[REDACTED]";
const MAX_QUERY = 2048;

function decode(s: string): string {
  try {
    return decodeURIComponent(s.replace(/\+/g, " "));
  } catch {
    return s;
  }
}

/** Hide the values of sensitive query parameters and keep everything else
 * exactly as sent, so detection still sees attack payloads unchanged. */
export function redactQuery(query: string): string {
  if (!query) return "";
  return query
    .split("&")
    .map((part) => {
      const i = part.indexOf("=");
      if (i < 0) return part;
      return SECRET.test(decode(part.slice(0, i))) ? `${part.slice(0, i)}=${REDACTED}` : part;
    })
    .join("&")
    .slice(0, MAX_QUERY);
}

/** URL-decode a (redacted) query once, as the server that handles it does. */
export function decodeQuery(query: string): string {
  return decode(query);
}

/**
 * The client address, trusting X-Forwarded-For for `proxies` hops only.
 * Each trusted proxy appends the address it received the request from, so
 * with N proxies the client is the N-th entry from the right; entries
 * further left are written by the client and can be forged.
 */
export function clientIp(peer: string | undefined, forwardedFor: string | string[] | undefined, proxies: number): string | undefined {
  const xff = Array.isArray(forwardedFor) ? forwardedFor.join(",") : forwardedFor;
  if (proxies > 0 && xff) {
    const hops = xff.split(",").map((h) => h.trim()).filter(Boolean);
    if (hops.length >= proxies) return hops[hops.length - proxies];
    if (hops.length) return hops[0];
  }
  return peer?.startsWith("::ffff:") ? peer.slice(7) : peer;
}
