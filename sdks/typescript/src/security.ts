/**
 * Security events in the shape Tracelume's detection rules expect. Each helper
 * emits one log record with `event.name`, `event.outcome`, `user.id` and
 * `source.ip` and a readable body. Inside a request handled by the Tracelume
 * middleware, the client address and user agent are filled in automatically
 * and the record is linked to the request's trace.
 *
 * Never pass passwords, tokens or other secrets to these functions.
 */
import { context, logs, SeverityNumber, type AttributeValue } from "@opentelemetry/api";
import { currentRequest } from "./context";

export type Attrs = Record<string, AttributeValue | undefined | null>;

export interface EventOptions {
  success?: boolean;
  user?: string;
  ip?: string;
  userAgent?: string;
  reason?: string;
  body?: string;
  /** Log at WARN. Defaults to true when `success` is false. */
  warn?: boolean;
  attributes?: Attrs;
}

/** Emit any security event; the other helpers are shortcuts for this. */
export function event(name: string, o: EventOptions = {}): void {
  const req = currentRequest();
  const attrs: Record<string, AttributeValue> = { "event.name": name };
  const outcome = o.success === undefined ? undefined : o.success ? "success" : "failure";
  if (outcome) attrs["event.outcome"] = outcome;
  const user = o.user ?? req?.userId;
  if (user) attrs["user.id"] = user;
  const ip = o.ip ?? req?.clientIp;
  if (ip) attrs["source.ip"] = ip;
  const ua = o.userAgent ?? req?.userAgent;
  if (ua) attrs["user_agent.original"] = ua;
  if (o.reason) attrs["event.reason"] = o.reason;
  for (const [k, v] of Object.entries(o.attributes ?? {})) if (v !== undefined && v !== null) attrs[k] = v;

  const body =
    o.body ?? `${name}${outcome ? ` ${outcome}` : ""}${user ? ` for user ${user}` : ""}${o.reason ? `: ${o.reason}` : ""}`;
  const warn = o.warn ?? o.success === false;
  logs.getLogger("tracelume.security").emit({
    context: context.active(),
    severityNumber: warn ? SeverityNumber.WARN : SeverityNumber.INFO,
    severityText: warn ? "WARN" : "INFO",
    body,
    attributes: attrs,
  });
}

interface Common {
  ip?: string;
  userAgent?: string;
  attributes?: Attrs;
}

/**
 * A login attempt (`auth.login`). Record failures as well as successes: the
 * brute-force, spraying and success-after-failures rules need both. Use the
 * name the client tried as `user`, even when no such account exists.
 */
export function login(user: string, success: boolean, o: Common & { method?: string; reason?: string } = {}): void {
  event("auth.login", {
    ...o,
    success,
    user,
    body: `login ${success ? "succeeded" : "failed"} for user ${user}${o.reason ? `: ${o.reason}` : ""}`,
    attributes: { "auth.method": o.method ?? "password", ...o.attributes },
  });
}

/** A user signed out (`auth.logout`). */
export function logout(user: string, o: Common = {}): void {
  event("auth.logout", { ...o, success: true, user, body: `logout for user ${user}` });
}

/** A second-factor check (`auth.mfa`). */
export function mfa(user: string, success: boolean, o: Common & { method?: string; reason?: string } = {}): void {
  event("auth.mfa", {
    ...o,
    success,
    user,
    body: `mfa ${success ? "succeeded" : "failed"} for user ${user}${o.reason ? `: ${o.reason}` : ""}`,
    attributes: { "auth.method": o.method ?? "totp", ...o.attributes },
  });
}

/** A password reset was requested or completed (`auth.password_reset`). */
export function passwordReset(user: string, stage: "requested" | "completed" = "requested", o: Common & { success?: boolean } = {}): void {
  const success = o.success ?? true;
  event("auth.password_reset", {
    ...o,
    success,
    user,
    body: `password reset ${stage} for user ${user}${success ? "" : " (failed)"}`,
    attributes: { "event.action": stage, ...o.attributes },
  });
}

/** A signed-in user changed their password (`auth.password_change`). */
export function passwordChange(user: string, success = true, o: Common = {}): void {
  event("auth.password_change", { ...o, success, user, body: `password change ${success ? "succeeded" : "failed"} for user ${user}` });
}

/** `actor` granted or revoked `permission` (a role, scope or group) for `target` (`auth.permission_change`). */
export function permissionChange(actor: string, target: string, permission: string, o: Common & { granted?: boolean } = {}): void {
  const granted = o.granted ?? true;
  event("auth.permission_change", {
    ...o,
    success: true,
    user: actor,
    body: `${actor} ${granted ? "granted" : "revoked"} ${permission} ${granted ? "to" : "from"} ${target}`,
    attributes: { "event.action": granted ? "grant" : "revoke", "user.target.id": target, "auth.permission": permission, ...o.attributes },
  });
}

/** An API key was created, revoked or used (`auth.api_key`). `keyId` must be an id or prefix, never the key. */
export function apiKey(
  user: string,
  action: "created" | "revoked" | "used",
  o: Common & { keyId?: string; success?: boolean; reason?: string } = {},
): void {
  if (!["created", "revoked", "used"].includes(action)) throw new Error("action must be 'created', 'revoked' or 'used'");
  const success = o.success ?? true;
  event("auth.api_key", {
    ...o,
    success,
    user,
    body: `api key ${action} for user ${user}${success ? "" : ` (failed${o.reason ? `: ${o.reason}` : ""})`}`,
    attributes: { "event.action": action, "auth.api_key.id": o.keyId, "auth.method": "api_key", ...o.attributes },
  });
}

/** An authenticated user was refused access to `resource` (`authz.access_denied`). */
export function accessDenied(user: string | undefined, resource: string, o: Common & { action?: string; reason?: string } = {}): void {
  event("authz.access_denied", {
    ...o,
    success: false,
    user,
    body: `access denied for user ${user ?? "anonymous"} to ${resource}${o.reason ? `: ${o.reason}` : ""}`,
    attributes: { "authz.resource": resource, "authz.action": o.action, ...o.attributes },
  });
}
