"""Security events in the shape Tracelume's detection rules expect.

Each helper emits one log record with ``event.name``, ``event.outcome``,
``user.id`` and ``source.ip`` attributes and a readable body. Inside a
request handled by the Tracelume middleware, the client address and user agent
are filled in automatically, and the record is linked to the request's
trace.

Never pass passwords, tokens or other secrets to these functions.
"""

from __future__ import annotations

from typing import Any, Mapping, Optional

from opentelemetry import context as otel_context

from ._compat import SeverityNumber, emit, get_logger
from ._context import current

__all__ = [
    "event",
    "login",
    "logout",
    "mfa",
    "password_reset",
    "password_change",
    "permission_change",
    "api_key",
    "access_denied",
]

_INFO = (SeverityNumber.INFO, "INFO")
_WARN = (SeverityNumber.WARN, "WARN")


def _outcome(success: Optional[bool]) -> Optional[str]:
    return None if success is None else ("success" if success else "failure")


def event(
    name: str,
    *,
    success: Optional[bool] = None,
    user: Optional[str] = None,
    ip: Optional[str] = None,
    user_agent: Optional[str] = None,
    reason: Optional[str] = None,
    body: Optional[str] = None,
    warn: Optional[bool] = None,
    attributes: Optional[Mapping[str, Any]] = None,
) -> None:
    """Emit any security event. The other helpers are shortcuts for this.

    ``name`` is the ``event.name``, such as ``auth.login``. ``success`` sets
    ``event.outcome``. The record is logged at WARN when ``warn`` is true,
    or by default when the outcome is a failure.
    """
    req = current()
    attrs: dict = {"event.name": name}
    outcome = _outcome(success)
    if outcome:
        attrs["event.outcome"] = outcome
    user = user or (req.user_id if req else None)
    if user:
        attrs["user.id"] = user
    ip = ip or (req.client_ip if req else None)
    if ip:
        attrs["source.ip"] = ip
    user_agent = user_agent or (req.user_agent if req else None)
    if user_agent:
        attrs["user_agent.original"] = user_agent
    if reason:
        attrs["event.reason"] = reason
    for k, v in (attributes or {}).items():
        if v is not None:
            attrs[k] = v if isinstance(v, (str, bool, int, float)) else str(v)

    if body is None:
        body = name + (f" {outcome}" if outcome else "") + (f" for user {user}" if user else "")
        if reason:
            body += f": {reason}"
    num, text = _WARN if (warn if warn is not None else success is False) else _INFO
    emit(
        get_logger("tracelume.security"),
        context=otel_context.get_current(),
        severity_number=num,
        severity_text=text,
        body=body,
        attributes=attrs,
    )


def login(
    user: str,
    success: bool,
    *,
    method: str = "password",
    reason: Optional[str] = None,
    ip: Optional[str] = None,
    user_agent: Optional[str] = None,
    attributes: Optional[Mapping[str, Any]] = None,
) -> None:
    """A login attempt (``auth.login``).

    Record failures as well as successes: the brute-force, password-spray
    and success-after-failures rules need both. ``reason`` should be
    something like ``"invalid password"`` or ``"unknown user"``, and
    ``user`` should be the name the client tried, even when no such account
    exists.
    """
    event(
        "auth.login",
        success=success,
        user=user,
        ip=ip,
        user_agent=user_agent,
        reason=reason,
        body=f"login {'succeeded' if success else 'failed'} for user {user}" + (f": {reason}" if reason else ""),
        attributes={"auth.method": method, **(attributes or {})},
    )


def logout(user: str, *, ip: Optional[str] = None, attributes: Optional[Mapping[str, Any]] = None) -> None:
    """A user signed out (``auth.logout``)."""
    event("auth.logout", success=True, user=user, ip=ip, body=f"logout for user {user}", attributes=attributes)


def mfa(
    user: str,
    success: bool,
    *,
    method: str = "totp",
    reason: Optional[str] = None,
    ip: Optional[str] = None,
    attributes: Optional[Mapping[str, Any]] = None,
) -> None:
    """A second-factor check (``auth.mfa``), e.g. ``method="webauthn"``."""
    event(
        "auth.mfa",
        success=success,
        user=user,
        ip=ip,
        reason=reason,
        body=f"mfa {'succeeded' if success else 'failed'} for user {user}" + (f": {reason}" if reason else ""),
        attributes={"auth.method": method, **(attributes or {})},
    )


def password_reset(
    user: str,
    stage: str = "requested",
    *,
    success: bool = True,
    ip: Optional[str] = None,
    attributes: Optional[Mapping[str, Any]] = None,
) -> None:
    """A password reset was requested or completed (``auth.password_reset``)."""
    if stage not in ("requested", "completed"):
        raise ValueError("stage must be 'requested' or 'completed'")
    event(
        "auth.password_reset",
        success=success,
        user=user,
        ip=ip,
        body=f"password reset {stage} for user {user}" + ("" if success else " (failed)"),
        attributes={"event.action": stage, **(attributes or {})},
    )


def password_change(
    user: str, success: bool = True, *, ip: Optional[str] = None, attributes: Optional[Mapping[str, Any]] = None
) -> None:
    """A signed-in user changed their password (``auth.password_change``)."""
    event(
        "auth.password_change",
        success=success,
        user=user,
        ip=ip,
        body=f"password change {'succeeded' if success else 'failed'} for user {user}",
        attributes=attributes,
    )


def permission_change(
    actor: str,
    target: str,
    permission: str,
    *,
    granted: bool = True,
    ip: Optional[str] = None,
    attributes: Optional[Mapping[str, Any]] = None,
) -> None:
    """``actor`` granted or revoked ``permission`` (a role, scope or group) for
    ``target`` (``auth.permission_change``)."""
    action = "grant" if granted else "revoke"
    event(
        "auth.permission_change",
        success=True,
        user=actor,
        ip=ip,
        body=f"{actor} {'granted' if granted else 'revoked'} {permission} {'to' if granted else 'from'} {target}",
        attributes={"event.action": action, "user.target.id": target, "auth.permission": permission, **(attributes or {})},
    )


def api_key(
    user: str,
    action: str,
    *,
    key_id: Optional[str] = None,
    success: bool = True,
    reason: Optional[str] = None,
    ip: Optional[str] = None,
    attributes: Optional[Mapping[str, Any]] = None,
) -> None:
    """An API key was ``created``, ``revoked`` or ``used`` (``auth.api_key``).

    ``key_id`` must be an identifier or prefix, never the key itself.
    """
    if action not in ("created", "revoked", "used"):
        raise ValueError("action must be 'created', 'revoked' or 'used'")
    event(
        "auth.api_key",
        success=success,
        user=user,
        ip=ip,
        reason=reason,
        body=f"api key {action} for user {user}" + ("" if success else f" (failed{': ' + reason if reason else ''})"),
        attributes={"event.action": action, "auth.api_key.id": key_id, "auth.method": "api_key", **(attributes or {})},
    )


def access_denied(
    user: Optional[str],
    resource: str,
    *,
    action: Optional[str] = None,
    reason: Optional[str] = None,
    ip: Optional[str] = None,
    attributes: Optional[Mapping[str, Any]] = None,
) -> None:
    """An authenticated user was refused access to ``resource``
    (``authz.access_denied``)."""
    who = user or "anonymous"
    event(
        "authz.access_denied",
        success=False,
        user=user,
        ip=ip,
        reason=reason,
        body=f"access denied for user {who} to {resource}" + (f": {reason}" if reason else ""),
        attributes={"authz.resource": resource, "authz.action": action, **(attributes or {})},
    )
