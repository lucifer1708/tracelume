"""Per-request details shared by the middleware and the security helpers."""

from __future__ import annotations

import contextvars
import re
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import unquote_plus


@dataclass
class Request:
    client_ip: Optional[str] = None
    user_agent: Optional[str] = None
    user_id: Optional[str] = None
    attributes: dict = field(default_factory=dict)


_current: contextvars.ContextVar[Optional[Request]] = contextvars.ContextVar("tracelume_request", default=None)


def current() -> Optional[Request]:
    return _current.get()


def set_user(user_id: str, **attributes) -> None:
    """Record who is making the current request.

    The access log for the request carries ``user.id``, and so does the
    current span. Extra keyword arguments become log attributes
    (``tenant__id="acme"`` becomes ``tenant.id``).
    """
    from opentelemetry import trace

    req = _current.get()
    if req is not None:
        req.user_id = user_id
        req.attributes.update({k.replace("__", "."): v for k, v in attributes.items()})
    span = trace.get_current_span()
    if span.is_recording():
        span.set_attribute("user.id", user_id)


# Query parameters whose values are replaced before they are logged.
_SECRET = re.compile(r"pass|secret|token|api[-_]?key|auth|session|signature|credential|^sig$|^code$|^key$", re.I)
REDACTED = "[REDACTED]"
MAX_QUERY = 2048


def redact_query(query: str) -> str:
    """Hide the values of sensitive query parameters and keep everything else
    exactly as sent, so detection still sees attack payloads unchanged."""
    if not query:
        return ""
    parts = query.split("&")
    for i, part in enumerate(parts):
        key, eq, _ = part.partition("=")
        if eq and _SECRET.search(unquote_plus(key)):
            parts[i] = f"{key}={REDACTED}"
    return "&".join(parts)[:MAX_QUERY]


def client_ip(peer: Optional[str], forwarded_for: Optional[str], proxies: int) -> Optional[str]:
    """The client address, trusting X-Forwarded-For only for `proxies` hops.

    Each trusted proxy appends the address it received the request from, so
    with N proxies the client is the N-th entry from the right. Entries
    further left are written by the client and can be forged.
    """
    if proxies > 0 and forwarded_for:
        hops = [h.strip() for h in forwarded_for.split(",") if h.strip()]
        if len(hops) >= proxies:
            return hops[-proxies]
        if hops:
            return hops[0]
    return peer
