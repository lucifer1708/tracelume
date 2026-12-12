"""Bridge from Python's ``logging`` module to OpenTelemetry logs."""

from __future__ import annotations

import logging
import traceback

from opentelemetry import context as otel_context

from ._compat import SeverityNumber, emit

_LEVELS = [
    (logging.CRITICAL, SeverityNumber.FATAL, "FATAL"),
    (logging.ERROR, SeverityNumber.ERROR, "ERROR"),
    (logging.WARNING, SeverityNumber.WARN, "WARN"),
    (logging.INFO, SeverityNumber.INFO, "INFO"),
    (0, SeverityNumber.DEBUG, "DEBUG"),
]

# LogRecord fields that are not user-supplied `extra` values.
_RESERVED = set(vars(logging.makeLogRecord({}))) | {"message", "asctime", "taskName"}


def _severity(levelno: int):
    for lvl, num, text in _LEVELS:
        if levelno >= lvl:
            return num, text
    return SeverityNumber.DEBUG, "DEBUG"


class TracelumeHandler(logging.Handler):
    """Send ``logging`` records to Tracelume, keeping the active trace context.

    Values passed with ``extra=`` become attributes, and so do the
    request's client address and user when the Tracelume middleware is in use.
    """

    def __init__(self, level=logging.NOTSET, logger_provider=None):
        super().__init__(level)
        self._provider = logger_provider
        self._loggers: dict = {}

    def _logger(self, name: str):
        lg = self._loggers.get(name)
        if lg is None:
            lg = self._provider.get_logger(name) if self._provider else None
            self._loggers[name] = lg
        return lg

    def emit(self, record: logging.LogRecord) -> None:
        # Never export the exporter's own log lines (that would loop).
        if record.name.startswith(("opentelemetry", "urllib3")):
            return
        try:
            from ._context import current

            num, text = _severity(record.levelno)
            attrs = {
                "code.function.name": record.funcName,
                "code.file.path": record.pathname,
                "code.line.number": record.lineno,
                "logger.name": record.name,
            }
            for k, v in vars(record).items():
                if k not in _RESERVED and not k.startswith("_"):
                    attrs[k] = v if isinstance(v, (str, bool, int, float)) else str(v)
            req = current()
            if req is not None:
                if req.client_ip:
                    attrs.setdefault("client.address", req.client_ip)
                if req.user_id:
                    attrs.setdefault("user.id", req.user_id)
            if record.exc_info and record.exc_info[1] is not None:
                exc = record.exc_info[1]
                attrs["exception.type"] = type(exc).__name__
                attrs["exception.message"] = str(exc)
                attrs["exception.stacktrace"] = "".join(traceback.format_exception(*record.exc_info))
            lg = self._logger(record.name)
            if lg is None:
                return
            emit(
                lg,
                timestamp=int(record.created * 1e9),
                context=otel_context.get_current(),
                severity_number=num,
                severity_text=text,
                body=record.getMessage(),
                attributes=attrs,
            )
        except Exception:
            self.handleError(record)
