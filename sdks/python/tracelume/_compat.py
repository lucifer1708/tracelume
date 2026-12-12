"""Imports that moved between OpenTelemetry releases.

The logs API was under ``_logs`` until 1.46, which added public ``logs``
modules and deprecated the old paths.
"""

from __future__ import annotations

import warnings

with warnings.catch_warnings():
    warnings.simplefilter("ignore", DeprecationWarning)
    try:
        from opentelemetry.logs import SeverityNumber, get_logger, set_logger_provider  # noqa: F401
        from opentelemetry.sdk.logs import LoggerProvider  # noqa: F401
        from opentelemetry.sdk.logs.export import BatchLogRecordProcessor  # noqa: F401
    except ImportError:  # OpenTelemetry < 1.46
        from opentelemetry._logs import SeverityNumber, get_logger, set_logger_provider  # noqa: F401
        from opentelemetry.sdk._logs import LoggerProvider  # noqa: F401
        from opentelemetry.sdk._logs.export import BatchLogRecordProcessor  # noqa: F401
    try:
        from opentelemetry.exporter.otlp.proto.http.log_exporter import OTLPLogExporter  # noqa: F401
    except ImportError:
        from opentelemetry.exporter.otlp.proto.http._log_exporter import OTLPLogExporter  # noqa: F401


def emit(logger, **kw) -> None:
    """``Logger.emit`` with keyword arguments on any supported version.

    Before 1.46 it took a single ``LogRecord``; ``context`` was not a field
    then, so the trace and span ids are passed explicitly.
    """
    try:
        logger.emit(**kw)
        return
    except TypeError:
        pass
    from opentelemetry import trace
    from opentelemetry._logs import LogRecord  # type: ignore[attr-defined]

    ctx = kw.pop("context", None)
    sc = trace.get_current_span(ctx).get_span_context()
    if sc.is_valid:
        kw.update(trace_id=sc.trace_id, span_id=sc.span_id, trace_flags=sc.trace_flags)
    logger.emit(LogRecord(**kw))
