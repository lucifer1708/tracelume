"""Configure OpenTelemetry to send traces, metrics and logs to Tracelume."""

from __future__ import annotations

import logging
import os
import threading
from typing import Mapping, Optional

from opentelemetry import metrics as otel_metrics
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor

from . import _compat
from ._compat import BatchLogRecordProcessor, LoggerProvider, OTLPLogExporter

_lock = threading.Lock()
_active: Optional["Tracelume"] = None


class Tracelume:
    """Handle returned by :func:`init`. Call :meth:`shutdown` before exit."""

    def __init__(self, tracer_provider, meter_provider, logger_provider, log_handler):
        self.tracer_provider = tracer_provider
        self.meter_provider = meter_provider
        self.logger_provider = logger_provider
        self._log_handler = log_handler

    def flush(self, timeout_ms: int = 5000) -> None:
        """Send everything buffered so far."""
        for p in (self.tracer_provider, self.meter_provider, self.logger_provider):
            if p is not None:
                p.force_flush(timeout_ms)

    def shutdown(self) -> None:
        """Flush and stop exporting. Safe to call more than once."""
        global _active
        if self._log_handler is not None:
            logging.getLogger().removeHandler(self._log_handler)
            self._log_handler = None
        for p in (self.tracer_provider, self.meter_provider, self.logger_provider):
            if p is not None:
                try:
                    p.shutdown()
                except Exception:  # already shut down
                    pass
        with _lock:
            if _active is self:
                _active = None


def init(
    service_name: Optional[str] = None,
    *,
    endpoint: Optional[str] = None,
    token: Optional[str] = None,
    stream: Optional[str] = None,
    environment: Optional[str] = None,
    service_version: Optional[str] = None,
    resource_attributes: Optional[Mapping[str, str]] = None,
    traces: bool = True,
    metrics: bool = True,
    logs: bool = True,
    capture_logging: bool = False,
    capture_logging_level: int = logging.INFO,
    metric_interval_s: float = 10.0,
    headers: Optional[Mapping[str, str]] = None,
) -> Tracelume:
    """Send this process's telemetry to Tracelume.

    Settings fall back to environment variables:

    - ``endpoint``: ``TRACELUME_ENDPOINT``, default ``http://localhost:5080``
    - ``token``: ``TRACELUME_TOKEN`` (Tracelume's ``TRACELUME_INGEST_TOKEN``)
    - ``stream``: ``TRACELUME_STREAM``, default ``default``
    - ``service_name``: ``OTEL_SERVICE_NAME``, default ``unknown_service``
    - ``environment``: ``TRACELUME_ENVIRONMENT``

    With ``capture_logging=True``, records from Python's ``logging`` module at
    ``capture_logging_level`` and above are sent as well.

    The providers are installed globally, so other OpenTelemetry
    instrumentation in the process reports to Tracelume too.
    """
    global _active
    endpoint = (endpoint or os.environ.get("TRACELUME_ENDPOINT") or "http://localhost:5080").rstrip("/")
    token = token if token is not None else os.environ.get("TRACELUME_TOKEN")
    stream = stream or os.environ.get("TRACELUME_STREAM")
    service_name = service_name or os.environ.get("OTEL_SERVICE_NAME") or "unknown_service"
    environment = environment or os.environ.get("TRACELUME_ENVIRONMENT")

    hdrs = dict(headers or {})
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    if stream:
        hdrs["x-tracelume-stream"] = stream

    attrs = {"service.name": service_name, "telemetry.sdk.wrapper": "tracelume-sdk-python"}
    if service_version:
        attrs["service.version"] = service_version
    if environment:
        attrs["deployment.environment.name"] = environment
    attrs.update(resource_attributes or {})
    resource = Resource.create(attrs)

    with _lock:
        if _active is not None:
            _active.shutdown()

        tp = mp = lp = None
        if traces:
            tp = TracerProvider(resource=resource)
            tp.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=f"{endpoint}/v1/traces", headers=hdrs)))
            trace.set_tracer_provider(tp)
        if metrics:
            reader = PeriodicExportingMetricReader(
                OTLPMetricExporter(endpoint=f"{endpoint}/v1/metrics", headers=hdrs),
                export_interval_millis=int(metric_interval_s * 1000),
            )
            mp = MeterProvider(resource=resource, metric_readers=[reader])
            otel_metrics.set_meter_provider(mp)
        if logs:
            lp = LoggerProvider(resource=resource)
            lp.add_log_record_processor(BatchLogRecordProcessor(OTLPLogExporter(endpoint=f"{endpoint}/v1/logs", headers=hdrs)))
            _compat.set_logger_provider(lp)

        handler = None
        if capture_logging and lp is not None:
            from ._logging import TracelumeHandler

            handler = TracelumeHandler(level=capture_logging_level, logger_provider=lp)
            logging.getLogger().addHandler(handler)

        _active = Tracelume(tp, mp, lp, handler)
        return _active


def active() -> Optional[Tracelume]:
    return _active
