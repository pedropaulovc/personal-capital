"""OTLP export of traces, metrics, and logs for the `pc` and `personal-capital-mcp` processes.

Library code only uses the OpenTelemetry API. The SDK is configured here, from process
entrypoints, so importing `personal_capital` never installs global providers.
"""

from __future__ import annotations

import importlib.util
import logging
import os
import socket
from enum import StrEnum
from urllib.parse import urlsplit

DEFAULT_OTLP_ENDPOINT = "http://127.0.0.1:18890"

_ENDPOINT_ENV = "OTEL_EXPORTER_OTLP_ENDPOINT"
_PROBE_TIMEOUT_S = 0.5


class CollectorProbe(StrEnum):
    """Whether to check for a listening collector before exporting."""

    REQUIRE_LISTENING = "require_listening"
    ASSUME_REACHABLE = "assume_reachable"


def _is_listening(endpoint: str) -> bool:
    try:
        parts = urlsplit(endpoint)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        with socket.create_connection((parts.hostname or "", port), timeout=_PROBE_TIMEOUT_S):
            return True
    except (OSError, ValueError):  # ValueError: malformed endpoint
        return False


class FirstExportFailureOnly(logging.Filter):
    """Pass one record per OpenTelemetry logger, so an absent collector is reported only once."""

    def __init__(self) -> None:
        super().__init__()
        self._reported: set[str] = set()

    def filter(self, record: logging.LogRecord) -> bool:
        if not record.name.startswith("opentelemetry."):
            return True
        if record.name in self._reported:
            return False
        self._reported.add(record.name)
        return True


def configure_otlp_export(service_name: str, *, probe: CollectorProbe) -> None:
    """Install global OTLP/HTTP providers and forward `personal_capital` logs to them.

    Does nothing without the `otel` extra or when `OTEL_SDK_DISABLED=true`. Standard `OTEL_*`
    variables override the endpoint and service name. The SDK flushes at interpreter exit.
    """
    if os.environ.get("OTEL_SDK_DISABLED", "").strip().lower() == "true":
        return
    if importlib.util.find_spec("opentelemetry.sdk") is None:
        return
    # Short-lived commands must not pay connection retries at exit when no collector is running.
    endpoint = os.environ.get(_ENDPOINT_ENV) or DEFAULT_OTLP_ENDPOINT
    if probe == CollectorProbe.REQUIRE_LISTENING and not _is_listening(endpoint):
        return

    try:
        from opentelemetry.exporter.otlp.proto.http.log_exporter import OTLPLogExporter
        from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.instrumentation.logging.handler import LoggingHandler
        from opentelemetry.sdk.logs import LoggerProvider
        from opentelemetry.sdk.logs.export import BatchLogRecordProcessor
        from opentelemetry.sdk.metrics import MeterProvider
        from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor
    except ImportError:
        return

    from opentelemetry import metrics, trace

    from personal_capital import __version__

    # The exporters derive per-signal URLs from this variable.
    os.environ[_ENDPOINT_ENV] = endpoint
    resource = Resource.create(
        {
            "service.name": os.environ.get("OTEL_SERVICE_NAME") or service_name,
            "service.version": __version__,
        }
    )

    tracer_provider = TracerProvider(resource=resource)
    tracer_provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
    trace.set_tracer_provider(tracer_provider)

    metrics.set_meter_provider(
        MeterProvider(
            resource=resource,
            metric_readers=[PeriodicExportingMetricReader(OTLPMetricExporter())],
        )
    )

    logger_provider = LoggerProvider(resource=resource)
    logger_provider.add_log_record_processor(BatchLogRecordProcessor(OTLPLogExporter()))
    package_logger = logging.getLogger("personal_capital")
    package_logger.setLevel(logging.INFO)
    package_logger.addHandler(LoggingHandler(logger_provider=logger_provider))
