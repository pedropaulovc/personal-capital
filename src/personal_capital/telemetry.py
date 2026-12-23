"""OpenTelemetry spans, metrics, and recursive PII/secret payload redaction."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, cast

from opentelemetry import metrics, trace

from personal_capital._typing import is_obj_list, is_obj_tuple

TRACER_NAME = "personal_capital"
METER_NAME = "personal_capital"

_SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "authorization",
        "code",
        "cookie",
        "cookies",
        "csrf",
        "cvv",
        "devicefingerprint",
        "device_fingerprint",
        "email",
        "idtoken",
        "id_token",
        "passwd",
        "password",
        "phone",
        "phonenumber",
        "pin",
        "secret",
        "set-cookie",
        "ssn",
        "token",
        "username",
        "user_name",
        "x-csrf",
    }
)

_EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN_PATTERN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_PHONE_PATTERN = re.compile(r"(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)")
_BEARER_PATTERN = re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]+")

# Catches compound keys such as `newPassword` and `accessToken`.
_SENSITIVE_KEY_SUFFIXES = ("password", "passwd", "secret", "token")

REDACTED_PLACEHOLDER = "***REDACTED***"


def normalize_field_key(key: str) -> str:
    """Normalize a header or JSON key by lowercasing and stripping hyphens and underscores."""
    return key.strip().lower().replace("-", "").replace("_", "")


NORMALIZED_SENSITIVE_KEYS: frozenset[str] = frozenset(
    normalize_field_key(k) for k in _SENSITIVE_KEYS
)

NORMALIZED_SECRET_TOKEN_KEYS: frozenset[str] = NORMALIZED_SENSITIVE_KEYS - frozenset(
    {
        "code",
        "email",
        "phone",
        "phonenumber",
        "username",
    }
)


def redact_secret_tokens_in_text(value: str) -> str:
    """Scrub inline Bearer tokens and SSNs while preserving non-secret contact strings."""
    scrubbed = _SSN_PATTERN.sub("[REDACTED_SSN]", value)
    return _BEARER_PATTERN.sub(r"\1[REDACTED_TOKEN]", scrubbed)


def redact_text(value: str) -> str:
    """Scrub inline emails, SSNs, US phone numbers, and Bearer tokens from free-form text."""
    scrubbed = _EMAIL_PATTERN.sub("[REDACTED_EMAIL]", value)
    scrubbed = _PHONE_PATTERN.sub("[REDACTED_PHONE]", scrubbed)
    return redact_secret_tokens_in_text(scrubbed)


def redact_sensitive(payload: Any, *, _parent_key: str = "") -> Any:
    """Recursively redact secret keys and inline PII patterns for safe telemetry and logs."""
    if isinstance(payload, dict):
        raw_mapping = cast("dict[object, Any]", payload)
        result: dict[Any, Any] = {}
        for raw_key, raw_val in raw_mapping.items():
            key_str = str(raw_key)
            norm = normalize_field_key(key_str)
            is_sensitive = norm in NORMALIZED_SENSITIVE_KEYS or norm.endswith(
                _SENSITIVE_KEY_SUFFIXES
            )
            if is_sensitive and not (norm == "code" and _parent_key == "errors"):
                result[raw_key] = REDACTED_PLACEHOLDER
                continue
            result[raw_key] = redact_sensitive(raw_val, _parent_key=norm)
        return result

    if is_obj_list(payload):
        return [redact_sensitive(item, _parent_key=_parent_key) for item in payload]

    if is_obj_tuple(payload):
        return tuple(redact_sensitive(item, _parent_key=_parent_key) for item in payload)

    if isinstance(payload, str):
        return redact_text(payload)

    return payload


def record_span_error(span: trace.Span, exc: BaseException) -> None:
    """Mark `span` failed with a redacted message.

    Open spans with `record_exception=False, set_status_on_exception=False`: the OpenTelemetry
    defaults would attach the raw exception text and chained traceback.
    """
    message = redact_text(str(exc))
    span.add_event(
        "exception",
        {"exception.type": type(exc).__qualname__, "exception.message": message},
    )
    span.set_status(trace.Status(trace.StatusCode.ERROR, message))


@dataclass(frozen=True, slots=True)
class TelemetryInstruments:
    """OpenTelemetry tracer and metric instruments for personal_capital."""

    tracer: trace.Tracer
    rpc_requests: metrics.Counter
    rpc_duration_ms: metrics.Histogram
    pacing_wait_ms: metrics.Histogram
    circuit_trips: metrics.Counter
    csrf_rotations: metrics.Counter
    session_refreshes: metrics.Counter
    tool_calls: metrics.Counter
    tool_duration_ms: metrics.Histogram


def build_telemetry(
    *,
    tracer_provider: trace.TracerProvider | None = None,
    meter_provider: metrics.MeterProvider | None = None,
) -> TelemetryInstruments:
    """Construct OpenTelemetry instruments bound to the given or global providers."""
    tracer = trace.get_tracer(TRACER_NAME, tracer_provider=tracer_provider)
    meter = metrics.get_meter(METER_NAME, meter_provider=meter_provider)
    return TelemetryInstruments(
        tracer=tracer,
        rpc_requests=meter.create_counter(
            "pc.rpc.requests",
            unit="{request}",
            description="Count of Empower RPC calls processed",
        ),
        rpc_duration_ms=meter.create_histogram(
            "pc.rpc.duration_ms",
            unit="ms",
            description="End-to-end duration of Empower RPC transport execution",
        ),
        pacing_wait_ms=meter.create_histogram(
            "pc.pacing.wait_ms",
            unit="ms",
            description="Deliberate anti-bot pacing delay applied prior to live requests",
        ),
        circuit_trips=meter.create_counter(
            "pc.circuit.trips",
            unit="{trip}",
            description="Count of anti-bot circuit breaker trips",
        ),
        csrf_rotations=meter.create_counter(
            "pc.csrf.rotations",
            unit="{rotation}",
            description="Count of server-initiated spHeader CSRF rotations",
        ),
        session_refreshes=meter.create_counter(
            "pc.session.refreshes",
            unit="{refresh}",
            description="Count of automatic sign-ins after an expired session",
        ),
        tool_calls=meter.create_counter(
            "pc.mcp.tool_calls",
            unit="{call}",
            description="Count of MCP tool calls",
        ),
        tool_duration_ms=meter.create_histogram(
            "pc.mcp.tool_duration_ms",
            unit="ms",
            description="Duration of MCP tool calls, including pacing delays",
        ),
    )
