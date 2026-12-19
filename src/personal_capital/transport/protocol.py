"""Protocol, value objects, and wire encoding helpers for HTTP transports."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import urlencode

from personal_capital._typing import (
    empty_any_dict,
    empty_str_dict,
    is_obj_list,
    is_obj_tuple,
    is_str_dict,
)
from personal_capital.enums import (
    CookieIsolation,
    CookieSecurity,
    HttpMethod,
    PayloadEncoding,
    ResponseOrigin,
    TransportKind,
)


def serialize_form_value(value: Any) -> str:
    """Serialize a form field value using Java/JS wire conventions (`true`/`false`, JSON lists)."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if is_str_dict(value) or is_obj_list(value) or is_obj_tuple(value):
        return json.dumps(value, separators=(",", ":"), default=str)
    return str(value)


def encode_form_urlencoded(payload: dict[str, Any]) -> str:
    """Encode a non-empty payload dict into an application/x-www-form-urlencoded body string."""
    pairs = [(str(k), serialize_form_value(v)) for k, v in payload.items() if v is not None]
    return urlencode(pairs)


@dataclass(frozen=True, slots=True)
class CookieRecord:
    """RFC6265 cookie preserving domain, path, expiration, and TLS scope."""

    name: str
    value: str
    domain: str = ""
    path: str = "/"
    expires_epoch: int | None = None
    security: CookieSecurity = CookieSecurity.SECURE_ONLY


@dataclass(frozen=True, slots=True)
class HttpRequest:
    """Transport-agnostic HTTP request envelope."""

    method: HttpMethod
    url: str
    headers: dict[str, str] = field(default_factory=empty_str_dict)
    payload: dict[str, Any] = field(default_factory=empty_any_dict)
    encoding: PayloadEncoding = PayloadEncoding.FORM_URLENCODED
    cookie_isolation: CookieIsolation = CookieIsolation.SHARED_JAR
    timeout_seconds: float = 30.0


@dataclass(frozen=True, slots=True)
class HttpResponse:
    """Transport-agnostic HTTP response envelope."""

    status_code: int
    headers: dict[str, str]
    text: str
    url: str
    origin: ResponseOrigin = ResponseOrigin.LIVE_NETWORK

    def header(self, name: str) -> str | None:
        """Case-insensitive header lookup."""
        target = name.lower()
        for key, value in self.headers.items():
            if key.lower() == target:
                return value
        return None


class HttpTransport(Protocol):
    """Pluggable HTTP transport interface."""

    @property
    def kind(self) -> TransportKind: ...

    def send(self, request: HttpRequest) -> HttpResponse: ...

    def export_cookies(self) -> tuple[CookieRecord, ...]: ...

    def import_cookies(self, cookies: tuple[CookieRecord, ...]) -> None: ...

    def clear_cookies(self) -> None: ...

    def close(self) -> None: ...
