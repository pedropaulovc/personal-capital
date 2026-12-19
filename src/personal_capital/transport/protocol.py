"""Protocol and value objects for HTTP transports."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from personal_capital._typing import empty_any_dict, empty_str_dict
from personal_capital.enums import CookieSecurity, HttpMethod, PayloadEncoding, TransportKind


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
    timeout_seconds: float = 30.0


@dataclass(frozen=True, slots=True)
class HttpResponse:
    """Transport-agnostic HTTP response envelope."""

    status_code: int
    headers: dict[str, str]
    text: str
    url: str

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

    def close(self) -> None: ...
