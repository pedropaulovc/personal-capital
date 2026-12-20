"""Chrome TLS/HTTP2 impersonating HTTP transport powered by curl_cffi."""

from __future__ import annotations

import http.cookiejar
from typing import Any, cast

from curl_cffi import requests as curl_requests

from personal_capital.enums import (
    CookieIsolation,
    CookieSecurity,
    HttpMethod,
    PayloadEncoding,
    TransportKind,
)
from personal_capital.exceptions import EmpowerNetworkError
from personal_capital.transport.protocol import (
    CookieRecord,
    HttpRequest,
    HttpResponse,
    encode_form_urlencoded,
)

DEFAULT_FRONTEND_ORIGIN = "https://ira.empower-retirement.com"
DEFAULT_API_BASE_URL = "https://pc-api.empower-retirement.com"
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)


def _create_curl_session(impersonate: str) -> Any:
    factory = cast("Any", curl_requests.Session)
    return factory(impersonate=impersonate)


def _build_stdlib_cookie(record: CookieRecord) -> http.cookiejar.Cookie:
    domain = record.domain or "pc-api.empower-retirement.com"
    domain_specified = bool(record.domain)
    domain_initial_dot = domain.startswith(".")
    is_secure = record.security == CookieSecurity.SECURE_ONLY
    return http.cookiejar.Cookie(
        version=0,
        name=record.name,
        value=record.value,
        port=None,
        port_specified=False,
        domain=domain,
        domain_specified=domain_specified,
        domain_initial_dot=domain_initial_dot,
        path=record.path or "/",
        path_specified=True,
        secure=is_secure,
        expires=record.expires_epoch,
        discard=record.expires_epoch is None,
        comment=None,
        comment_url=None,
        rest={},
        rfc2109=False,
    )


class CurlCffiTransport:
    """Browser-impersonating transport matching modern Chrome JA3/JA4 TLS & HTTP/2 fingerprints."""

    def __init__(
        self,
        *,
        impersonate: str = "chrome",
        frontend_origin: str = DEFAULT_FRONTEND_ORIGIN,
        user_agent: str = DEFAULT_USER_AGENT,
    ) -> None:
        self._impersonate = impersonate
        self._frontend_origin = frontend_origin.rstrip("/")
        self._user_agent = user_agent
        self._session: Any = _create_curl_session(self._impersonate)
        self._session.headers.update(self._default_headers())

    @property
    def kind(self) -> TransportKind:
        return TransportKind.CURL_CFFI

    @property
    def frontend_origin(self) -> str:
        return self._frontend_origin

    def set_frontend_origin(self, frontend_origin: str) -> None:
        self._frontend_origin = frontend_origin.rstrip("/")
        self._session.headers.update(self._default_headers())

    @property
    def user_agent(self) -> str:
        return self._user_agent

    def set_user_agent(self, user_agent: str) -> None:
        self._user_agent = user_agent
        self._session.headers.update(self._default_headers())

    def _default_headers(self) -> dict[str, str]:
        return {
            "User-Agent": self._user_agent,
            "Accept": "application/json, text/javascript, */*; q=0.01",
            "Accept-Language": "en-US,en;q=0.9",
            "Referer": f"{self._frontend_origin}/",
        }

    def send(self, request: HttpRequest) -> HttpResponse:
        if (
            request.method == HttpMethod.GET
            and request.cookie_isolation == CookieIsolation.ISOLATED_IF_AUTHENTICATED
        ):
            return self.fetch_isolated_get(
                request.url,
                headers=request.headers,
                timeout_seconds=request.timeout_seconds,
            )
        merged_headers = dict(request.headers)
        if request.method == HttpMethod.POST:
            merged_headers.setdefault("Origin", self._frontend_origin)
        body_kwargs = _encode_body(request)
        if request.encoding == PayloadEncoding.FORM_URLENCODED:
            merged_headers.setdefault(
                "Content-Type",
                "application/x-www-form-urlencoded; charset=UTF-8",
            )
        if request.encoding == PayloadEncoding.JSON:
            merged_headers.setdefault("Content-Type", "application/json; charset=UTF-8")

        try:
            raw_resp: Any = self._session.request(
                method=request.method.value,
                url=request.url,
                headers=merged_headers,
                timeout=request.timeout_seconds,
                **body_kwargs,
            )
        except Exception as exc:
            raise EmpowerNetworkError(
                f"Transport request to {request.url} failed: {exc}",
                url=request.url,
            ) from exc

        raw_headers: dict[Any, Any] = dict(raw_resp.headers)
        resp_headers = {str(k): str(v) for k, v in raw_headers.items()}
        return HttpResponse(
            status_code=int(raw_resp.status_code),
            headers=resp_headers,
            text=str(raw_resp.text),
            url=str(raw_resp.url),
        )

    def fetch_isolated_get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout_seconds: float = 30.0,
    ) -> HttpResponse:
        """Fetch a landing page in a throwaway session if cookies are present.

        Prevents unauthenticated landing-page Set-Cookie headers from clobbering an
        already-authenticated JSESSIONID cookie in the active jar.
        """
        req_headers = dict(headers) if headers else {}
        existing_cookies = self.export_cookies()
        has_session_cookie = any(c.name.upper() == "JSESSIONID" for c in existing_cookies)
        if not has_session_cookie:
            return self.send(
                HttpRequest(
                    method=HttpMethod.GET,
                    url=url,
                    headers=req_headers,
                    encoding=PayloadEncoding.EMPTY,
                    timeout_seconds=timeout_seconds,
                )
            )

        temp_session: Any = _create_curl_session(self._impersonate)
        try:
            temp_session.headers.update(self._default_headers())
            try:
                raw_resp: Any = temp_session.get(
                    url,
                    headers=req_headers or None,
                    timeout=timeout_seconds,
                )
            except Exception as exc:
                raise EmpowerNetworkError(
                    f"Isolated GET to {url} failed: {exc}",
                    url=url,
                ) from exc
            raw_headers: dict[Any, Any] = dict(raw_resp.headers)
            return HttpResponse(
                status_code=int(raw_resp.status_code),
                headers={str(k): str(v) for k, v in raw_headers.items()},
                text=str(raw_resp.text),
                url=str(raw_resp.url),
            )
        finally:
            temp_session.close()

    def export_cookies(self) -> tuple[CookieRecord, ...]:
        records: list[CookieRecord] = []
        jar: list[Any] = list(self._session.cookies.jar)
        for cookie in jar:
            expires_val = (
                int(cookie.expires)
                if cookie.expires is not None and not isinstance(cookie.expires, bool)
                else None
            )
            security = CookieSecurity.SECURE_ONLY if cookie.secure else CookieSecurity.ANY_SCHEME
            records.append(
                CookieRecord(
                    name=str(cookie.name),
                    value=str(cookie.value or ""),
                    domain=str(cookie.domain or ""),
                    path=str(cookie.path or "/"),
                    expires_epoch=expires_val,
                    security=security,
                )
            )
        return tuple(records)

    def import_cookies(self, cookies: tuple[CookieRecord, ...]) -> None:
        """Replace the active cookie jar cleanly while preserving RFC6265 expires_epoch."""
        self._session.cookies.clear()
        jar: Any = self._session.cookies.jar
        for record in cookies:
            jar.set_cookie(_build_stdlib_cookie(record))

    def clear_cookies(self) -> None:
        """Clear all cookies from the active cookie jar."""
        self._session.cookies.clear()

    def close(self) -> None:
        self._session.close()


def _encode_body(request: HttpRequest) -> dict[str, Any]:
    if request.encoding == PayloadEncoding.EMPTY or not request.payload:
        return {}
    if request.encoding == PayloadEncoding.JSON:
        return {"json": request.payload}
    return {"data": encode_form_urlencoded(request.payload)}
