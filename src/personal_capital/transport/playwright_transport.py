"""In-browser HTTP transport executing fetch() inside a real headed Playwright page."""

from __future__ import annotations

import importlib
import json
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode

from personal_capital._typing import is_str_dict
from personal_capital.enums import CookieSecurity, PayloadEncoding, TransportKind
from personal_capital.exceptions import EmpowerConfigurationError, EmpowerNetworkError
from personal_capital.transport.protocol import CookieRecord, HttpRequest, HttpResponse

if TYPE_CHECKING:
    from pathlib import Path

_IN_PAGE_FETCH_JS = """
async (args) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), args.timeoutMs);
    try {
        const init = {
            method: args.method,
            headers: args.headers,
            credentials: 'include',
            cache: 'no-store',
            signal: controller.signal,
        };
        if (args.body !== null) {
            init.body = args.body;
        }
        const resp = await fetch(args.url, init);
        const text = await resp.text();
        const headers = {};
        resp.headers.forEach((value, key) => {
            headers[key] = value;
        });
        return {
            statusCode: resp.status,
            headers: headers,
            text: text,
            url: resp.url || args.url,
        };
    } finally {
        clearTimeout(timer);
    }
}
"""


class PlaywrightFetchTransport:
    """Executes HTTP calls via window.fetch inside a headed Playwright browser context.

    Always runs headed when launching a local browser so the user can observe and
    complete any interactive MFA prompts directly.
    """

    def __init__(
        self,
        *,
        page: Any = None,
        cdp_url: str | None = None,
        user_data_dir: Path | None = None,
        bootstrap_url: str = "https://ira.empower-retirement.com/",
    ) -> None:
        self._playwright: Any = None
        self._browser: Any = None
        self._context: Any = None
        self._owns_context_lifecycle = False
        self._page: Any = page
        self._cdp_url = cdp_url
        self._user_data_dir = user_data_dir
        self._bootstrap_url = bootstrap_url

    @property
    def kind(self) -> TransportKind:
        return TransportKind.PLAYWRIGHT_FETCH

    def _ensure_page(self) -> Any:
        existing: Any = self._page
        if existing is not None:
            return existing

        try:
            sync_api: Any = importlib.import_module("playwright.sync_api")
        except ImportError as exc:
            raise EmpowerConfigurationError(
                "Playwright is not installed. Install optional browser dependencies via "
                "`uv sync --extra browser`."
            ) from exc

        pw: Any = sync_api.sync_playwright().start()
        self._playwright = pw

        if self._cdp_url is not None:
            browser: Any = pw.chromium.connect_over_cdp(self._cdp_url)
            self._browser = browser
            contexts: list[Any] = list(browser.contexts)
            ctx: Any = contexts[0] if contexts else browser.new_context()
            self._context = ctx
            pages: list[Any] = list(ctx.pages)
            page: Any = pages[0] if pages else ctx.new_page()
            self._page = page
            return page

        if self._user_data_dir is not None:
            self._user_data_dir.mkdir(parents=True, exist_ok=True)
            p_ctx: Any = pw.chromium.launch_persistent_context(
                user_data_dir=str(self._user_data_dir),
                headless=False,
            )
            self._context = p_ctx
            self._owns_context_lifecycle = True
            p_pages: list[Any] = list(p_ctx.pages)
            p_page: Any = p_pages[0] if p_pages else p_ctx.new_page()
            p_page.goto(self._bootstrap_url, wait_until="domcontentloaded")
            self._page = p_page
            return p_page

        launched_browser: Any = pw.chromium.launch(headless=False)
        self._browser = launched_browser
        fresh_ctx: Any = launched_browser.new_context()
        self._context = fresh_ctx
        self._owns_context_lifecycle = True
        fresh_page: Any = fresh_ctx.new_page()
        fresh_page.goto(self._bootstrap_url, wait_until="domcontentloaded")
        self._page = fresh_page
        return fresh_page

    def send(self, request: HttpRequest) -> HttpResponse:
        page: Any = self._ensure_page()
        headers = dict(request.headers)
        body_str = _serialize_fetch_body(request, headers)
        try:
            result: Any = page.evaluate(
                _IN_PAGE_FETCH_JS,
                {
                    "url": request.url,
                    "method": request.method.value,
                    "headers": headers,
                    "body": body_str,
                    "timeoutMs": int(request.timeout_seconds * 1000),
                },
            )
        except Exception as exc:
            raise EmpowerNetworkError(
                f"Playwright in-page fetch to {request.url} failed: {exc}",
                url=request.url,
            ) from exc

        raw_headers = result.get("headers")
        resp_headers = (
            {k: str(v) for k, v in raw_headers.items()} if is_str_dict(raw_headers) else {}
        )
        return HttpResponse(
            status_code=int(result["statusCode"]),
            headers=resp_headers,
            text=str(result.get("text", "")),
            url=str(result.get("url", request.url)),
        )

    def export_cookies(self) -> tuple[CookieRecord, ...]:
        page: Any = self._ensure_page()
        ctx: Any = page.context
        raw_cookies: list[dict[str, Any]] = list(ctx.cookies())
        records: list[CookieRecord] = []
        for item in raw_cookies:
            expires_raw = item.get("expires")
            expires_val = (
                int(expires_raw)
                if isinstance(expires_raw, (int, float)) and expires_raw > 0
                else None
            )
            security = (
                CookieSecurity.SECURE_ONLY
                if item.get("secure", True)
                else CookieSecurity.ANY_SCHEME
            )
            records.append(
                CookieRecord(
                    name=str(item.get("name", "")),
                    value=str(item.get("value", "")),
                    domain=str(item.get("domain", "")),
                    path=str(item.get("path", "/")),
                    expires_epoch=expires_val,
                    security=security,
                )
            )
        return tuple(records)

    def import_cookies(self, cookies: tuple[CookieRecord, ...]) -> None:
        page: Any = self._ensure_page()
        ctx: Any = page.context
        ctx.clear_cookies()
        formatted: list[dict[str, Any]] = []
        for record in cookies:
            if not record.domain:
                continue
            entry: dict[str, Any] = {
                "name": record.name,
                "value": record.value,
                "domain": record.domain,
                "path": record.path,
                "secure": record.security == CookieSecurity.SECURE_ONLY,
            }
            if record.expires_epoch is not None:
                entry["expires"] = record.expires_epoch
            formatted.append(entry)
        if formatted:
            ctx.add_cookies(formatted)

    def close(self) -> None:
        if self._owns_context_lifecycle and self._context is not None:
            self._context.close()
        if self._owns_context_lifecycle and self._browser is not None:
            self._browser.close()
        if self._playwright is not None:
            self._playwright.stop()
        self._page = None
        self._context = None
        self._browser = None
        self._playwright = None


def _serialize_fetch_body(request: HttpRequest, headers: dict[str, str]) -> str | None:
    if request.encoding == PayloadEncoding.EMPTY or not request.payload:
        return None
    if request.encoding == PayloadEncoding.JSON:
        headers.setdefault("Content-Type", "application/json; charset=UTF-8")
        return json.dumps(request.payload)
    headers.setdefault("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
    pairs = [(str(k), str(v)) for k, v in request.payload.items() if v is not None]
    return urlencode(pairs)
