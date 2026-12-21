"""In-browser HTTP transport executing fetch() inside a real headed Playwright page."""

from __future__ import annotations

import contextlib
import importlib
import json
import math
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from personal_capital._typing import is_str_dict
from personal_capital.enums import (
    BrowserChannel,
    ContextOwnership,
    CookieIsolation,
    CookieSecurity,
    HttpMethod,
    PayloadEncoding,
    TransportKind,
)
from personal_capital.exceptions import EmpowerConfigurationError, EmpowerNetworkError
from personal_capital.transport.protocol import (
    CookieRecord,
    HttpRequest,
    HttpResponse,
    encode_form_urlencoded,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

_IN_PAGE_FETCH_JS = """
async (args) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), args.timeoutMs);
    try {
        const init = {
            method: args.method,
            headers: args.headers,
            credentials: args.credentialsMode,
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


STEALTH_CHROMIUM_ARGS: tuple[str, ...] = ("--disable-blink-features=AutomationControlled",)
STEALTH_IGNORED_DEFAULT_ARGS: tuple[str, ...] = ("--enable-automation",)
_AUTO_CHANNEL_CANDIDATES: tuple[str | None, ...] = ("chrome", "msedge", None)
_MISSING_CHANNEL_MARKERS: tuple[str, ...] = (
    "chromium distribution",
    "is not found at",
    "executable doesn't exist",
    "not installed",
)


def _is_missing_browser_channel_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    return any(marker in msg for marker in _MISSING_CHANNEL_MARKERS)


def _resolve_channel_candidates(channel: BrowserChannel | str) -> tuple[str | None, ...]:
    try:
        normalized = BrowserChannel(channel)
    except ValueError as exc:
        valid = ", ".join(c.value for c in BrowserChannel)
        raise EmpowerConfigurationError(
            f"Invalid browser channel {channel!r}; expected one of: {valid}."
        ) from exc
    if normalized == BrowserChannel.AUTO:
        return _AUTO_CHANNEL_CANDIDATES
    if normalized == BrowserChannel.CHROMIUM:
        return (None,)
    return (normalized.value,)


def _launch_with_channel_fallback(
    *,
    channel: BrowserChannel | str,
    launcher: Callable[[str | None, BrowserChannel], Any],
) -> tuple[Any, BrowserChannel]:
    candidates = _resolve_channel_candidates(channel)
    prior_failures: list[str] = []
    for candidate in candidates[:-1]:
        resolved = BrowserChannel(candidate) if candidate is not None else BrowserChannel.CHROMIUM
        try:
            return launcher(candidate, resolved), resolved
        except Exception as exc:
            if candidate is not None and _is_missing_browser_channel_error(exc):
                prior_failures.append(f"{candidate}: {exc}")
                continue
            raise

    final_candidate = candidates[-1]
    final_resolved = (
        BrowserChannel(final_candidate) if final_candidate is not None else BrowserChannel.CHROMIUM
    )
    try:
        return launcher(final_candidate, final_resolved), final_resolved
    except Exception as exc:
        if not prior_failures:
            raise
        summary = "; ".join(prior_failures)
        raise RuntimeError(
            f"All browser launch candidates failed (prior attempts: {summary}; "
            f"{final_resolved.value}: {exc})"
        ) from exc


def launch_headed_chromium_persistent_context(
    chromium: Any,
    *,
    user_data_dir: Path | Callable[[BrowserChannel], Path],
    channel: BrowserChannel | str = BrowserChannel.AUTO,
) -> tuple[Any, BrowserChannel]:
    """Launch a headed persistent Chromium context with stealth flags and channel fallback."""

    def _launch_one(candidate: str | None, resolved: BrowserChannel) -> Any:
        target_dir = user_data_dir(resolved) if callable(user_data_dir) else user_data_dir
        launch_kwargs: dict[str, Any] = {
            "user_data_dir": str(target_dir),
            "headless": False,
            "no_viewport": True,
            "ignore_default_args": list(STEALTH_IGNORED_DEFAULT_ARGS),
            "args": list(STEALTH_CHROMIUM_ARGS),
        }
        if candidate is not None:
            launch_kwargs["channel"] = candidate
        return chromium.launch_persistent_context(**launch_kwargs)

    return _launch_with_channel_fallback(channel=channel, launcher=_launch_one)


def launch_headed_chromium_browser(
    chromium: Any,
    *,
    channel: BrowserChannel | str = BrowserChannel.AUTO,
) -> tuple[Any, BrowserChannel]:
    """Launch a headed Chromium browser with stealth flags and system channel fallback."""

    def _launch_one(candidate: str | None, _resolved: BrowserChannel) -> Any:
        launch_kwargs: dict[str, Any] = {
            "headless": False,
            "ignore_default_args": list(STEALTH_IGNORED_DEFAULT_ARGS),
            "args": list(STEALTH_CHROMIUM_ARGS),
        }
        if candidate is not None:
            launch_kwargs["channel"] = candidate
        return chromium.launch(**launch_kwargs)

    return _launch_with_channel_fallback(channel=channel, launcher=_launch_one)


def _same_origin(page_url: str, target_url: str) -> bool:
    p1 = urlparse(page_url)
    p2 = urlparse(target_url)
    if not p1.scheme or not p1.netloc:
        return False
    return p1.scheme.lower() == p2.scheme.lower() and p1.netloc.lower() == p2.netloc.lower()


def _empower_site_family(host: str) -> str | None:
    clean = host.strip().lstrip(".").lower()
    if clean == "empower-retirement.com" or clean.endswith(".empower-retirement.com"):
        return "empower-retirement.com"
    if clean == "personalcapital.com" or clean.endswith(".personalcapital.com"):
        return "personalcapital.com"
    return None


def _extract_empower_cookie_domains(ctx: Any) -> set[str]:
    empower_domains: set[str] = set()
    raw_cookies: list[dict[str, Any]] = list(ctx.cookies())
    for item in raw_cookies:
        dom = str(item.get("domain") or "")
        if _empower_site_family(dom) is not None:
            empower_domains.add(dom)
    return empower_domains


def _resolve_fetch_credentials_mode(ctx: Any, request: HttpRequest) -> str:
    if (
        request.method != HttpMethod.GET
        or request.cookie_isolation != CookieIsolation.ISOLATED_IF_AUTHENTICATED
    ):
        return "include"

    target_host = (urlparse(request.url).hostname or "").strip().lower().lstrip(".")
    if not target_host:
        return "include"

    raw_cookies: list[dict[str, Any]] = list(ctx.cookies())
    for item in raw_cookies:
        name = str(item.get("name") or "").strip().upper()
        if name != "JSESSIONID":
            continue
        value = str(item.get("value") or "").strip()
        if not value:
            continue
        dom = str(item.get("domain") or "").strip().lstrip(".").lower()
        if dom and (target_host == dom or target_host.endswith(f".{dom}")):
            return "omit"
    return "include"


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
        channel: BrowserChannel = BrowserChannel.AUTO,
    ) -> None:
        self._playwright: Any = None
        self._browser: Any = None
        self._context: Any = None
        self._browser_ownership = ContextOwnership.BORROWED
        self._context_ownership = ContextOwnership.BORROWED
        self._page_ownership = ContextOwnership.BORROWED
        self._page: Any = page
        self._cdp_url = cdp_url
        self._user_data_dir = user_data_dir
        self._bootstrap_url = bootstrap_url
        self._channel = channel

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

        try:
            pw: Any = sync_api.sync_playwright().start()
            self._playwright = pw

            if self._cdp_url is not None:
                browser: Any = pw.chromium.connect_over_cdp(self._cdp_url)
                self._browser = browser
                self._browser_ownership = ContextOwnership.BORROWED
                contexts: list[Any] = list(browser.contexts)
                if contexts:
                    ctx: Any = contexts[0]
                    self._context_ownership = ContextOwnership.BORROWED
                else:
                    ctx = browser.new_context(no_viewport=True)
                    self._context_ownership = ContextOwnership.OWNED
                self._context = ctx

                matched_page: Any = None
                for candidate in list(ctx.pages):
                    cand_url = str(getattr(candidate, "url", "") or "")
                    if _same_origin(cand_url, self._bootstrap_url):
                        matched_page = candidate
                        self._page_ownership = ContextOwnership.BORROWED
                        break

                if matched_page is None:
                    matched_page = ctx.new_page()
                    self._page = matched_page
                    self._page_ownership = ContextOwnership.OWNED
                    matched_page.goto(self._bootstrap_url, wait_until="domcontentloaded")
                    return matched_page

                self._page = matched_page
                return matched_page

            if self._user_data_dir is not None:
                self._user_data_dir.mkdir(parents=True, exist_ok=True)
                p_ctx, _resolved_channel = launch_headed_chromium_persistent_context(
                    pw.chromium,
                    user_data_dir=self._user_data_dir,
                    channel=self._channel,
                )
                self._context = p_ctx
                self._context_ownership = ContextOwnership.OWNED
                p_pages: list[Any] = list(p_ctx.pages)
                p_page: Any = p_pages[0] if p_pages else p_ctx.new_page()
                self._page = p_page
                p_page.goto(self._bootstrap_url, wait_until="domcontentloaded")
                return p_page

            launched_browser, _resolved_channel = launch_headed_chromium_browser(
                pw.chromium,
                channel=self._channel,
            )
            self._browser = launched_browser
            self._browser_ownership = ContextOwnership.OWNED
            fresh_ctx: Any = launched_browser.new_context(no_viewport=True)
            self._context = fresh_ctx
            self._context_ownership = ContextOwnership.OWNED
            fresh_page: Any = fresh_ctx.new_page()
            self._page = fresh_page
            fresh_page.goto(self._bootstrap_url, wait_until="domcontentloaded")
            return fresh_page
        except BaseException:
            self.close()
            raise

    def send(self, request: HttpRequest) -> HttpResponse:
        page: Any = self._ensure_page()
        headers = dict(request.headers)
        body_str = _serialize_fetch_body(request, headers)
        try:
            credentials_mode = _resolve_fetch_credentials_mode(page.context, request)
            result: Any = page.evaluate(
                _IN_PAGE_FETCH_JS,
                {
                    "url": request.url,
                    "method": request.method.value,
                    "headers": headers,
                    "body": body_str,
                    "credentialsMode": credentials_mode,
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
                if isinstance(expires_raw, (int, float))
                and not isinstance(expires_raw, bool)
                and math.isfinite(expires_raw)
                and expires_raw > 0
                else None
            )
            security = (
                CookieSecurity.ANY_SCHEME
                if item.get("secure") is False
                else CookieSecurity.SECURE_ONLY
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
        if not cookies:
            self.clear_cookies()
            return
        page: Any = self._ensure_page()
        ctx: Any = page.context
        target_domains = _extract_empower_cookie_domains(ctx) | {
            record.domain for record in cookies if record.domain
        }
        for dom in target_domains:
            ctx.clear_cookies(domain=dom)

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

    def clear_cookies(self) -> None:
        """Clear Empower cookies from an active browser context without launching one."""
        ctx: Any = self._page.context if self._page is not None else self._context
        if ctx is None:
            return
        empower_domains = _extract_empower_cookie_domains(ctx)
        if not empower_domains:
            return
        for dom in empower_domains:
            ctx.clear_cookies(domain=dom)

    def close(self) -> None:
        page, self._page = self._page, None
        ctx, self._context = self._context, None
        browser, self._browser = self._browser, None
        pw, self._playwright = self._playwright, None
        pg_own, self._page_ownership = self._page_ownership, ContextOwnership.BORROWED
        ctx_own, self._context_ownership = self._context_ownership, ContextOwnership.BORROWED
        br_own, self._browser_ownership = self._browser_ownership, ContextOwnership.BORROWED
        try:
            if (
                pg_own == ContextOwnership.OWNED
                and ctx_own == ContextOwnership.BORROWED
                and page is not None
            ):
                with contextlib.suppress(Exception):
                    page.close()
        finally:
            try:
                if ctx_own == ContextOwnership.OWNED and ctx is not None:
                    ctx.close()
            finally:
                try:
                    if br_own == ContextOwnership.OWNED and browser is not None:
                        browser.close()
                finally:
                    if pw is not None:
                        pw.stop()


def _serialize_fetch_body(request: HttpRequest, headers: dict[str, str]) -> str | None:
    if request.encoding == PayloadEncoding.EMPTY or not request.payload:
        return None
    if request.encoding == PayloadEncoding.JSON:
        headers.setdefault("Content-Type", "application/json; charset=UTF-8")
        return json.dumps(request.payload)
    headers.setdefault("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
    return encode_form_urlencoded(request.payload)
