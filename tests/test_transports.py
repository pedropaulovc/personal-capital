"""Unit tests for CurlCffiTransport (hermetic localhost server) and PlaywrightFetchTransport."""

from __future__ import annotations

import json
import sys
import threading
import types
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import TYPE_CHECKING, Any

import pytest

from personal_capital.enums import (
    BrowserChannel,
    CassetteMode,
    CookieIsolation,
    CookieSecurity,
    HttpMethod,
    PacingProfile,
    PacingSafetyGate,
    PayloadEncoding,
)
from personal_capital.exceptions import EmpowerNetworkError
from personal_capital.pacing import PacingController
from personal_capital.rpc import RpcClient
from personal_capital.transport.curl_cffi_transport import CurlCffiTransport
from personal_capital.transport.playwright_transport import PlaywrightFetchTransport
from personal_capital.transport.protocol import CookieRecord, HttpRequest, HttpResponse
from personal_capital.transport.replay_transport import ReplayTransport

if TYPE_CHECKING:
    from pathlib import Path

    from _pytest.monkeypatch import MonkeyPatch


class _LocalTestHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:
        assert self.headers.get("Origin") is None
        probe = self.headers.get("X-Custom-Probe") or ""
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Echo-Probe", probe)
        self.send_header("Set-Cookie", "JSESSIONID=unauth-landing-cookie; Path=/")
        self.end_headers()
        self.wfile.write(b"<html><script>window.csrf = 'abc-123';</script></html>")

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        payload = {
            "origin": self.headers.get("Origin"),
            "referer": self.headers.get("Referer"),
            "cookie": self.headers.get("Cookie"),
            "body": body,
        }
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(payload).encode("utf-8"))


def test_curl_cffi_transport_headers_cookies_and_isolated_get() -> None:
    server = HTTPServer(("127.0.0.1", 0), _LocalTestHandler)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    transport = CurlCffiTransport()
    try:
        transport.import_cookies(
            (
                CookieRecord(
                    name="JSESSIONID",
                    value="authenticated-session-xyz",
                    domain="127.0.0.1",
                    path="/",
                    expires_epoch=1999999999,
                    security=CookieSecurity.ANY_SCHEME,
                ),
            )
        )

        # Isolated GET (including via ReplayTransport -> CurlCffiTransport) must preserve JSESSIONID
        wrapped = ReplayTransport(mode=CassetteMode.PASSTHROUGH, inner=transport)
        wrapped_rpc = RpcClient(
            wrapped,
            base_url=f"http://127.0.0.1:{port}",
            pacing=PacingController(
                PacingProfile.OFF,
                safety_gate=PacingSafetyGate.ALLOW_UNPACED_LIVE_OVERRIDE,
            ),
        )
        landing = wrapped_rpc.fetch_landing_page("/page/login/goHome")
        assert "window.csrf" in landing.text
        assert wrapped.recorded_requests[-1].cookie_isolation == (
            CookieIsolation.ISOLATED_IF_AUTHENTICATED
        )
        exported = transport.export_cookies()
        assert len(exported) == 1
        assert exported[0].value == "authenticated-session-xyz"
        assert exported[0].expires_epoch == 1999999999

        # Direct fetch_isolated_get forwards custom headers without mutating main cookie jar
        isolated_resp = transport.fetch_isolated_get(
            f"http://127.0.0.1:{port}/page/login/goHome",
            headers={"X-Custom-Probe": "probe-42"},
        )
        assert isolated_resp.header("X-Echo-Probe") == "probe-42"

        # POST carries Origin, Referer, and preserved JSESSIONID
        resp = transport.send(
            HttpRequest(
                method=HttpMethod.POST,
                url=f"http://127.0.0.1:{port}/api/newaccount/getAccounts2",
                payload={"csrf": "tok-1", "apiClient": "WEB"},
                encoding=PayloadEncoding.FORM_URLENCODED,
            )
        )
        echoed = json.loads(resp.text)
        assert echoed["origin"] == "https://ira.empower-retirement.com"
        assert echoed["referer"] == "https://ira.empower-retirement.com/"
        assert "JSESSIONID=authenticated-session-xyz" in (echoed["cookie"] or "")
        assert "csrf=tok-1" in echoed["body"]
    finally:
        transport.close()
        server.shutdown()
        server.server_close()


class _FakePlaywrightContext:
    def __init__(self) -> None:
        self._cookies: list[dict[str, Any]] = []

    def cookies(self) -> list[dict[str, Any]]:
        return list(self._cookies)

    def clear_cookies(self, *, domain: str | None = None) -> None:
        if domain is None:
            self._cookies.clear()
            return
        self._cookies = [c for c in self._cookies if c.get("domain") != domain]

    def add_cookies(self, items: list[dict[str, Any]]) -> None:
        self._cookies.extend(items)


class _FakePlaywrightPage:
    def __init__(self) -> None:
        self.context = _FakePlaywrightContext()
        self.last_eval_args: dict[str, Any] = {}

    def evaluate(self, script: str, args: dict[str, Any]) -> dict[str, Any]:
        assert "fetch(" in script
        self.last_eval_args = args
        return {
            "statusCode": 200,
            "headers": {"content-type": "application/json"},
            "text": '{"spHeader": {"success": true}, "spData": {"ok": 1}}',
            "url": args["url"],
        }


def test_playwright_fetch_transport_and_raw_json_rpc() -> None:
    fake_page = _FakePlaywrightPage()
    pw_transport = PlaywrightFetchTransport(page=fake_page)
    pw_transport.import_cookies(
        (
            CookieRecord(
                name="JSESSIONID",
                value="pw-cookie-1",
                domain=".empower-retirement.com",
                path="/",
                expires_epoch=1900000000,
                security=CookieSecurity.SECURE_ONLY,
            ),
        )
    )
    exported = pw_transport.export_cookies()
    assert len(exported) == 1
    assert exported[0].name == "JSESSIONID"

    resp = pw_transport.send(
        HttpRequest(
            method=HttpMethod.POST,
            url="https://pc-api.empower-retirement.com/api/login/querySession",
            payload={"csrf": "abc"},
            encoding=PayloadEncoding.FORM_URLENCODED,
        )
    )
    assert resp.status_code == 200
    assert fake_page.last_eval_args["body"] == "csrf=abc"
    assert fake_page.last_eval_args["credentialsMode"] == "include"

    # Authenticated Empower cookie triggers credentialsMode="omit" on isolated landing GET
    pw_transport.send(
        HttpRequest(
            method=HttpMethod.GET,
            url="https://pc-api.empower-retirement.com/page/login/goHome",
            encoding=PayloadEncoding.EMPTY,
            cookie_isolation=CookieIsolation.ISOLATED_IF_AUTHENTICATED,
        )
    )
    assert fake_page.last_eval_args["credentialsMode"] == "omit"

    # Empty import_cookies / clear_cookies clears Empower cookies without touching third-party ones
    fake_page.context.add_cookies(
        [{"name": "other", "value": "keep", "domain": ".other.example", "path": "/"}]
    )
    pw_transport.import_cookies(())
    remaining = pw_transport.export_cookies()
    assert [c.name for c in remaining] == ["other"]

    # Unauthenticated context (even with Empower non-session bootstrap cookies like cf_clearance)
    # uses credentialsMode="include" so Set-Cookie: JSESSIONID is accepted on landing GET
    fake_page.context.add_cookies(
        [
            {
                "name": "cf_clearance",
                "value": "bootstrap-token",
                "domain": ".empower-retirement.com",
                "path": "/",
            }
        ]
    )
    pw_transport.send(
        HttpRequest(
            method=HttpMethod.GET,
            url="https://pc-api.empower-retirement.com/page/login/goHome",
            encoding=PayloadEncoding.EMPTY,
            cookie_isolation=CookieIsolation.ISOLATED_IF_AUTHENTICATED,
        )
    )
    assert fake_page.last_eval_args["credentialsMode"] == "include"

    # Localhost JSESSIONID also isolates custom/localhost landing GETs
    fake_page.context.add_cookies(
        [{"name": "JSESSIONID", "value": "local-sid", "domain": "127.0.0.1", "path": "/"}]
    )
    pw_transport.send(
        HttpRequest(
            method=HttpMethod.GET,
            url="http://127.0.0.1:8080/page/login/goHome",
            encoding=PayloadEncoding.EMPTY,
            cookie_isolation=CookieIsolation.ISOLATED_IF_AUTHENTICATED,
        )
    )
    assert fake_page.last_eval_args["credentialsMode"] == "omit"

    # Disconnected context throwing in cookies() is wrapped in EmpowerNetworkError
    def _raise_closed() -> list[dict[str, Any]]:
        raise RuntimeError("Target page, context or browser has been closed")

    fake_page.context.cookies = _raise_closed  # type: ignore[method-assign]
    with pytest.raises(EmpowerNetworkError, match="Target page"):
        pw_transport.send(
            HttpRequest(
                method=HttpMethod.GET,
                url="https://pc-api.empower-retirement.com/page/login/goHome",
                encoding=PayloadEncoding.EMPTY,
                cookie_isolation=CookieIsolation.ISOLATED_IF_AUTHENTICATED,
            )
        )
    pw_transport.close()

    # Unopened PlaywrightFetchTransport.clear_cookies() must be a safe no-op (no browser launch)
    unopened = PlaywrightFetchTransport()
    unopened.clear_cookies()

    # Also test RpcClient.call_raw_json, fetch_landing_page, and set_base_url
    rpc = RpcClient(
        ReplayTransport(
            stub_handler=lambda req: (
                HttpResponse(
                    status_code=200,
                    headers={"Content-Type": "text/html"},
                    text="<html><script>window.csrf = 'csrf-landing';</script></html>",
                    url=req.url,
                )
                if req.method == HttpMethod.GET
                else HttpResponse(
                    status_code=200,
                    headers={"Content-Type": "application/json"},
                    text='{"success": true, "idToken": "jwt-123"}',
                    url=req.url,
                )
            )
        )
    )
    landing_resp = rpc.fetch_landing_page()
    assert "csrf-landing" in landing_resp.text
    auth_json = rpc.call_raw_json(
        "/auth/multiauth/noauth/authenticate",
        {"userName": "u@example.com", "accu": "MYERIRA"},
    )
    assert auth_json["idToken"] == "jwt-123"

    curl_tr = CurlCffiTransport(frontend_origin="https://custom.empower-retirement.com")
    try:
        live_rpc = RpcClient(curl_tr)
        # Default base_url preserves custom frontend_origin
        assert curl_tr.frontend_origin == "https://custom.empower-retirement.com"
        live_rpc.set_base_url("https://home.personalcapital.com")
        assert live_rpc.base_url == "https://home.personalcapital.com"
        assert curl_tr.frontend_origin == "https://home.personalcapital.com"
        curl_tr.set_user_agent("CustomUA/1.0")
        assert curl_tr.user_agent == "CustomUA/1.0"
        curl_tr.clear_cookies()
    finally:
        curl_tr.close()


def test_playwright_fetch_transport_stealth_launch_options(
    tmp_path: Path,
    monkeypatch: MonkeyPatch,
) -> None:
    recorded_launches: list[tuple[str, dict[str, Any]]] = []

    class _FakePage:
        def __init__(self, ctx: Any) -> None:
            self.context = ctx
            self.url = "https://ira.empower-retirement.com/"

        def goto(self, url: str, *, wait_until: str) -> None:
            assert wait_until == "domcontentloaded"

        def evaluate(self, script: str, args: dict[str, Any]) -> dict[str, Any]:
            return {"statusCode": 200, "headers": {}, "text": "{}", "url": args["url"]}

    class _FakeCtx:
        def __init__(self) -> None:
            self.pages = [_FakePage(self)]
            self.closed = False

        def new_page(self) -> _FakePage:
            pg = _FakePage(self)
            self.pages.append(pg)
            return pg

        def cookies(self) -> list[dict[str, Any]]:
            return []

        def close(self) -> None:
            self.closed = True

    class _FakeBrowser:
        def __init__(self) -> None:
            self.contexts: list[_FakeCtx] = []
            self.closed = False

        def new_context(self, **kwargs: Any) -> _FakeCtx:
            recorded_launches.append(("new_context", dict(kwargs)))
            return _FakeCtx()

        def close(self) -> None:
            self.closed = True

    class _FakeChromium:
        def launch_persistent_context(self, **kwargs: Any) -> _FakeCtx:
            recorded_launches.append(("persistent", dict(kwargs)))
            if kwargs.get("channel") == "chrome":
                raise RuntimeError("Chromium distribution 'chrome' is not found at /opt/chrome")
            return _FakeCtx()

        def launch(self, **kwargs: Any) -> _FakeBrowser:
            recorded_launches.append(("ephemeral", dict(kwargs)))
            return _FakeBrowser()

        def connect_over_cdp(self, url: str) -> _FakeBrowser:
            recorded_launches.append(("cdp", {"url": url}))
            return _FakeBrowser()

    class _FakePw:
        def __init__(self) -> None:
            self.chromium = _FakeChromium()

        def start(self) -> _FakePw:
            return self

        def stop(self) -> None:
            return None

    fake_sync_api = types.ModuleType("playwright.sync_api")
    fake_sync_api.sync_playwright = lambda: _FakePw()  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_sync_api)

    # Persistent profile falls back from missing chrome -> msedge with stealth flags
    persistent_tr = PlaywrightFetchTransport(user_data_dir=tmp_path / "prof")
    persistent_tr.send(
        HttpRequest(
            method=HttpMethod.GET,
            url="https://ira.empower-retirement.com/",
            encoding=PayloadEncoding.EMPTY,
        )
    )
    persistent_tr.close()
    assert [entry[1].get("channel") for entry in recorded_launches] == ["chrome", "msedge"]
    assert recorded_launches[-1][1]["no_viewport"] is True
    assert recorded_launches[-1][1]["ignore_default_args"] == ["--enable-automation"]
    assert recorded_launches[-1][1]["args"] == ["--disable-blink-features=AutomationControlled"]

    # Ephemeral launch with explicit CHROMIUM channel passes stealth flags + no_viewport=True
    recorded_launches.clear()
    ephemeral_tr = PlaywrightFetchTransport(channel=BrowserChannel.CHROMIUM)
    ephemeral_tr.send(
        HttpRequest(
            method=HttpMethod.GET,
            url="https://ira.empower-retirement.com/",
            encoding=PayloadEncoding.EMPTY,
        )
    )
    ephemeral_tr.close()
    assert recorded_launches[0][0] == "ephemeral"
    assert "channel" not in recorded_launches[0][1]
    assert recorded_launches[0][1]["ignore_default_args"] == ["--enable-automation"]
    assert recorded_launches[0][1]["args"] == ["--disable-blink-features=AutomationControlled"]
    assert recorded_launches[1] == ("new_context", {"no_viewport": True})

    # CDP connect with empty browser.contexts also passes no_viewport=True
    recorded_launches.clear()
    cdp_tr = PlaywrightFetchTransport(cdp_url="http://localhost:9222")
    cdp_tr.send(
        HttpRequest(
            method=HttpMethod.GET,
            url="https://ira.empower-retirement.com/",
            encoding=PayloadEncoding.EMPTY,
        )
    )
    cdp_tr.close()
    assert recorded_launches[0] == ("cdp", {"url": "http://localhost:9222"})
    assert recorded_launches[1] == ("new_context", {"no_viewport": True})
