"""Unit tests for CurlCffiTransport (hermetic localhost server) and PlaywrightFetchTransport."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

from personal_capital.enums import CookieSecurity, HttpMethod, PayloadEncoding
from personal_capital.rpc import RpcClient
from personal_capital.transport.curl_cffi_transport import CurlCffiTransport
from personal_capital.transport.playwright_transport import PlaywrightFetchTransport
from personal_capital.transport.protocol import CookieRecord, HttpRequest, HttpResponse
from personal_capital.transport.replay_transport import ReplayTransport


class _LocalTestHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:
        assert self.headers.get("Origin") is None
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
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

        # Isolated GET must NOT overwrite the active authenticated JSESSIONID or lose expires_epoch
        landing = transport.fetch_isolated_get(f"http://127.0.0.1:{port}/page/login/goHome")
        assert "window.csrf" in landing.text
        exported = transport.export_cookies()
        assert len(exported) == 1
        assert exported[0].value == "authenticated-session-xyz"
        assert exported[0].expires_epoch == 1999999999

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

    def clear_cookies(self) -> None:
        self._cookies.clear()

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
    pw_transport.close()

    # Also test RpcClient.call_raw_json (used by MYERIRA multiauth)
    rpc = RpcClient(
        ReplayTransport(
            stub_handler=lambda req: HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text='{"success": true, "idToken": "jwt-123"}',
                url=req.url,
            )
        )
    )
    auth_json = rpc.call_raw_json(
        "/auth/multiauth/noauth/authenticate",
        {"userName": "u@example.com", "accu": "MYERIRA"},
    )
    assert auth_json["idToken"] == "jwt-123"
