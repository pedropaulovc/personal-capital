"""Tests for automatic session refresh, MCP tool logging, and OTLP export from `pc`."""

from __future__ import annotations

import http.server
import json
import logging
import os
import subprocess
import sys
import threading
from typing import TYPE_CHECKING, Any

import anyio
import pytest

import personal_capital.mcp_server as mcp_mod
from personal_capital import EmpowerClient
from personal_capital.auth import Credentials
from personal_capital.enums import MutationPolicy, PromptPolicy, SessionRefreshStatus
from personal_capital.exceptions import EmpowerNetworkError, SessionExpiredError
from personal_capital.session import SessionState, SessionStore
from personal_capital.transport.protocol import CookieRecord, HttpRequest, HttpResponse
from personal_capital.transport.replay_transport import ReplayTransport

if TYPE_CHECKING:
    from pathlib import Path

USER = "owner@example.com"
CREDENTIALS = Credentials(username=USER, password="hunter2")


class FakeEmpower:
    """Server whose saved session has expired; a sign-in issues the `fresh` CSRF token."""

    def __init__(self, *, sign_in: str = "accepted") -> None:
        self.sign_in = sign_in
        self.paths: list[str] = []
        self.sign_in_cookies: list[str] = []
        self.transport = ReplayTransport(stub_handler=self.respond)

    def count(self, path: str) -> int:
        return self.paths.count(path)

    def respond(self, req: HttpRequest) -> HttpResponse:
        path = req.url.split("/api", 1)[1]
        self.paths.append(path)
        body: dict[str, Any]
        if path == "/auth/multiauth/noauth/authenticate":
            self.sign_in_cookies = [c.name for c in self.transport.export_cookies()]
            if self.sign_in == "offline":
                raise EmpowerNetworkError("connection reset", url=req.url)
            body = {"success": self.sign_in != "refused", "idToken": "tok", "errorMessage": "no"}
        elif path == "/credential/authenticateToken":
            level = "USER_IDENTIFIED" if self.sign_in == "sms" else "SESSION_AUTHENTICATED"
            body = {"spHeader": {"success": True, "authLevel": level, "csrf": "fresh"}}
        elif req.payload.get("csrf") == "fresh":
            header = {"success": True, "authLevel": "SESSION_AUTHENTICATED", "username": USER}
            body = {"spHeader": header, "spData": {"echo": dict(req.payload)}}
        else:
            errors = [{"code": 201, "message": "Session not authenticated"}]
            header = {"success": False, "authLevel": "NONE", "errors": errors}
            body = {"spHeader": header}
        return HttpResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            text=json.dumps(body),
            url=req.url,
        )


def _saved_store(tmp_path: Path, *, username_hint: str = USER) -> SessionStore:
    store = SessionStore(tmp_path / "session.json")
    store.save(
        SessionState(
            csrf="stale",
            cookies=(
                CookieRecord(name="JSESSIONID", value="old", domain=".empower-retirement.com"),
                CookieRecord(name="PMData", value="device", domain=".empower-retirement.com"),
            ),
            username_hint=username_hint,
        )
    )
    return store


def _client(
    server: FakeEmpower,
    store: SessionStore,
    *,
    credentials: Credentials | None = CREDENTIALS,
    policy: MutationPolicy = MutationPolicy.READ_ONLY,
) -> EmpowerClient:
    client = EmpowerClient(server.transport, session_store=store, mutation_policy=policy)
    client.auth.restore_cached_session()
    client.auth.enable_session_refresh(credentials)
    return client


def test_expired_read_and_write_sign_in_once_and_retry_with_new_csrf(tmp_path: Path) -> None:
    server = FakeEmpower()
    store = _saved_store(tmp_path)
    client = _client(server, store, policy=MutationPolicy.LIVE_WRITE)

    env = client.raw_call("/transactiontag/createTag", {"tagName": "x"})

    assert env.data["echo"]["csrf"] == "fresh"
    assert env.data["echo"]["tagName"] == "x"
    assert server.count("/transactiontag/createTag") == 2
    assert server.sign_in_cookies == ["PMData"]
    saved = store.load()
    assert saved is not None
    assert saved.csrf == "fresh"

    client.raw_call("/newaccount/getAccounts2")
    assert server.count("/auth/multiauth/noauth/authenticate") == 1


def test_keepalive_refreshes_expired_session(tmp_path: Path) -> None:
    server = FakeEmpower()
    client = _client(server, _saved_store(tmp_path))
    assert client.auth.keepalive().header.auth_level == "SESSION_AUTHENTICATED"
    assert server.count("/auth/multiauth/noauth/authenticate") == 1


def test_redirect_to_sign_in_page_does_not_block_other_requests(tmp_path: Path) -> None:
    server = FakeEmpower()
    store = _saved_store(tmp_path)
    store.save(SessionState(csrf="fresh", cookies=(), username_hint=USER))
    answer = server.respond

    def _redirecting(req: HttpRequest) -> HttpResponse:
        response = answer(req)
        if "getClassifiedHoldings" not in req.url:
            return response
        return HttpResponse(
            status_code=200,
            headers={"Content-Type": "text/html;charset=UTF-8"},
            text="<!doctype html><html></html>",
            url="https://pc-api.empower-retirement.com/page/login/goHome",
        )

    server.transport = ReplayTransport(stub_handler=_redirecting)
    client = _client(server, store)

    with pytest.raises(SessionExpiredError, match="sign-in page"):
        client.raw_call("/invest/getClassifiedHoldings")

    assert server.count("/auth/multiauth/noauth/authenticate") == 0
    assert client.raw_call("/newaccount/getAccounts2").data["echo"]["csrf"] == "fresh"


def test_session_saved_by_another_process_is_reused_without_sign_in(tmp_path: Path) -> None:
    server = FakeEmpower()
    store = _saved_store(tmp_path)
    client = _client(server, store)
    store.save(SessionState(csrf="fresh", cookies=(), username_hint=USER))

    client.raw_call("/newaccount/getAccounts2")

    assert server.count("/auth/multiauth/noauth/authenticate") == 0


@pytest.mark.parametrize("sign_in", ["refused", "sms"])
def test_refused_sign_in_is_not_repeated_until_a_new_session_is_saved(
    tmp_path: Path, sign_in: str
) -> None:
    server = FakeEmpower(sign_in=sign_in)
    store = _saved_store(tmp_path)

    for _ in range(3):
        client = _client(server, store)
        with pytest.raises(SessionExpiredError, match="pc auth browser"):
            client.raw_call("/newaccount/getAccounts2")
        client.auth.persist_if_rotated()

    assert server.count("/auth/multiauth/noauth/authenticate") == 1
    assert server.count("/credential/challengeSmsFreemium") == 0
    saved = store.load()
    assert saved is not None
    assert saved.csrf == "stale"
    assert saved.refresh_status == SessionRefreshStatus.BLOCKED

    server.sign_in = "accepted"
    _saved_store(tmp_path)
    _client(server, store).raw_call("/newaccount/getAccounts2")
    assert server.count("/auth/multiauth/noauth/authenticate") == 2


def test_cookies_set_by_a_login_redirect_do_not_lift_the_refusal(tmp_path: Path) -> None:
    server = FakeEmpower(sign_in="refused")
    store = _saved_store(tmp_path)
    answer = server.respond

    def _redirecting(req: HttpRequest) -> HttpResponse:
        response = answer(req)
        if "/invest/getHoldings" not in req.url:
            return response
        cookie = CookieRecord(
            name="AWSALB", value=str(len(server.paths)), domain=".empower-retirement.com"
        )
        server.transport.import_cookies((cookie,))
        return HttpResponse(
            status_code=200,
            headers={"Content-Type": "text/html"},
            text="<html></html>",
            url="https://pc-api.empower-retirement.com/page/login/goHome",
        )

    server.transport = ReplayTransport(stub_handler=_redirecting)

    for _ in range(4):
        client = _client(server, store)
        with pytest.raises(SessionExpiredError):
            client.raw_call("/invest/getHoldings")
        client.auth.persist_if_rotated()

    assert server.count("/auth/multiauth/noauth/authenticate") == 1


def test_server_reported_name_does_not_replace_the_login_id(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "session.json")
    store.save(SessionState(csrf="fresh", cookies=(), username_hint="login-id"))
    server = FakeEmpower()
    client = _client(server, store)
    client.raw_call("/newaccount/getAccounts2")
    client.auth.query_session()
    client.auth.persist_if_rotated()
    saved = store.load()
    assert saved is not None
    assert saved.username_hint == "login-id"

    client.auth.authenticate(Credentials(username="login-id", password="hunter2"))
    assert server.count("/auth/multiauth/noauth/authenticate") == 0


def test_network_failure_during_sign_in_stays_retryable(tmp_path: Path) -> None:
    server = FakeEmpower(sign_in="offline")
    client = _client(server, _saved_store(tmp_path))
    with pytest.raises(EmpowerNetworkError):
        client.raw_call("/newaccount/getAccounts2")
    client.auth.persist_if_rotated()

    server.sign_in = "accepted"
    assert client.raw_call("/newaccount/getAccounts2").data["echo"]["csrf"] == "fresh"


def test_ctrl_c_at_sms_prompt_keeps_the_saved_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _interrupt() -> str:
        raise KeyboardInterrupt

    server = FakeEmpower(sign_in="sms")
    store = _saved_store(tmp_path)
    client = _client(server, store)
    client.auth.enable_session_refresh(CREDENTIALS, prompt_policy=PromptPolicy.INTERACTIVE)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("personal_capital.auth.flows._prompt_sms_code_stderr", _interrupt)
    before = store.load()

    with pytest.raises(KeyboardInterrupt):
        client.raw_call("/newaccount/getAccounts2")
    client.auth.persist_if_rotated()

    assert server.count("/credential/challengeSmsFreemium") == 1
    assert store.load() == before


@pytest.mark.parametrize("endpoint", ["http://host:99999", "http://host:abc", "http://[::1"])
def test_malformed_otlp_endpoint_does_not_break_pc(endpoint: str) -> None:
    done = subprocess.run(
        [sys.executable, "-m", "personal_capital.cli", "routes", "--domain", "tags"],
        env={**os.environ, "OTEL_EXPORTER_OTLP_ENDPOINT": endpoint},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    assert done.stderr == ""


@pytest.mark.parametrize(
    ("username_hint", "credentials", "reason"),
    [
        ("someone.else@example.com", CREDENTIALS, "not the account"),
        ("", CREDENTIALS, "is unknown"),
        (USER, None, "are not set"),
    ],
)
def test_refresh_never_signs_in_to_another_account_or_without_credentials(
    tmp_path: Path, username_hint: str, credentials: Credentials | None, reason: str
) -> None:
    server = FakeEmpower()
    store = _saved_store(tmp_path, username_hint=username_hint)
    client = _client(server, store, credentials=credentials)
    with pytest.raises(SessionExpiredError, match=reason):
        client.raw_call("/newaccount/getAccounts2")
    assert server.paths == ["/newaccount/getAccounts2"]


def test_imported_session_learns_its_username_from_live_traffic(tmp_path: Path) -> None:
    server = FakeEmpower()
    store = SessionStore(tmp_path / "session.json")
    store.save(SessionState(csrf="fresh", cookies=()))
    client = _client(server, store)
    client.raw_call("/newaccount/getAccounts2")
    client.auth.persist_if_rotated()
    saved = store.load()
    assert saved is not None
    assert saved.username_hint == USER


def test_mcp_tool_call_refreshes_session_and_logs_redacted_arguments(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    server = FakeEmpower()

    class _StubbedClient(EmpowerClient):
        def __init__(self, **kwargs: Any) -> None:
            super().__init__(server.transport, **kwargs)

    monkeypatch.setattr(mcp_mod, "EmpowerClient", _StubbedClient)
    monkeypatch.setenv("EMPOWER_USERNAME", USER)
    monkeypatch.setenv("EMPOWER_PASSWORD", "hunter2")
    mcp = mcp_mod.create_mcp_server(
        session_path=_saved_store(tmp_path).path, circuit_state_path=tmp_path / "cb.json"
    )

    def _no_sleep(_seconds: float) -> None:
        return

    monkeypatch.setattr("personal_capital.pacing.time.sleep", _no_sleep)
    caplog.set_level(logging.INFO, logger="personal_capital")

    async def _call() -> None:
        await mcp.call_tool(
            "call_cataloged_rpc",
            {
                "endpoint": "/newaccount/getAccounts2",
                "payload": {
                    "note": "a@b.com\nforged line",
                    "newPassword": "s3cret",
                    "pad": "x" * 900,
                },
            },
        )

    anyio.run(_call)

    messages = [r.getMessage() for r in caplog.records]
    started = next(m for m in messages if m.startswith("tool call_cataloged_rpc started"))
    assert "/newaccount/getAccounts2" in started
    assert "\n" not in started
    assert len(started) < 700
    assert any(m.startswith("tool call_cataloged_rpc ok in ") for m in messages)
    assert any(m.startswith("session refreshed") for m in messages)
    log = "\n".join(messages)
    for secret in ("a@b.com", "s3cret", "hunter2", USER):
        assert secret not in log


def test_pc_exports_traces_metrics_and_logs_without_touching_its_output(tmp_path: Path) -> None:
    received: dict[str, bytes] = {}

    class _Collector(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers["Content-Length"]))
            received[self.path] = received.get(self.path, b"") + body
            # The local viewer stack may lack a pipeline for a signal; that must stay silent.
            self.send_response(404 if self.path == "/v1/metrics" else 200)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    collector = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Collector)
    threading.Thread(target=collector.serve_forever, daemon=True).start()
    env = {
        **os.environ,
        "OTEL_EXPORTER_OTLP_ENDPOINT": f"http://127.0.0.1:{collector.server_port}",
        "OTEL_EXPORTER_OTLP_COMPRESSION": "none",
        "OTEL_SDK_DISABLED": "false",
    }
    empty = tmp_path / "cassettes"
    empty.mkdir()
    try:
        done = subprocess.run(
            [
                *(sys.executable, "-m", "personal_capital.cli"),
                *("--replay-cassettes", str(empty), "accounts", "list"),
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
    finally:
        collector.shutdown()
        collector.server_close()

    assert done.returncode == 1
    assert done.stdout == ""
    assert done.stderr.count("\n") == 1
    assert done.stderr.startswith("Error: [CassetteMissError]")
    assert b"pc accounts list" in received["/v1/traces"]
    assert b"pc.rpc.call" in received["/v1/traces"]
    assert b"pc.rpc.requests" in received["/v1/metrics"]
    assert b"cassette_miss" in received["/v1/logs"]
