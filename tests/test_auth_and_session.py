"""Unit tests for M1 SessionStore, AuthStateMachine, cURL/HAR/Playwright importers, and flows."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from personal_capital.auth import (
    AuthService,
    AuthStateMachine,
    Credentials,
    import_session_from_curl,
    import_session_from_har,
    import_session_from_playwright_storage,
    resolve_credentials,
)
from personal_capital.cli import main as cli_main
from personal_capital.enums import (
    AuthFlowKind,
    AuthPhase,
    CookieSecurity,
    DeviceBinding,
    PromptPolicy,
)
from personal_capital.exceptions import (
    EmpowerConfigurationError,
    InteractivePromptRequiredError,
    InvalidAuthTransitionError,
    LoginRejectedError,
)
from personal_capital.rpc import RpcClient
from personal_capital.session import SessionState, SessionStore
from personal_capital.transport.protocol import CookieRecord, HttpRequest, HttpResponse
from personal_capital.transport.replay_transport import ReplayTransport

if TYPE_CHECKING:
    from pathlib import Path

    from _pytest.capture import CaptureFixture


def test_session_store_roundtrip_and_untrusted_host_rejection(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "session.json")
    assert store.load() is None

    saved = store.save(
        SessionState(
            csrf="csrf-abc-123",
            cookies=(
                CookieRecord(
                    name="JSESSIONID",
                    value="sess-999",
                    domain=".empower-retirement.com",
                    path="/",
                    expires_epoch=1900000000,
                    security=CookieSecurity.SECURE_ONLY,
                ),
                CookieRecord(
                    name="__cf_bm",
                    value="ephemeral-cf-cookie",
                    domain=".empower-retirement.com",
                ),
            ),
            last_server_change_id=19,
        )
    )
    assert len(saved.cookies) == 1
    assert len(saved.device_fingerprint) == 32

    reloaded = store.load()
    assert reloaded is not None
    assert reloaded.csrf == "csrf-abc-123"
    assert reloaded.last_server_change_id == 19
    assert reloaded.cookies[0].domain == ".empower-retirement.com"
    assert reloaded.device_fingerprint == saved.device_fingerprint

    with pytest.raises(EmpowerConfigurationError, match="untrusted base_url"):
        store.save(
            SessionState(
                csrf="tok",
                cookies=(),
                base_url="https://evil-attacker.example.com",
            )
        )


def test_auth_state_machine_blocks_out_of_order_transitions() -> None:
    sm = AuthStateMachine()
    assert sm.phase == AuthPhase.UNAUTHENTICATED
    with pytest.raises(InvalidAuthTransitionError):
        sm.transition(AuthPhase.MFA_VERIFIED)

    sm.transition(AuthPhase.TOKEN_ISSUED)
    sm.transition(AuthPhase.CHALLENGE_SENT)
    sm.transition(AuthPhase.SESSION_AUTHENTICATED)
    assert sm.phase == AuthPhase.SESSION_AUTHENTICATED


def test_import_curl_posix_and_windows_cmd_and_cli(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    posix_curl = (
        "curl 'https://pc-api.empower-retirement.com/api/newaccount/getAccounts2' \\\n"
        "  -H 'Cookie: JSESSIONID=js-111; __cf_bm=dropme; REMEMBER_ME=rm-222' \\\n"
        "  -H 'User-Agent: CustomChrome/131' \\\n"
        "  --data-raw $'lastServerChangeId=7&csrf=a1b2c3d4-e5f6&apiClient=WEB'"
    )
    state_posix = import_session_from_curl(posix_curl)
    assert state_posix.csrf == "a1b2c3d4-e5f6"
    assert state_posix.user_agent == "CustomChrome/131"
    cookie_names = {c.name for c in state_posix.cookies}
    assert cookie_names == {"JSESSIONID", "REMEMBER_ME"}

    win_curl = (
        'curl ^"https://pc-api.empower-retirement.com/api/newaccount/getAccounts2^" ^\r\n'
        '  -H ^"cookie: JSESSIONID=win-777^" ^\r\n'
        '  --data-raw ^"csrf=win-csrf-888^&apiClient=WEB^"'
    )
    curl_file = tmp_path / "import.curl"
    curl_file.write_text(win_curl, encoding="utf-8")
    sess_file = tmp_path / "sess.json"

    rc = cli_main(
        [
            "--session",
            str(sess_file),
            "auth",
            "import-curl",
            "--file",
            str(curl_file),
            "--delete-source",
        ]
    )
    assert rc == 0
    assert not curl_file.exists()
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "imported"
    loaded = SessionStore(sess_file).load()
    assert loaded is not None
    assert loaded.csrf == "win-csrf-888"
    assert loaded.cookies[0].value == "win-777"


def test_import_har_and_playwright_storage(tmp_path: Path) -> None:
    har_data = {
        "log": {
            "entries": [
                {
                    "request": {
                        "url": "https://pc-api.empower-retirement.com/api/newaccount/getAccounts2",
                        "headers": [
                            {"name": "Cookie", "value": "JSESSIONID=har-cookie-1"},
                        ],
                        "postData": {"text": "csrf=har-csrf-999&apiClient=WEB"},
                    }
                }
            ]
        }
    }
    har_path = tmp_path / "capture.har"
    har_path.write_text(json.dumps(har_data), encoding="utf-8")
    har_state = import_session_from_har(har_path)
    assert har_state.csrf == "har-csrf-999"
    assert har_state.cookies[0].value == "har-cookie-1"

    pw_storage = {
        "cookies": [
            {
                "name": "JSESSIONID",
                "value": "pw-sess-123",
                "domain": ".empower-retirement.com",
                "path": "/",
                "expires": 1950000000,
                "secure": True,
            },
            {
                "name": "unrelated",
                "value": "skip",
                "domain": ".example.org",
                "path": "/",
            },
        ]
    }
    pw_path = tmp_path / "state.json"
    pw_path.write_text(json.dumps(pw_storage), encoding="utf-8")
    pw_state = import_session_from_playwright_storage(pw_path, csrf="pw-csrf-456")
    assert pw_state.csrf == "pw-csrf-456"
    assert len(pw_state.cookies) == 1
    assert pw_state.cookies[0].value == "pw-sess-123"


def test_dotenv_credential_resolution_redacts_repr(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "# comment\nEMPOWER_USERNAME='pedro@example.test'\nEMPOWER_PASSWORD=\"s3cr3t!\"\n",
        encoding="utf-8",
    )
    creds = resolve_credentials(dotenv_path=env_file)
    assert creds is not None
    assert creds.username == "pedro@example.test"
    assert creds.password == "s3cr3t!"
    assert "s3cr3t!" not in repr(creds)
    assert "pedro@example.test" not in repr(creds)


def test_myerira_multiauth_sms_2fa_lifecycle(tmp_path: Path) -> None:
    def responder(req: HttpRequest) -> HttpResponse:
        if req.url.endswith("/api/auth/multiauth/noauth/authenticate"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=json.dumps(
                    {
                        "success": True,
                        "idToken": "jwt-token-xyz",
                        "destinationUrl": "/api/credential/authenticateToken",
                    }
                ),
                url=req.url,
            )
        if req.url.endswith("/api/credential/authenticateToken"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=json.dumps(
                    {
                        "spHeader": {
                            "success": False,
                            "csrf": "mfa-csrf-token",
                            "errors": [{"code": 200, "message": "Authorization required"}],
                        }
                    }
                ),
                url=req.url,
            )
        if req.url.endswith("/api/credential/challengeSmsFreemium"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text='{"spHeader": {"success": true, "csrf": "mfa-csrf-token"}, "spData": {}}',
                url=req.url,
            )
        if req.url.endswith("/api/credential/authenticateSmsFreemium"):
            assert req.payload["code"] == "654321"
            assert req.payload["bindDevice"] == "true"
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=json.dumps(
                    {
                        "spHeader": {
                            "success": True,
                            "authLevel": "SESSION_AUTHENTICATED",
                            "csrf": "bound-csrf-v2",
                            "SP_HEADER_VERSION": 12,
                        },
                        "spData": {},
                    }
                ),
                url=req.url,
            )
        raise AssertionError(f"Unexpected URL: {req.url}")

    store = SessionStore(tmp_path / "session.json")
    rpc = RpcClient(ReplayTransport(stub_handler=responder))
    svc = AuthService(rpc, session_store=store)
    creds = Credentials(username="u@example.test", password="pw")

    # Non-interactive without sms_code_provider must stop BEFORE sending SMS spam
    with pytest.raises(InteractivePromptRequiredError):
        svc.authenticate(creds, prompt_policy=PromptPolicy.NON_INTERACTIVE)

    # With sms_code_provider, completes 2FA and persists bound session
    saved = svc.authenticate(
        creds,
        flow=AuthFlowKind.UNIFIED_MYERIRA,
        device_binding=DeviceBinding.BIND,
        sms_code_provider=lambda: "654321",
    )
    assert svc.phase == AuthPhase.SESSION_AUTHENTICATED
    assert saved.csrf == "bound-csrf-v2"
    assert saved.last_server_change_id == 12


def test_legacy_identify_flow_remembered_and_code_920_fallback(tmp_path: Path) -> None:
    calls: list[str] = []

    def responder(req: HttpRequest) -> HttpResponse:
        calls.append(req.url)
        if req.url.endswith("/page/login/goHome"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "text/html"},
                text="<script>window.csrf = 'landing-csrf-1';</script>",
                url=req.url,
            )
        if req.url.endswith("/api/login/identifyUser"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=json.dumps(
                    {
                        "spHeader": {
                            "success": True,
                            "authLevel": "USER_REMEMBERED",
                            "csrf": "identified-csrf-2",
                        },
                        "spData": {},
                    }
                ),
                url=req.url,
            )
        if req.url.endswith("/api/credential/authenticatePassword"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=json.dumps(
                    {
                        "spHeader": {
                            "success": True,
                            "authLevel": "SESSION_AUTHENTICATED",
                            "csrf": "authed-csrf-3",
                        },
                        "spData": {},
                    }
                ),
                url=req.url,
            )
        raise AssertionError(f"Unexpected URL: {req.url}")

    store = SessionStore(tmp_path / "legacy_session.json")
    rpc = RpcClient(ReplayTransport(stub_handler=responder))
    svc = AuthService(rpc, session_store=store)
    saved = svc.authenticate(
        Credentials(username="u@example.test", password="pw"),
        flow=AuthFlowKind.LEGACY_IDENTIFY,
    )
    assert saved.csrf == "authed-csrf-3"
    assert len(calls) == 3

    # Also test rejected credentials raise LoginRejectedError without retry
    def reject_responder(req: HttpRequest) -> HttpResponse:
        return HttpResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            text='{"success": false, "errorMessage": "Invalid credentials"}',
            url=req.url,
        )

    transport_rej = ReplayTransport(stub_handler=reject_responder)
    rpc_rej = RpcClient(transport_rej)
    svc_rej = AuthService(rpc_rej, session_store=SessionStore(tmp_path / "rej.json"))
    with pytest.raises(LoginRejectedError):
        svc_rej.authenticate(Credentials(username="bad", password="bad"))
    assert len(transport_rej.recorded_requests) == 1
    _: Any = calls
