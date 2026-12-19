"""Unit tests for M1 SessionStore, AuthStateMachine, cURL/HAR/Playwright importers, and flows."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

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
    CloudflareChallengeError,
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


def test_session_store_roundtrip_null_guards_and_untrusted_host_rejection(tmp_path: Path) -> None:
    sess_path = tmp_path / "session.json"
    store = SessionStore(sess_path)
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
    first_fp = saved.device_fingerprint

    # Re-saving an imported session with empty fingerprint preserves existing fingerprint
    resaved = store.save(SessionState(csrf="csrf-2", cookies=saved.cookies))
    assert resaved.device_fingerprint == first_fp

    reloaded = store.load()
    assert reloaded is not None
    assert reloaded.csrf == "csrf-2"
    assert reloaded.cookies[0].domain == ".empower-retirement.com"
    assert reloaded.device_fingerprint == first_fp

    # Corrupted JSON with null fields & bool ints does not coerce null -> "None"
    sess_path.write_text(
        json.dumps(
            {
                "version": 1,
                "csrf": "c1",
                "user_agent": None,
                "device_fingerprint": None,
                "last_server_change_id": True,
                "saved_at_epoch": float("nan"),
                "cookies": [{"name": None, "value": "x"}, {"name": "SID", "value": None}],
            }
        ),
        encoding="utf-8",
    )
    null_loaded = store.load()
    assert null_loaded is not None
    assert null_loaded.user_agent != "None"
    assert null_loaded.device_fingerprint != "None"
    assert null_loaded.last_server_change_id == -1
    assert len(null_loaded.cookies) == 1
    assert null_loaded.cookies[0].value == ""

    # Invalid UTF-8 returns None cleanly
    sess_path.write_bytes(b"\xff\xfe\x00\x81")
    assert store.load() is None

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


def test_import_curl_escaped_quotes_host_derivation_and_cli_no_subcommand(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    # Missing `pc auth` subcommand must return 1 (not SystemExit(0))
    assert cli_main(["auth"]) == 1
    capsys.readouterr()

    # Escaped double quotes with apostrophe + legacy personalcapital.com host + -e referer flag
    escaped_curl = (
        'curl "https://home.personalcapital.com/api/newaccount/getAccounts2" \\\n'
        '  -e "https://unrelated.example.com/ref" \\\n'
        '  -H "sec-ch-ua: \\"Not\'A;Brand\\";v=\\"99\\"" \\\n'
        '  -H "Cookie: JSESSIONID=js-111; __cf_bm=dropme; REMEMBER_ME=rm-222" \\\n'
        '  -H "User-Agent: CustomChrome/131" \\\n'
        '  --data-raw "{\\"note\\":\\"user\'s\\",\\"csrf\\":\\"a1b2c3d4-e5f6\\"}"'
    )
    state_posix = import_session_from_curl(escaped_curl)
    assert state_posix.csrf == "a1b2c3d4-e5f6"
    assert state_posix.user_agent == "CustomChrome/131"
    assert state_posix.base_url == "https://home.personalcapital.com"
    assert all(c.domain == ".personalcapital.com" for c in state_posix.cookies)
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


def test_import_har_params_and_strict_domain_filtering(tmp_path: Path) -> None:
    har_data = {
        "log": {
            "entries": [
                {
                    "request": {
                        "url": "https://home.personalcapital.com/api/newaccount/getAccounts2",
                        "headers": [
                            {"name": "Cookie", "value": "JSESSIONID=har-cookie-1"},
                        ],
                        "postData": {
                            "params": [{"name": "csrf", "value": "har-param-csrf-999"}],
                        },
                    }
                },
                {
                    # Spoofed query string must be ignored
                    "request": {
                        "url": "https://evil.example.com/track?next=empower-retirement.com/api/x",
                        "headers": [{"name": "Cookie", "value": "JSESSIONID=evil"}],
                        "postData": {"text": "csrf=evil"},
                    }
                },
            ]
        }
    }
    har_path = tmp_path / "capture.har"
    har_path.write_text(json.dumps(har_data), encoding="utf-8")
    har_state = import_session_from_har(har_path)
    assert har_state.csrf == "har-param-csrf-999"
    assert har_state.base_url == "https://home.personalcapital.com"
    assert har_state.cookies[0].domain == ".personalcapital.com"

    pw_storage = {
        "cookies": [
            {
                "name": "JSESSIONID",
                "value": "pw-sess-123",
                "domain": ".EMPOWER-RETIREMENT.COM",
                "path": "/",
                "expires": 1950000000,
                "secure": True,
            },
            {
                # Substring impostor domain must NOT match
                "name": "spoof",
                "value": "bad",
                "domain": "empower.example.com",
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


def test_myerira_full_destination_url_and_tty_precheck(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    challenge_calls = 0

    def responder(req: HttpRequest) -> HttpResponse:
        nonlocal challenge_calls
        if req.url.endswith("/api/auth/multiauth/noauth/authenticate"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=json.dumps(
                    {
                        "success": True,
                        "idToken": "jwt-token-xyz",
                        # Full URL returned by server must normalize cleanly
                        "destinationUrl": (
                            "https://pc-api.empower-retirement.com/api/credential/"
                            "authenticateToken?flow=mfa"
                        ),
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
            challenge_calls += 1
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

    # Even under PromptPolicy.INTERACTIVE, non-TTY stdin must stop BEFORE sending SMS
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    with pytest.raises(InteractivePromptRequiredError):
        svc.authenticate(creds, prompt_policy=PromptPolicy.INTERACTIVE)
    assert challenge_calls == 0

    # With sms_code_provider, completes 2FA and persists bound session
    saved = svc.authenticate(
        creds,
        flow=AuthFlowKind.UNIFIED_MYERIRA,
        device_binding=DeviceBinding.BIND,
        sms_code_provider=lambda: "654321",
    )
    assert challenge_calls == 1
    assert svc.phase == AuthPhase.SESSION_AUTHENTICATED
    assert saved.csrf == "bound-csrf-v2"
    assert saved.last_server_change_id == 12


def test_query_session_auth_level_user_agent_preservation_and_code_920_fallback(
    tmp_path: Path,
) -> None:
    store = SessionStore(tmp_path / "legacy_session.json")
    # Pre-seed an expired cached session with a custom User-Agent
    store.save(
        SessionState(
            csrf="stale-cached-csrf",
            cookies=(
                CookieRecord(name="JSESSIONID", value="stale", domain=".empower-retirement.com"),
            ),
            user_agent="ImportedBrowserUA/131.0",
        )
    )

    observed_bind_device: list[str] = []

    def responder(req: HttpRequest) -> HttpResponse:
        if req.url.endswith("/api/login/querySession"):
            # success=True with authLevel="NONE" must be treated as expired!
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text='{"spHeader": {"success": true, "authLevel": "NONE"}, "spData": {}}',
                url=req.url,
            )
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
            observed_bind_device.append(str(req.payload["bindDevice"]))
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

    rpc = RpcClient(ReplayTransport(stub_handler=responder))
    svc = AuthService(rpc, session_store=store)
    saved = svc.authenticate(
        Credentials(username="u@example.test", password="pw"),
        flow=AuthFlowKind.LEGACY_IDENTIFY,
        device_binding=DeviceBinding.EPHEMERAL,
    )
    assert saved.csrf == "authed-csrf-3"
    assert saved.user_agent == "ImportedBrowserUA/131.0"
    assert observed_bind_device == ["false"]

    # Explicit Code 920 migration fallback test (legacy identifyUser -> MYERIRA)
    def migration_responder(req: HttpRequest) -> HttpResponse:
        if req.url.endswith("/page/login/goHome"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "text/html"},
                text="<script>window.csrf = 'old-csrf';</script>",
                url=req.url,
            )
        if req.url.endswith("/api/login/identifyUser"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=json.dumps(
                    {
                        "spHeader": {
                            "success": False,
                            "errors": [{"code": 920, "message": "User has migrated"}],
                        }
                    }
                ),
                url=req.url,
            )
        if req.url.endswith("/api/auth/multiauth/noauth/authenticate"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text='{"success": true, "idToken": "migrated-jwt"}',
                url=req.url,
            )
        if req.url.endswith("/api/credential/authenticateToken"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=json.dumps(
                    {
                        "spHeader": {
                            "success": True,
                            "authLevel": "SESSION_AUTHENTICATED",
                            "csrf": "migrated-csrf",
                        }
                    }
                ),
                url=req.url,
            )
        raise AssertionError(f"Unexpected URL: {req.url}")

    mig_svc = AuthService(
        RpcClient(ReplayTransport(stub_handler=migration_responder)),
        session_store=SessionStore(tmp_path / "mig.json"),
    )
    mig_saved = mig_svc.authenticate(
        Credentials(username="m@example.test", password="pw"),
        flow=AuthFlowKind.LEGACY_IDENTIFY,
    )
    assert mig_saved.csrf == "migrated-csrf"

    # Landing HTML Cloudflare challenge without cf-mitigated header trips circuit breaker
    cf_svc = AuthService(
        RpcClient(
            ReplayTransport(
                stub_handler=lambda req: HttpResponse(
                    status_code=503,
                    headers={"Content-Type": "text/html"},
                    text="<html><title>Just a moment...</title></html>",
                    url=req.url,
                )
            )
        ),
        session_store=SessionStore(tmp_path / "cf.json"),
    )
    with pytest.raises(CloudflareChallengeError):
        cf_svc.authenticate(
            Credentials(username="c@example.test", password="pw"),
            flow=AuthFlowKind.LEGACY_IDENTIFY,
        )

    # Rejected credentials -> restore_cached_session() must recover cleanly from REJECTED
    rej_store = SessionStore(tmp_path / "rej.json")
    rej_store.save(
        SessionState(
            csrf="valid-disk-csrf",
            cookies=(
                CookieRecord(name="JSESSIONID", value="ok", domain=".empower-retirement.com"),
            ),
        )
    )
    transport_rej = ReplayTransport(
        stub_handler=lambda req: HttpResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            text='{"success": false, "errorMessage": "Invalid credentials"}',
            url=req.url,
        )
    )
    svc_rej = AuthService(RpcClient(transport_rej), session_store=rej_store)
    with pytest.raises(LoginRejectedError):
        svc_rej.start_login(Credentials(username="bad", password="bad"))
    assert svc_rej.phase == AuthPhase.REJECTED
    restored_after_reject = svc_rej.restore_cached_session()
    assert restored_after_reject is not None
    assert svc_rej.phase == AuthPhase.SESSION_AUTHENTICATED
