"""Unit tests for M1 SessionStore, AuthStateMachine, cURL/HAR/Playwright importers, and flows."""

from __future__ import annotations

import json
import sys
import types
from typing import TYPE_CHECKING, Any, ClassVar

import pytest

from personal_capital.auth import (
    AuthService,
    AuthStateMachine,
    Credentials,
    bootstrap_session_via_headed_playwright,
    import_session_from_curl,
    import_session_from_har,
    import_session_from_playwright_storage,
    is_trusted_empower_domain,
    resolve_credentials,
)
from personal_capital.auth.importers import is_dashboard_url
from personal_capital.circuit_breaker import CircuitBreaker, write_private_atomic
from personal_capital.cli import main as cli_main
from personal_capital.enums import (
    AuthFlowKind,
    AuthPhase,
    BrowserChannel,
    CircuitState,
    CircuitTripReason,
    CookieSecurity,
    DeviceBinding,
    PromptPolicy,
)
from personal_capital.exceptions import (
    CloudflareChallengeError,
    EmpowerAuthError,
    EmpowerConfigurationError,
    InteractivePromptRequiredError,
    InvalidAuthTransitionError,
    LoginRejectedError,
    SessionExpiredError,
    TwoFactorRequiredError,
)
from personal_capital.rpc import RpcClient
from personal_capital.session import SessionState, SessionStore
from personal_capital.transport.curl_cffi_transport import CurlCffiTransport
from personal_capital.transport.protocol import CookieRecord, HttpRequest, HttpResponse
from personal_capital.transport.replay_transport import ReplayTransport

if TYPE_CHECKING:
    from pathlib import Path

    from _pytest.capture import CaptureFixture
    from _pytest.monkeypatch import MonkeyPatch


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


def test_dotenv_credential_resolution_redacts_repr(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    for name in ("EMPOWER_USERNAME", "EMPOWER_EMAIL", "EMPOWER_PASSWORD"):
        monkeypatch.delenv(name, raising=False)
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
            assert req.payload.get("requestSrc") == "empower_browser"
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


def test_session_store_edge_cases_and_recovery_over_bad_file(
    tmp_path: Path,
    monkeypatch: MonkeyPatch,
) -> None:
    sess_path = tmp_path / "session.json"
    store = SessionStore(sess_path)

    # Boolean version (`true == 1` in Python) must be rejected
    write_private_atomic(
        sess_path,
        json.dumps({"version": True, "csrf": "tok", "cookies": []}),
    )
    assert store.load() is None

    # Huge integer saved_at_epoch (> 1e308) must not raise OverflowError
    write_private_atomic(
        sess_path,
        json.dumps(
            {
                "version": 1,
                "csrf": "tok",
                "cookies": [],
                "saved_at_epoch": 10**400,
            }
        ),
    )
    huge_loaded = store.load()
    assert huge_loaded is not None
    assert huge_loaded.saved_at_epoch == 0.0

    # Untrusted base_url on disk raises on explicit load(), YET save() can overwrite & repair it
    write_private_atomic(
        sess_path,
        json.dumps(
            {
                "version": 1,
                "csrf": "tok",
                "cookies": [],
                "base_url": "https://evil.example.com",
            }
        ),
    )
    with pytest.raises(EmpowerConfigurationError):
        store.load()

    repaired = store.save(
        SessionState(
            csrf="repaired-csrf",
            cookies=(
                CookieRecord(name="JSESSIONID", value="ok", domain=" .EMPOWER-RETIREMENT.COM "),
                CookieRecord(name="cf_clearance", value="drop", domain=".empower-retirement.com"),
                CookieRecord(name="gh_sess", value="drop", domain=".github.com"),
            ),
            saved_at_epoch=float("inf"),
        )
    )
    assert repaired.csrf == "repaired-csrf"
    assert len(repaired.cookies) == 1
    assert repaired.cookies[0].domain == ".empower-retirement.com"
    assert repaired.saved_at_epoch < float("inf")
    assert store.load() is not None

    # Simulate POSIX world-readable file permissions (0644) -> load() raises, save() recovers
    def _always_insecure(_path: Path) -> bool:
        return True

    monkeypatch.setattr("personal_capital.session.has_insecure_posix_permissions", _always_insecure)
    with pytest.raises(EmpowerConfigurationError, match="world/group-readable"):
        store.load()
    recovered = store.save(SessionState(csrf="recovered-csrf", cookies=()))
    assert recovered.csrf == "recovered-csrf"


def test_domain_validation_origin_derivation_and_dashboard_urls(tmp_path: Path) -> None:
    assert is_trusted_empower_domain("ira.empower-retirement.com")
    assert is_trusted_empower_domain(".empower-retirement.com")
    assert is_trusted_empower_domain("home.personalcapital.com")
    assert not is_trusted_empower_domain("evil.com/.empower-retirement.com")
    assert not is_trusted_empower_domain("attacker@foo.empower-retirement.com")
    assert not is_trusted_empower_domain("bad..empower-retirement.com")
    assert not is_trusted_empower_domain("-bad.empower-retirement.com")

    assert is_dashboard_url("https://ira.empower-retirement.com/dashboard/#/user/home")
    assert is_dashboard_url("https://ira.empower-retirement.com/participant/#/dashboard")
    assert is_dashboard_url("https://home.personalcapital.com/page/login/app#/dashboard/home")
    assert not is_dashboard_url("https://ira.empower-retirement.com/dashboard-login")
    assert not is_dashboard_url(
        "https://ira.empower-retirement.com/participant/?redirect=/dashboard"
    )

    # Foreign cURL URL (with or without scheme) and URL-less cURL must be rejected
    with pytest.raises(EmpowerAuthError, match="trusted Empower"):
        import_session_from_curl(
            "curl 'https://other-site.example.com/api/x' -H 'Cookie: sid=1' -d 'csrf=abc'"
        )
    with pytest.raises(EmpowerAuthError, match="trusted Empower"):
        import_session_from_curl("curl evil.example.com/api/x -H 'Cookie: sid=1' -d 'csrf=abc'")
    with pytest.raises(EmpowerAuthError, match="No target URL"):
        import_session_from_curl("curl -H 'Cookie: sid=1' -d 'csrf=abc'")

    # Single-line Windows caret cURL with flag preceding URL
    win_flagged = import_session_from_curl(
        'curl -X POST ^"https://pc-api.empower-retirement.com/api/newaccount/getAccounts2^" '
        '-H ^"Cookie: JSESSIONID=w1^" -d ^"csrf=w-csrf^"'
    )
    assert win_flagged.csrf == "w-csrf"

    # Corrupt HAR / Playwright JSON raises EmpowerAuthError
    bad_json = tmp_path / "corrupt.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    with pytest.raises(EmpowerAuthError):
        import_session_from_har(bad_json)
    with pytest.raises(EmpowerAuthError):
        import_session_from_playwright_storage(bad_json, csrf="tok")

    # Any trusted personalcapital.com host maps consistently to home.personalcapital.com
    pc_state = import_session_from_curl(
        "curl 'https://app.personalcapital.com/api/newaccount/getAccounts2' "
        "-H 'Cookie: JSESSIONID=pc1' -d 'csrf=pc-csrf'"
    )
    assert pc_state.base_url == "https://home.personalcapital.com"
    assert pc_state.cookies[0].domain == ".personalcapital.com"

    # Playwright storage with .personalcapital.com cookies, huge int / Infinity expires, secure=null
    pw_path = tmp_path / "pc_state.json"
    pw_path.write_text(
        '{"cookies": ['
        '{"name": "JSESSIONID", "value": "pc-pw", "domain": " .PERSONALCAPITAL.COM ", '
        '"path": "/", "expires": Infinity, "secure": null}, '
        f'{{"name": "RM", "value": "2", "domain": ".personalcapital.com", "expires": {10**400}}}'
        "]}",
        encoding="utf-8",
    )
    pw_imported = import_session_from_playwright_storage(pw_path, csrf="csrf-pc-pw")
    assert pw_imported.base_url == "https://home.personalcapital.com"
    assert pw_imported.cookies[0].domain == ".personalcapital.com"
    assert pw_imported.cookies[0].expires_epoch is None
    assert pw_imported.cookies[0].security == CookieSecurity.SECURE_ONLY
    assert pw_imported.cookies[1].expires_epoch == 10**400


def test_myerira_auth_level_guards_keepalive_and_legacy_sms_2fa(tmp_path: Path) -> None:
    def mfa_on_success_responder(req: HttpRequest) -> HttpResponse:
        if req.url.endswith("/api/auth/multiauth/noauth/authenticate"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text='{"success": true, "idToken": "tok-1"}',
                url=req.url,
            )
        return HttpResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            text=json.dumps(
                {
                    "spHeader": {
                        "success": True,
                        "authLevel": "MFA_REQUIRED",
                        "csrf": "csrf-mfa-1",
                    }
                }
            ),
            url=req.url,
        )

    svc_mfa = AuthService(
        RpcClient(ReplayTransport(stub_handler=mfa_on_success_responder)),
        session_store=SessionStore(tmp_path / "mfa.json"),
    )
    with pytest.raises(TwoFactorRequiredError):
        svc_mfa.start_login(Credentials(username="u@example.test", password="pw"))
    assert svc_mfa.phase == AuthPhase.TOKEN_ISSUED

    # Legacy SMS 2FA full lifecycle + keepalive authLevel validation
    def legacy_sms_responder(req: HttpRequest) -> HttpResponse:
        if req.url.endswith("/page/login/goHome"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "text/html"},
                text="<script>window.csrf = 'land-csrf';</script>",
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
                            "authLevel": "USER_IDENTIFIED",
                            "csrf": "id-csrf",
                        }
                    }
                ),
                url=req.url,
            )
        if req.url.endswith("/api/credential/challengeSms"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text='{"spHeader": {"success": true, "csrf": "id-csrf"}}',
                url=req.url,
            )
        if req.url.endswith("/api/credential/authenticateSms"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text='{"spHeader": {"success": true, "csrf": "sms-csrf"}}',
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
                            "csrf": "legacy-authed-csrf",
                        }
                    }
                ),
                url=req.url,
            )
        if req.url.endswith("/api/login/keepalive"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text='{"spHeader": {"success": true, "authLevel": "NONE"}}',
                url=req.url,
            )
        raise AssertionError(f"Unexpected URL: {req.url}")

    svc_leg = AuthService(
        RpcClient(ReplayTransport(stub_handler=legacy_sms_responder)),
        session_store=SessionStore(tmp_path / "leg_sms.json"),
    )
    creds = Credentials(username="u@example.test", password="pw")
    leg_saved = svc_leg.authenticate(
        creds,
        flow=AuthFlowKind.LEGACY_IDENTIFY,
        sms_code_provider=lambda: "112233",
    )
    assert leg_saved.csrf == "legacy-authed-csrf"

    with pytest.raises(SessionExpiredError):
        svc_leg.keepalive()
    assert svc_leg.phase == AuthPhase.SESSION_EXPIRED


def test_apply_session_state_synchronizes_base_url_and_user_agent(tmp_path: Path) -> None:
    curl_tr = CurlCffiTransport()
    try:
        rpc = RpcClient(curl_tr)
        svc = AuthService(rpc, session_store=SessionStore(tmp_path / "sync.json"))
        svc.apply_session_state(
            SessionState(
                csrf="pc-tok",
                cookies=(
                    CookieRecord(
                        name="JSESSIONID",
                        value="pc-cookie",
                        domain=".personalcapital.com",
                    ),
                ),
                base_url="https://home.personalcapital.com",
                user_agent="SyncedChrome/132",
            )
        )
        assert rpc.base_url == "https://home.personalcapital.com"
        assert curl_tr.frontend_origin == "https://home.personalcapital.com"
        assert curl_tr.user_agent == "SyncedChrome/132"
    finally:
        curl_tr.close()


def _query_session_reply(auth_level: str, **header: Any) -> dict[str, Any]:
    body = {"spHeader": {"success": True, "authLevel": auth_level, **header}}
    return {"statusCode": 200, "headers": {}, "text": json.dumps(body), "url": ""}


class _FakeCdpSession:
    """Delivers Chrome's network events for the session check to its handlers."""

    def __init__(self) -> None:
        self._handlers: dict[str, Any] = {}

    def on(self, event: str, handler: Any) -> None:
        self._handlers[event] = handler

    def send(self, method: str) -> None:
        return None

    def detach(self) -> None:
        self._handlers.clear()

    def deliver(self, url: str, status: int, headers: dict[str, str]) -> None:
        reply_event = self._handlers["Network.responseReceivedExtraInfo"]
        # Chrome also reports replies to requests made before the session was attached.
        reply_event({"requestId": "other", "statusCode": 403, "headers": {}})
        self._handlers["Network.requestWillBeSent"]({"requestId": "1", "request": {"url": url}})
        reply_event({"requestId": "1", "statusCode": status, "headers": headers})


def _install_dashboard_browser(monkeypatch: MonkeyPatch, replies: list[Any]) -> list[Any]:
    """Fake a browser on /dashboard answering querySession with `replies`, last one repeating."""
    requests: list[Any] = []
    sessions: list[_FakeCdpSession] = []

    class _Page:
        url = "https://ira.empower-retirement.com/dashboard/"

        def goto(self, url: str, *, wait_until: str) -> None:
            return None

        def evaluate(self, expr: str, args: dict[str, Any] | None = None) -> Any:
            if args is None:
                return "UA/1" if "navigator.userAgent" in expr else "pre-login-csrf"
            requests.append(args)
            reply = replies.pop(0) if len(replies) > 1 else replies[0]
            if isinstance(reply, Exception):
                raise reply
            sessions[-1].deliver(args["url"], reply["statusCode"], reply["headers"])
            if reply["statusCode"] != 200:  # a block page has no CORS headers
                raise RuntimeError("TypeError: Failed to fetch")
            return reply

        def wait_for_timeout(self, ms: int) -> None:
            return None

    class _Ctx:
        pages: ClassVar[list[_Page]] = [_Page()]

        def on(self, event: str, handler: Any) -> None:
            return None

        def new_cdp_session(self, page: Any) -> _FakeCdpSession:
            sessions.append(_FakeCdpSession())
            return sessions[-1]

        def cookies(self) -> list[dict[str, Any]]:
            return [
                {
                    "name": "JSESSIONID",
                    "value": "j",
                    "domain": "pc-api.empower-retirement.com",
                    "path": "/",
                }
            ]

        def close(self) -> None:
            return None

    def _launch(**_kwargs: Any) -> _Ctx:
        return _Ctx()

    runtime = types.SimpleNamespace(
        chromium=types.SimpleNamespace(launch_persistent_context=_launch),
        stop=lambda: None,
    )
    fake_sync_api = types.ModuleType("playwright.sync_api")
    fake_sync_api.sync_playwright = lambda: types.SimpleNamespace(  # type: ignore[attr-defined]
        start=lambda: runtime
    )
    monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_sync_api)
    monkeypatch.setattr("personal_capital.auth.importers._SESSION_CHECK_INTERVAL_S", 0.01)
    return requests


def test_browser_bootstrap_waits_until_empower_reports_signed_in(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    requests = _install_dashboard_browser(
        monkeypatch,
        [
            _query_session_reply("NONE"),
            RuntimeError("Execution context was destroyed by a navigation"),
            _query_session_reply("USER_REMEMBERED", csrf="rotated-csrf"),
            _query_session_reply(
                "SESSION_AUTHENTICATED", csrf="signed-in-csrf", username="me@example.com"
            ),
        ],
    )
    state = bootstrap_session_via_headed_playwright(profile_dir=tmp_path / "p", timeout_seconds=5.0)
    assert state.csrf == "signed-in-csrf"
    assert state.username_hint == "me@example.com"
    assert len(requests) == 4
    assert requests[0]["url"] == "https://pc-api.empower-retirement.com/api/login/querySession"
    assert "csrf=pre-login-csrf" in requests[0]["body"]
    assert "csrf=rotated-csrf" in requests[3]["body"]


def _run_browser_sign_in(tmp_path: Path, *extra: str) -> int:
    return cli_main(
        [
            "--session",
            str(tmp_path / "session.json"),
            "--circuit-file",
            str(tmp_path / "circuit.json"),
            "auth",
            "browser",
            "--profile-dir",
            str(tmp_path / "profile"),
            *extra,
        ]
    )


def test_browser_sign_in_timeout_keeps_saved_session(
    tmp_path: Path, capsys: CaptureFixture[str], monkeypatch: MonkeyPatch
) -> None:
    _install_dashboard_browser(monkeypatch, [_query_session_reply("NONE")])
    session = tmp_path / "session.json"
    session.write_text("previous session", encoding="utf-8")
    assert _run_browser_sign_in(tmp_path, "--timeout", "0.1") != 0
    assert "authLevel=NONE" in capsys.readouterr().err
    assert session.read_text(encoding="utf-8") == "previous session"


@pytest.mark.parametrize(
    ("status", "headers", "reason"),
    [
        (403, {}, CircuitTripReason.HTTP_FORBIDDEN),
        (403, {"cf-mitigated": "challenge"}, CircuitTripReason.CLOUDFLARE_CHALLENGE),
        (429, {"retry-after": "600"}, CircuitTripReason.HTTP_RATE_LIMITED),
    ],
)
def test_blocked_browser_session_check_stops_and_opens_circuit(
    tmp_path: Path,
    monkeypatch: MonkeyPatch,
    status: int,
    headers: dict[str, str],
    reason: CircuitTripReason,
) -> None:
    blocked = {"statusCode": status, "headers": headers}
    requests = _install_dashboard_browser(monkeypatch, [blocked])
    assert _run_browser_sign_in(tmp_path, "--timeout", "5") != 0
    snapshot = CircuitBreaker(state_path=tmp_path / "circuit.json").snapshot()
    assert (snapshot.state, snapshot.reason) == (CircuitState.OPEN, reason)
    assert len(requests) == 1
    assert not (tmp_path / "session.json").exists()


@pytest.mark.parametrize(
    ("reason", "expected_requests", "expected_state"),
    [
        (CircuitTripReason.CLOUDFLARE_CHALLENGE, 1, CircuitState.CLOSED),
        (CircuitTripReason.HTTP_RATE_LIMITED, 0, CircuitState.OPEN),
    ],
)
def test_browser_sign_in_ends_a_challenge_but_waits_out_a_rate_limit(
    tmp_path: Path,
    monkeypatch: MonkeyPatch,
    reason: CircuitTripReason,
    expected_requests: int,
    expected_state: CircuitState,
) -> None:
    requests = _install_dashboard_browser(
        monkeypatch, [_query_session_reply("SESSION_AUTHENTICATED")]
    )
    circuit = tmp_path / "circuit.json"
    CircuitBreaker(state_path=circuit).trip(
        reason=reason, endpoint="/accounts", cooldown_seconds=900
    )
    rc = _run_browser_sign_in(tmp_path)
    assert (rc == 0) == (expected_state == CircuitState.CLOSED)
    assert len(requests) == expected_requests
    assert CircuitBreaker(state_path=circuit).snapshot().state == expected_state


def test_headed_playwright_bootstrap_and_cli_subcommands(
    tmp_path: Path,
    capsys: CaptureFixture[str],
    monkeypatch: MonkeyPatch,
) -> None:
    class _FakePage:
        def __init__(self) -> None:
            self.url = "https://ira.empower-retirement.com/participant/#/dashboard"

        def goto(self, url: str, *, wait_until: str) -> None:
            assert wait_until == "domcontentloaded"

        def evaluate(self, expr: str, args: dict[str, Any] | None = None) -> Any:
            if args is not None:
                return _query_session_reply("SESSION_AUTHENTICATED")
            if "navigator.userAgent" in expr:
                return "HeadedChrome/131"
            return "headed-csrf-789"

        def content(self) -> str:
            return ""

        def wait_for_timeout(self, ms: int) -> None:
            return None

    class _FakeContext:
        def __init__(self) -> None:
            self.pages = [_FakePage()]
            self.closed = False
            self.response_listeners: list[Any] = []

        def new_cdp_session(self, page: Any) -> _FakeCdpSession:
            return _FakeCdpSession()

        def on(self, event: str, handler: Any) -> None:
            if event == "response":
                self.response_listeners.append(handler)

        def new_page(self) -> _FakePage:
            return _FakePage()

        def cookies(self) -> list[dict[str, Any]]:
            return [
                {
                    "name": "JSESSIONID",
                    "value": "headed-jsess",
                    "domain": ".empower-retirement.com",
                    "path": "/",
                    "expires": 1950000000,
                    "secure": True,
                }
            ]

        def close(self) -> None:
            self.closed = True

    launch_calls: list[dict[str, Any]] = []

    class _FakeChromium:
        def launch_persistent_context(
            self,
            **kwargs: Any,
        ) -> _FakeContext:
            launch_calls.append(dict(kwargs))
            assert kwargs["headless"] is False
            assert kwargs["no_viewport"] is True
            assert kwargs["ignore_default_args"] == ["--enable-automation"]
            assert kwargs["args"] == ["--disable-blink-features=AutomationControlled"]
            assert kwargs["user_data_dir"]
            return _FakeContext()

    class _FakePlaywrightRuntime:
        def __init__(self) -> None:
            self.chromium = _FakeChromium()

        def start(self) -> _FakePlaywrightRuntime:
            return self

        def stop(self) -> None:
            return None

    fake_sync_api = types.ModuleType("playwright.sync_api")
    fake_sync_api.sync_playwright = lambda: _FakePlaywrightRuntime()  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_sync_api)

    bootstrapped = bootstrap_session_via_headed_playwright(
        profile_dir=tmp_path / "pw-profile",
        timeout_seconds=5.0,
    )
    assert bootstrapped.csrf == "headed-csrf-789"
    assert bootstrapped.user_agent == "HeadedChrome/131"
    assert bootstrapped.base_url == "https://pc-api.empower-retirement.com"
    assert launch_calls[-1]["channel"] == "chrome"

    sess_file = tmp_path / "cli_sess.json"
    circuit_file = tmp_path / "cli_circuit.json"

    rc_browser = cli_main(
        [
            "--session",
            str(sess_file),
            "--circuit-file",
            str(circuit_file),
            "auth",
            "browser",
            "--profile-dir",
            str(tmp_path / "pw-profile-cli"),
            "--channel",
            "msedge",
        ]
    )
    assert rc_browser == 0
    assert launch_calls[-1]["channel"] == "msedge"
    assert json.loads(capsys.readouterr().out)["status"] == "bootstrapped"

    # Combining --cdp-url with --profile-dir or --channel is rejected cleanly
    rc_conflict = cli_main(
        [
            "--session",
            str(sess_file),
            "auth",
            "browser",
            "--cdp-url",
            "http://localhost:9222",
            "--channel",
            "chrome",
        ]
    )
    assert rc_conflict == 1
    assert "--cdp-url" in capsys.readouterr().err

    rc_status = cli_main(
        ["--session", str(sess_file), "--circuit-file", str(circuit_file), "auth", "status"]
    )
    assert rc_status == 0
    status_out = json.loads(capsys.readouterr().out)
    assert status_out["has_cached_session"] is True

    assert (
        cli_main(
            [
                "--session",
                str(sess_file),
                "--circuit-file",
                str(circuit_file),
                "auth",
                "reset-circuit",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert cli_main(["--session", str(sess_file), "auth", "logout"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "cleared"
    assert not sess_file.exists()

    # CLI clean error handling without raw Python traceback on invalid --file
    rc_err = cli_main(
        ["--session", str(sess_file), "auth", "import-curl", "--file", str(tmp_path / "nope.curl")]
    )
    assert rc_err == 1
    assert "Error:" in capsys.readouterr().err


def test_authenticate_username_mismatch_query_920_and_bad_sms_code(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "multi_user.json")
    store.save(
        SessionState(
            csrf="alice-csrf",
            cookies=(
                CookieRecord(
                    name="JSESSIONID", value="alice-sess", domain=".empower-retirement.com"
                ),
            ),
            username_hint="alice@example.test",
        )
    )

    # Disk file manually spiked with third-party & CF cookies -> load() sanitizes them out
    write_private_atomic(
        store.path,
        json.dumps(
            {
                "version": 1,
                "csrf": "alice-csrf",
                "username_hint": "alice@example.test",
                "cookies": [
                    {
                        "name": "JSESSIONID",
                        "value": "alice-sess",
                        "domain": ".empower-retirement.com",
                    },
                    {"name": "__cf_bm", "value": "drop", "domain": ".empower-retirement.com"},
                    {"name": "gh", "value": "drop", "domain": ".github.com"},
                ],
            }
        ),
    )
    loaded_sanitized = store.load()
    assert loaded_sanitized is not None
    assert [c.name for c in loaded_sanitized.cookies] == ["JSESSIONID"]

    # POSIX cURL with ^" inside quoted cookie value must not strip ^
    posix_caret = import_session_from_curl(
        "curl 'https://pc-api.empower-retirement.com/api/newaccount/getAccounts2' "
        "-H 'Cookie: JSESSIONID=val^\"keep' -d 'csrf=tok-caret'"
    )
    assert posix_caret.cookies[0].value == 'val^"keep'

    # authenticate() for bob@example.test must NOT reuse alice's cached session
    queried_session = {"count": 0}

    def bob_responder(req: HttpRequest) -> HttpResponse:
        if req.url.endswith("/api/login/querySession"):
            queried_session["count"] += 1
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text='{"spHeader":{"success":false,"errors":[{"code":920,"message":"Migrated"}]}}',
                url=req.url,
            )
        if req.url.endswith("/api/auth/multiauth/noauth/authenticate"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text='{"success":true,"idToken":"bob-jwt"}',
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
                            "csrf": "bob-mfa-csrf",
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
                text='{"spHeader":{"success":true,"csrf":"bob-mfa-csrf"}}',
                url=req.url,
            )
        if req.url.endswith("/api/credential/authenticateSmsFreemium"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=json.dumps(
                    {
                        "spHeader": {
                            "success": False,
                            "errors": [{"code": 400, "message": "Invalid SMS code"}],
                        }
                    }
                ),
                url=req.url,
            )
        raise AssertionError(f"Unexpected URL: {req.url}")

    svc = AuthService(RpcClient(ReplayTransport(stub_handler=bob_responder)), session_store=store)
    # Wrong SMS code transitions to REJECTED and raises LoginRejectedError (not EmpowerRpcError)
    with pytest.raises(LoginRejectedError, match="Invalid SMS code"):
        svc.authenticate(
            Credentials(username="bob@example.test", password="pw"),
            sms_code_provider=lambda: "000000",
        )
    assert queried_session["count"] == 0
    assert svc.phase == AuthPhase.REJECTED

    # query_session() on code-920 cached session returns SESSION_EXPIRED instead of raising
    health_920 = svc.query_session()
    assert health_920.phase == AuthPhase.SESSION_EXPIRED

    # snapshot_from_runtime with empty username_hint must NOT inherit Alice's stale username_hint
    from personal_capital.auth.flows import parse_dotenv_file, resolve_token_endpoint
    from personal_capital.enums import SessionPersistence

    snap_anon = store.snapshot_from_runtime(
        transport=ReplayTransport(),
        csrf="bob-imported-csrf",
        last_server_change_id=10,
        username_hint="",
    )
    assert snap_anon.username_hint == ""

    # SessionPersistence.MEMORY keeps state strictly in memory without creating files on disk
    mem_store = SessionStore(persistence=SessionPersistence.MEMORY)
    saved_mem = mem_store.save(
        SessionState(
            csrf="mem-csrf",
            cookies=(
                CookieRecord(name="JSESSIONID", value="m1", domain=""),
                CookieRecord(name="__cf_bm", value="drop", domain=".empower-retirement.com"),
                CookieRecord(name="leak", value="drop", domain=".evil.example"),
            ),
        )
    )
    assert len(saved_mem.cookies) == 1
    assert saved_mem.cookies[0].domain == ".empower-retirement.com"
    assert mem_store.load() == saved_mem
    mem_store.clear()
    assert mem_store.load() is None

    # apply_session_state sanitizes cookies before importing into transport
    recorded_imported: list[tuple[CookieRecord, ...]] = []

    class _CookieSpyTransport(ReplayTransport):
        def import_cookies(self, cookies: tuple[CookieRecord, ...]) -> None:
            recorded_imported.append(cookies)

    spy_svc = AuthService(RpcClient(_CookieSpyTransport()), session_store=mem_store)
    spy_svc.apply_session_state(
        SessionState(
            csrf="c1",
            cookies=(
                CookieRecord(name="JSESSIONID", value="ok", domain=""),
                CookieRecord(name="cf_clearance", value="drop", domain=".empower-retirement.com"),
                CookieRecord(name="third", value="drop", domain=".other.org"),
            ),
        )
    )
    assert len(recorded_imported[-1]) == 1
    assert recorded_imported[-1][0].name == "JSESSIONID"

    # UTF-8 BOM in .env and malformed bracketed destinationUrl
    bom_env = tmp_path / "bom.env"
    bom_env.write_bytes(b"\xef\xbb\xbfEMPOWER_USERNAME=bom@example.test\nEMPOWER_PASSWORD=secret\n")
    parsed_bom = parse_dotenv_file(bom_env)
    assert parsed_bom["EMPOWER_USERNAME"] == "bom@example.test"
    assert resolve_token_endpoint("https://bad[host/api/credential/authenticateToken") == (
        "/credential/authenticateToken"
    )

    # HAR importer skips trailing 401/pre-auth entries and picks the valid 200 authenticated call
    har_file = tmp_path / "capture.har"
    har_file.write_bytes(
        b"\xef\xbb\xbf"
        + json.dumps(
            {
                "log": {
                    "entries": [
                        {
                            "request": {
                                "url": "https://pc-api.empower-retirement.com/api/newaccount/getAccounts2",
                                "headers": [{"name": "Cookie", "value": "JSESSIONID=good-sid"}],
                                "postData": {"text": "csrf=good-har-csrf"},
                            },
                            "response": {
                                "status": 200,
                                "content": {
                                    "text": (
                                        '{"spHeader":{"success":true,'
                                        '"authLevel":"SESSION_AUTHENTICATED"}}'
                                    )
                                },
                            },
                        },
                        {
                            "request": {
                                "url": "https://pc-api.empower-retirement.com/api/login/identifyUser",
                                "headers": [{"name": "Cookie", "value": "JSESSIONID=preauth"}],
                                "postData": {"text": "csrf=preauth-csrf"},
                            },
                            "response": {"status": 200},
                        },
                        {
                            "request": {
                                "url": "https://pc-api.empower-retirement.com/api/newaccount/getAccounts2",
                                "headers": [{"name": "Cookie", "value": "JSESSIONID=expired"}],
                                "postData": {"text": "csrf=expired-csrf"},
                            },
                            "response": {"status": 401},
                        },
                    ]
                }
            }
        ).encode("utf-8")
    )
    from personal_capital.auth.importers import import_session_from_har

    har_sess = import_session_from_har(har_file)
    assert har_sess.csrf == "good-har-csrf"

    # cURL --json + --noproxy flag argument + UTF-8 BOM
    json_curl = import_session_from_curl(
        "\ufeffcurl --noproxy .empower-retirement.com "
        "'https://home.personalcapital.com/api/newaccount/getAccounts2' "
        "-H 'Cookie: JSESSIONID=pc-json' --json '{\"csrf\":\"json-csrf-123\"}'"
    )
    assert json_curl.base_url == "https://home.personalcapital.com"
    assert json_curl.csrf == "json-csrf-123"

    # SessionStore.load normalizes non-positive expires_epoch (-1 / 0) to None
    neg_exp_path = tmp_path / "neg_exp.json"
    write_private_atomic(
        neg_exp_path,
        json.dumps(
            {
                "version": 1,
                "csrf": "c-exp",
                "cookies": [
                    {
                        "name": "JSESSIONID",
                        "value": "s1",
                        "domain": ".empower-retirement.com",
                        "expires_epoch": -1,
                    }
                ],
            }
        ),
    )
    loaded_exp = SessionStore(neg_exp_path).load()
    assert loaded_exp is not None and loaded_exp.cookies[0].expires_epoch is None

    # Regression checks:
    # 1) PlaywrightFetchTransport.import_cookies clears stale host-only/sibling Empower cookies
    import base64

    from personal_capital.transport.playwright_transport import PlaywrightFetchTransport

    class _FakeLazyCtx:
        def __init__(self) -> None:
            self._cookies: list[dict[str, Any]] = [
                {
                    "name": "JSESSIONID",
                    "value": "stale-host-only",
                    "domain": "pc-api.empower-retirement.com",
                    "path": "/",
                },
                {
                    "name": "RM",
                    "value": "stale-sibling",
                    "domain": ".personalcapital.com",
                    "path": "/",
                },
                {
                    "name": "third_party",
                    "value": "keep",
                    "domain": ".github.com",
                    "path": "/",
                },
            ]

        def cookies(self) -> list[dict[str, Any]]:
            return list(self._cookies)

        def clear_cookies(self, *, domain: str | None = None) -> None:
            if domain is None:
                self._cookies.clear()
                return
            self._cookies = [c for c in self._cookies if c.get("domain") != domain]

        def add_cookies(self, new_cookies: list[dict[str, Any]]) -> None:
            self._cookies.extend(new_cookies)

    class _FakeLazyPage:
        def __init__(self) -> None:
            self.context = _FakeLazyCtx()

    pw_tr = PlaywrightFetchTransport(page=_FakeLazyPage())
    pw_tr.import_cookies(
        (
            CookieRecord(
                name="JSESSIONID",
                value="fresh-cookie",
                domain=".empower-retirement.com",
            ),
        )
    )
    remaining_cookies = pw_tr.export_cookies()
    assert {(c.name, c.domain) for c in remaining_cookies} == {
        ("JSESSIONID", ".empower-retirement.com"),
        ("third_party", ".github.com"),
    }

    # 2) LoginRejectedError preserves numeric error "code" in _redact_sp_errors, and keepalive()
    # clears rpc.csrf on AccountMigratedError (code 920)
    def err_400_responder(req: HttpRequest) -> HttpResponse:
        if req.url.endswith("/page/login/goHome"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "text/html"},
                text="<script>window.csrf = 'land-csrf';</script>",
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
                            "errors": [
                                {
                                    "code": 400,
                                    "message": "Rejected user",
                                    "csrf": "secret-leak",
                                }
                            ],
                        }
                    }
                ),
                url=req.url,
            )
        return HttpResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            text=json.dumps(
                {
                    "spHeader": {
                        "success": False,
                        "errors": [{"code": 920, "message": "Account migrated"}],
                    }
                }
            ),
            url=req.url,
        )

    err_rpc = RpcClient(ReplayTransport(stub_handler=err_400_responder))
    err_svc = AuthService(
        err_rpc,
        session_store=SessionStore(persistence=SessionPersistence.MEMORY),
    )
    with pytest.raises(LoginRejectedError) as rej_exc:
        err_svc.start_login(
            Credentials(username="u@example.test", password="pw"),
            flow=AuthFlowKind.LEGACY_IDENTIFY,
        )
    assert rej_exc.value.errors[0]["code"] == 400
    assert rej_exc.value.errors[0]["csrf"] == "***REDACTED***"

    err_rpc.set_csrf("stale-live-csrf")
    from personal_capital.exceptions import AccountMigratedError

    with pytest.raises(AccountMigratedError):
        err_svc.keepalive()
    assert err_rpc.csrf == ""

    # 3) parse_dotenv_file preserves '#' and Windows backslashes inside quotes, preserves
    # unclosed leading quotes, and treats 'KEY= # comment' as empty
    tricky_env = tmp_path / "tricky.env"
    tricky_env.write_text(
        'EMPOWER_PASSWORD="pw # hash \\\\ and \\"quote\\"" # trailing comment\n'
        'WIN_PATH="C:\\Users\\alice\\.personal-capital\\session.json"\n'
        "UNCLOSED_QUOTE='p@ssword\n"
        "EMPTY_KEY= # inline comment only\n"
        "PC_SESSION_PATH=/first/path\n"
        "PC_SESSION_PATH=/second/path\n",
        encoding="utf-8",
    )
    parsed_tricky = parse_dotenv_file(tricky_env)
    assert parsed_tricky["EMPOWER_PASSWORD"] == 'pw # hash \\ and "quote"'
    assert parsed_tricky["WIN_PATH"] == r"C:\Users\alice\.personal-capital\session.json"
    assert parsed_tricky["UNCLOSED_QUOTE"] == "'p@ssword"
    assert parsed_tricky["EMPTY_KEY"] == ""
    assert parsed_tricky["PC_SESSION_PATH"] == "/second/path"

    # 4) POSIX $'...' ANSI-C quoted header containing \' and ^" must NOT trigger Windows cmd mode
    ansi_curl = import_session_from_curl(
        "\x1b[200~\ufeffcurl 'https://pc-api.empower-retirement.com/api/newaccount/getAccounts2' "
        "-H $'X-Note: it\\'s ^\"ok^\"' "
        "-H 'Cookie: JSESSIONID=ansi^1' -d 'csrf=ansi-csrf'\x1b[201~"
    )
    assert ansi_curl.cookies[0].value == "ansi^1"
    assert ansi_curl.csrf == "ansi-csrf"

    # 5) Base64-encoded HAR spHeader with success=false is skipped in favor of earlier valid entry
    b64_failed_sp = base64.b64encode(
        b'{"spHeader":{"success":false,"errors":[{"code":200,"message":"Auth required"}]}}'
    ).decode("ascii")
    har_b64 = tmp_path / "b64.har"
    har_b64.write_text(
        json.dumps(
            {
                "log": {
                    "entries": [
                        {
                            "request": {
                                "url": "https://pc-api.empower-retirement.com/api/newaccount/getAccounts2",
                                "headers": [{"name": "Cookie", "value": "JSESSIONID=b64-good"}],
                                "postData": {"text": "csrf=b64-good-csrf"},
                            },
                            "response": {"status": 200},
                        },
                        {
                            "request": {
                                "url": "https://pc-api.empower-retirement.com/api/newaccount/getAccounts2",
                                "headers": [{"name": "Cookie", "value": "JSESSIONID=b64-bad"}],
                                "postData": {"text": "csrf=b64-bad-csrf"},
                            },
                            "response": {
                                "status": 200,
                                "content": {"encoding": "base64", "text": b64_failed_sp},
                            },
                        },
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    assert import_session_from_har(har_b64).csrf == "b64-good-csrf"

    # 6) persist_if_rotated guards against CSRF wipe clobbering session.json, CF-only empty writes,
    # and unbaselined RECORD_CACHE_HIT writes while allowing cookie-only rotations
    wipe_path = tmp_path / "wipe_guard.json"
    wipe_store = SessionStore(wipe_path)
    wipe_saved = wipe_store.save(
        SessionState(
            csrf="keep-csrf-1",
            cookies=(
                CookieRecord(name="JSESSIONID", value="sid-1", domain=".empower-retirement.com"),
            ),
        )
    )
    wipe_tr = ReplayTransport()
    wipe_rpc = RpcClient(wipe_tr)
    wipe_svc = AuthService(wipe_rpc, session_store=wipe_store)
    wipe_svc.apply_session_state(wipe_saved)
    # Simulate 401/expiry clearing csrf while cookies stay in transport
    wipe_rpc.set_csrf("")
    assert wipe_svc.persist_if_rotated() is None
    reloaded_wipe = wipe_store.load()
    assert reloaded_wipe is not None and reloaded_wipe.csrf == "keep-csrf-1"

    # CF-only cookies + empty csrf on unbaselined store does NOT write an empty session
    cf_only_path = tmp_path / "cf_only.json"
    cf_tr = ReplayTransport()
    cf_tr.import_cookies(
        (CookieRecord(name="__cf_bm", value="cf1", domain=".empower-retirement.com"),)
    )
    cf_svc = AuthService(RpcClient(cf_tr), session_store=SessionStore(cf_only_path))
    assert cf_svc.persist_if_rotated() is None
    assert not cf_only_path.exists()

    # Cookie-only session (baseline.csrf == "") persists rotated Empower cookies
    cookie_only_path = tmp_path / "cookie_only.json"
    co_store = SessionStore(cookie_only_path)
    co_saved = co_store.save(
        SessionState(
            csrf="",
            cookies=(
                CookieRecord(name="JSESSIONID", value="co-1", domain=".empower-retirement.com"),
            ),
        )
    )
    co_tr = ReplayTransport()
    co_svc = AuthService(RpcClient(co_tr), session_store=co_store)
    co_svc.apply_session_state(co_saved)
    co_tr.import_cookies(
        (CookieRecord(name="JSESSIONID", value="co-2", domain=".empower-retirement.com"),)
    )
    rotated_co = co_svc.persist_if_rotated()
    assert rotated_co is not None and rotated_co.cookies[0].value == "co-2"


def test_headed_playwright_channel_fallback_cdp_attach_and_auth_diagnostics(
    tmp_path: Path,
    capsys: CaptureFixture[str],
    monkeypatch: MonkeyPatch,
) -> None:
    class _FakeResp:
        def __init__(
            self,
            url: str,
            status: int,
            headers: dict[str, str],
            body: str,
        ) -> None:
            self.url = url
            self.status = status
            self.headers = headers
            self._body = body

        def text(self) -> str:
            return self._body

    class _FakePage:
        def __init__(self, url: str) -> None:
            self.url = url
            self.closed = False
            self.brought_to_front = False
            self.goto_urls: list[str] = []

        def goto(self, url: str, *, wait_until: str) -> None:
            assert wait_until == "domcontentloaded"
            self.goto_urls.append(url)
            self.url = "https://ira.empower-retirement.com/dashboard/#/user/home"

        def bring_to_front(self) -> None:
            self.brought_to_front = True

        def is_closed(self) -> bool:
            return self.closed

        def evaluate(self, expr: str, args: dict[str, Any] | None = None) -> Any:
            if args is not None:
                return _query_session_reply("SESSION_AUTHENTICATED")
            if "navigator.userAgent" in expr:
                return "EdgeStealth/159"
            return "stealth-csrf-999"

        def content(self) -> str:
            return ""

        def wait_for_timeout(self, ms: int) -> None:
            return None

        def close(self) -> None:
            self.closed = True

    class _FakeCtx:
        def __init__(self, pages: list[_FakePage] | None = None) -> None:
            self.pages = pages if pages is not None else [_FakePage("about:blank")]
            self.closed = False
            self.listeners: list[Any] = []

        def new_cdp_session(self, page: Any) -> _FakeCdpSession:
            return _FakeCdpSession()

        def on(self, event: str, fn: Any) -> None:
            if event == "response":
                self.listeners.append(fn)

        def new_page(self) -> _FakePage:
            pg = _FakePage("about:blank")
            self.pages.append(pg)
            return pg

        def cookies(self) -> list[dict[str, Any]]:
            return [
                {
                    "name": "JSESSIONID",
                    "value": "stealth-sid",
                    "domain": ".empower-retirement.com",
                    "path": "/",
                    "expires": 1950000000,
                    "secure": True,
                }
            ]

        def close(self) -> None:
            self.closed = True

    attempted_launches: list[tuple[str | None, str]] = []
    fail_channels: set[str | None] = {"chrome"}
    custom_error: Exception | None = None
    last_ctx: list[_FakeCtx] = []

    class _FakeBrowser:
        def __init__(self, contexts: list[_FakeCtx]) -> None:
            self.contexts = contexts
            self.closed = False

        def new_context(self, **kwargs: Any) -> _FakeCtx:
            assert kwargs.get("no_viewport") is True
            ctx = _FakeCtx([])
            self.contexts.append(ctx)
            return ctx

        def close(self) -> None:
            self.closed = True

    cdp_browsers: list[_FakeBrowser] = []

    class _FakeChromium:
        def launch_persistent_context(self, **kwargs: Any) -> _FakeCtx:
            ch = kwargs.get("channel")
            attempted_launches.append((ch, str(kwargs.get("user_data_dir", ""))))
            if custom_error is not None:
                raise custom_error
            if ch in fail_channels:
                if ch is None:
                    raise RuntimeError("Executable doesn't exist at /opt/chromium")
                raise RuntimeError(f"Chromium distribution '{ch}' is not found at /opt/{ch}")
            ctx = _FakeCtx()
            last_ctx.append(ctx)
            return ctx

        def connect_over_cdp(self, url: str) -> _FakeBrowser:
            assert url == "http://localhost:9222"
            return cdp_browsers[-1]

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
    monkeypatch.setattr(
        "personal_capital.auth.importers.DEFAULT_BROWSER_PROFILE_DIR",
        tmp_path / "default-profiles",
    )

    # 1) AUTO falls back from missing chrome -> msedge, namespaces default profile per channel,
    #    and cleans up the empty failed chrome/ directory
    st1 = bootstrap_session_via_headed_playwright(timeout_seconds=5.0)
    assert st1.csrf == "stealth-csrf-999"
    assert [ch for ch, _ in attempted_launches] == ["chrome", "msedge"]
    assert attempted_launches[0][1].endswith("chrome")
    assert attempted_launches[1][1].endswith("msedge")
    assert not (tmp_path / "default-profiles" / "chrome").exists()
    assert (tmp_path / "default-profiles" / "msedge").exists()
    assert last_ctx[-1].closed is True

    # Exercise auth response diagnostics on 403 (hint excludes already-used msedge),
    # 400 JSON (with detail, no hint), 200 rejected, and 200 authenticateToken (no text() IPC)
    listener = last_ctx[-1].listeners[0]
    listener(
        _FakeResp(
            "https://pc-api.empower-retirement.com/api/auth/multiauth/noauth/authenticate",
            403,
            {"cf-mitigated": "challenge", "cf-ray": "ray-123"},
            "<html>Just a moment</html>",
        )
    )
    listener(
        _FakeResp(
            "https://pc-api.empower-retirement.com/api/auth/multiauth/noauth/authenticate",
            400,
            {"content-type": "application/json"},
            '{"success": false, "errorMessage": "Bad passcode"}',
        )
    )
    listener(
        _FakeResp(
            "https://pc-api.empower-retirement.com/api/auth/multiauth/noauth/authenticate",
            200,
            {"content-type": "application/json"},
            '{"success": false, "errorMessage": "Invalid credentials"}',
        )
    )

    class _NoTextResp(_FakeResp):
        def text(self) -> str:
            raise AssertionError("resp.text() should not be called for 200 authenticateToken")

    listener(
        _NoTextResp(
            "https://pc-api.empower-retirement.com/api/credential/authenticateToken",
            200,
            {"content-type": "application/json"},
            "{}",
        )
    )
    diag_err = capsys.readouterr().err
    assert "HTTP 403" in diag_err and "ray-123" in diag_err and "--channel chrome" in diag_err
    assert "--channel msedge" not in diag_err
    assert "HTTP 400" in diag_err and "Bad passcode" in diag_err
    assert "Invalid credentials" in diag_err

    # 2) AUTO falls back through both missing chrome & msedge -> bundled chromium (no channel)
    attempted_launches.clear()
    fail_channels.update({"chrome", "msedge"})
    bootstrap_session_via_headed_playwright(
        profile_dir=tmp_path / "explicit-prof",
        timeout_seconds=5.0,
    )
    assert [ch for ch, _ in attempted_launches] == ["chrome", "msedge", None]
    assert all(d == str(tmp_path / "explicit-prof") for _, d in attempted_launches)

    # 3) All candidates failing preserves prior channel attempt failures in error message
    attempted_launches.clear()
    fail_channels.add(None)
    with pytest.raises(EmpowerAuthError, match=r"prior attempts:.*chrome:.*msedge:.*chromium:"):
        bootstrap_session_via_headed_playwright(
            profile_dir=tmp_path / "p_all_fail",
            timeout_seconds=5.0,
        )
    fail_channels.discard(None)

    # 4) Explicit BrowserChannel.CHROMIUM passes no channel; explicit CHROME does not fall back
    attempted_launches.clear()
    bootstrap_session_via_headed_playwright(
        profile_dir=tmp_path / "p3",
        timeout_seconds=5.0,
        channel=BrowserChannel.CHROMIUM,
    )
    assert [ch for ch, _ in attempted_launches] == [None]

    attempted_launches.clear()
    with pytest.raises(EmpowerAuthError, match="distribution 'chrome'"):
        bootstrap_session_via_headed_playwright(
            profile_dir=tmp_path / "p4",
            timeout_seconds=5.0,
            channel=BrowserChannel.CHROME,
        )
    assert [ch for ch, _ in attempted_launches] == ["chrome"]

    # 5) Shared-library / missing-file launch error on Chrome is NOT swallowed by AUTO fallback
    attempted_launches.clear()
    fail_channels.clear()
    custom_error = RuntimeError("cannot open shared object file: No such file or directory")
    with pytest.raises(EmpowerAuthError, match="shared object file"):
        bootstrap_session_via_headed_playwright(
            profile_dir=tmp_path / "p5",
            timeout_seconds=5.0,
        )
    assert [ch for ch, _ in attempted_launches] == ["chrome"]
    custom_error = None

    # 6) CDP attach inspects secondary contexts, focuses reused dashboard tab, and logs to stderr
    unrelated_ctx = _FakeCtx([_FakePage("https://example.com/")])
    existing_dash = _FakePage("https://ira.empower-retirement.com/dashboard/#/user/home")
    secondary_ctx = _FakeCtx([existing_dash])
    cdp_browser = _FakeBrowser([unrelated_ctx, secondary_ctx])
    cdp_browsers.append(cdp_browser)
    st_cdp = bootstrap_session_via_headed_playwright(
        cdp_url="http://localhost:9222",
        timeout_seconds=5.0,
    )
    assert st_cdp.csrf == "stealth-csrf-999"
    assert existing_dash.goto_urls == []
    assert existing_dash.brought_to_front is True
    assert existing_dash.closed is False
    assert secondary_ctx.closed is False
    assert cdp_browser.closed is False
    assert "Attached to existing browser tab via CDP" in capsys.readouterr().err

    # 7) CDP attach does NOT reuse marketing or /login-help /mfa-guide Empower tabs
    marketing_tab = _FakePage("https://www.empower-retirement.com/login-help")
    faq_tab = _FakePage("https://ira.empower-retirement.com/security/mfa-guide")
    marketing_ctx = _FakeCtx([marketing_tab, faq_tab])
    cdp_browser_2 = _FakeBrowser([marketing_ctx])
    cdp_browsers.append(cdp_browser_2)
    bootstrap_session_via_headed_playwright(
        cdp_url="http://localhost:9222",
        timeout_seconds=5.0,
    )
    assert marketing_tab.closed is False and faq_tab.closed is False
    assert len(marketing_ctx.pages) == 3
    assert marketing_ctx.pages[2].goto_urls != []
    assert marketing_ctx.pages[2].closed is True
    assert marketing_ctx.closed is False
    assert cdp_browser_2.closed is False

    # 8) Closing owned OR reused CDP login tab fails fast instead of hanging until timeout
    class _ClosingLoginPage(_FakePage):
        def goto(self, url: str, *, wait_until: str) -> None:
            self.goto_urls.append(url)
            self.url = url
            self.closed = True

    class _ClosingTabCtx(_FakeCtx):
        def new_page(self) -> _FakePage:
            pg = _ClosingLoginPage("about:blank")
            self.pages.append(pg)
            return pg

    bg_tab = _FakePage("https://example.com/")
    closing_ctx = _ClosingTabCtx([bg_tab])
    cdp_browsers.append(_FakeBrowser([closing_ctx]))
    with pytest.raises(EmpowerAuthError, match="login tab was closed"):
        bootstrap_session_via_headed_playwright(
            cdp_url="http://localhost:9222",
            timeout_seconds=5.0,
        )

    reused_closing_tab = _FakePage("https://ira.empower-retirement.com/participant/#/sfd-login")

    def _close_on_front() -> None:
        reused_closing_tab.closed = True

    reused_closing_tab.bring_to_front = _close_on_front  # type: ignore[method-assign]
    cdp_browsers.append(_FakeBrowser([_FakeCtx([bg_tab, reused_closing_tab])]))
    with pytest.raises(EmpowerAuthError, match="login tab was closed"):
        bootstrap_session_via_headed_playwright(
            cdp_url="http://localhost:9222",
            timeout_seconds=5.0,
        )

    # 8b) Failed goto() inside CDP open still cleans up owned tab without leaking it
    class _GotoFailPage(_FakePage):
        def goto(self, url: str, *, wait_until: str) -> None:
            raise RuntimeError("Navigation timeout")

    class _GotoFailCtx(_FakeCtx):
        def new_page(self) -> _FakePage:
            pg = _GotoFailPage("about:blank")
            self.pages.append(pg)
            return pg

    goto_fail_ctx = _GotoFailCtx([bg_tab])
    cdp_browsers.append(_FakeBrowser([goto_fail_ctx]))
    with pytest.raises(EmpowerAuthError, match="Navigation timeout"):
        bootstrap_session_via_headed_playwright(
            cdp_url="http://localhost:9222",
            timeout_seconds=5.0,
        )
    assert len(goto_fail_ctx.pages) == 2
    assert goto_fail_ctx.pages[1].closed is True
    assert goto_fail_ctx.closed is False

    # 9) Invalid cdp_url variants, port 0, invalid channel, & API conflict fail fast
    for bad_url in (
        "ftp://localhost:9222",
        "http://:9222",
        "http://user@",
        "http://localhost:abc",
        "http://localhost:0",
        "http://localhost:99999",
    ):
        with pytest.raises(EmpowerConfigurationError, match="Invalid"):
            bootstrap_session_via_headed_playwright(cdp_url=bad_url)

    with pytest.raises(EmpowerConfigurationError, match="Invalid browser channel"):
        bootstrap_session_via_headed_playwright(channel="firefox")

    with pytest.raises(EmpowerConfigurationError, match="cannot be combined"):
        bootstrap_session_via_headed_playwright(
            cdp_url="http://localhost:9222",
            channel=BrowserChannel.CHROME,
        )
    with pytest.raises(EmpowerConfigurationError, match="cannot be combined"):
        bootstrap_session_via_headed_playwright(
            cdp_url="http://localhost:9222",
            profile_dir=tmp_path / "p_conflict",
        )
