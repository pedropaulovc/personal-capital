"""Authentication flows (session validation, unified MYERIRA MultiAuth, legacy identifyUser)."""

from __future__ import annotations

import logging
import os
import sys
import time
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from personal_capital._typing import is_str_dict
from personal_capital.auth.importers import extract_csrf_from_html, is_trusted_empower_domain
from personal_capital.auth.state_machine import AuthStateMachine
from personal_capital.enums import (
    AuthFlowKind,
    AuthPhase,
    ChallengeChannel,
    CookieIsolation,
    DeviceBinding,
    EndpointSafety,
    EnvelopeCheckMode,
    HeaderStatus,
    PromptPolicy,
    ResponseOrigin,
    SessionPersistence,
    SessionRefreshStatus,
    UnknownRoutePolicy,
)
from personal_capital.exceptions import (
    AccountMigratedError,
    EmpowerAuthError,
    EmpowerConfigurationError,
    EmpowerRpcError,
    InteractivePromptRequiredError,
    LoginRejectedError,
    SessionExpiredError,
    TwoFactorRequiredError,
)
from personal_capital.routes import lookup_route
from personal_capital.session import (
    ALLOWED_BASE_URLS,
    SessionState,
    SessionStore,
    default_cookie_domain_for_base_url,
    generate_device_fingerprint,
    parse_dotenv_file,
    sanitize_session_cookies,
)
from personal_capital.telemetry import record_span_error, redact_sensitive, redact_text
from personal_capital.transport.curl_cffi_transport import (
    DEFAULT_API_BASE_URL,
    DEFAULT_USER_AGENT,
    CurlCffiTransport,
)
from personal_capital.transport.replay_transport import ReplayTransport

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from personal_capital.rpc import RpcClient, RpcEnvelope, SpHeader
    from personal_capital.transport.protocol import CookieRecord, HttpTransport

logger = logging.getLogger(__name__)

_AUTHENTICATED_LEVELS: frozenset[str] = frozenset({"SESSION_AUTHENTICATED"})
_REMEMBERED_LEVELS: frozenset[str] = frozenset({"USER_REMEMBERED", "DEVICE_AUTHORIZED"})


@dataclass(frozen=True, slots=True)
class Credentials:
    """In-memory login credentials loaded from env or dotenv (never logged or serialized)."""

    username: str
    password: str

    def __repr__(self) -> str:
        return "Credentials(username='***REDACTED***', password='***REDACTED***')"


def _first_non_blank(*candidates: str | None) -> str:
    for item in candidates:
        if item is not None and item.strip():
            return item.strip()
    return ""


def resolve_credentials(
    *,
    username: str | None = None,
    password: str | None = None,
    dotenv_path: Path | None = None,
) -> Credentials | None:
    """Resolve Empower credentials from explicit args, environment variables, or dotenv file."""
    resolved_user = _first_non_blank(
        username,
        os.environ.get("EMPOWER_USERNAME"),
        os.environ.get("EMPOWER_EMAIL"),
    )
    resolved_pass = (
        password
        if password is not None and password != ""
        else (os.environ.get("EMPOWER_PASSWORD") or "")
    )
    if (not resolved_user or not resolved_pass) and dotenv_path is not None:
        file_vars = parse_dotenv_file(dotenv_path)
        if not resolved_user:
            resolved_user = _first_non_blank(
                file_vars.get("EMPOWER_USERNAME"),
                file_vars.get("EMPOWER_EMAIL"),
            )
        if not resolved_pass:
            resolved_pass = file_vars.get("EMPOWER_PASSWORD") or ""
    if not resolved_user or not resolved_pass:
        return None
    return Credentials(username=resolved_user, password=resolved_pass)


def resolve_token_endpoint(dest_raw: object) -> str:
    default_ep = "/credential/authenticateToken"
    if not isinstance(dest_raw, str) or not dest_raw.strip():
        return default_ep
    try:
        parsed = urlparse(dest_raw.strip())
    except ValueError:
        return default_ep
    if parsed.scheme and parsed.scheme.lower() != "https":
        return default_ep
    if parsed.hostname and not is_trusted_empower_domain(parsed.hostname):
        return default_ep
    if not parsed.path:
        return default_ep
    try:
        spec = lookup_route(parsed.path, unknown_policy=UnknownRoutePolicy.BLOCK_UNCATALOGED)
    except Exception:
        return default_ep
    if spec is None or spec.safety != EndpointSafety.AUTH_FLOW:
        return default_ep
    return spec.path


@dataclass(frozen=True, slots=True)
class SessionHealth:
    """Result of validating an active or persisted session against /login/querySession."""

    phase: AuthPhase
    auth_level: str | None
    server_change_id: int
    username: str | None = None


def _is_sign_in_refusal(exc: Exception) -> bool:
    """Whether repeating the sign-in unattended would only be refused or need an SMS again."""
    if isinstance(exc, EmpowerRpcError):
        # The session check runs before any credentials are sent.
        is_sign_in_step = exc.endpoint != "/login/querySession"
        return is_sign_in_step and isinstance(exc.code, int) and 400 <= exc.code < 500
    return isinstance(
        exc, (LoginRejectedError, InteractivePromptRequiredError, SessionExpiredError)
    )


class _SessionDelta(StrEnum):
    WIPED_OR_EMPTY = "wiped_or_empty"
    UNCHANGED = "unchanged"
    NO_BASELINE = "no_baseline"
    DIVERGED = "diverged"


def _unwrap_curl_transport(transport: HttpTransport) -> CurlCffiTransport | None:
    underlying = transport.inner if isinstance(transport, ReplayTransport) else transport
    return underlying if isinstance(underlying, CurlCffiTransport) else None


def _filter_persistent_device_cookies(
    cookies: tuple[CookieRecord, ...],
) -> tuple[CookieRecord, ...]:
    if not cookies:
        return ()
    now_epoch = time.time()
    return tuple(
        c
        for c in cookies
        if c.name.strip().upper() != "JSESSIONID"
        and (c.expires_epoch is None or c.expires_epoch > now_epoch)
    )


class AuthService:
    """Coordinates session restoration, validation, keepalive, and two-phase MFA login flows."""

    def __init__(
        self,
        rpc: RpcClient,
        *,
        session_store: SessionStore | None = None,
    ) -> None:
        self._rpc = rpc
        self._store = session_store if session_store is not None else SessionStore()
        self._state = AuthStateMachine()
        self._active_flow = AuthFlowKind.UNIFIED_MYERIRA
        self._device_fingerprint = ""
        self._username_hint = ""
        self._last_persisted_session: SessionState | None = None
        curl_tr = _unwrap_curl_transport(rpc.transport)
        self._user_agent = curl_tr.user_agent if curl_tr is not None else DEFAULT_USER_AGENT

    @property
    def phase(self) -> AuthPhase:
        return self._state.phase

    @property
    def session_store(self) -> SessionStore:
        return self._store

    def close(self) -> None:
        """Close the underlying RPC transport."""
        self._rpc.transport.close()

    def apply_session_state(self, state: SessionState) -> None:
        """Synchronize an in-memory SessionState onto the active RPC client and transport."""
        clean_base = state.base_url.rstrip("/")
        if clean_base not in ALLOWED_BASE_URLS:
            raise EmpowerConfigurationError(
                f"SessionState specifies untrusted base_url {state.base_url!r}."
            )
        self._rpc.set_base_url(clean_base)
        self._user_agent = state.user_agent or DEFAULT_USER_AGENT
        curl_tr = _unwrap_curl_transport(self._rpc.transport)
        if curl_tr is not None:
            curl_tr.set_user_agent(self._user_agent)
        sanitized = sanitize_session_cookies(
            state.cookies,
            default_domain=default_cookie_domain_for_base_url(clean_base),
        )
        self._rpc.transport.clear_cookies()
        self._rpc.transport.import_cookies(sanitized)
        self._rpc.set_csrf(state.csrf)
        self._rpc.set_last_server_change_id(state.last_server_change_id)
        self._device_fingerprint = state.device_fingerprint
        self._username_hint = state.username_hint
        self._rpc.set_session_username("")
        self._last_persisted_session = state
        if self._state.phase == AuthPhase.REJECTED:
            self._state.reset()
        if self._state.phase != AuthPhase.SESSION_AUTHENTICATED:
            self._state.transition(AuthPhase.SESSION_AUTHENTICATED)

    def restore_cached_session(self) -> SessionState | None:
        """Load cookies, CSRF, and lastServerChangeId from disk into the RPC transport."""
        loaded = self._store.load()
        if loaded is None:
            return None
        self.apply_session_state(loaded)
        return loaded

    def apply_imported_session(self, session: SessionState) -> SessionState:
        """Apply an imported SessionState (from cURL, HAR, or Playwright) and persist it."""
        saved = self._store.save(session)
        self.apply_session_state(saved)
        return saved

    def _compare_session_baseline(self) -> _SessionDelta:
        current_csrf = self._rpc.csrf
        clean_base = self._rpc.base_url.rstrip("/")
        cookie_dom = default_cookie_domain_for_base_url(clean_base)
        current_cookies = sanitize_session_cookies(
            self._rpc.transport.export_cookies(),
            default_domain=cookie_dom,
        )
        if not current_csrf and not current_cookies:
            return _SessionDelta.WIPED_OR_EMPTY
        baseline = self._last_persisted_session
        if baseline is None:
            return _SessionDelta.NO_BASELINE
        if baseline.csrf and not current_csrf:
            return _SessionDelta.WIPED_OR_EMPTY
        baseline_base = baseline.base_url.rstrip("/")
        baseline_cookies = sanitize_session_cookies(
            baseline.cookies,
            default_domain=default_cookie_domain_for_base_url(baseline_base),
        )
        is_same = (
            current_csrf == baseline.csrf
            and self._rpc.last_server_change_id == baseline.last_server_change_id
            and frozenset(current_cookies) == frozenset(baseline_cookies)
            and clean_base == baseline_base
            and self._username_hint == baseline.username_hint
        )
        return _SessionDelta.UNCHANGED if is_same else _SessionDelta.DIVERGED

    def _snapshot_and_record_session(self) -> SessionState:
        saved = self._store.snapshot_from_runtime(
            transport=self._rpc.transport,
            csrf=self._rpc.csrf,
            last_server_change_id=self._rpc.last_server_change_id,
            base_url=self._rpc.base_url,
            user_agent=self._user_agent,
            device_fingerprint=self._device_fingerprint,
            username_hint=self._username_hint,
        )
        self._device_fingerprint = saved.device_fingerprint
        self._last_persisted_session = saved
        return saved

    def persist_current_session(self) -> SessionState:
        """Snapshot current transport cookies + RPC CSRF/change-id to disk."""
        if (
            self._store.persistence == SessionPersistence.DISK
            and self._rpc.last_response_origin == ResponseOrigin.RECORD_CACHE_HIT
            and self._compare_session_baseline() != _SessionDelta.DIVERGED
        ):
            if self._last_persisted_session is not None:
                return self._last_persisted_session
            return SessionState(
                csrf=self._rpc.csrf,
                cookies=sanitize_session_cookies(
                    self._rpc.transport.export_cookies(),
                    default_domain=default_cookie_domain_for_base_url(self._rpc.base_url),
                ),
                base_url=self._rpc.base_url,
                user_agent=self._user_agent,
                device_fingerprint=self._device_fingerprint,
                last_server_change_id=self._rpc.last_server_change_id,
                username_hint=self._username_hint,
            )
        return self._snapshot_and_record_session()

    def persist_if_rotated(self) -> SessionState | None:
        """Persist runtime session state only if live traffic rotated CSRF, cookies, or version."""
        baseline = self._last_persisted_session
        if (
            baseline is not None
            and baseline.refresh_status == SessionRefreshStatus.BLOCKED
            and not self._rpc.session_username
        ):
            # Saving would lift the block without proof that the session works again, and the
            # next call would submit refused credentials once more.
            return None
        # Imported sessions start without a username. Refreshing needs it to keep the
        # remembered-device cookies and to refuse credentials of a different account.
        if not self._username_hint:
            self._username_hint = self._rpc.session_username
        delta = self._compare_session_baseline()
        if delta in (_SessionDelta.WIPED_OR_EMPTY, _SessionDelta.UNCHANGED):
            return None
        if (
            delta == _SessionDelta.NO_BASELINE
            and self._store.persistence == SessionPersistence.DISK
            and self._rpc.last_response_origin == ResponseOrigin.RECORD_CACHE_HIT
        ):
            return None
        return self._snapshot_and_record_session()

    def _expire_or_reset_state(self) -> None:
        if self._state.phase == AuthPhase.SESSION_AUTHENTICATED:
            self._state.transition(AuthPhase.SESSION_EXPIRED)
            return
        if self._state.phase not in (AuthPhase.UNAUTHENTICATED, AuthPhase.SESSION_EXPIRED):
            self._state.reset()

    def query_session(self) -> SessionHealth:
        """Validate the current session via `/login/querySession` and persist rotated CSRF."""
        try:
            env = self._rpc.call(
                "/login/querySession",
                check_mode=EnvelopeCheckMode.RETURN_ENVELOPE,
            )
        except SessionExpiredError:
            self._expire_or_reset_state()
            return SessionHealth(
                phase=AuthPhase.SESSION_EXPIRED,
                auth_level="NONE",
                server_change_id=self._rpc.last_server_change_id,
            )

        if (
            env.header.status != HeaderStatus.SUCCESS
            or env.header.auth_level not in _AUTHENTICATED_LEVELS
        ):
            self._rpc.set_csrf("")
            self._expire_or_reset_state()
            return SessionHealth(
                phase=AuthPhase.SESSION_EXPIRED,
                auth_level=env.header.auth_level or "NONE",
                server_change_id=self._rpc.last_server_change_id,
                username=env.header.username,
            )

        is_record_hit = self._rpc.last_response_origin == ResponseOrigin.RECORD_CACHE_HIT
        if env.header.username and not is_record_hit and not self._username_hint:
            self._username_hint = env.header.username
        if self._state.phase == AuthPhase.REJECTED:
            self._state.reset()
        if self._state.phase != AuthPhase.SESSION_AUTHENTICATED:
            self._state.transition(AuthPhase.SESSION_AUTHENTICATED)
        self.persist_if_rotated()
        reported_user = (self._username_hint or None) if is_record_hit else env.header.username
        return SessionHealth(
            phase=AuthPhase.SESSION_AUTHENTICATED,
            auth_level=env.header.auth_level,
            server_change_id=self._rpc.last_server_change_id,
            username=reported_user,
        )

    def keepalive(self) -> RpcEnvelope:
        """Extend the server-side session inactivity timer via `/login/keepalive`."""
        try:
            env = self._rpc.with_session_refresh(self._send_keepalive)
        except (SessionExpiredError, AccountMigratedError):
            self._rpc.set_csrf("")
            self._expire_or_reset_state()
            raise
        if self._state.phase == AuthPhase.REJECTED:
            self._state.reset()
        if self._state.phase != AuthPhase.SESSION_AUTHENTICATED:
            self._state.transition(AuthPhase.SESSION_AUTHENTICATED)
        self.persist_current_session()
        return env

    def _send_keepalive(self) -> RpcEnvelope:
        env = self._rpc.call("/login/keepalive")
        if env.header.auth_level not in _AUTHENTICATED_LEVELS:
            raise SessionExpiredError(
                f"/login/keepalive returned non-authenticated authLevel={env.header.auth_level!r}.",
                endpoint="/login/keepalive",
            )
        return env

    def enable_session_refresh(
        self,
        credentials: Credentials | None,
        *,
        prompt_policy: PromptPolicy = PromptPolicy.NON_INTERACTIVE,
    ) -> None:
        """Sign in again with `credentials` when a call fails because the session expired.

        A refused sign-in is recorded in the session store and not repeated until a new session
        is saved, so repeated calls cannot lock the account.
        """

        def _refresh(expired: SessionExpiredError) -> None:
            self._refresh_session(credentials, prompt_policy, expired)

        self._rpc.set_session_refresher(_refresh)

    def _refresh_session(
        self,
        credentials: Credentials | None,
        prompt_policy: PromptPolicy,
        expired: SessionExpiredError,
    ) -> None:
        telemetry = self._rpc.telemetry
        with telemetry.tracer.start_as_current_span(
            "pc.session.refresh",
            attributes={"pc.endpoint": expired.endpoint},
            record_exception=False,
            set_status_on_exception=False,
        ) as span:
            try:
                self._sign_in_again(credentials, prompt_policy, expired)
            except Exception as exc:
                record_span_error(span, exc)
                telemetry.session_refreshes.add(1, attributes={"pc.outcome": "failed"})
                logger.warning("session refresh failed: %s", redact_text(str(exc)))
                raise
            telemetry.session_refreshes.add(1, attributes={"pc.outcome": "ok"})
            logger.info("session refreshed after it expired on %s", expired.endpoint)

    def _sign_in_again(
        self,
        credentials: Credentials | None,
        prompt_policy: PromptPolicy,
        expired: SessionExpiredError,
    ) -> None:
        def _failure(reason: str) -> SessionExpiredError:
            return SessionExpiredError(
                f"{expired} Automatic sign-in failed: {reason} "
                "Run `pc auth browser` or `pc auth login`.",
                endpoint=expired.endpoint,
                code=expired.code,
            )

        if credentials is None:
            raise _failure("EMPOWER_USERNAME and EMPOWER_PASSWORD are not set.")
        cached = self._store.load_or_none_on_invalid()
        if cached is None:
            raise _failure("the saved session was removed.")
        if cached.refresh_status == SessionRefreshStatus.BLOCKED:
            raise _failure("an earlier attempt for this session was refused.")
        saved_user = cached.username_hint.strip().lower()
        if not saved_user:
            raise _failure("the account of the saved session is unknown.")
        if saved_user != credentials.username.strip().lower():
            raise _failure("EMPOWER_USERNAME is not the account of the saved session.")

        try:
            self.authenticate(credentials, prompt_policy=prompt_policy)
        except BaseException as exc:
            # A half-finished sign-in must not be persisted over the saved session, not even
            # after Ctrl-C at the SMS prompt.
            self._clear_runtime_auth_artifacts()
            if not isinstance(exc, Exception) or not _is_sign_in_refusal(exc):
                raise
            # Another process may have saved a working session meanwhile.
            if self._store.load_or_none_on_invalid() == cached:
                self._last_persisted_session = self._store.save(
                    replace(cached, refresh_status=SessionRefreshStatus.BLOCKED)
                )
            raise _failure(redact_text(str(exc))) from exc

    def authenticate(
        self,
        credentials: Credentials,
        *,
        flow: AuthFlowKind = AuthFlowKind.AUTO,
        device_binding: DeviceBinding = DeviceBinding.BIND,
        prompt_policy: PromptPolicy = PromptPolicy.NON_INTERACTIVE,
        sms_code_provider: Callable[[], str] | None = None,
    ) -> SessionState:
        """Authenticate using cached session if still valid, else run MYERIRA or legacy login.

        Never automatically retries rejected credentials or bot challenges.
        """
        target_user = credentials.username.strip().lower()
        cached = self._store.load_or_none_on_invalid()

        persistent_cookies: tuple[CookieRecord, ...] = ()
        cached_hint = cached.username_hint.strip().lower() if cached is not None else ""
        if cached is not None and (not cached_hint or cached_hint == target_user):
            self.apply_session_state(cached)
            health = self.query_session()
            server_user = (health.username or "").strip().lower()
            # The server may report an email for an account that signs in with a login ID.
            if health.phase == AuthPhase.SESSION_AUTHENTICATED and (
                not server_user or target_user in (server_user, cached_hint)
            ):
                return (
                    self._last_persisted_session
                    if self._last_persisted_session is not None
                    else cached
                )
            has_conflicting_server_user = bool(server_user) and server_user != target_user
            has_positive_user_match = (bool(cached_hint) and cached_hint == target_user) or (
                bool(server_user) and server_user == target_user
            )
            if has_positive_user_match and not has_conflicting_server_user:
                persistent_cookies = cached.cookies

        try:
            self.start_login(
                credentials,
                flow=flow,
                device_binding=device_binding,
                persistent_cookies=persistent_cookies,
            )
        except TwoFactorRequiredError:
            if sms_code_provider is None:
                if prompt_policy == PromptPolicy.NON_INTERACTIVE:
                    raise InteractivePromptRequiredError(
                        "Empower requires SMS 2FA verification, and PromptPolicy.NON_INTERACTIVE "
                        "forbids sending an unattended SMS challenge."
                    ) from None
                if not sys.stdin or not sys.stdin.isatty():
                    raise InteractivePromptRequiredError(
                        "SMS 2FA code prompt requires an interactive TTY on stdin; "
                        "no SMS challenge was sent."
                    ) from None

            self.request_sms_challenge(device_binding=device_binding)
            code = (
                sms_code_provider().strip()
                if sms_code_provider is not None
                else _prompt_sms_code_stderr()
            )
            if not code:
                raise EmpowerAuthError("Empty SMS verification code supplied.") from None
            return self.complete_sms_challenge(
                code=code,
                credentials=credentials,
                device_binding=device_binding,
            )

        return self.persist_current_session()

    def _clear_runtime_auth_artifacts(self) -> None:
        self._rpc.transport.clear_cookies()
        self._rpc.set_csrf("")
        self._rpc.set_session_username("")
        self._rpc.set_last_server_change_id(-1)

    def _import_persistent_cookies(
        self,
        cookies: tuple[CookieRecord, ...],
        *,
        base_url: str,
    ) -> None:
        if not cookies:
            return
        sanitized = sanitize_session_cookies(
            cookies,
            default_domain=default_cookie_domain_for_base_url(base_url),
        )
        if sanitized:
            self._rpc.transport.import_cookies(sanitized)

    def start_login(
        self,
        credentials: Credentials,
        *,
        flow: AuthFlowKind = AuthFlowKind.AUTO,
        device_binding: DeviceBinding = DeviceBinding.BIND,
        persistent_cookies: tuple[CookieRecord, ...] = (),
    ) -> None:
        """Execute Phase 1 of authentication; raises TwoFactorRequiredError if SMS MFA is needed."""
        self._state.reset()
        self._clear_runtime_auth_artifacts()
        filtered_persistent = _filter_persistent_device_cookies(persistent_cookies)

        self._username_hint = credentials.username
        if not self._device_fingerprint:
            existing = self._store.load_or_none_on_invalid()
            self._device_fingerprint = (
                existing.device_fingerprint
                if existing is not None and existing.device_fingerprint
                else generate_device_fingerprint()
            )

        if flow in (AuthFlowKind.AUTO, AuthFlowKind.UNIFIED_MYERIRA):
            self._active_flow = AuthFlowKind.UNIFIED_MYERIRA
            self._rpc.set_base_url(DEFAULT_API_BASE_URL)
            self._import_persistent_cookies(filtered_persistent, base_url=DEFAULT_API_BASE_URL)
            self._start_myerira_flow(credentials)
            return

        self._active_flow = AuthFlowKind.LEGACY_IDENTIFY
        self._import_persistent_cookies(filtered_persistent, base_url=self._rpc.base_url)
        self._start_legacy_identify_flow(
            credentials,
            device_binding=device_binding,
            persistent_cookies=filtered_persistent,
        )

    def request_sms_challenge(
        self,
        *,
        channel: ChallengeChannel = ChallengeChannel.SMS,
        device_binding: DeviceBinding = DeviceBinding.BIND,
    ) -> None:
        """Dispatch an SMS verification code for the active login flow."""
        if channel != ChallengeChannel.SMS:
            raise EmpowerAuthError(f"Unsupported 2FA challenge channel: {channel.value}")

        self._state.require_phase(
            AuthPhase.TOKEN_ISSUED,
            AuthPhase.USER_IDENTIFIED,
            action="request_sms_challenge",
        )
        bind_str = "true" if device_binding == DeviceBinding.BIND else "false"

        if self._active_flow == AuthFlowKind.UNIFIED_MYERIRA:
            self._rpc.call(
                "/credential/challengeSmsFreemium",
                {
                    "challengeReason": "DEVICE_AUTH",
                    "challengeMethod": "OP",
                    "bindDevice": bind_str,
                },
            )
            self._state.transition(AuthPhase.CHALLENGE_SENT)
            return

        self._rpc.call(
            "/credential/challengeSms",
            {
                "challengeReason": "DEVICE_AUTH",
                "challengeMethod": "OP",
                "challengeType": "challengeSMS",
                "bindDevice": "false",
            },
        )
        self._state.transition(AuthPhase.CHALLENGE_SENT)

    def complete_sms_challenge(
        self,
        *,
        code: str,
        credentials: Credentials,
        device_binding: DeviceBinding = DeviceBinding.BIND,
    ) -> SessionState:
        """Submit the user's SMS code and finalize device-bound session establishment."""
        self._state.require_phase(AuthPhase.CHALLENGE_SENT, action="complete_sms_challenge")
        clean_code = code.strip()
        if not clean_code:
            raise EmpowerAuthError("Empty SMS verification code supplied.")
        bind_str = "true" if device_binding == DeviceBinding.BIND else "false"

        if self._active_flow == AuthFlowKind.UNIFIED_MYERIRA:
            sms_env = self._rpc.call(
                "/credential/authenticateSmsFreemium",
                {
                    "code": clean_code,
                    "challengeReason": "DEVICE_AUTH",
                    "challengeMethod": "OP",
                    "bindDevice": bind_str,
                },
                check_mode=EnvelopeCheckMode.RETURN_ENVELOPE,
            )
            if (
                sms_env.header.status != HeaderStatus.SUCCESS
                or sms_env.header.auth_level not in _AUTHENTICATED_LEVELS
            ):
                self._state.transition(AuthPhase.REJECTED)
                msg = redact_text(
                    sms_env.header.errors[0].message
                    if sms_env.header.errors
                    else f"SMS verification rejected (authLevel={sms_env.header.auth_level!r})."
                )
                raise LoginRejectedError(
                    f"Empower SMS verification failed: {msg}",
                    errors=_redact_sp_errors(sms_env.header),
                )
            self._state.transition(AuthPhase.SESSION_AUTHENTICATED)
            return self.persist_current_session()

        legacy_sms_env = self._rpc.call(
            "/credential/authenticateSms",
            {
                "code": clean_code,
                "challengeReason": "DEVICE_AUTH",
                "challengeMethod": "OP",
                "bindDevice": "false",
            },
            check_mode=EnvelopeCheckMode.RETURN_ENVELOPE,
        )
        if legacy_sms_env.header.status != HeaderStatus.SUCCESS:
            self._state.transition(AuthPhase.REJECTED)
            self._raise_legacy_rejection(legacy_sms_env.header)
        self._state.transition(AuthPhase.MFA_VERIFIED)
        self._submit_legacy_password(credentials.password, device_binding=device_binding)
        return self.persist_current_session()

    def _start_myerira_flow(self, credentials: Credentials) -> None:
        self._rpc.set_base_url(DEFAULT_API_BASE_URL)
        auth_payload: dict[str, Any] = {
            "deviceFingerPrint": self._device_fingerprint,
            "userAgent": self._user_agent,
            "language": "en-US",
            "hasLiedLanguages": False,
            "hasLiedResolution": False,
            "hasLiedOs": False,
            "hasLiedBrowser": False,
            "userName": credentials.username,
            "password": credentials.password,
            "flowName": "mfa",
            "accu": "MYERIRA",
            "requestSrc": "empower_browser",
        }
        auth_resp = self._rpc.call_raw_json(
            "/auth/multiauth/noauth/authenticate",
            auth_payload,
        )
        id_token = auth_resp.get("idToken")
        if auth_resp.get("success") is not True or not isinstance(id_token, str) or not id_token:
            self._state.transition(AuthPhase.REJECTED)
            err_detail = redact_text(
                str(auth_resp.get("errorMessage") or auth_resp.get("status") or "rejected")
            )
            raise LoginRejectedError(
                f"Empower MYERIRA multiauth rejected sign-in ({err_detail}).",
                errors=({"message": err_detail},),
            )

        token_endpoint = resolve_token_endpoint(auth_resp.get("destinationUrl"))
        token_env = self._rpc.call(
            token_endpoint,
            {"idToken": id_token},
            check_mode=EnvelopeCheckMode.RETURN_ENVELOPE,
        )
        if token_env.header.status == HeaderStatus.SUCCESS:
            if token_env.header.auth_level in _AUTHENTICATED_LEVELS:
                self._state.transition(AuthPhase.SESSION_AUTHENTICATED)
                return
            if token_env.header.auth_level not in (None, "NONE") and self._rpc.csrf:
                self._state.transition(AuthPhase.TOKEN_ISSUED)
                raise TwoFactorRequiredError("SMS 2FA required to complete MYERIRA device binding.")
            self._state.transition(AuthPhase.REJECTED)
            raise LoginRejectedError(
                "Empower token exchange succeeded without an authenticated authLevel "
                f"(authLevel={token_env.header.auth_level!r}).",
                errors=_redact_sp_errors(token_env.header),
            )

        auth_required = any(
            str(err.code) == "200" or "authorization required" in err.message.lower()
            for err in token_env.header.errors
        )
        if not auth_required or not self._rpc.csrf:
            self._state.transition(AuthPhase.REJECTED)
            msg = redact_text(
                token_env.header.errors[0].message
                if token_env.header.errors
                else "Token exchange failed without MFA challenge."
            )
            raise LoginRejectedError(
                f"Empower token exchange failed: {msg}",
                errors=_redact_sp_errors(token_env.header),
            )

        self._state.transition(AuthPhase.TOKEN_ISSUED)
        raise TwoFactorRequiredError("SMS 2FA required to complete MYERIRA device binding.")

    def _start_legacy_identify_flow(
        self,
        credentials: Credentials,
        *,
        device_binding: DeviceBinding,
        persistent_cookies: tuple[CookieRecord, ...] = (),
    ) -> None:
        initial_csrf = self._fetch_landing_csrf()
        self._rpc.set_csrf(initial_csrf)
        self._state.transition(AuthPhase.CSRF_ACQUIRED)

        id_env = self._rpc.call(
            "/login/identifyUser",
            {
                "username": credentials.username,
                "bindDevice": "false",
                "skipLinkAccount": "false",
                "redirectTo": "",
                "skipFirstUse": "",
                "referrerId": "",
            },
            check_mode=EnvelopeCheckMode.RETURN_ENVELOPE,
        )

        is_migrated = any(
            str(e.code) == "920" or "migrated" in e.message.lower() for e in id_env.header.errors
        )
        if is_migrated:
            self._active_flow = AuthFlowKind.UNIFIED_MYERIRA
            self._state.reset()
            self._clear_runtime_auth_artifacts()
            self._import_persistent_cookies(persistent_cookies, base_url=DEFAULT_API_BASE_URL)
            self._start_myerira_flow(credentials)
            return

        if (
            id_env.header.status != HeaderStatus.SUCCESS
            or not self._rpc.csrf
            or id_env.header.auth_level in (None, "NONE")
        ):
            self._state.transition(AuthPhase.REJECTED)
            self._raise_legacy_rejection(id_env.header)

        self._state.transition(AuthPhase.USER_IDENTIFIED)
        if id_env.header.auth_level in _AUTHENTICATED_LEVELS:
            self._state.transition(AuthPhase.SESSION_AUTHENTICATED)
            return

        if id_env.header.auth_level in _REMEMBERED_LEVELS:
            self._submit_legacy_password(credentials.password, device_binding=device_binding)
            return

        raise TwoFactorRequiredError("SMS 2FA required for unremembered device.")

    def _submit_legacy_password(self, password: str, *, device_binding: DeviceBinding) -> None:
        bind_str = "true" if device_binding == DeviceBinding.BIND else "false"
        pw_env = self._rpc.call(
            "/credential/authenticatePassword",
            {
                "bindDevice": bind_str,
                "deviceName": "",
                "redirectTo": "",
                "skipFirstUse": "",
                "skipLinkAccount": "false",
                "referrerId": "",
                "passwd": password,
            },
            check_mode=EnvelopeCheckMode.RETURN_ENVELOPE,
        )
        if pw_env.header.status != HeaderStatus.SUCCESS:
            self._state.transition(AuthPhase.REJECTED)
            self._raise_legacy_rejection(pw_env.header)

        if pw_env.header.auth_level not in _AUTHENTICATED_LEVELS:
            if (
                self._state.phase == AuthPhase.MFA_VERIFIED
                or pw_env.header.auth_level in (None, "NONE")
                or not self._rpc.csrf
            ):
                self._state.transition(AuthPhase.REJECTED)
                self._raise_legacy_rejection(pw_env.header)
            raise TwoFactorRequiredError(
                f"Password accepted with authLevel={pw_env.header.auth_level}; MFA still required."
            )
        self._state.transition(AuthPhase.SESSION_AUTHENTICATED)

    def _fetch_landing_csrf(self) -> str:
        resp = self._rpc.fetch_landing_page(
            "/page/login/goHome",
            cookie_isolation=CookieIsolation.SHARED_JAR,
        )
        extracted = extract_csrf_from_html(resp.text)
        if not extracted:
            raise EmpowerAuthError(
                f"Could not extract window.csrf from {self._rpc.base_url}/page/login/goHome"
            )
        return extracted

    @staticmethod
    def _raise_legacy_rejection(header: SpHeader) -> None:
        msg = redact_text(
            header.errors[0].message if header.errors else "Sign-in rejected by Empower."
        )
        dest = redact_text(header.destination_url) if header.destination_url else None
        raise LoginRejectedError(
            f"Empower rejected sign-in: {msg}",
            errors=_redact_sp_errors(header),
            destination_url=dest,
        )


def _redact_sp_errors(header: SpHeader) -> tuple[dict[str, Any], ...]:
    redacted_list: list[dict[str, Any]] = []
    for err in header.errors:
        if not is_str_dict(err.raw):
            continue
        cleaned = redact_sensitive(err.raw, _parent_key="errors")
        if is_str_dict(cleaned):
            redacted_list.append(dict(cleaned))
    return tuple(redacted_list)


def _prompt_sms_code_stderr() -> str:
    if not sys.stdin or not sys.stdin.isatty():
        raise InteractivePromptRequiredError(
            "SMS 2FA code prompt requires an interactive TTY on stdin."
        )
    sys.stderr.write("Enter Empower SMS verification code: ")
    sys.stderr.flush()
    try:
        return input().strip()
    except EOFError:
        raise EmpowerAuthError("SMS verification cancelled (EOF on stdin).") from None
