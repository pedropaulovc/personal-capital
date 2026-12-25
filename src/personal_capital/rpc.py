"""Core Empower Personal Dashboard RPC engine (`spHeader`/`spData` wire protocol)."""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from personal_capital._typing import empty_any_dict, is_obj_list, is_str_dict
from personal_capital.circuit_breaker import CircuitBreaker
from personal_capital.enums import (
    CookieIsolation,
    EndpointSafety,
    EnvelopeCheckMode,
    ExecutionStatus,
    HeaderStatus,
    HttpMethod,
    MutationPolicy,
    PacingProfile,
    PayloadEncoding,
    ResponseOrigin,
    UnknownRoutePolicy,
)
from personal_capital.exceptions import (
    AccountMigratedError,
    CassetteMissError,
    CircuitOpenError,
    EmpowerRpcError,
    MutationBlockedError,
    SessionExpiredError,
)
from personal_capital.pacing import PacingController
from personal_capital.routes import RouteSpec, lookup_route, normalize_rpc_path
from personal_capital.telemetry import (
    TelemetryInstruments,
    build_telemetry,
    record_span_error,
    redact_sensitive,
    redact_text,
)
from personal_capital.transport.curl_cffi_transport import (
    DEFAULT_API_BASE_URL,
    DEFAULT_FRONTEND_ORIGIN,
    CurlCffiTransport,
)
from personal_capital.transport.protocol import HttpRequest, HttpResponse, HttpTransport
from personal_capital.transport.replay_transport import ReplayTransport

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

logger = logging.getLogger(__name__)

_SESSION_ERROR_CODES: frozenset[str] = frozenset({"201", "202", "203"})
_MIGRATION_ERROR_CODE = "920"
_AUTH_EXPIRED_LEVELS: frozenset[str] = frozenset({"NONE", "MFA_REQUIRED"})
_SESSION_ERROR_SUBSTRINGS: tuple[str, ...] = (
    "session not authenticated",
    "session expired",
    "no longer valid",
)


@dataclass(frozen=True, slots=True)
class SpError:
    """Structured error entry inside spHeader.errors."""

    code: int | str | None
    message: str
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


AUTHENTICATED_LEVELS: frozenset[str] = frozenset({"SESSION_AUTHENTICATED"})


@dataclass(frozen=True, slots=True)
class SpHeader:
    """Parsed Empower RPC response header envelope."""

    status: HeaderStatus
    auth_level: str | None = None
    csrf: str | None = None
    server_change_id: int | None = None
    username: str | None = None
    destination_url: str | None = None
    login_url: str | None = None
    errors: tuple[SpError, ...] = ()
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class RpcEnvelope:
    """Normalized Empower RPC response envelope."""

    endpoint: str
    execution_status: ExecutionStatus
    header: SpHeader
    data: dict[str, Any]
    items: tuple[Any, ...] = ()
    redacted_request_payload: dict[str, Any] = field(default_factory=empty_any_dict)


def _parse_header_status(raw_success: object) -> HeaderStatus:
    if raw_success is True:
        return HeaderStatus.SUCCESS
    if isinstance(raw_success, str) and raw_success.strip().lower() == "true":
        return HeaderStatus.SUCCESS
    return HeaderStatus.FAILURE


def parse_sp_header(raw_header: dict[str, Any]) -> SpHeader:
    """Parse an upstream spHeader dictionary into a typed SpHeader."""
    errors_list: list[SpError] = []
    raw_errors = raw_header.get("errors")
    if is_obj_list(raw_errors):
        for item in raw_errors:
            if not is_str_dict(item):
                continue
            code_raw = item.get("code")
            code_val: int | str | None = (
                code_raw
                if isinstance(code_raw, (int, str)) and not isinstance(code_raw, bool)
                else None
            )
            msg = str(item.get("message") or "")
            errors_list.append(SpError(code=code_val, message=msg, raw=dict(item)))

    version_raw = raw_header.get("SP_HEADER_VERSION")
    server_change_id = (
        int(version_raw)
        if isinstance(version_raw, int) and not isinstance(version_raw, bool) and version_raw >= 0
        else None
    )
    csrf_raw = raw_header.get("csrf")
    csrf = csrf_raw if isinstance(csrf_raw, str) and csrf_raw else None
    auth_raw = raw_header.get("authLevel")
    auth_level = auth_raw if isinstance(auth_raw, str) and auth_raw else None
    user_raw = raw_header.get("username")
    username = user_raw if isinstance(user_raw, str) and user_raw else None
    dest_raw = raw_header.get("destinationURL")
    destination_url = dest_raw if isinstance(dest_raw, str) and dest_raw else None
    login_raw = raw_header.get("loginURL")
    login_url = login_raw if isinstance(login_raw, str) and login_raw else None

    return SpHeader(
        status=_parse_header_status(raw_header.get("success")),
        auth_level=auth_level,
        csrf=csrf,
        server_change_id=server_change_id,
        username=username,
        destination_url=destination_url,
        login_url=login_url,
        errors=tuple(errors_list),
        raw=dict(raw_header),
    )


class RpcClient:
    """Low-level Empower RPC caller enforcing anti-bot pacing, circuit breaking, and guards."""

    def __init__(
        self,
        transport: HttpTransport,
        *,
        base_url: str = DEFAULT_API_BASE_URL,
        mutation_policy: MutationPolicy = MutationPolicy.READ_ONLY,
        unknown_route_policy: UnknownRoutePolicy = UnknownRoutePolicy.TREAT_AS_DASHBOARD_MUTATION,
        pacing: PacingController | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        circuit_state_path: Path | None = None,
        telemetry: TelemetryInstruments | None = None,
        timeout_seconds: float = 30.0,
        initial_csrf: str = "",
        initial_server_change_id: int = -1,
    ) -> None:
        self._transport = transport
        self._base_url = base_url.rstrip("/")
        if self._base_url != DEFAULT_API_BASE_URL:
            self._sync_transport_origin()
        self._mutation_policy = mutation_policy
        self._unknown_route_policy = unknown_route_policy
        self._telemetry = telemetry if telemetry is not None else build_telemetry()
        self._timeout_seconds = timeout_seconds
        self._csrf = initial_csrf
        self._last_server_change_id = initial_server_change_id
        self._last_response_origin: ResponseOrigin = ResponseOrigin.LIVE_NETWORK
        self._session_username = ""
        self._session_refresher: Callable[[SessionExpiredError], None] | None = None

        if pacing is not None:
            self._pacing = pacing
        if pacing is None:
            default_profile = (
                PacingProfile.OFF if transport.kind.value == "replay" else PacingProfile.STEALTH
            )
            self._pacing = PacingController(
                default_profile,
                transport_kind=transport.kind,
                telemetry=self._telemetry,
            )

        self._circuit = (
            circuit_breaker
            if circuit_breaker is not None
            else CircuitBreaker(state_path=circuit_state_path, telemetry=self._telemetry)
        )

    @property
    def transport(self) -> HttpTransport:
        return self._transport

    @property
    def telemetry(self) -> TelemetryInstruments:
        return self._telemetry

    @property
    def session_username(self) -> str:
        """Username the server last reported for the authenticated session, if any."""
        return self._session_username

    def set_session_username(self, username: str) -> None:
        self._session_username = username

    def set_session_refresher(self, refresher: Callable[[SessionExpiredError], None]) -> None:
        """Install the hook that signs in again (or raises) when the session has expired."""
        self._session_refresher = refresher

    def with_session_refresh[T](self, operation: Callable[[], T]) -> T:
        """Run `operation`, refreshing the session and retrying once if it has expired.

        The retry is safe for mutations: an expired session means the server rejected the call.
        The hook is detached meanwhile, so nested calls and the sign-in itself cannot recurse.
        """
        refresher = self._session_refresher
        if refresher is None:
            return operation()
        self._session_refresher = None
        try:
            try:
                return operation()
            except SessionExpiredError as exc:
                refresher(exc)
            return operation()
        finally:
            self._session_refresher = refresher

    @property
    def last_response_origin(self) -> ResponseOrigin:
        return self._last_response_origin

    @property
    def base_url(self) -> str:
        return self._base_url

    def set_base_url(self, base_url: str) -> None:
        """Update the RPC origin and synchronize CurlCffiTransport Origin/Referer headers."""
        self._base_url = base_url.rstrip("/")
        self._sync_transport_origin()

    def _sync_transport_origin(self) -> None:
        underlying = (
            self._transport.inner
            if isinstance(self._transport, ReplayTransport)
            else self._transport
        )
        if not isinstance(underlying, CurlCffiTransport):
            return
        host = (urlparse(self._base_url).hostname or "").lower()
        if host == "home.personalcapital.com":
            underlying.set_frontend_origin("https://home.personalcapital.com")
        elif host in ("pc-api.empower-retirement.com", "ira.empower-retirement.com"):
            underlying.set_frontend_origin(DEFAULT_FRONTEND_ORIGIN)

    @property
    def csrf(self) -> str:
        return self._csrf

    def set_csrf(self, token: str) -> None:
        self._csrf = token

    @property
    def last_server_change_id(self) -> int:
        return self._last_server_change_id

    def set_last_server_change_id(self, change_id: int) -> None:
        self._last_server_change_id = change_id

    @property
    def mutation_policy(self) -> MutationPolicy:
        return self._mutation_policy

    def set_mutation_policy(self, policy: MutationPolicy) -> None:
        self._mutation_policy = policy

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        return self._circuit

    @property
    def pacing(self) -> PacingController:
        return self._pacing

    def resolve_route(self, endpoint: str) -> RouteSpec:
        spec = lookup_route(endpoint, unknown_policy=self._unknown_route_policy)
        if spec is None:
            normalized = normalize_rpc_path(endpoint)
            raise MutationBlockedError(
                f"Uncataloged endpoint {normalized} is blocked by "
                "UnknownRoutePolicy.BLOCK_UNCATALOGED.",
                endpoint=normalized,
                safety=EndpointSafety.DASHBOARD_MUTATION,
                policy=self._mutation_policy,
            )
        return spec

    def call(
        self,
        endpoint: str,
        payload: dict[str, Any] | None = None,
        *,
        encoding: PayloadEncoding = PayloadEncoding.FORM_URLENCODED,
        check_mode: EnvelopeCheckMode = EnvelopeCheckMode.RAISE_ON_FAILURE,
    ) -> RpcEnvelope:
        """Execute an Empower `/api/<service>/<action>` RPC request."""
        route = self.resolve_route(endpoint)

        def _call() -> RpcEnvelope:
            return self._call_route(route, payload, encoding=encoding, check_mode=check_mode)

        if route.safety == EndpointSafety.AUTH_FLOW:
            return _call()
        return self.with_session_refresh(_call)

    def _call_route(
        self,
        route: RouteSpec,
        payload: dict[str, Any] | None,
        *,
        encoding: PayloadEncoding,
        check_mode: EnvelopeCheckMode,
    ) -> RpcEnvelope:
        wire_payload = self._build_wire_payload(route, payload, encoding=encoding)
        redacted_raw = redact_sensitive(wire_payload)
        redacted_payload: dict[str, Any] = dict(redacted_raw) if is_str_dict(redacted_raw) else {}

        if self._should_short_circuit_dry_run(route):
            return RpcEnvelope(
                endpoint=route.path,
                execution_status=ExecutionStatus.DRY_RUN_SKIPPED,
                header=SpHeader(status=HeaderStatus.SUCCESS),
                data={},
                redacted_request_payload=redacted_payload,
            )

        headers: dict[str, str] = {}
        if self._csrf:
            headers["X-CSRF"] = self._csrf

        span_attrs = self._span_attrs(route)
        with self._telemetry.tracer.start_as_current_span(
            "pc.rpc.call",
            attributes=span_attrs,
            record_exception=False,
            set_status_on_exception=False,
        ) as span:
            response = self._dispatch_post(
                route=route,
                headers=headers,
                payload=wire_payload,
                encoding=encoding,
                span=span,
                span_attrs=span_attrs,
            )
            try:
                envelope = self._decode_and_update_state(
                    route=route,
                    status_code=response.status_code,
                    body_text=response.text,
                    redacted_payload=redacted_payload,
                    response_origin=response.origin,
                )
                if (
                    check_mode == EnvelopeCheckMode.RAISE_ON_FAILURE
                    and envelope.header.status != HeaderStatus.SUCCESS
                ):
                    self._raise_for_failed_header(route, envelope.header)
            except Exception as exc:
                self._record_failure(span, span_attrs, "rpc_error", exc)
                raise

            self._telemetry.rpc_requests.add(1, attributes={**span_attrs, "pc.outcome": "ok"})
            return envelope

    def call_raw_json(
        self,
        endpoint: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Execute a non-spHeader JSON endpoint under /api/ (e.g. multiauth/noauth/authenticate)."""
        route = self.resolve_route(endpoint)
        redacted_raw = redact_sensitive(payload)
        redacted_payload: dict[str, Any] = dict(redacted_raw) if is_str_dict(redacted_raw) else {}

        if self._should_short_circuit_dry_run(route):
            return {
                "executionStatus": ExecutionStatus.DRY_RUN_SKIPPED.value,
                "endpoint": route.path,
                "redactedRequestPayload": redacted_payload,
            }

        span_attrs = self._span_attrs(route)
        with self._telemetry.tracer.start_as_current_span(
            "pc.rpc.call_raw_json",
            attributes=span_attrs,
            record_exception=False,
            set_status_on_exception=False,
        ) as span:
            response = self._dispatch_post(
                route=route,
                headers={},
                payload=payload,
                encoding=PayloadEncoding.JSON,
                span=span,
                span_attrs=span_attrs,
            )
            try:
                decoded = self._decode_raw_json_response(route, response)
            except Exception as exc:
                self._record_failure(span, span_attrs, "rpc_error", exc)
                raise

            self._telemetry.rpc_requests.add(1, attributes={**span_attrs, "pc.outcome": "ok"})
            return decoded

    def fetch_landing_page(
        self,
        path: str = "/page/login/goHome",
        *,
        cookie_isolation: CookieIsolation = CookieIsolation.ISOLATED_IF_AUTHENTICATED,
    ) -> HttpResponse:
        """Fetch an HTML landing page with full telemetry, circuit-breaker, and replay gating."""
        clean_path = "/" + path.lstrip("/")
        url = f"{self._base_url}{clean_path}"
        span_attrs = {
            "pc.endpoint": clean_path,
            "pc.domain": "auth",
            "pc.safety": EndpointSafety.AUTH_FLOW.value,
            "pc.transport": self._transport.kind.value,
        }
        request = HttpRequest(
            method=HttpMethod.GET,
            url=url,
            encoding=PayloadEncoding.EMPTY,
            cookie_isolation=cookie_isolation,
            timeout_seconds=self._timeout_seconds,
        )
        with self._telemetry.tracer.start_as_current_span(
            "pc.rpc.fetch_landing_page",
            attributes=span_attrs,
            record_exception=False,
            set_status_on_exception=False,
        ) as span:
            response = self._dispatch_request(
                endpoint_label=clean_path,
                request=request,
                response_inspector=self._circuit.inspect_html_response,
                span=span,
                span_attrs=span_attrs,
            )
            self._telemetry.rpc_requests.add(1, attributes={**span_attrs, "pc.outcome": "ok"})
        return response

    def _record_failure(
        self,
        span: Any,
        span_attrs: dict[str, str],
        outcome: str,
        exc: Exception,
    ) -> None:
        record_span_error(span, exc)
        attributes = {**span_attrs, "pc.outcome": outcome}
        self._telemetry.rpc_requests.add(1, attributes=attributes)
        logger.warning(
            "rpc %s %s: %s",
            span_attrs["pc.endpoint"],
            outcome,
            redact_text(str(exc)),
            extra=attributes,
        )

    def _span_attrs(self, route: RouteSpec) -> dict[str, str]:
        return {
            "pc.endpoint": route.path,
            "pc.domain": route.domain,
            "pc.safety": route.safety.value,
            "pc.transport": self._transport.kind.value,
        }

    def _dispatch_post(
        self,
        *,
        route: RouteSpec,
        headers: dict[str, str],
        payload: dict[str, Any],
        encoding: PayloadEncoding,
        span: Any,
        span_attrs: dict[str, str],
    ) -> HttpResponse:
        url = f"{self._base_url}/api{route.path}"
        request = HttpRequest(
            method=HttpMethod.POST,
            url=url,
            headers=headers,
            payload=payload,
            encoding=encoding,
            timeout_seconds=self._timeout_seconds,
        )
        return self._dispatch_request(
            endpoint_label=route.path,
            request=request,
            response_inspector=self._circuit.inspect_rpc_response,
            span=span,
            span_attrs=span_attrs,
        )

    def _dispatch_request(
        self,
        *,
        endpoint_label: str,
        request: HttpRequest,
        response_inspector: Callable[[str, HttpResponse], None],
        span: Any,
        span_attrs: dict[str, str],
    ) -> HttpResponse:
        started = time.perf_counter()

        def _live_gate() -> None:
            nonlocal started
            self._circuit.before_request(endpoint_label)
            self._pacing.wait_turn(endpoint_label)
            self._circuit.before_request(endpoint_label)
            started = time.perf_counter()

        try:
            if isinstance(self._transport, ReplayTransport):
                response = self._transport.send_with_live_gate(
                    request,
                    before_live_send=_live_gate,
                )
            else:
                _live_gate()
                response = self._transport.send(request)
        except CircuitOpenError as exc:
            self._record_failure(span, span_attrs, "circuit_open", exc)
            raise
        except CassetteMissError as exc:
            self._record_failure(span, span_attrs, "cassette_miss", exc)
            raise
        except Exception as exc:
            self._record_failure(span, span_attrs, "network_error", exc)
            raise

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        self._telemetry.rpc_duration_ms.record(elapsed_ms, attributes=span_attrs)
        span.set_attribute("http.status_code", response.status_code)
        logger.info(
            "rpc %s HTTP %d in %.0f ms",
            endpoint_label,
            response.status_code,
            elapsed_ms,
            extra={
                **span_attrs,
                "http.status_code": response.status_code,
                "pc.duration_ms": elapsed_ms,
            },
        )

        try:
            response_inspector(endpoint_label, response)
        except SessionExpiredError as exc:
            self._record_failure(span, span_attrs, "login_redirect", exc)
            raise
        except Exception as exc:
            self._record_failure(span, span_attrs, "circuit_tripped", exc)
            raise

        self._last_response_origin = response.origin
        return response

    def _decode_raw_json_response(
        self,
        route: RouteSpec,
        response: HttpResponse,
    ) -> dict[str, Any]:
        if response.status_code == 401:
            self._csrf = ""
            raise SessionExpiredError(
                f"HTTP 401 Unauthorized on {route.path}",
                endpoint=route.path,
                code=401,
            )
        if response.status_code < 200 or response.status_code >= 300:
            raise EmpowerRpcError(
                f"HTTP {response.status_code} returned from {route.path}",
                endpoint=route.path,
                code=response.status_code,
            )
        try:
            decoded: object = json.loads(response.text)
        except json.JSONDecodeError as exc:
            preview = " ".join(redact_text(response.text[:1024]).split())[:160]
            raise EmpowerRpcError(
                f"Expected JSON object from {route.path}, got: {preview!r}",
                endpoint=route.path,
            ) from exc
        if not is_str_dict(decoded):
            raise EmpowerRpcError(
                f"Expected JSON object from {route.path}, got {type(decoded).__name__}.",
                endpoint=route.path,
            )
        return decoded

    def _enforce_safety_gate(self, route: RouteSpec) -> None:
        if route.safety == EndpointSafety.FORBIDDEN_MONEY_MOVEMENT:
            raise MutationBlockedError(
                f"Endpoint {route.path} is classified as FORBIDDEN_MONEY_MOVEMENT and is "
                "structurally disabled to prevent real-money transfers or trade execution.",
                endpoint=route.path,
                safety=route.safety,
                policy=self._mutation_policy,
            )

        if (
            route.safety == EndpointSafety.DASHBOARD_MUTATION
            and self._mutation_policy == MutationPolicy.READ_ONLY
        ):
            raise MutationBlockedError(
                f"Mutation endpoint {route.path} is blocked under MutationPolicy.READ_ONLY. "
                "Configure MutationPolicy.DRY_RUN or MutationPolicy.LIVE_WRITE.",
                endpoint=route.path,
                safety=route.safety,
                policy=self._mutation_policy,
            )

    def _should_short_circuit_dry_run(self, route: RouteSpec) -> bool:
        self._enforce_safety_gate(route)
        return (
            route.safety == EndpointSafety.DASHBOARD_MUTATION
            and self._mutation_policy == MutationPolicy.DRY_RUN
        )

    def _build_wire_payload(
        self,
        route: RouteSpec,
        caller_payload: dict[str, Any] | None,
        *,
        encoding: PayloadEncoding,
    ) -> dict[str, Any]:
        if encoding == PayloadEncoding.JSON:
            return dict(caller_payload or {})

        base: dict[str, Any] = {
            "csrf": self._csrf,
            "apiClient": "WEB",
        }
        if route.safety != EndpointSafety.AUTH_FLOW:
            base["lastServerChangeId"] = str(self._last_server_change_id)
        if caller_payload is not None:
            base.update(caller_payload)
        return base

    def _decode_and_update_state(
        self,
        *,
        route: RouteSpec,
        status_code: int,
        body_text: str,
        redacted_payload: dict[str, Any],
        response_origin: ResponseOrigin = ResponseOrigin.LIVE_NETWORK,
    ) -> RpcEnvelope:
        if status_code == 401:
            self._csrf = ""
            raise SessionExpiredError(
                f"HTTP 401 Unauthorized from {route.path}",
                endpoint=route.path,
                code=401,
            )
        if status_code != 200:
            raise EmpowerRpcError(
                f"Empower RPC {route.path} failed with HTTP {status_code}.",
                endpoint=route.path,
                code=status_code,
            )
        try:
            decoded: object = json.loads(body_text)
        except json.JSONDecodeError as exc:
            preview = " ".join(redact_text(body_text[:1024]).split())[:160]
            raise EmpowerRpcError(
                f"Empower RPC {route.path} returned invalid JSON: {preview!r}",
                endpoint=route.path,
            ) from exc

        if not is_str_dict(decoded):
            raise EmpowerRpcError(
                f"Empower RPC {route.path} returned {type(decoded).__name__}, "
                "expected JSON object.",
                endpoint=route.path,
            )

        raw_header = decoded.get("spHeader")
        header_dict: dict[str, Any] = dict(raw_header) if is_str_dict(raw_header) else {}
        header = parse_sp_header(header_dict)

        if response_origin != ResponseOrigin.RECORD_CACHE_HIT:
            if header.username and header.auth_level == "SESSION_AUTHENTICATED":
                self._session_username = header.username
            if header.csrf and header.csrf != self._csrf:
                self._csrf = header.csrf
                self._telemetry.csrf_rotations.add(1, attributes={"pc.endpoint": route.path})

            if (
                header.server_change_id is not None
                and header.server_change_id > self._last_server_change_id
            ):
                self._last_server_change_id = header.server_change_id

        raw_data = decoded.get("spData")
        data_dict: dict[str, Any] = dict(raw_data) if is_str_dict(raw_data) else {}
        items_tuple: tuple[Any, ...] = tuple(raw_data) if is_obj_list(raw_data) else ()
        return RpcEnvelope(
            endpoint=route.path,
            execution_status=ExecutionStatus.EXECUTED,
            header=header,
            data=data_dict,
            items=items_tuple,
            redacted_request_payload=redacted_payload,
        )

    def _raise_for_failed_header(self, route: RouteSpec, header: SpHeader) -> None:
        for err in header.errors:
            if str(err.code) == _MIGRATION_ERROR_CODE or "migrated" in err.message.lower():
                self._csrf = ""
                raise AccountMigratedError(
                    f"{route.path}: {err.message}",
                    destination_url=header.destination_url,
                )

        for err in header.errors:
            msg_lower = err.message.lower()
            is_session_code = str(err.code) in _SESSION_ERROR_CODES
            is_session_msg = any(token in msg_lower for token in _SESSION_ERROR_SUBSTRINGS)
            if is_session_code or is_session_msg:
                self._csrf = ""
                raise SessionExpiredError(
                    f"{route.path}: {err.message}",
                    endpoint=route.path,
                    code=err.code,
                )

        if route.safety != EndpointSafety.AUTH_FLOW and header.auth_level in _AUTH_EXPIRED_LEVELS:
            first_msg = (
                header.errors[0].message if header.errors else "Session is no longer authenticated."
            )
            first_code = header.errors[0].code if header.errors else None
            self._csrf = ""
            raise SessionExpiredError(
                f"{route.path}: {first_msg}",
                endpoint=route.path,
                code=first_code,
            )

        first_error = header.errors[0] if header.errors else None
        first_code = first_error.code if first_error is not None else None
        first_msg = first_error.message if first_error is not None else "Unknown Empower RPC error"
        redacted_header_raw = redact_sensitive(header.raw)
        redacted_header = dict(redacted_header_raw) if is_str_dict(redacted_header_raw) else {}
        raise EmpowerRpcError(
            f"{route.path}: {first_msg}",
            endpoint=route.path,
            code=first_code,
            sp_header=redacted_header,
        )
