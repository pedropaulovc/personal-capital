"""Core Empower Personal Dashboard RPC engine (`spHeader`/`spData` wire protocol)."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from opentelemetry.trace import Status, StatusCode

from personal_capital._typing import empty_any_dict, is_obj_list, is_str_dict
from personal_capital.circuit_breaker import CircuitBreaker
from personal_capital.enums import (
    EndpointSafety,
    EnvelopeCheckMode,
    ExecutionStatus,
    HttpMethod,
    MutationPolicy,
    PacingProfile,
    PayloadEncoding,
    UnknownRoutePolicy,
)
from personal_capital.exceptions import (
    AccountMigratedError,
    EmpowerRpcError,
    MutationBlockedError,
    SessionExpiredError,
)
from personal_capital.pacing import PacingController
from personal_capital.routes import RouteSpec, lookup_route, normalize_rpc_path
from personal_capital.telemetry import TelemetryInstruments, build_telemetry, redact_sensitive
from personal_capital.transport.curl_cffi_transport import DEFAULT_API_BASE_URL
from personal_capital.transport.protocol import HttpRequest, HttpTransport

if TYPE_CHECKING:
    from pathlib import Path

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


@dataclass(frozen=True, slots=True)
class SpHeader:
    """Parsed Empower RPC response header envelope."""

    status_ok: bool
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
    redacted_request_payload: dict[str, Any] = field(default_factory=empty_any_dict)


def parse_sp_header(raw_header: dict[str, Any]) -> SpHeader:
    """Parse an upstream spHeader dictionary into a typed SpHeader."""
    errors_list: list[SpError] = []
    raw_errors = raw_header.get("errors")
    if is_obj_list(raw_errors):
        for item in raw_errors:
            if not is_str_dict(item):
                continue
            code_raw = item.get("code")
            code_val: int | str | None = code_raw if isinstance(code_raw, (int, str)) else None
            msg = str(item.get("message") or "")
            errors_list.append(SpError(code=code_val, message=msg, raw=dict(item)))

    version_raw = raw_header.get("SP_HEADER_VERSION")
    server_change_id = (
        int(version_raw) if isinstance(version_raw, int) and version_raw >= 0 else None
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
        status_ok=bool(raw_header.get("success", False)),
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
        self._mutation_policy = mutation_policy
        self._unknown_route_policy = unknown_route_policy
        self._telemetry = telemetry if telemetry is not None else build_telemetry()
        self._timeout_seconds = timeout_seconds
        self._csrf = initial_csrf
        self._last_server_change_id = initial_server_change_id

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
    def base_url(self) -> str:
        return self._base_url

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
        wire_payload = self._build_wire_payload(route, payload, encoding=encoding)
        redacted_raw = redact_sensitive(wire_payload)
        redacted_payload: dict[str, Any] = dict(redacted_raw) if is_str_dict(redacted_raw) else {}

        if self._should_short_circuit_dry_run(route):
            return RpcEnvelope(
                endpoint=route.path,
                execution_status=ExecutionStatus.DRY_RUN_SKIPPED,
                header=SpHeader(status_ok=True),
                data={},
                redacted_request_payload=redacted_payload,
            )

        url = f"{self._base_url}/api{route.path}"
        headers: dict[str, str] = {}
        if self._csrf:
            headers["X-CSRF"] = self._csrf

        span_attrs = {
            "pc.endpoint": route.path,
            "pc.domain": route.domain,
            "pc.safety": route.safety.value,
            "pc.transport": self._transport.kind.value,
        }
        with self._telemetry.tracer.start_as_current_span(
            "pc.rpc.call", attributes=span_attrs
        ) as span:
            self._circuit.before_request(route.path)
            self._pacing.wait_turn(route.path)

            started = time.perf_counter()
            try:
                response = self._transport.send(
                    HttpRequest(
                        method=HttpMethod.POST,
                        url=url,
                        headers=headers,
                        payload=wire_payload,
                        encoding=encoding,
                        timeout_seconds=self._timeout_seconds,
                    )
                )
            except Exception as exc:
                span.set_status(Status(StatusCode.ERROR, str(exc)))
                self._telemetry.rpc_requests.add(
                    1, attributes={**span_attrs, "pc.outcome": "network_error"}
                )
                raise

            elapsed_ms = (time.perf_counter() - started) * 1000.0
            self._telemetry.rpc_duration_ms.record(elapsed_ms, attributes=span_attrs)
            span.set_attribute("http.status_code", response.status_code)

            self._circuit.inspect_rpc_response(route.path, response)
            envelope = self._decode_and_update_state(
                route=route,
                status_code=response.status_code,
                body_text=response.text,
                redacted_payload=redacted_payload,
            )

            if check_mode == EnvelopeCheckMode.RAISE_ON_FAILURE and not envelope.header.status_ok:
                span.set_status(Status(StatusCode.ERROR, "spHeader.success is False"))
                self._telemetry.rpc_requests.add(
                    1, attributes={**span_attrs, "pc.outcome": "rpc_error"}
                )
                self._raise_for_failed_header(route, envelope.header)

            self._telemetry.rpc_requests.add(1, attributes={**span_attrs, "pc.outcome": "ok"})
            return envelope

    def call_raw_json(
        self,
        endpoint: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Execute a non-spHeader JSON endpoint under /api/ (e.g. multiauth/noauth/authenticate)."""
        route = self.resolve_route(endpoint)
        self._enforce_safety_gate(route)
        url = f"{self._base_url}/api{route.path}"
        span_attrs = {
            "pc.endpoint": route.path,
            "pc.domain": route.domain,
            "pc.safety": route.safety.value,
            "pc.transport": self._transport.kind.value,
        }
        with self._telemetry.tracer.start_as_current_span(
            "pc.rpc.call_raw_json", attributes=span_attrs
        ) as span:
            self._circuit.before_request(route.path)
            self._pacing.wait_turn(route.path)
            started = time.perf_counter()
            response = self._transport.send(
                HttpRequest(
                    method=HttpMethod.POST,
                    url=url,
                    payload=payload,
                    encoding=PayloadEncoding.JSON,
                    timeout_seconds=self._timeout_seconds,
                )
            )
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            self._telemetry.rpc_duration_ms.record(elapsed_ms, attributes=span_attrs)
            span.set_attribute("http.status_code", response.status_code)
            self._circuit.inspect_rpc_response(route.path, response)

            if response.status_code == 401:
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
                raise EmpowerRpcError(
                    f"Expected JSON object from {route.path}, got non-JSON payload.",
                    endpoint=route.path,
                ) from exc
            if not is_str_dict(decoded):
                raise EmpowerRpcError(
                    f"Expected JSON object from {route.path}, got {type(decoded).__name__}.",
                    endpoint=route.path,
                )
            self._telemetry.rpc_requests.add(1, attributes={**span_attrs, "pc.outcome": "ok"})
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
    ) -> RpcEnvelope:
        if status_code == 401:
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
            preview = " ".join(body_text.split())[:160]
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
        return RpcEnvelope(
            endpoint=route.path,
            execution_status=ExecutionStatus.EXECUTED,
            header=header,
            data=data_dict,
            redacted_request_payload=redacted_payload,
        )

    def _raise_for_failed_header(self, route: RouteSpec, header: SpHeader) -> None:
        first_error = header.errors[0] if header.errors else None
        first_code = first_error.code if first_error is not None else None
        first_msg = first_error.message if first_error is not None else "Unknown Empower RPC error"

        if str(first_code) == _MIGRATION_ERROR_CODE or "migrated" in first_msg.lower():
            raise AccountMigratedError(
                f"{route.path}: {first_msg}",
                destination_url=header.destination_url,
            )

        msg_lower = first_msg.lower()
        is_session_code = str(first_code) in _SESSION_ERROR_CODES
        is_session_msg = any(token in msg_lower for token in _SESSION_ERROR_SUBSTRINGS)
        is_expired_level = (
            route.safety != EndpointSafety.AUTH_FLOW and header.auth_level in _AUTH_EXPIRED_LEVELS
        )
        if is_session_code or is_session_msg or is_expired_level:
            self._csrf = ""
            raise SessionExpiredError(
                f"{route.path}: {first_msg}",
                endpoint=route.path,
                code=first_code,
            )

        raise EmpowerRpcError(
            f"{route.path}: {first_msg}",
            endpoint=route.path,
            code=first_code,
            sp_header=header.raw,
        )
