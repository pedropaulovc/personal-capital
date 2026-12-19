"""Unified synchronous Empower Personal Dashboard client (`EmpowerClient`)."""

from __future__ import annotations

from enum import Enum
from typing import TYPE_CHECKING, Any

from personal_capital.auth.flows import AuthService
from personal_capital.auth.importers import import_session_from_curl
from personal_capital.domain.accounts import AccountsService
from personal_capital.domain.cashflow import CashflowService
from personal_capital.domain.histories import HistoriesService
from personal_capital.domain.investments import InvestmentsService
from personal_capital.domain.planners import PlannersService
from personal_capital.domain.profile import ProfileService
from personal_capital.domain.taxonomy import CategoriesService, TagsService
from personal_capital.domain.transactions import TransactionsService
from personal_capital.enums import (
    CassetteMode,
    EnvelopeCheckMode,
    MutationPolicy,
    PacingProfile,
    PayloadEncoding,
    SessionPersistence,
    TransportKind,
    UnknownRoutePolicy,
)
from personal_capital.exceptions import EmpowerConfigurationError, SessionExpiredError
from personal_capital.pacing import PacingController
from personal_capital.rpc import RpcClient, RpcEnvelope
from personal_capital.scrubber import CassetteStore
from personal_capital.session import (
    ALLOWED_BASE_URLS,
    DEFAULT_CIRCUIT_PATH,
    SessionState,
    SessionStore,
)
from personal_capital.telemetry import TelemetryInstruments, build_telemetry
from personal_capital.transport.curl_cffi_transport import (
    DEFAULT_API_BASE_URL,
    DEFAULT_FRONTEND_ORIGIN,
    CurlCffiTransport,
)
from personal_capital.transport.replay_transport import ReplayTransport

if TYPE_CHECKING:
    from pathlib import Path
    from types import TracebackType

    from personal_capital.circuit_breaker import CircuitBreaker
    from personal_capital.transport.protocol import HttpTransport


def resolve_frontend_origin(base_url: str) -> str:
    """Resolve matching frontend `Origin` / `Referer` root for an Empower API `base_url`."""
    if base_url.rstrip("/").lower() == "https://home.personalcapital.com":
        return "https://home.personalcapital.com"
    return DEFAULT_FRONTEND_ORIGIN


class _UnsetCircuitPath(Enum):
    UNSET = "unset"


_UNSET_CIRCUIT_PATH = _UnsetCircuitPath.UNSET


def _resolve_client_session_store(
    *,
    session_store: SessionStore | None,
    session_path: Path | None,
    caller_transport: HttpTransport | None,
    resolved_transport_kind: TransportKind,
    cassette_mode: CassetteMode | None,
) -> SessionStore:
    if session_store is not None:
        return session_store
    if session_path is not None:
        return SessionStore(session_path)
    if (
        caller_transport is None
        and resolved_transport_kind != TransportKind.REPLAY
        and cassette_mode not in (CassetteMode.REPLAY_ONLY, CassetteMode.RECORD_ONCE)
    ):
        return SessionStore(None)
    return SessionStore(persistence=SessionPersistence.MEMORY)


def _build_cached_runtime_store(
    disk_store: SessionStore,
    cached: SessionState,
    cassette_mode: CassetteMode | None,
) -> SessionStore:
    if cassette_mode not in (CassetteMode.REPLAY_ONLY, CassetteMode.RECORD_ONCE):
        return disk_store
    mem_store = SessionStore(persistence=SessionPersistence.MEMORY)
    mem_store.save(cached)
    return mem_store


def _build_client_transport(
    transport: HttpTransport | None,
    *,
    clean_base: str,
    cassette_mode: CassetteMode | None,
    cassette_dir: Path | None,
) -> tuple[HttpTransport, HttpTransport | None]:
    if cassette_dir is not None and cassette_mode is None:
        raise EmpowerConfigurationError("cassette_dir requires cassette_mode to be set explicitly.")
    if isinstance(transport, ReplayTransport) and (
        cassette_mode is not None or cassette_dir is not None
    ):
        raise EmpowerConfigurationError(
            "Cannot combine an explicit ReplayTransport instance with cassette_mode/cassette_dir."
        )
    if transport is not None and cassette_mode == CassetteMode.REPLAY_ONLY:
        raise EmpowerConfigurationError(
            "CassetteMode.REPLAY_ONLY cannot be combined with a live transport instance."
        )

    store = CassetteStore(cassette_dir.expanduser()) if cassette_dir is not None else None
    if cassette_mode == CassetteMode.REPLAY_ONLY:
        return ReplayTransport(mode=CassetteMode.REPLAY_ONLY, store=store), None

    owned_transport: HttpTransport | None = None
    live_transport = transport
    if live_transport is None:
        owned_transport = CurlCffiTransport(frontend_origin=resolve_frontend_origin(clean_base))
        live_transport = owned_transport

    if cassette_mode is None:
        return live_transport, owned_transport

    try:
        wrapped = ReplayTransport(
            mode=cassette_mode,
            store=store,
            inner=live_transport,
        )
    except BaseException:
        if owned_transport is not None:
            owned_transport.close()
        raise
    return wrapped, owned_transport


class EmpowerClient:
    """Anti-bot-aware, typed Python client for Empower Personal Dashboard."""

    def __init__(
        self,
        transport: HttpTransport | None = None,
        *,
        base_url: str = DEFAULT_API_BASE_URL,
        mutation_policy: MutationPolicy = MutationPolicy.READ_ONLY,
        unknown_route_policy: UnknownRoutePolicy = UnknownRoutePolicy.TREAT_AS_DASHBOARD_MUTATION,
        pacing_profile: PacingProfile | None = None,
        pacing: PacingController | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        circuit_state_path: Path | _UnsetCircuitPath | None = _UNSET_CIRCUIT_PATH,
        session_store: SessionStore | None = None,
        session_path: Path | None = None,
        cassette_mode: CassetteMode | None = None,
        cassette_dir: Path | None = None,
        telemetry: TelemetryInstruments | None = None,
        timeout_seconds: float = 30.0,
    ) -> None:
        clean_base = base_url.rstrip("/")
        if clean_base not in ALLOWED_BASE_URLS:
            raise EmpowerConfigurationError(
                f"Untrusted Empower base_url {base_url!r}; expected one of "
                f"{sorted(ALLOWED_BASE_URLS)}."
            )
        if pacing is not None and pacing_profile is not None:
            raise EmpowerConfigurationError(
                "Cannot combine an explicit 'pacing' controller with 'pacing_profile'."
            )
        if circuit_breaker is not None and not isinstance(circuit_state_path, _UnsetCircuitPath):
            raise EmpowerConfigurationError(
                "Cannot combine an explicit 'circuit_breaker' instance with 'circuit_state_path'."
            )
        if session_store is not None and session_path is not None:
            raise EmpowerConfigurationError(
                "Cannot combine an explicit 'session_store' instance with 'session_path'."
            )

        resolved_transport, owned_transport = _build_client_transport(
            transport,
            clean_base=clean_base,
            cassette_mode=cassette_mode,
            cassette_dir=cassette_dir,
        )
        try:
            resolved_telemetry = telemetry if telemetry is not None else build_telemetry()
            resolved_pacing = pacing
            if resolved_pacing is None and pacing_profile is not None:
                resolved_pacing = PacingController(
                    pacing_profile,
                    transport_kind=resolved_transport.kind,
                    telemetry=resolved_telemetry,
                )

            if isinstance(circuit_state_path, _UnsetCircuitPath):
                effective_circuit_path: Path | None = (
                    DEFAULT_CIRCUIT_PATH
                    if circuit_breaker is None
                    and transport is None
                    and resolved_transport.kind != TransportKind.REPLAY
                    else None
                )
            else:
                effective_circuit_path = circuit_state_path
            resolved_circuit_path = (
                effective_circuit_path.expanduser() if effective_circuit_path is not None else None
            )

            self._rpc = RpcClient(
                resolved_transport,
                base_url=clean_base,
                mutation_policy=mutation_policy,
                unknown_route_policy=unknown_route_policy,
                pacing=resolved_pacing,
                circuit_breaker=circuit_breaker,
                circuit_state_path=resolved_circuit_path,
                telemetry=resolved_telemetry,
                timeout_seconds=timeout_seconds,
            )
            resolved_store = _resolve_client_session_store(
                session_store=session_store,
                session_path=session_path,
                caller_transport=transport,
                resolved_transport_kind=resolved_transport.kind,
                cassette_mode=cassette_mode,
            )
            self._auth = AuthService(self._rpc, session_store=resolved_store)
            self._accounts = AccountsService(self._rpc)
            self._histories = HistoriesService(self._rpc)
            self._investments = InvestmentsService(self._rpc)
            self._transactions = TransactionsService(self._rpc)
            self._categories = CategoriesService(self._rpc)
            self._tags = TagsService(self._rpc)
            self._cashflow = CashflowService(self._rpc)
            self._planners = PlannersService(self._rpc)
            self._profile = ProfileService(self._rpc)
        except BaseException:
            if owned_transport is not None:
                owned_transport.close()
            raise

    @classmethod
    def from_cached_session(
        cls,
        *,
        session_path: Path | None = None,
        circuit_state_path: Path | _UnsetCircuitPath | None = _UNSET_CIRCUIT_PATH,
        circuit_breaker: CircuitBreaker | None = None,
        mutation_policy: MutationPolicy = MutationPolicy.READ_ONLY,
        unknown_route_policy: UnknownRoutePolicy = UnknownRoutePolicy.TREAT_AS_DASHBOARD_MUTATION,
        pacing_profile: PacingProfile | None = None,
        pacing: PacingController | None = None,
        cassette_mode: CassetteMode | None = None,
        cassette_dir: Path | None = None,
        telemetry: TelemetryInstruments | None = None,
    ) -> EmpowerClient:
        """Construct a live client pre-loaded from the persisted `0600` session file."""
        store = SessionStore(session_path)
        cached = store.load()
        if cached is None:
            raise SessionExpiredError(
                f"No cached Empower session found at {store.path}. "
                "Run `pc auth browser`, `pc auth import-curl`, or `pc auth login` first.",
                endpoint="/login/querySession",
            )
        runtime_store = _build_cached_runtime_store(store, cached, cassette_mode)
        effective_profile = (
            pacing_profile
            if pacing_profile is not None
            else (None if pacing is not None else PacingProfile.STEALTH)
        )
        client = cls(
            base_url=cached.base_url,
            mutation_policy=mutation_policy,
            unknown_route_policy=unknown_route_policy,
            pacing_profile=effective_profile,
            pacing=pacing,
            circuit_breaker=circuit_breaker,
            circuit_state_path=circuit_state_path,
            session_store=runtime_store,
            cassette_mode=cassette_mode,
            cassette_dir=cassette_dir,
            telemetry=telemetry,
        )
        try:
            client.auth.apply_session_state(cached)
        except BaseException:
            client.close()
            raise
        return client

    @classmethod
    def from_curl(
        cls,
        curl_text: str,
        *,
        session_path: Path | None = None,
        circuit_state_path: Path | _UnsetCircuitPath | None = _UNSET_CIRCUIT_PATH,
        mutation_policy: MutationPolicy = MutationPolicy.READ_ONLY,
        pacing_profile: PacingProfile = PacingProfile.STEALTH,
    ) -> EmpowerClient:
        """Import a 'Copy as cURL' snippet, persist it atomically (`0600`), and return a client."""
        imported = import_session_from_curl(curl_text)
        store = SessionStore(session_path)
        client = cls(
            base_url=imported.base_url,
            mutation_policy=mutation_policy,
            pacing_profile=pacing_profile,
            circuit_state_path=circuit_state_path,
            session_store=store,
        )
        try:
            saved = store.save(imported)
            client.auth.apply_session_state(saved)
        except BaseException:
            client.close()
            raise
        return client

    @property
    def rpc(self) -> RpcClient:
        return self._rpc

    @property
    def auth(self) -> AuthService:
        return self._auth

    @property
    def accounts(self) -> AccountsService:
        return self._accounts

    @property
    def histories(self) -> HistoriesService:
        return self._histories

    @property
    def investments(self) -> InvestmentsService:
        return self._investments

    @property
    def transactions(self) -> TransactionsService:
        return self._transactions

    @property
    def categories(self) -> CategoriesService:
        return self._categories

    @property
    def tags(self) -> TagsService:
        return self._tags

    @property
    def cashflow(self) -> CashflowService:
        return self._cashflow

    @property
    def planners(self) -> PlannersService:
        return self._planners

    @property
    def profile(self) -> ProfileService:
        return self._profile

    @property
    def mutation_policy(self) -> MutationPolicy:
        return self._rpc.mutation_policy

    def set_mutation_policy(self, policy: MutationPolicy) -> None:
        self._rpc.set_mutation_policy(policy)

    def restore_session(self) -> SessionState | None:
        """Restore cached session state from disk into the active transport."""
        return self._auth.restore_cached_session()

    def raw_call(
        self,
        endpoint: str,
        payload: dict[str, Any] | None = None,
        *,
        encoding: PayloadEncoding = PayloadEncoding.FORM_URLENCODED,
        check_mode: EnvelopeCheckMode = EnvelopeCheckMode.RAISE_ON_FAILURE,
    ) -> RpcEnvelope:
        """Escape hatch to invoke any cataloged or policy-permitted `/api/` RPC endpoint."""
        return self._rpc.call(
            endpoint,
            payload,
            encoding=encoding,
            check_mode=check_mode,
        )

    def close(self) -> None:
        """Close the underlying HTTP transport."""
        self._rpc.transport.close()

    def __enter__(self) -> EmpowerClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()
