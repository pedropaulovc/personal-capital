"""VCR cassette recording/replay and in-memory mock HTTP transport."""

from __future__ import annotations

from typing import TYPE_CHECKING

from personal_capital.enums import CassetteMode, TransportKind
from personal_capital.exceptions import CassetteMissError, EmpowerConfigurationError
from personal_capital.scrubber import CassetteStore, compute_cassette_key
from personal_capital.transport.protocol import (
    CookieRecord,
    HttpRequest,
    HttpResponse,
    HttpTransport,
)

if TYPE_CHECKING:
    from collections.abc import Callable


class ReplayTransport:
    """Offline-capable transport supporting scrubbed cassette recording, replay, and test stubs."""

    def __init__(
        self,
        *,
        mode: CassetteMode = CassetteMode.REPLAY_ONLY,
        store: CassetteStore | None = None,
        inner: HttpTransport | None = None,
        stub_handler: Callable[[HttpRequest], HttpResponse | None] | None = None,
    ) -> None:
        if mode != CassetteMode.REPLAY_ONLY and inner is None:
            raise EmpowerConfigurationError(
                f"CassetteMode.{mode.name} requires a live inner HttpTransport."
            )
        if mode in (CassetteMode.RECORD_ONCE, CassetteMode.RECORD_OVERWRITE) and store is None:
            raise EmpowerConfigurationError(
                f"CassetteMode.{mode.name} requires a CassetteStore to persist scrubbed fixtures."
            )
        self._mode = mode
        self._store = store
        self._inner = inner
        self._stub_handler = stub_handler
        self._cookies: tuple[CookieRecord, ...] = ()
        self._recorded_requests: list[HttpRequest] = []

    @property
    def kind(self) -> TransportKind:
        if self._mode == CassetteMode.REPLAY_ONLY:
            return TransportKind.REPLAY
        if self._inner is not None:
            return self._inner.kind
        return TransportKind.REPLAY

    @property
    def recorded_requests(self) -> tuple[HttpRequest, ...]:
        return tuple(self._recorded_requests)

    def _resolve_key(self, request: HttpRequest) -> str:
        if self._store is not None:
            return self._store.key_for_request(
                method=request.method.value,
                url=request.url,
                payload=request.payload,
            )
        return compute_cassette_key(
            method=request.method.value,
            url=request.url,
            payload=request.payload,
        )

    def has_cached_response(self, request: HttpRequest) -> bool:
        """Return True if `request` will be satisfied offline from a stub or existing cassette."""
        if self._stub_handler is not None or self._mode == CassetteMode.REPLAY_ONLY:
            return True
        if self._mode == CassetteMode.RECORD_ONCE and self._store is not None:
            key = self._resolve_key(request)
            return self._store.load(key) is not None
        return False

    def send(self, request: HttpRequest) -> HttpResponse:
        self._recorded_requests.append(request)

        if self._stub_handler is not None:
            stubbed = self._stub_handler(request)
            if stubbed is not None:
                return stubbed

        key = self._resolve_key(request)

        if self._mode == CassetteMode.PASSTHROUGH:
            assert self._inner is not None
            return self._inner.send(request)

        if (
            self._mode in (CassetteMode.REPLAY_ONLY, CassetteMode.RECORD_ONCE)
            and self._store is not None
        ):
            cached = self._store.load(key)
            if cached is not None:
                return HttpResponse(
                    status_code=cached.status_code,
                    headers=dict(cached.response_headers),
                    text=cached.response_body,
                    url=cached.url,
                )

        if self._mode == CassetteMode.REPLAY_ONLY:
            raise CassetteMissError(
                f"No offline cassette or stub matched {request.method.value} "
                f"{request.url} (key={key}).",
                key=key,
            )

        assert self._inner is not None
        live_resp = self._inner.send(request)
        if self._store is not None and 200 <= live_resp.status_code < 300:
            saved_entry = self._store.save(
                key=key,
                method=request.method.value,
                url=request.url,
                request_payload=request.payload,
                status_code=live_resp.status_code,
                response_headers=live_resp.headers,
                response_body=live_resp.text,
            )
            return HttpResponse(
                status_code=saved_entry.status_code,
                headers=dict(saved_entry.response_headers),
                text=saved_entry.response_body,
                url=saved_entry.url,
            )
        return live_resp

    def export_cookies(self) -> tuple[CookieRecord, ...]:
        if self._inner is not None:
            return self._inner.export_cookies()
        return self._cookies

    def import_cookies(self, cookies: tuple[CookieRecord, ...]) -> None:
        self._cookies = tuple(cookies)
        if self._inner is not None:
            self._inner.import_cookies(cookies)

    def close(self) -> None:
        if self._inner is not None:
            self._inner.close()
