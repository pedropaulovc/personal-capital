"""VCR cassette recording/replay and in-memory mock HTTP transport."""

from __future__ import annotations

from typing import TYPE_CHECKING

from personal_capital.circuit_breaker import is_recordable_response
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
    def inner(self) -> HttpTransport | None:
        return self._inner

    @property
    def recorded_requests(self) -> tuple[HttpRequest, ...]:
        return tuple(self._recorded_requests)

    def send(self, request: HttpRequest) -> HttpResponse:
        return self.send_with_live_gate(request)

    def send_with_live_gate(
        self,
        request: HttpRequest,
        *,
        before_live_send: Callable[[], None] | None = None,
    ) -> HttpResponse:
        """Send request, running `before_live_send` only on live network misses."""
        if self._stub_handler is not None:
            stubbed = self._stub_handler(request)
            if stubbed is not None:
                self._recorded_requests.append(request)
                return stubbed

        if self._mode == CassetteMode.REPLAY_ONLY:
            key = (
                self._store.replay_key(
                    method=request.method.value,
                    url=request.url,
                    payload=request.payload,
                )
                if self._store is not None
                else compute_cassette_key(
                    method=request.method.value,
                    url=request.url,
                    payload=request.payload,
                )
            )
            if self._store is not None:
                cached = self._store.load(key)
                if cached is not None:
                    self._recorded_requests.append(request)
                    return HttpResponse(
                        status_code=cached.status_code,
                        headers=dict(cached.response_headers),
                        text=cached.response_body,
                        url=cached.url,
                    )
            raise CassetteMissError(
                f"No offline cassette or stub matched {request.method.value} "
                f"{request.url} (key={key}).",
                key=key,
            )

        assert self._inner is not None
        if self._mode == CassetteMode.PASSTHROUGH:
            if before_live_send is not None:
                before_live_send()
            self._recorded_requests.append(request)
            return self._inner.send(request)

        assert self._store is not None
        if self._mode == CassetteMode.RECORD_ONCE:
            record_key = self._store.record_key(
                method=request.method.value,
                url=request.url,
                payload=request.payload,
            )
            cached = self._store.load(record_key)
            if cached is not None:
                self._recorded_requests.append(request)
                return HttpResponse(
                    status_code=cached.status_code,
                    headers=dict(cached.response_headers),
                    text=cached.response_body,
                    url=cached.url,
                )
            if before_live_send is not None:
                before_live_send()
            self._recorded_requests.append(request)
            live_resp = self._inner.send(request)
            if is_recordable_response(live_resp, url=request.url):
                self._store.save(
                    key=record_key,
                    method=request.method.value,
                    url=request.url,
                    request_payload=request.payload,
                    status_code=live_resp.status_code,
                    response_headers=live_resp.headers,
                    response_body=live_resp.text,
                )
            return live_resp

        # CassetteMode.RECORD_OVERWRITE
        if before_live_send is not None:
            before_live_send()
        self._recorded_requests.append(request)
        live_resp = self._inner.send(request)
        if is_recordable_response(live_resp, url=request.url):
            overwrite_key = self._store.record_key(
                method=request.method.value,
                url=request.url,
                payload=request.payload,
            )
            self._store.save(
                key=overwrite_key,
                method=request.method.value,
                url=request.url,
                request_payload=request.payload,
                status_code=live_resp.status_code,
                response_headers=live_resp.headers,
                response_body=live_resp.text,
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

    def clear_cookies(self) -> None:
        self._cookies = ()
        if self._inner is not None:
            self._inner.clear_cookies()

    def close(self) -> None:
        if self._inner is not None:
            self._inner.close()
