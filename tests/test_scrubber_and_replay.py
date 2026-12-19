"""Unit tests for FixtureScrubber relational anonymization and ReplayTransport."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from personal_capital.enums import CassetteMode, HttpMethod, PayloadEncoding
from personal_capital.exceptions import CassetteMissError
from personal_capital.scrubber import CassetteStore, FixtureScrubber
from personal_capital.transport.protocol import CookieRecord, HttpRequest, HttpResponse
from personal_capital.transport.replay_transport import ReplayTransport

if TYPE_CHECKING:
    from pathlib import Path


class CountingLiveTransport:
    def __init__(self, response: HttpResponse) -> None:
        self._response = response
        self.calls = 0

    @property
    def kind(self):  # type: ignore[no-untyped-def]
        from personal_capital.enums import TransportKind

        return TransportKind.CURL_CFFI

    def send(self, request: HttpRequest) -> HttpResponse:
        self.calls += 1
        return self._response

    def export_cookies(self) -> tuple[CookieRecord, ...]:
        return ()

    def import_cookies(self, cookies: tuple[CookieRecord, ...]) -> None:
        return None

    def close(self) -> None:
        return None


def test_scrubber_preserves_relational_account_ids_and_redacts_pii() -> None:
    scrubber = FixtureScrubber()

    accounts_payload = {
        "spHeader": {
            "success": True,
            "csrf": "real-csrf-secret-999",
            "username": "pedro@real-domain.com",
        },
        "spData": {
            "accounts": [
                {
                    "userAccountId": 88442211,
                    "originalName": "Chase Sapphire Ending in 7783",
                    "balance": 1250.50,
                }
            ]
        },
    }
    histories_payload = {
        "spHeader": {"success": True},
        "spData": {
            "histories": [
                {
                    "date": "2026-12-18",
                    "balances": {
                        "88442211": 1250.50,
                        "88442211Annotation": "STALE",
                    },
                }
            ]
        },
    }

    scrubbed_accounts = scrubber.scrub_value(accounts_payload)
    scrubbed_histories = scrubber.scrub_value(histories_payload)

    assert scrubbed_accounts["spHeader"]["csrf"] == "synthetic-redacted-token"
    assert scrubbed_accounts["spHeader"]["username"] == "user@example.test"

    mapped_id = scrubbed_accounts["spData"]["accounts"][0]["userAccountId"]
    assert mapped_id == 100001
    assert "7783" not in scrubbed_accounts["spData"]["accounts"][0]["originalName"]

    balances_map = scrubbed_histories["spData"]["histories"][0]["balances"]
    assert str(mapped_id) in balances_map
    assert f"{mapped_id}Annotation" in balances_map


def test_replay_transport_record_once_and_offline_replay(tmp_path: Path) -> None:
    store = CassetteStore(tmp_path / "cassettes")
    raw_body = json.dumps(
        {
            "spHeader": {"success": True, "csrf": "live-secret-csrf"},
            "spData": {"accounts": [{"userAccountId": 5551234, "email": "alice@corp.io"}]},
        }
    )
    inner = CountingLiveTransport(
        HttpResponse(
            status_code=200,
            headers={"Content-Type": "application/json", "Set-Cookie": "JSESSIONID=secret"},
            text=raw_body,
            url="https://pc-api.empower-retirement.com/api/newaccount/getAccounts2",
        )
    )
    recorder = ReplayTransport(mode=CassetteMode.RECORD_ONCE, store=store, inner=inner)

    req = HttpRequest(
        method=HttpMethod.POST,
        url="https://pc-api.empower-retirement.com/api/newaccount/getAccounts2",
        payload={"csrf": "live-secret-csrf", "apiClient": "WEB", "lastServerChangeId": "-1"},
        encoding=PayloadEncoding.FORM_URLENCODED,
    )
    first_resp = recorder.send(req)
    assert inner.calls == 1
    assert first_resp.status_code == 200

    # Second request with a rotated CSRF still hits the same cassette without calling inner
    req_rotated = HttpRequest(
        method=HttpMethod.POST,
        url="https://pc-api.empower-retirement.com/api/newaccount/getAccounts2",
        payload={"csrf": "different-csrf", "apiClient": "WEB", "lastServerChangeId": "14"},
        encoding=PayloadEncoding.FORM_URLENCODED,
    )
    offline = ReplayTransport(mode=CassetteMode.REPLAY_ONLY, store=store)
    replayed = offline.send(req_rotated)
    assert inner.calls == 1
    decoded = json.loads(replayed.text)
    assert decoded["spHeader"]["csrf"] == "synthetic-redacted-token"
    assert decoded["spData"]["accounts"][0]["userAccountId"] == 100001
    assert "live-secret-csrf" not in replayed.text
    assert "alice@corp.io" not in replayed.text

    # Unrecorded endpoint raises CassetteMissError in REPLAY_ONLY
    missing_req = HttpRequest(
        method=HttpMethod.POST,
        url="https://pc-api.empower-retirement.com/api/invest/getHoldings",
    )
    with pytest.raises(CassetteMissError):
        offline.send(missing_req)
