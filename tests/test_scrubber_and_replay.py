"""Unit tests for FixtureScrubber relational anonymization and ReplayTransport."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from personal_capital.enums import CassetteMode, HttpMethod, IdMappingMode, PayloadEncoding
from personal_capital.exceptions import CassetteMissError, EmpowerConfigurationError
from personal_capital.scrubber import CassetteStore, FixtureScrubber, compute_cassette_key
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

    def clear_cookies(self) -> None:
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

    # Tuples of IDs and nested secret dicts must also be scrubbed
    tuple_scrubbed = scrubber.scrub_value(
        {
            "userAccountIds": (88442211,),
            "items": ({"password": "my-secret-password", "email": "alice@corp.io"},),
        }
    )
    assert tuple_scrubbed["userAccountIds"] == [100001]
    assert tuple_scrubbed["items"][0]["password"] == "synthetic-redacted-token"
    assert tuple_scrubbed["items"][0]["email"] == "user@example.test"
    assert f"{mapped_id}Annotation" in balances_map


def test_replay_transport_chained_record_once_and_offline_replay(tmp_path: Path) -> None:
    cassette_dir = tmp_path / "cassettes"
    store = CassetteStore(cassette_dir)

    def live_handler(req: HttpRequest) -> HttpResponse:
        if req.url.endswith("/getAccounts2"):
            return HttpResponse(
                status_code=200,
                headers={
                    "Content-Type": "application/json",
                    "Set-Cookie": "JSESSIONID=secret",
                    "X-CSRF": "live-header-csrf-secret",
                },
                text=json.dumps(
                    {
                        "spHeader": {
                            "success": True,
                            "csrf": "live-secret-csrf",
                            "errors": [{"code": 201, "message": "warn"}],
                        },
                        "spData": {
                            "accounts": [{"userAccountId": 5551234, "email": "alice@corp.io"}]
                        },
                    }
                ),
                url=req.url,
            )
        return HttpResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            text=json.dumps(
                {
                    "spHeader": {"success": True},
                    "spData": {"holdings": [{"userAccountId": 5551234, "ticker": "VTI"}]},
                }
            ),
            url=req.url,
        )

    class CallbackLiveTransport(CountingLiveTransport):
        def send(self, request: HttpRequest) -> HttpResponse:
            self.calls += 1
            return live_handler(request)

    inner = CallbackLiveTransport(
        HttpResponse(status_code=200, headers={}, text="{}", url="https://example.test")
    )
    recorder = ReplayTransport(mode=CassetteMode.RECORD_ONCE, store=store, inner=inner)

    req_accounts = HttpRequest(
        method=HttpMethod.POST,
        url="https://pc-api.empower-retirement.com/api/newaccount/getAccounts2",
        payload={"csrf": "live-secret-csrf", "apiClient": "WEB", "lastServerChangeId": "-1"},
        encoding=PayloadEncoding.FORM_URLENCODED,
    )
    first_resp = recorder.send(req_accounts)
    assert inner.calls == 1
    first_decoded = json.loads(first_resp.text)
    # Live RECORD_ONCE returns live response to preserve rotated CSRF & live IDs during recording
    live_acct_id = first_decoded["spData"]["accounts"][0]["userAccountId"]
    assert live_acct_id == 5551234
    assert not (cassette_dir / "_id_maps.json").exists()

    # Follow-up live call passing real ID 5551234 (with whitespace) records under scrubbed key
    req_holdings_live = HttpRequest(
        method=HttpMethod.POST,
        url="https://pc-api.empower-retirement.com/api/invest/getHoldings",
        payload={
            "userAccountIds": f" [{live_acct_id}] ",
            "code": 482913,
            "csrf": "live-secret-csrf",
        },
        encoding=PayloadEncoding.FORM_URLENCODED,
    )
    recorder.send(req_holdings_live)
    assert inner.calls == 2

    # Separate offline session reads scrubbed getAccounts2 cassette -> gets synthetic ID 100001
    offline_store = CassetteStore(cassette_dir)
    offline = ReplayTransport(mode=CassetteMode.REPLAY_ONLY, store=offline_store)
    replayed_accounts = offline.send(req_accounts)
    replayed_accounts_json = json.loads(replayed_accounts.text)
    scrubbed_acct_id = replayed_accounts_json["spData"]["accounts"][0]["userAccountId"]
    assert scrubbed_acct_id == 100001
    assert replayed_accounts_json["spHeader"]["errors"][0]["code"] == 201
    assert replayed_accounts.header("X-CSRF") == "synthetic-redacted-token"

    replayed_holdings = offline.send(
        HttpRequest(
            method=HttpMethod.POST,
            url="https://pc-api.empower-retirement.com/api/invest/getHoldings",
            payload={
                "userAccountIds": f"[ {scrubbed_acct_id} ]",
                "code": 999111,
                "csrf": "offline-csrf",
            },
            encoding=PayloadEncoding.FORM_URLENCODED,
        )
    )
    holdings_decoded = json.loads(replayed_holdings.text)
    assert holdings_decoded["spData"]["holdings"][0]["userAccountId"] == 100001

    # Unrecorded endpoint raises CassetteMissError in REPLAY_ONLY
    missing_req = HttpRequest(
        method=HttpMethod.POST,
        url="https://pc-api.empower-retirement.com/api/account/getHistories",
    )
    with pytest.raises(CassetteMissError):
        offline.send(missing_req)

    # Second RECORD_ONCE process: pre-registers synthetic IDs from existing cassettes on disk,
    # separately tests userAccountIds (100002) and balances (100003), preserves synthetic IDs
    # under REMAP_IDS, and honors RECORD_ONCE keep-existing without poisoning _account_id_map.
    second_store = CassetteStore(cassette_dir)
    # peek_record_key seeds existing 100001 from disk without mutating _account_id_map
    _ = second_store.peek_record_key(
        method="POST",
        url="https://pc-api.empower-retirement.com/api/invest/getHoldings",
        payload={"userAccountIds": "[6667890]"},
    )
    after_seed = second_store.scrubber.snapshot_state()
    assert after_seed.account_id_map == {}  # _account_id_map stayed unmutated
    assert "100001" in after_seed.assigned_account_ids  # seeded from Process 1's cassette on disk

    # Real 6667890 gets 100002 (registered only via request_payload userAccountIds; empty spData)
    second_store.save(
        method="POST",
        url="https://pc-api.empower-retirement.com/api/invest/getQuotes",
        request_payload={"userAccountIds": "[6667890]"},
        status_code=200,
        response_headers={"Content-Type": "application/json"},
        response_body='{"spHeader":{"success":true},"spData":{}}',
        mode=CassetteMode.RECORD_ONCE,
    )
    # Real 7771234 gets 100003 (registered only via response balances map)
    _ = second_store.save(
        method="POST",
        url="https://pc-api.empower-retirement.com/api/account/getHistories",
        request_payload={},
        status_code=200,
        response_headers={"Content-Type": "application/json"},
        response_body='{"spHeader":{"success":true},"spData":{"histories":[{"balances":{"7771234":99.0,"7771234Annotation":"STALE"}}]}}',
        mode=CassetteMode.RECORD_ONCE,
    )

    # Fresh third store: pre-seeds 100001, 100002 (from userAccountIds), and 100003 (from balances)
    third_store = CassetteStore(cassette_dir)
    # Exercise key=None RECORD_ONCE target.exists() rollback path (volatile csrf ignored in hash,
    # while speculative userAccountId in an ignored/colliding payload is rolled back cleanly!)
    kept = third_store.save(
        method="POST",
        url="https://pc-api.empower-retirement.com/api/account/getHistories",
        request_payload={"csrf": "different-csrf"},
        status_code=200,
        response_headers={"Content-Type": "application/json"},
        response_body='{"spHeader":{"success":true},"spData":{"overwritten":true}}',
        mode=CassetteMode.RECORD_ONCE,
    )
    assert "overwritten" not in kept.response_body
    assert "100003" in kept.response_body
    # Prove 100003 from `balances` was registered BEFORE calling REMAP_IDS on 100003:
    # allocating a brand-new ID 9990001 must skip 100001..100003 and land on 100004!
    third_snap = third_store.scrubber.snapshot_state()
    assert {"100001", "100002", "100003"}.issubset(third_snap.assigned_account_ids)
    assert (
        third_store.scrubber.scrub_value(
            9990001,
            field_name="userAccountId",
            id_mode=IdMappingMode.REMAP_IDS,
        )
        == 100004
    )
    assert (
        third_store.scrubber.scrub_value(
            100002,
            field_name="userAccountId",
            id_mode=IdMappingMode.REMAP_IDS,
        )
        == 100002
    )
    assert (
        third_store.scrubber.scrub_value(
            100003,
            field_name="userAccountId",
            id_mode=IdMappingMode.REMAP_IDS,
        )
        == 100003
    )

    # RECORD_OVERWRITE starts cleanly from 100001 without drifting IDs from stale files on disk
    overwrite_store = CassetteStore(cassette_dir)
    overwritten_accounts = overwrite_store.save(
        method="POST",
        url="https://pc-api.empower-retirement.com/api/newaccount/getAccounts2",
        request_payload={"csrf": "fresh"},
        status_code=200,
        response_headers={"Content-Type": "application/json"},
        response_body='{"spHeader":{"success":true},"spData":{"accounts":[{"userAccountId":5551234}]}}',
        mode=CassetteMode.RECORD_OVERWRITE,
    )
    assert "100001" in overwritten_accounts.response_body

    # PRESERVE_IDS strips surrounding whitespace on string IDs; custom scrubber works in replay_key
    custom_scrubber = FixtureScrubber()
    assert (
        custom_scrubber.scrub_value(
            "  100002  ",
            field_name="userAccountId",
            id_mode=IdMappingMode.PRESERVE_IDS,
        )
        == "100002"
    )
    custom_store = CassetteStore(cassette_dir, scrubber=custom_scrubber)
    assert custom_store.replay_key(
        method="POST",
        url="https://pc-api.empower-retirement.com/api/invest/getQuotes",
        payload={"userAccountIds": "[ 100002 ]"},
    ) == compute_cassette_key(
        method="POST",
        url="https://pc-api.empower-retirement.com/api/invest/getQuotes",
        payload={"userAccountIds": "[100002]"},
        scrubber=custom_scrubber,
    )

    # Scrubbing nested /profile/getUserProfile realName, contacts[].value, and devices[].deviceId
    scrubbed_prof = custom_scrubber.scrub_value(
        {
            "realName": {"firstName": "Jane", "middleName": "Marie", "lastName": "Doe"},
            "contacts": [
                {"type": "EMAIL", "value": "jane.doe@realcorp.org"},
                {"type": "PHONE", "value": 2065550144},
                {"type": "PHONE", "value": ""},
                {"Type": "ZIP", "value": 98109},
            ],
            "devices": [
                {"deviceId": "real-dev-uuid-1234", "deviceName": "Jane MacBook"},
                {"deviceId": "", "deviceName": "Blank"},
            ],
        }
    )
    assert scrubbed_prof["realName"]["middleName"] == "M."
    assert scrubbed_prof["contacts"][0]["value"] == "user@example.test"
    assert scrubbed_prof["contacts"][1]["value"] == "(555) 010-0100"
    assert scrubbed_prof["contacts"][2]["value"] == ""
    assert scrubbed_prof["contacts"][3]["value"] == "synthetic-redacted-token"
    assert scrubbed_prof["devices"][0]["deviceId"] == "person-001"
    assert scrubbed_prof["devices"][1]["deviceId"] == ""

    # Non-recording modes are rejected by CassetteStore.save
    for invalid_mode in (CassetteMode.REPLAY_ONLY, CassetteMode.PASSTHROUGH):
        with pytest.raises(EmpowerConfigurationError, match="RECORD_ONCE or RECORD_OVERWRITE"):
            third_store.save(
                method="POST",
                url="https://pc-api.empower-retirement.com/api/newaccount/getAccounts2",
                request_payload={},
                status_code=200,
                response_headers={},
                response_body="{}",
                mode=invalid_mode,
            )
