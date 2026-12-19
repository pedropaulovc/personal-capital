"""Unit tests for persistent anti-bot CircuitBreaker."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from personal_capital.circuit_breaker import CircuitBreaker
from personal_capital.enums import CircuitState, CircuitTripReason
from personal_capital.exceptions import (
    CircuitOpenError,
    CloudflareChallengeError,
    EmpowerRpcError,
    RateLimitError,
)
from personal_capital.transport.protocol import HttpResponse

if TYPE_CHECKING:
    from pathlib import Path


def test_cloudflare_mitigated_header_trips_and_persists_across_processes(tmp_path: Path) -> None:
    now = 1000.0
    state_file = tmp_path / "circuit_breaker.json"
    breaker = CircuitBreaker(
        state_path=state_file,
        challenge_cooldown_seconds=1800.0,
        wall_clock=lambda: now,
    )

    cf_resp = HttpResponse(
        status_code=403,
        headers={"cf-mitigated": "challenge", "cf-ray": "8f123abc-SEA"},
        text="<html>Just a moment...</html>",
        url="https://pc-api.empower-retirement.com/api/login/identifyUser",
    )

    with pytest.raises(CloudflareChallengeError) as exc_info:
        breaker.inspect_rpc_response("/login/identifyUser", cf_resp)

    assert exc_info.value.ray_id == "8f123abc-SEA"
    assert state_file.exists()

    # Simulate a second CLI invocation reading the persisted circuit state
    second_breaker = CircuitBreaker(
        state_path=state_file,
        wall_clock=lambda: now + 120.0,
    )
    snap = second_breaker.snapshot()
    assert snap.state == CircuitState.OPEN
    assert snap.reason == CircuitTripReason.CLOUDFLARE_CHALLENGE

    with pytest.raises(CircuitOpenError, match="1680s cooldown remaining"):
        second_breaker.before_request("/newaccount/getAccounts2")

    # After cooldown expires, circuit automatically closes
    recovered_breaker = CircuitBreaker(
        state_path=state_file,
        wall_clock=lambda: now + 1805.0,
    )
    recovered_breaker.before_request("/newaccount/getAccounts2")
    assert recovered_breaker.snapshot().state == CircuitState.CLOSED


def test_rate_limit_429_honors_retry_after_header_and_rejects_inf() -> None:
    now = 5000.0
    breaker = CircuitBreaker(wall_clock=lambda: now, rate_limit_cooldown_seconds=900.0)
    resp = HttpResponse(
        status_code=429,
        headers={"Retry-After": "300"},
        text='{"error": "rate_limited"}',
        url="https://pc-api.empower-retirement.com/api/newaccount/getAccounts2",
    )
    with pytest.raises(RateLimitError) as exc_info:
        breaker.inspect_rpc_response("/newaccount/getAccounts2", resp)

    assert exc_info.value.retry_after_seconds == 300.0
    assert breaker.snapshot().cooldown_until_epoch == pytest.approx(5300.0)

    # Non-finite Retry-After ('inf') must fall back to finite rate_limit_cooldown_seconds
    breaker_inf = CircuitBreaker(wall_clock=lambda: now, rate_limit_cooldown_seconds=900.0)
    resp_inf = HttpResponse(
        status_code=429,
        headers={"Retry-After": "inf"},
        text='{"error": "rate_limited"}',
        url="https://pc-api.empower-retirement.com/api/newaccount/getAccounts2",
    )
    with pytest.raises(RateLimitError):
        breaker_inf.inspect_rpc_response("/newaccount/getAccounts2", resp_inf)
    assert breaker_inf.snapshot().cooldown_until_epoch == pytest.approx(5900.0)

    # RFC 9110 HTTP-date Retry-After
    breaker_date = CircuitBreaker(
        wall_clock=lambda: 1792567600.0,  # Wed, 21 Oct 2026 07:26:40 GMT
        rate_limit_cooldown_seconds=900.0,
    )
    resp_date = HttpResponse(
        status_code=429,
        headers={"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"},
        text="{}",
        url="https://pc-api.empower-retirement.com/api/newaccount/getAccounts2",
    )
    with pytest.raises(RateLimitError) as date_exc:
        breaker_date.inspect_rpc_response("/newaccount/getAccounts2", resp_date)
    assert date_exc.value.retry_after_seconds == pytest.approx(80.0)

    # Pre-1970 Retry-After HTTP-date must not raise OSError on Windows before tripping
    breaker_pre1970 = CircuitBreaker(wall_clock=lambda: now, rate_limit_cooldown_seconds=900.0)
    resp_pre1970 = HttpResponse(
        status_code=429,
        headers={"Retry-After": "Thu, 01 Jan 1960 00:00:00 GMT"},
        text="{}",
        url="https://pc-api.empower-retirement.com/api/newaccount/getAccounts2",
    )
    with pytest.raises(RateLimitError):
        breaker_pre1970.inspect_rpc_response("/newaccount/getAccounts2", resp_pre1970)
    assert breaker_pre1970.snapshot().state == CircuitState.OPEN


def test_200_json_with_challenge_phrase_does_not_false_trip_and_unlink_resets(
    tmp_path: Path,
) -> None:
    state_file = tmp_path / "cb.json"
    breaker = CircuitBreaker(state_path=state_file, wall_clock=lambda: 1000.0)
    valid_json_resp = HttpResponse(
        status_code=200,
        headers={"Content-Type": "application/json; charset=UTF-8"},
        text='{"spHeader": {"success": true}, "spData": {"memo": "Just a moment... coffee"}}',
        url="https://pc-api.empower-retirement.com/api/transaction/getUserTransactions",
    )
    breaker.inspect_rpc_response("/transaction/getUserTransactions", valid_json_resp)
    assert breaker.snapshot().state == CircuitState.CLOSED

    breaker.trip(
        reason=CircuitTripReason.HTTP_FORBIDDEN,
        endpoint="/login/identifyUser",
        cooldown_seconds=600.0,
    )
    assert breaker.snapshot().state == CircuitState.OPEN
    state_file.unlink()
    assert breaker.snapshot().state == CircuitState.CLOSED


def test_unexpected_html_on_200_rpc_trips_breaker() -> None:
    breaker = CircuitBreaker(wall_clock=lambda: 2000.0)
    resp = HttpResponse(
        status_code=200,
        headers={"Content-Type": "text/html; charset=UTF-8"},
        text="<!DOCTYPE html><html><body>Login redirect</body></html>",
        url="https://pc-api.empower-retirement.com/api/newaccount/getAccounts2",
    )
    with pytest.raises(EmpowerRpcError, match="unexpected HTML"):
        breaker.inspect_rpc_response("/newaccount/getAccounts2", resp)

    assert breaker.snapshot().reason == CircuitTripReason.UNEXPECTED_HTML_CHALLENGE

    # 202 WAF HTML interstitial is also rejected by is_recordable_response and trips breaker
    from personal_capital.circuit_breaker import is_recordable_response

    resp_202 = HttpResponse(
        status_code=202,
        headers={"Content-Type": "text/html"},
        text="<html><body>Interstitial</body></html>",
        url="https://pc-api.empower-retirement.com/api/newaccount/getAccounts2",
    )
    assert not is_recordable_response(
        resp_202,
        url="https://pc-api.empower-retirement.com/api/newaccount/getAccounts2",
    )
    breaker_202 = CircuitBreaker(wall_clock=lambda: 2000.0)
    with pytest.raises(EmpowerRpcError, match="unexpected HTML"):
        breaker_202.inspect_rpc_response("/newaccount/getAccounts2", resp_202)
    assert breaker_202.snapshot().reason == CircuitTripReason.UNEXPECTED_HTML_CHALLENGE
