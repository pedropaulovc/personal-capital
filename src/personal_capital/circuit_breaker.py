"""Persistent anti-bot circuit breaker preventing retries against Cloudflare or rate limits."""

from __future__ import annotations

import contextlib
import email.utils
import json
import math
import os
import stat
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import UTC
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from personal_capital._typing import is_str_dict
from personal_capital.enums import CircuitState, CircuitTripReason
from personal_capital.exceptions import (
    CircuitOpenError,
    CloudflareChallengeError,
    EmpowerRpcError,
    RateLimitError,
    SessionExpiredError,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from personal_capital.telemetry import TelemetryInstruments
    from personal_capital.transport.protocol import HttpResponse

DEFAULT_CHALLENGE_COOLDOWN_SECONDS = 1800.0
DEFAULT_RATE_LIMIT_COOLDOWN_SECONDS = 900.0

_CF_HTML_MARKERS: tuple[str, ...] = (
    "just a moment...",
    "cf-chl-bypass",
    "__cf_chl_",
    "attention required! | cloudflare",
    "cf-browser-verification",
)


@dataclass(frozen=True, slots=True)
class CircuitSnapshot:
    """Immutable snapshot of the circuit breaker's current or persisted state."""

    state: CircuitState
    reason: CircuitTripReason = CircuitTripReason.NONE
    endpoint: str = ""
    tripped_at_epoch: float = 0.0
    cooldown_until_epoch: float = 0.0
    ray_id: str | None = None
    status_code: int | None = None


def _parse_retry_after(raw_header: str | None, *, now_epoch: float) -> float | None:
    if not raw_header:
        return None
    stripped = raw_header.strip()
    try:
        parsed = float(stripped)
        if math.isfinite(parsed) and parsed > 0.0:
            return parsed
        return None
    except ValueError:
        pass

    try:
        parsed_dt = email.utils.parsedate_to_datetime(stripped)
        if parsed_dt.tzinfo is None:
            parsed_dt = parsed_dt.replace(tzinfo=UTC)
        delta = parsed_dt.timestamp() - now_epoch
    except (TypeError, ValueError, OSError, OverflowError, IndexError):
        return None

    if math.isfinite(delta) and delta > 0.0:
        return delta
    return None


def _is_json_content_type(content_type: str | None) -> bool:
    if content_type is None:
        return False
    lowered = content_type.lower()
    return "application/json" in lowered or "text/json" in lowered or "javascript" in lowered


def _is_cloudflare_challenge(response: HttpResponse) -> bool:
    mitigated = response.header("cf-mitigated")
    if mitigated is not None and mitigated.strip().lower() == "challenge":
        return True
    if response.status_code == 200 and _is_json_content_type(response.header("content-type")):
        return False
    body_lower = response.text[:2048].lower()
    return any(marker in body_lower for marker in _CF_HTML_MARKERS)


def is_html_payload_without_json_header(response: HttpResponse) -> bool:
    """Return True when a response body starts with HTML markup without a JSON Content-Type."""
    if _is_json_content_type(response.header("content-type")):
        return False
    head_prefix = response.text[:2048].lstrip("\ufeff \t\r\n")
    return head_prefix.startswith("<")


def is_unexpected_html_response(response: HttpResponse) -> bool:
    """Return True when an HTTP 2xx RPC response contains HTML rather than JSON."""
    if response.status_code < 200 or response.status_code >= 300:
        return False
    return is_html_payload_without_json_header(response)


def _is_login_redirect(response: HttpResponse) -> bool:
    """Return True when the transport followed a redirect to Empower's sign-in page."""
    return urlsplit(response.url).path.startswith("/page/login/")


def is_recordable_response(response: HttpResponse, *, url: str) -> bool:
    """Return True when a live HTTP response is safe to persist as a cassette fixture."""
    if response.status_code < 200 or response.status_code >= 300:
        return False
    if _is_cloudflare_challenge(response):
        return False
    return not ("/api/" in url.lower() and is_html_payload_without_json_header(response))


def write_private_atomic(path: Path, content: str) -> None:
    """Atomically write owner-only (0600) text using a unique mkstemp sibling file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.chmod(tmp_name, stat.S_IRUSR | stat.S_IWUSR)
        os.replace(tmp_name, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise


class CircuitBreaker:
    """State machine that halts outbound Empower traffic immediately upon anti-bot signals."""

    def __init__(
        self,
        *,
        state_path: Path | None = None,
        challenge_cooldown_seconds: float = DEFAULT_CHALLENGE_COOLDOWN_SECONDS,
        rate_limit_cooldown_seconds: float = DEFAULT_RATE_LIMIT_COOLDOWN_SECONDS,
        wall_clock: Callable[[], float] = time.time,
        telemetry: TelemetryInstruments | None = None,
    ) -> None:
        self._state_path = state_path
        self._challenge_cooldown = challenge_cooldown_seconds
        self._rate_limit_cooldown = rate_limit_cooldown_seconds
        self._wall_clock = wall_clock
        self._telemetry = telemetry
        self._lock = threading.RLock()
        self._snapshot = CircuitSnapshot(state=CircuitState.CLOSED)
        if state_path is not None:
            self._load_from_disk_locked(state_path)

    def snapshot(self) -> CircuitSnapshot:
        """Return active circuit state, automatically closing if the cooldown window passed."""
        with self._lock:
            if self._state_path is not None:
                self._load_from_disk_locked(self._state_path)

            if self._snapshot.state == CircuitState.CLOSED:
                return self._snapshot

            now = self._wall_clock()
            if now >= self._snapshot.cooldown_until_epoch:
                self.reset()
                return self._snapshot

            return self._snapshot

    def before_request(self, endpoint: str) -> None:
        """Guard called prior to every outbound request; raises CircuitOpenError when open."""
        with self._lock:
            snap = self.snapshot()
            if snap.state == CircuitState.CLOSED:
                return

            remaining = max(0.0, snap.cooldown_until_epoch - self._wall_clock())
            ray_note = f", cf-ray={snap.ray_id}" if snap.ray_id else ""
            raise CircuitOpenError(
                f"Anti-bot circuit breaker is OPEN ({snap.reason.value} on "
                f"{snap.endpoint}{ray_note}); {remaining:.0f}s cooldown remaining "
                f"before traffic to {endpoint} is permitted.",
                reason=snap.reason,
                endpoint=snap.endpoint or endpoint,
                tripped_at_epoch=snap.tripped_at_epoch,
                cooldown_until_epoch=snap.cooldown_until_epoch,
                ray_id=snap.ray_id,
            )

    def inspect_html_response(self, endpoint: str, response: HttpResponse) -> None:
        """Inspect an expected HTML landing page for Cloudflare challenges, 403, or 429."""
        self._inspect_edge_signals(endpoint, response)

    def inspect_rpc_response(self, endpoint: str, response: HttpResponse) -> None:
        """Inspect an RPC HTTP response and trip the circuit on bot challenges, 403, or 429."""
        self._inspect_edge_signals(endpoint, response)
        ray_id = response.header("cf-ray")
        # Not a bot challenge: Empower does this for expired sessions, and for some endpoints
        # (such as /invest/getClassifiedHoldings) even while the session is valid.
        if _is_login_redirect(response):
            raise SessionExpiredError(
                f"Empower redirected {endpoint} to its sign-in page. The session expired, "
                "or this endpoint is not available to the account.",
                endpoint=endpoint,
            )
        if is_unexpected_html_response(response):
            self.trip(
                reason=CircuitTripReason.UNEXPECTED_HTML_CHALLENGE,
                endpoint=endpoint,
                cooldown_seconds=self._rate_limit_cooldown,
                ray_id=ray_id,
                status_code=response.status_code,
            )
            raise EmpowerRpcError(
                f"Empower returned unexpected HTML instead of JSON for {endpoint} "
                "(often caused by missing Origin/Referer headers or WAF interception). "
                "Circuit breaker tripped.",
                endpoint=endpoint,
            )

    def _inspect_edge_signals(self, endpoint: str, response: HttpResponse) -> None:
        ray_id = response.header("cf-ray")

        if _is_cloudflare_challenge(response):
            self.trip(
                reason=CircuitTripReason.CLOUDFLARE_CHALLENGE,
                endpoint=endpoint,
                cooldown_seconds=self._challenge_cooldown,
                ray_id=ray_id,
                status_code=response.status_code,
            )
            raise CloudflareChallengeError(
                f"Cloudflare challenged Empower request to {endpoint} "
                f"(HTTP {response.status_code}, cf-ray={ray_id or 'unknown'}). "
                "Circuit breaker tripped; do NOT retry automatically.",
                endpoint=endpoint,
                status_code=response.status_code,
                ray_id=ray_id,
            )

        if response.status_code == 403:
            self.trip(
                reason=CircuitTripReason.HTTP_FORBIDDEN,
                endpoint=endpoint,
                cooldown_seconds=self._challenge_cooldown,
                ray_id=ray_id,
                status_code=403,
            )
            raise CloudflareChallengeError(
                f"Empower/WAF returned HTTP 403 Forbidden for {endpoint} "
                f"(cf-ray={ray_id or 'unknown'}). Circuit breaker tripped.",
                endpoint=endpoint,
                status_code=403,
                ray_id=ray_id,
            )

        if response.status_code == 429:
            now_epoch = self._wall_clock()
            retry_after = _parse_retry_after(response.header("retry-after"), now_epoch=now_epoch)
            cooldown = retry_after if retry_after is not None else self._rate_limit_cooldown
            self.trip(
                reason=CircuitTripReason.HTTP_RATE_LIMITED,
                endpoint=endpoint,
                cooldown_seconds=cooldown,
                ray_id=ray_id,
                status_code=429,
            )
            raise RateLimitError(
                f"Empower rate-limited {endpoint} (HTTP 429). "
                f"Circuit breaker tripped for {cooldown:.0f}s.",
                endpoint=endpoint,
                status_code=429,
                retry_after_seconds=retry_after,
            )

    def trip(
        self,
        *,
        reason: CircuitTripReason,
        endpoint: str,
        cooldown_seconds: float,
        ray_id: str | None = None,
        status_code: int | None = None,
    ) -> CircuitSnapshot:
        """Explicitly transition the circuit breaker to OPEN and persist to disk."""
        with self._lock:
            now = self._wall_clock()
            safe_cooldown = (
                cooldown_seconds
                if math.isfinite(cooldown_seconds) and cooldown_seconds > 1.0
                else 1.0
            )
            self._snapshot = CircuitSnapshot(
                state=CircuitState.OPEN,
                reason=reason,
                endpoint=endpoint,
                tripped_at_epoch=now,
                cooldown_until_epoch=now + safe_cooldown,
                ray_id=ray_id,
                status_code=status_code,
            )
            self._persist_to_disk_locked()
            if self._telemetry is not None:
                self._telemetry.circuit_trips.add(
                    1,
                    attributes={
                        "pc.endpoint": endpoint,
                        "pc.trip_reason": reason.value,
                    },
                )
            return self._snapshot

    def reset(self) -> None:
        """Reset the circuit breaker back to CLOSED and update persisted state."""
        with self._lock:
            self._snapshot = CircuitSnapshot(state=CircuitState.CLOSED)
            self._persist_to_disk_locked()

    def _persist_to_disk_locked(self) -> None:
        if self._state_path is None:
            return
        payload = {
            "version": 1,
            "state": self._snapshot.state.value,
            "reason": self._snapshot.reason.value,
            "endpoint": self._snapshot.endpoint,
            "tripped_at_epoch": self._snapshot.tripped_at_epoch,
            "cooldown_until_epoch": self._snapshot.cooldown_until_epoch,
            "ray_id": self._snapshot.ray_id,
            "status_code": self._snapshot.status_code,
        }
        write_private_atomic(self._state_path, json.dumps(payload, indent=2))

    def _load_from_disk_locked(self, path: Path) -> None:
        if not path.exists():
            self._snapshot = CircuitSnapshot(state=CircuitState.CLOSED)
            return
        try:
            raw: object = json.loads(path.read_text(encoding="utf-8"))
            if not is_str_dict(raw):
                return
            state = CircuitState(str(raw.get("state", CircuitState.CLOSED.value)))
            reason = CircuitTripReason(str(raw.get("reason", CircuitTripReason.NONE.value)))
            tripped_at = float(raw.get("tripped_at_epoch", 0.0))
            cooldown_until = float(raw.get("cooldown_until_epoch", 0.0))
            if not (math.isfinite(tripped_at) and math.isfinite(cooldown_until)):
                self._snapshot = CircuitSnapshot(state=CircuitState.CLOSED)
                return
            ray_val = raw.get("ray_id")
            status_val = raw.get("status_code")
            self._snapshot = CircuitSnapshot(
                state=state,
                reason=reason,
                endpoint=str(raw.get("endpoint", "")),
                tripped_at_epoch=tripped_at,
                cooldown_until_epoch=cooldown_until,
                ray_id=str(ray_val) if ray_val is not None else None,
                status_code=int(status_val) if status_val is not None else None,
            )
        except (OSError, ValueError, KeyError, TypeError):
            return
