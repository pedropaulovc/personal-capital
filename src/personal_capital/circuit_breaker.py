"""Persistent anti-bot circuit breaker preventing retries against Cloudflare or rate limits."""

from __future__ import annotations

import json
import os
import stat
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

from personal_capital._typing import is_str_dict
from personal_capital.enums import CircuitState, CircuitTripReason
from personal_capital.exceptions import (
    CircuitOpenError,
    CloudflareChallengeError,
    EmpowerRpcError,
    RateLimitError,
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


def _parse_retry_after(raw_header: str | None) -> float | None:
    if not raw_header:
        return None
    stripped = raw_header.strip()
    try:
        parsed = float(stripped)
    except ValueError:
        return None
    return parsed if parsed > 0.0 else None


def _is_cloudflare_challenge(response: HttpResponse) -> bool:
    mitigated = response.header("cf-mitigated")
    if mitigated is not None and mitigated.strip().lower() == "challenge":
        return True
    body_lower = response.text[:2048].lower()
    return any(marker in body_lower for marker in _CF_HTML_MARKERS)


def _is_json_content_type(content_type: str | None) -> bool:
    if content_type is None:
        return False
    lowered = content_type.lower()
    return "application/json" in lowered or "text/json" in lowered or "javascript" in lowered


def _write_private_atomic(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(tmp_path, flags, stat.S_IRUSR | stat.S_IWUSR)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        tmp_path.chmod(stat.S_IRUSR | stat.S_IWUSR)
        tmp_path.replace(path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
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
        self._snapshot = CircuitSnapshot(state=CircuitState.CLOSED)
        if state_path is not None:
            self._load_from_disk(state_path)

    def snapshot(self) -> CircuitSnapshot:
        """Return active circuit state, automatically closing if the cooldown window passed."""
        if self._state_path is not None:
            self._load_from_disk(self._state_path)

        if self._snapshot.state == CircuitState.CLOSED:
            return self._snapshot

        now = self._wall_clock()
        if now >= self._snapshot.cooldown_until_epoch:
            self.reset()
            return self._snapshot

        return self._snapshot

    def before_request(self, endpoint: str) -> None:
        """Guard called prior to every outbound request; raises CircuitOpenError when open."""
        snap = self.snapshot()
        if snap.state == CircuitState.CLOSED:
            return

        remaining = max(0.0, snap.cooldown_until_epoch - self._wall_clock())
        ray_note = f", cf-ray={snap.ray_id}" if snap.ray_id else ""
        raise CircuitOpenError(
            f"Anti-bot circuit breaker is OPEN ({snap.reason.value} on {snap.endpoint}{ray_note}); "
            f"{remaining:.0f}s cooldown remaining before traffic to {endpoint} is permitted.",
            reason=snap.reason,
            endpoint=snap.endpoint or endpoint,
            tripped_at_epoch=snap.tripped_at_epoch,
            cooldown_until_epoch=snap.cooldown_until_epoch,
            ray_id=snap.ray_id,
        )

    def inspect_rpc_response(self, endpoint: str, response: HttpResponse) -> None:
        """Inspect an RPC HTTP response and trip the circuit on bot challenges, 403, or 429."""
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
            retry_after = _parse_retry_after(response.header("retry-after"))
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

        content_type = response.header("content-type")
        stripped = response.text.lstrip()
        if (
            response.status_code == 200
            and not _is_json_content_type(content_type)
            and stripped.startswith("<")
        ):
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
        now = self._wall_clock()
        self._snapshot = CircuitSnapshot(
            state=CircuitState.OPEN,
            reason=reason,
            endpoint=endpoint,
            tripped_at_epoch=now,
            cooldown_until_epoch=now + max(1.0, cooldown_seconds),
            ray_id=ray_id,
            status_code=status_code,
        )
        self._persist_to_disk()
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
        self._snapshot = CircuitSnapshot(state=CircuitState.CLOSED)
        self._persist_to_disk()

    def _persist_to_disk(self) -> None:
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
        _write_private_atomic(self._state_path, json.dumps(payload, indent=2))

    def _load_from_disk(self, path: Path) -> None:
        if not path.exists():
            return
        try:
            raw: object = json.loads(path.read_text(encoding="utf-8"))
            if not is_str_dict(raw):
                return
            state = CircuitState(str(raw.get("state", CircuitState.CLOSED.value)))
            reason = CircuitTripReason(str(raw.get("reason", CircuitTripReason.NONE.value)))
            ray_val = raw.get("ray_id")
            status_val = raw.get("status_code")
            self._snapshot = CircuitSnapshot(
                state=state,
                reason=reason,
                endpoint=str(raw.get("endpoint", "")),
                tripped_at_epoch=float(raw.get("tripped_at_epoch", 0.0)),
                cooldown_until_epoch=float(raw.get("cooldown_until_epoch", 0.0)),
                ray_id=str(ray_val) if ray_val is not None else None,
                status_code=int(status_val) if status_val is not None else None,
            )
        except (OSError, ValueError, KeyError, TypeError):
            return
