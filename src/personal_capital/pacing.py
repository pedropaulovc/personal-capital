"""Deliberate anti-bot request pacing with Gaussian-clamped jitter and sliding-window burst caps."""

from __future__ import annotations

import random
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import TYPE_CHECKING

from personal_capital.enums import PacingProfile, PacingSafetyGate, TransportKind
from personal_capital.exceptions import EmpowerConfigurationError

if TYPE_CHECKING:
    from collections.abc import Callable

    from personal_capital.telemetry import TelemetryInstruments


@dataclass(frozen=True, slots=True)
class PacingSpec:
    """Timing bounds and per-minute burst ceiling for a PacingProfile."""

    min_delay_seconds: float
    max_delay_seconds: float
    max_requests_per_minute: int
    window_seconds: float = 60.0


PACING_SPECS: dict[PacingProfile, PacingSpec] = {
    PacingProfile.STEALTH: PacingSpec(
        min_delay_seconds=2.5,
        max_delay_seconds=6.0,
        max_requests_per_minute=12,
    ),
    PacingProfile.INTERACTIVE: PacingSpec(
        min_delay_seconds=1.0,
        max_delay_seconds=2.5,
        max_requests_per_minute=24,
    ),
    PacingProfile.OFF: PacingSpec(
        min_delay_seconds=0.0,
        max_delay_seconds=0.0,
        max_requests_per_minute=0,
    ),
}


def sample_clamped_gaussian(
    min_seconds: float,
    max_seconds: float,
    *,
    rng: random.Random,
) -> float:
    """Sample a human-like delay centered between min_seconds and max_seconds."""
    if max_seconds <= 0.0:
        return 0.0
    if max_seconds <= min_seconds:
        return min_seconds
    midpoint = (min_seconds + max_seconds) / 2.0
    sigma = (max_seconds - min_seconds) / 4.0
    raw = rng.gauss(midpoint, sigma)
    return max(min_seconds, min(max_seconds, raw))


class PacingController:
    """Thread-safe pacer enforcing jittered inter-request spacing and 60s burst limits."""

    def __init__(
        self,
        profile: PacingProfile = PacingProfile.STEALTH,
        *,
        transport_kind: TransportKind = TransportKind.CURL_CFFI,
        safety_gate: PacingSafetyGate = PacingSafetyGate.ENFORCE_REPLAY_ONLY,
        spec_override: PacingSpec | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
        rng: random.Random | None = None,
        telemetry: TelemetryInstruments | None = None,
    ) -> None:
        if (
            profile == PacingProfile.OFF
            and transport_kind != TransportKind.REPLAY
            and safety_gate == PacingSafetyGate.ENFORCE_REPLAY_ONLY
        ):
            raise EmpowerConfigurationError(
                f"PacingProfile.OFF is forbidden with live transport {transport_kind.value}. "
                "Use PacingProfile.STEALTH or PacingProfile.INTERACTIVE against Empower."
            )

        self._profile = profile
        self._spec = spec_override if spec_override is not None else PACING_SPECS[profile]
        self._clock = clock
        self._sleeper = sleeper
        self._rng = rng if rng is not None else random.Random()
        self._telemetry = telemetry
        self._lock = threading.Lock()
        self._last_dispatch_at: float | None = None
        self._recent_dispatches: deque[float] = deque()

    @property
    def profile(self) -> PacingProfile:
        return self._profile

    def wait_turn(self, endpoint: str) -> float:
        """Compute and sleep the required anti-bot delay before dispatching `endpoint`.

        Returns the total number of seconds slept.
        """
        if self._profile == PacingProfile.OFF:
            return 0.0

        with self._lock:
            wait_seconds = self._compute_wait_locked()
            if wait_seconds > 0.0:
                self._sleep_with_telemetry(endpoint, wait_seconds)
            dispatched_at = self._clock()
            self._last_dispatch_at = dispatched_at
            self._recent_dispatches.append(dispatched_at)
            return wait_seconds

    def _compute_wait_locked(self) -> float:
        now = self._clock()
        self._evict_expired_locked(now)

        jitter_wait = 0.0
        if self._last_dispatch_at is not None:
            target_gap = sample_clamped_gaussian(
                self._spec.min_delay_seconds,
                self._spec.max_delay_seconds,
                rng=self._rng,
            )
            elapsed = now - self._last_dispatch_at
            jitter_wait = max(0.0, target_gap - elapsed)

        window_wait = 0.0
        cap = self._spec.max_requests_per_minute
        if cap > 0 and len(self._recent_dispatches) >= cap:
            oldest_in_window = self._recent_dispatches[0]
            window_wait = max(0.0, (oldest_in_window + self._spec.window_seconds) - now)

        return max(jitter_wait, window_wait)

    def _evict_expired_locked(self, now: float) -> None:
        cutoff = now - self._spec.window_seconds
        while self._recent_dispatches and self._recent_dispatches[0] <= cutoff:
            self._recent_dispatches.popleft()

    def _sleep_with_telemetry(self, endpoint: str, wait_seconds: float) -> None:
        if self._telemetry is None:
            self._sleeper(wait_seconds)
            return

        attrs = {"pc.endpoint": endpoint, "pc.pacing_profile": self._profile.value}
        with self._telemetry.tracer.start_as_current_span("pc.pacing.wait", attributes=attrs):
            self._sleeper(wait_seconds)
        self._telemetry.pacing_wait_ms.record(wait_seconds * 1000.0, attributes=attrs)
