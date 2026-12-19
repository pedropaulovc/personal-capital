"""Unit tests for PacingController anti-bot jitter, burst caps, and OTEL telemetry."""

from __future__ import annotations

import random

import pytest
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from personal_capital.enums import PacingProfile, PacingSafetyGate, TransportKind
from personal_capital.exceptions import EmpowerConfigurationError
from personal_capital.pacing import PacingController, PacingSpec
from personal_capital.telemetry import build_telemetry


class FakeClock:
    def __init__(self, initial: float = 100.0) -> None:
        self.now = initial
        self.slept: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, duration: float) -> None:
        self.slept.append(duration)
        self.now += duration


def test_pacing_off_rejected_on_live_transport() -> None:
    with pytest.raises(EmpowerConfigurationError, match=r"PacingProfile\.OFF is forbidden"):
        PacingController(PacingProfile.OFF, transport_kind=TransportKind.CURL_CFFI)


def test_pacing_off_allowed_on_replay_transport() -> None:
    clock = FakeClock()
    pacer = PacingController(
        PacingProfile.OFF,
        transport_kind=TransportKind.REPLAY,
        clock=clock,
        sleeper=clock.sleep,
    )
    assert pacer.wait_turn("/newaccount/getAccounts2") == 0.0
    assert clock.slept == []


def test_pacing_off_allowed_with_explicit_safety_override() -> None:
    pacer = PacingController(
        PacingProfile.OFF,
        transport_kind=TransportKind.CURL_CFFI,
        safety_gate=PacingSafetyGate.ALLOW_UNPACED_LIVE_OVERRIDE,
    )
    assert pacer.profile == PacingProfile.OFF


def test_stealth_jitter_stays_within_bounds_and_emits_otel() -> None:
    span_exporter = InMemorySpanExporter()
    tracer_provider = TracerProvider()
    tracer_provider.add_span_processor(SimpleSpanProcessor(span_exporter))
    metric_reader = InMemoryMetricReader()
    meter_provider = MeterProvider(metric_readers=[metric_reader])
    telemetry = build_telemetry(tracer_provider=tracer_provider, meter_provider=meter_provider)

    clock = FakeClock()
    pacer = PacingController(
        PacingProfile.STEALTH,
        transport_kind=TransportKind.CURL_CFFI,
        clock=clock,
        sleeper=clock.sleep,
        rng=random.Random(42),
        telemetry=telemetry,
    )

    first_wait = pacer.wait_turn("/newaccount/getAccounts2")
    assert first_wait == 0.0

    for _ in range(8):
        waited = pacer.wait_turn("/invest/getHoldings")
        assert 2.5 <= waited <= 6.0

    spans = span_exporter.get_finished_spans()
    assert len(spans) == 8
    assert all(s.name == "pc.pacing.wait" for s in spans)


def test_sliding_window_burst_cap_enforces_minute_ceiling() -> None:
    clock = FakeClock()
    spec = PacingSpec(
        min_delay_seconds=1.0,
        max_delay_seconds=1.0,
        max_requests_per_minute=3,
        window_seconds=60.0,
    )
    pacer = PacingController(
        PacingProfile.INTERACTIVE,
        transport_kind=TransportKind.CURL_CFFI,
        spec_override=spec,
        clock=clock,
        sleeper=clock.sleep,
        rng=random.Random(7),
    )

    assert pacer.wait_turn("/a") == 0.0  # t=100
    assert pacer.wait_turn("/b") == 1.0  # t=101
    assert pacer.wait_turn("/c") == 1.0  # t=102

    # Fourth call hits the 3-per-60s window starting at t=100 -> must wait until t=160 (58s)
    fourth_wait = pacer.wait_turn("/d")
    assert fourth_wait == pytest.approx(58.0)
    assert clock.now == pytest.approx(160.0)
