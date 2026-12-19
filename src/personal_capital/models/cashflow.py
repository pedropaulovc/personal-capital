"""Spending intervals, savings targets, cashflow summaries, and read-only transfer models."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from personal_capital._typing import empty_any_dict
from personal_capital.enums import SpendingInterval
from personal_capital.models.common import (
    as_dict_list,
    clean_text,
    first_dict_list,
    first_present,
    to_decimal,
    to_id_str,
    to_optional_date,
    to_optional_decimal,
)

if TYPE_CHECKING:
    from datetime import date
    from decimal import Decimal


@dataclass(frozen=True, slots=True)
class SpendingPeriodSummary:
    """Spending progress for one interval (WEEK, MONTH, YEAR) from `/account/getUserSpending`."""

    interval: SpendingInterval
    current_amount: Decimal
    target_amount: Decimal | None
    average_amount: Decimal | None
    details: tuple[tuple[date, Decimal], ...] = ()
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class SavingsTargetSummary:
    """Savings target state from `/account/getTargetSaving`."""

    target_amount: Decimal | None
    current_amount: Decimal | None
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class TransferSummary:
    """Read-only transfer record from `/transfer/getTransfers` or `/transfer/getRecentTransfers`."""

    transfer_id: str
    status: str
    amount: Decimal
    scheduled_date: date | None
    from_account_name: str
    to_account_name: str
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


def parse_spending_summaries(sp_data: dict[str, Any]) -> tuple[SpendingPeriodSummary, ...]:
    """Parse `/account/getUserSpending` spData across returned intervals."""
    intervals_raw = as_dict_list(sp_data.get("intervals"))
    if not intervals_raw and first_present(sp_data, "intervalType", "type") is not None:
        intervals_raw = [sp_data]

    results: list[SpendingPeriodSummary] = []
    for item in intervals_raw:
        raw_type = clean_text(
            first_present(item, "type", "intervalType"),
            default="MONTH",
        ).upper()
        interval = (
            SpendingInterval(raw_type)
            if raw_type
            in (
                SpendingInterval.WEEK.value,
                SpendingInterval.MONTH.value,
                SpendingInterval.YEAR.value,
            )
            else SpendingInterval.MONTH
        )
        detail_points: list[tuple[date, Decimal]] = []
        for det in as_dict_list(item.get("details")):
            dt = to_optional_date(det.get("date"))
            amt = to_optional_decimal(det.get("amount"))
            if dt is not None and amt is not None:
                detail_points.append((dt, amt))
        detail_points.sort(key=lambda pair: pair[0])

        results.append(
            SpendingPeriodSummary(
                interval=interval,
                current_amount=to_decimal(first_present(item, "current", "amount")),
                target_amount=to_optional_decimal(item.get("target")),
                average_amount=to_optional_decimal(item.get("average")),
                details=tuple(detail_points),
                raw=dict(item),
            )
        )
    return tuple(results)


def parse_savings_target(sp_data: dict[str, Any]) -> SavingsTargetSummary:
    """Parse `/account/getTargetSaving` spData."""
    return SavingsTargetSummary(
        target_amount=to_optional_decimal(
            first_present(sp_data, "targetSaving", "targetAmount", "target")
        ),
        current_amount=to_optional_decimal(
            first_present(sp_data, "currentSaving", "currentAmount", "current")
        ),
        raw=dict(sp_data),
    )


def parse_transfers(sp_data: dict[str, Any]) -> tuple[TransferSummary, ...]:
    """Parse read-only transfer rows from `/transfer/getTransfers` or `getTransfersV3`."""
    rows = first_dict_list(sp_data, "transfers", "recentTransfers")
    return tuple(
        TransferSummary(
            transfer_id=to_id_str(item, "transferId", "id"),
            status=clean_text(item.get("status")),
            amount=to_decimal(item.get("amount")),
            scheduled_date=to_optional_date(
                first_present(item, "scheduledDate", "transferDate", "date")
            ),
            from_account_name=clean_text(first_present(item, "fromAccountName", "sourceAccount")),
            to_account_name=clean_text(first_present(item, "toAccountName", "destinationAccount")),
            raw=dict(item),
        )
        for item in rows
    )
