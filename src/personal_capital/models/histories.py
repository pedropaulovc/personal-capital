"""Daily net worth and per-account historical balance trajectory domain models."""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from typing import TYPE_CHECKING, Any

from personal_capital._typing import is_str_dict
from personal_capital.enums import BalancePrecision
from personal_capital.models.common import (
    as_dict_list,
    clean_text,
    to_decimal,
    to_optional_date,
    to_optional_decimal,
    to_optional_int,
)

if TYPE_CHECKING:
    from datetime import date


@dataclass(frozen=True, slots=True)
class NetWorthPoint:
    """Daily net worth snapshot with category breakdowns."""

    entry_date: date
    networth: Decimal
    total_assets: Decimal
    total_liabilities: Decimal
    total_cash: Decimal
    total_investments: Decimal
    total_credit: Decimal
    total_mortgage: Decimal
    total_loan: Decimal
    total_other_assets: Decimal
    total_other_liabilities: Decimal


@dataclass(frozen=True, slots=True)
class NetWorthHistoryResult:
    """Chronological net worth time series and range-change summary."""

    entries: tuple[NetWorthPoint, ...]
    date_range_change: Decimal
    date_range_percentage_change: Decimal | None


@dataclass(frozen=True, slots=True)
class AccountBalancePoint:
    """One account's balance on a specific date, preserving Empower interpolation flags."""

    user_account_id: int
    entry_date: date
    balance: Decimal
    precision: BalancePrecision
    annotation: str = ""


@dataclass(frozen=True, slots=True)
class AccountBalancesHistoryResult:
    """Daily account balance series across all accounts in a date window."""

    balances: tuple[AccountBalancePoint, ...]
    account_count: int
    latest_date: date | None
    latest_aggregate_balance: Decimal


def parse_net_worth_history(sp_data: dict[str, Any]) -> NetWorthHistoryResult:
    """Parse `networthHistories` and `networthSummary` from `/account/getHistories`."""
    raw_rows = as_dict_list(sp_data.get("networthHistories"))
    points: list[NetWorthPoint] = []
    for row in raw_rows:
        dt = to_optional_date(row.get("date"))
        if dt is None:
            continue
        nw_val = row.get("networth") if row.get("networth") is not None else row.get("netWorth")
        points.append(
            NetWorthPoint(
                entry_date=dt,
                networth=to_decimal(nw_val),
                total_assets=to_decimal(row.get("totalAssets")),
                total_liabilities=to_decimal(row.get("totalLiabilities")),
                total_cash=to_decimal(row.get("totalCash")),
                total_investments=to_decimal(row.get("totalInvestment")),
                total_credit=to_decimal(row.get("totalCredit")),
                total_mortgage=to_decimal(row.get("totalMortgage")),
                total_loan=to_decimal(row.get("totalLoan")),
                total_other_assets=to_decimal(row.get("totalOtherAsset")),
                total_other_liabilities=to_decimal(row.get("totalOtherLiabilities")),
            )
        )
    points.sort(key=lambda p: p.entry_date)

    summary_raw = sp_data.get("networthSummary")
    summary_dict = summary_raw if is_str_dict(summary_raw) else {}
    change = to_decimal(
        summary_dict.get("dateRangeChange")
        if summary_dict.get("dateRangeChange") is not None
        else (points[-1].networth - points[0].networth if len(points) >= 2 else Decimal(0))
    )
    pct_change = to_optional_decimal(summary_dict.get("dateRangePercentageChange"))
    return NetWorthHistoryResult(
        entries=tuple(points),
        date_range_change=change,
        date_range_percentage_change=pct_change,
    )


def parse_account_balances_history(sp_data: dict[str, Any]) -> AccountBalancesHistoryResult:
    """Parse `histories` daily per-account balances from `/account/getHistories`."""
    raw_days = as_dict_list(sp_data.get("histories"))
    points: list[AccountBalancePoint] = []

    for day in raw_days:
        dt = to_optional_date(day.get("date"))
        if dt is None:
            continue
        balances_raw = day.get("balances")
        if not is_str_dict(balances_raw):
            continue
        for key, val in balances_raw.items():
            if key.endswith("Annotation") or key == "aggregateBalance":
                continue
            acct_id = to_optional_int(key)
            if acct_id is None:
                continue
            bal = to_optional_decimal(val)
            if bal is None:
                continue
            ann_key = f"{key}Annotation"
            has_annotation = ann_key in balances_raw
            precision = BalancePrecision.APPROXIMATE if has_annotation else BalancePrecision.EXACT
            ann_text = clean_text(balances_raw.get(ann_key)) if has_annotation else ""
            points.append(
                AccountBalancePoint(
                    user_account_id=acct_id,
                    entry_date=dt,
                    balance=bal,
                    precision=precision,
                    annotation=ann_text,
                )
            )

    points.sort(key=lambda p: (p.entry_date, p.user_account_id))
    if not points:
        return AccountBalancesHistoryResult(
            balances=(),
            account_count=0,
            latest_date=None,
            latest_aggregate_balance=Decimal(0),
        )

    unique_accounts = {p.user_account_id for p in points}
    latest_dt = max(p.entry_date for p in points)
    latest_sum = sum(
        (p.balance for p in points if p.entry_date == latest_dt),
        Decimal(0),
    )
    return AccountBalancesHistoryResult(
        balances=tuple(points),
        account_count=len(unique_accounts),
        latest_date=latest_dt,
        latest_aggregate_balance=latest_sum,
    )
