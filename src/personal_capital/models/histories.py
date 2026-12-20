"""Daily net worth and per-account historical balance trajectory domain models."""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal
from typing import TYPE_CHECKING, Any

from personal_capital._typing import empty_any_dict, is_str_dict
from personal_capital.enums import BalancePrecision
from personal_capital.models.common import (
    as_dict_list,
    clean_text,
    extract_unmapped_fields,
    first_present,
    to_decimal,
    to_optional_date,
    to_optional_decimal,
    to_optional_int,
)

if TYPE_CHECKING:
    from datetime import date

_NW_POINT_CONSUMED_KEYS: frozenset[str] = frozenset(
    {
        "date",
        "networth",
        "netWorth",
        "totalAssets",
        "totalLiabilities",
        "totalCash",
        "totalInvestment",
        "totalCredit",
        "totalMortgage",
        "totalLoan",
        "totalOtherAsset",
        "totalOtherAssets",
        "totalOtherLiabilities",
        "cashChange",
        "investmentChange",
        "creditChange",
        "mortgageChange",
        "loanChange",
        "otherAssetsChange",
        "otherLiabilitiesChange",
    }
)

_NW_SUMMARY_CONSUMED_KEYS: frozenset[str] = frozenset(
    {
        "dateRangeChange",
        "dateRangePercentageChange",
        "dateRangeCashChange",
        "dateRangeCashPercentageChange",
        "dateRangeInvestmentChange",
        "dateRangeInvestmentPercentageChange",
        "dateRangeCreditChange",
        "dateRangeCreditPercentageChange",
        "dateRangeMortgageChange",
        "dateRangeMortgagePercentageChange",
        "dateRangeLoanChange",
        "dateRangeLoanPercentageChange",
        "dateRangeOtherAssetsChange",
        "dateRangeOtherAssetsPercentageChange",
        "dateRangeOtherLiabilitiesChange",
        "dateRangeOtherLiabilitiesPercentageChange",
    }
)


@dataclass(frozen=True, slots=True)
class NetWorthPoint:
    """Daily net worth snapshot with category totals and daily deltas."""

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
    cash_change: Decimal | None = None
    investment_change: Decimal | None = None
    credit_change: Decimal | None = None
    mortgage_change: Decimal | None = None
    loan_change: Decimal | None = None
    other_assets_change: Decimal | None = None
    other_liabilities_change: Decimal | None = None
    extra_fields: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class NetWorthHistoryResult:
    """Chronological net worth time series and range-change summary across all categories."""

    entries: tuple[NetWorthPoint, ...]
    date_range_change: Decimal
    date_range_percentage_change: Decimal | None
    start_date: date | None = None
    end_date: date | None = None
    cash_change: Decimal | None = None
    cash_percentage_change: Decimal | None = None
    investment_change: Decimal | None = None
    investment_percentage_change: Decimal | None = None
    credit_change: Decimal | None = None
    credit_percentage_change: Decimal | None = None
    mortgage_change: Decimal | None = None
    mortgage_percentage_change: Decimal | None = None
    loan_change: Decimal | None = None
    loan_percentage_change: Decimal | None = None
    other_assets_change: Decimal | None = None
    other_assets_percentage_change: Decimal | None = None
    other_liabilities_change: Decimal | None = None
    other_liabilities_percentage_change: Decimal | None = None
    extra_fields: dict[str, Any] = field(default_factory=empty_any_dict)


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
    start_date: date | None = None
    end_date: date | None = None
    daily_aggregates: tuple[tuple[date, Decimal], ...] = ()


def parse_net_worth_history(sp_data: dict[str, Any]) -> NetWorthHistoryResult:
    """Parse `networthHistories` and `networthSummary` from `/account/getHistories`."""
    raw_rows = as_dict_list(sp_data.get("networthHistories"))
    points: list[NetWorthPoint] = []
    for row in raw_rows:
        dt = to_optional_date(row.get("date"))
        if dt is None:
            continue
        nw_val = first_present(row, "networth", "netWorth")
        other_assets_val = first_present(row, "totalOtherAssets", "totalOtherAsset")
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
                total_other_assets=to_decimal(other_assets_val),
                total_other_liabilities=to_decimal(row.get("totalOtherLiabilities")),
                cash_change=to_optional_decimal(row.get("cashChange")),
                investment_change=to_optional_decimal(row.get("investmentChange")),
                credit_change=to_optional_decimal(row.get("creditChange")),
                mortgage_change=to_optional_decimal(row.get("mortgageChange")),
                loan_change=to_optional_decimal(row.get("loanChange")),
                other_assets_change=to_optional_decimal(row.get("otherAssetsChange")),
                other_liabilities_change=to_optional_decimal(row.get("otherLiabilitiesChange")),
                extra_fields=extract_unmapped_fields(row, _NW_POINT_CONSUMED_KEYS),
            )
        )
    points.sort(key=lambda p: p.entry_date)

    summary_raw = sp_data.get("networthSummary")
    summary_dict = summary_raw if is_str_dict(summary_raw) else {}
    parsed_change = to_optional_decimal(summary_dict.get("dateRangeChange"))
    change = (
        parsed_change
        if parsed_change is not None
        else (points[-1].networth - points[0].networth if len(points) >= 2 else Decimal(0))
    )
    pct_change = to_optional_decimal(summary_dict.get("dateRangePercentageChange"))
    return NetWorthHistoryResult(
        entries=tuple(points),
        date_range_change=change,
        date_range_percentage_change=pct_change,
        start_date=to_optional_date(sp_data.get("startDate")),
        end_date=to_optional_date(sp_data.get("endDate")),
        cash_change=to_optional_decimal(summary_dict.get("dateRangeCashChange")),
        cash_percentage_change=to_optional_decimal(
            summary_dict.get("dateRangeCashPercentageChange")
        ),
        investment_change=to_optional_decimal(summary_dict.get("dateRangeInvestmentChange")),
        investment_percentage_change=to_optional_decimal(
            summary_dict.get("dateRangeInvestmentPercentageChange")
        ),
        credit_change=to_optional_decimal(summary_dict.get("dateRangeCreditChange")),
        credit_percentage_change=to_optional_decimal(
            summary_dict.get("dateRangeCreditPercentageChange")
        ),
        mortgage_change=to_optional_decimal(summary_dict.get("dateRangeMortgageChange")),
        mortgage_percentage_change=to_optional_decimal(
            summary_dict.get("dateRangeMortgagePercentageChange")
        ),
        loan_change=to_optional_decimal(summary_dict.get("dateRangeLoanChange")),
        loan_percentage_change=to_optional_decimal(
            summary_dict.get("dateRangeLoanPercentageChange")
        ),
        other_assets_change=to_optional_decimal(summary_dict.get("dateRangeOtherAssetsChange")),
        other_assets_percentage_change=to_optional_decimal(
            summary_dict.get("dateRangeOtherAssetsPercentageChange")
        ),
        other_liabilities_change=to_optional_decimal(
            summary_dict.get("dateRangeOtherLiabilitiesChange")
        ),
        other_liabilities_percentage_change=to_optional_decimal(
            summary_dict.get("dateRangeOtherLiabilitiesPercentageChange")
        ),
        extra_fields=extract_unmapped_fields(summary_dict, _NW_SUMMARY_CONSUMED_KEYS),
    )


def parse_account_balances_history(sp_data: dict[str, Any]) -> AccountBalancesHistoryResult:
    """Parse `histories` daily per-account balances from `/account/getHistories`."""
    raw_days = as_dict_list(sp_data.get("histories"))
    points: list[AccountBalancePoint] = []
    reported_aggregates: dict[date, Decimal] = {}
    start_dt = to_optional_date(sp_data.get("startDate"))
    end_dt = to_optional_date(sp_data.get("endDate"))

    for day in raw_days:
        dt = to_optional_date(day.get("date"))
        if dt is None:
            continue
        balances_raw = day.get("balances")
        if not is_str_dict(balances_raw):
            top_agg = to_optional_decimal(day.get("aggregateBalance"))
            if top_agg is not None:
                reported_aggregates[dt] = top_agg
            continue
        agg_val = to_optional_decimal(balances_raw.get("aggregateBalance"))
        if agg_val is None:
            agg_val = to_optional_decimal(day.get("aggregateBalance"))
        if agg_val is not None:
            reported_aggregates[dt] = agg_val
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
            ann_text = clean_text(balances_raw.get(ann_key))
            precision = BalancePrecision.APPROXIMATE if ann_text else BalancePrecision.EXACT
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
    daily_agg_tuple = tuple(sorted(reported_aggregates.items(), key=lambda pair: pair[0]))
    if not points:
        fallback_dt = daily_agg_tuple[-1][0] if daily_agg_tuple else None
        fallback_agg = daily_agg_tuple[-1][1] if daily_agg_tuple else Decimal(0)
        return AccountBalancesHistoryResult(
            balances=(),
            account_count=0,
            latest_date=fallback_dt,
            latest_aggregate_balance=fallback_agg,
            start_date=start_dt,
            end_date=end_dt,
            daily_aggregates=daily_agg_tuple,
        )

    unique_accounts = {p.user_account_id for p in points}
    latest_dt = points[-1].entry_date
    reported_latest = reported_aggregates.get(latest_dt)
    latest_sum = (
        reported_latest
        if reported_latest is not None
        else sum((p.balance for p in points if p.entry_date == latest_dt), Decimal(0))
    )
    if daily_agg_tuple and daily_agg_tuple[-1][0] > latest_dt:
        latest_dt, latest_sum = daily_agg_tuple[-1]
    return AccountBalancesHistoryResult(
        balances=tuple(points),
        account_count=len(unique_accounts),
        latest_date=latest_dt,
        latest_aggregate_balance=latest_sum,
        start_date=start_dt,
        end_date=end_dt,
        daily_aggregates=daily_agg_tuple,
    )
