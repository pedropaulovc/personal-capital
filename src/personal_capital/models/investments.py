"""Investment holdings, classifications, quotes, performance, checkup, and grants models."""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal
from typing import TYPE_CHECKING, Any

from personal_capital._typing import empty_any_dict, is_obj_list, is_str_dict
from personal_capital.models.common import (
    as_dict_list,
    clean_text,
    to_decimal,
    to_int,
    to_optional_date,
    to_optional_decimal,
    to_optional_int,
)

if TYPE_CHECKING:
    from datetime import date


@dataclass(frozen=True, slots=True)
class Holding:
    """One investment position returned by `/invest/getHoldings`."""

    user_account_id: int
    holding_id: str
    ticker: str
    cusip: str
    description: str
    account_name: str
    quantity: Decimal
    price: Decimal
    value: Decimal
    cost_basis: Decimal | None = None
    one_day_value_change: Decimal | None = None
    one_day_percent_change: Decimal | None = None
    fees_per_year: Decimal | None = None
    fund_fees: Decimal | None = None
    source: str = ""
    holding_type: str = ""
    source_asset_id: str = ""
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class AssetClassificationSlice:
    """Asset allocation classification slice for a security or portfolio."""

    ticker: str
    asset_class: str
    asset_subclass: str
    weight: Decimal


@dataclass(frozen=True, slots=True)
class HoldingsSnapshot:
    """Current investment positions, asset-class breakdowns, and total portfolio market value."""

    holdings: tuple[Holding, ...]
    classifications: tuple[AssetClassificationSlice, ...]
    total_value: Decimal


@dataclass(frozen=True, slots=True)
class SecurityMatch:
    """Security lookup hit from `/invest/searchSecurity`."""

    ticker: str
    cusip: str
    description: str
    security_type: str
    exchange: str
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class PerformancePoint:
    """Cumulative investment return percentage point on a given date."""

    entry_date: date
    user_account_id: int | None
    cumulative_percent: Decimal


@dataclass(frozen=True, slots=True)
class BenchmarkPoint:
    """Cumulative benchmark index percentage point on a given date."""

    entry_date: date
    symbol: str
    cumulative_percent: Decimal


@dataclass(frozen=True, slots=True)
class AccountPerformanceSummary:
    """Per-account investment performance summary across a date range."""

    user_account_id: int
    account_name: str
    ending_balance: Decimal
    percent_change: Decimal | None
    value_change: Decimal | None
    cash_flow: Decimal | None
    income: Decimal | None
    expense: Decimal | None


@dataclass(frozen=True, slots=True)
class PerformanceSnapshot:
    """Investment performance series, benchmark series, and per-account summaries."""

    investments: tuple[PerformancePoint, ...]
    benchmarks: tuple[BenchmarkPoint, ...]
    account_summaries: tuple[AccountPerformanceSummary, ...]


@dataclass(frozen=True, slots=True)
class MarketQuote:
    """Market index or ticker quote from `/invest/getQuotes`."""

    ticker: str
    description: str
    last_price: Decimal
    change: Decimal
    percent_change: Decimal
    as_of_date: date | None = None


@dataclass(frozen=True, slots=True)
class PortfolioVsBenchmarkPoint:
    """Daily You-Index vs S&P 500 comparison point from `/invest/getQuotes`."""

    entry_date: date
    portfolio_percent: Decimal
    benchmark_percent: Decimal


@dataclass(frozen=True, slots=True)
class QuotesSnapshot:
    """Portfolio vs benchmark curve, market quotes, and daily You-Index summary."""

    portfolio_vs_benchmark: tuple[PortfolioVsBenchmarkPoint, ...]
    market_quotes: tuple[MarketQuote, ...]
    you_last: Decimal
    you_change: Decimal
    you_percent_change: Decimal


@dataclass(frozen=True, slots=True)
class EquityGrant:
    """Employee stock option / RSU grant entry from `/esog/getGrantHistories`."""

    grant_id: str
    user_account_id: int
    company_name: str
    ticker: str
    grant_type: str
    total_shares: Decimal
    vested_shares: Decimal
    exercise_price: Decimal | None
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


def parse_holding(raw: dict[str, Any]) -> Holding:
    """Parse one position dictionary from `/invest/getHoldings`."""
    raw_hid = raw.get("holdingId") or raw.get("userHoldingId") or raw.get("sourceAssetId") or ""
    holding_id = clean_text(raw_hid) if isinstance(raw_hid, str) else str(to_int(raw_hid))
    return Holding(
        user_account_id=to_int(raw.get("userAccountId")),
        holding_id=holding_id,
        ticker=clean_text(raw.get("ticker")),
        cusip=clean_text(raw.get("cusip")),
        description=clean_text(raw.get("description")),
        account_name=clean_text(raw.get("accountName")),
        quantity=to_decimal(raw.get("quantity")),
        price=to_decimal(raw.get("price")),
        value=to_decimal(raw.get("value")),
        cost_basis=to_optional_decimal(raw.get("costBasis")),
        one_day_value_change=to_optional_decimal(raw.get("oneDayValueChange")),
        one_day_percent_change=to_optional_decimal(raw.get("oneDayPercentChange")),
        fees_per_year=to_optional_decimal(raw.get("feesPerYear")),
        fund_fees=to_optional_decimal(raw.get("fundFees")),
        source=clean_text(raw.get("source") or raw.get("priceSource")),
        holding_type=clean_text(raw.get("holdingType") or raw.get("type")),
        source_asset_id=clean_text(raw.get("sourceAssetId")),
        raw=dict(raw),
    )


def parse_holdings_snapshot(sp_data: dict[str, Any]) -> HoldingsSnapshot:
    """Parse spData from `/invest/getHoldings` or `/invest/getClassifiedHoldings`."""
    holdings = tuple(parse_holding(item) for item in as_dict_list(sp_data.get("holdings")))
    slices: list[AssetClassificationSlice] = []
    for cls_row in as_dict_list(sp_data.get("classifications")):
        slices.append(
            AssetClassificationSlice(
                ticker=clean_text(cls_row.get("ticker")),
                asset_class=clean_text(
                    cls_row.get("assetClass") or cls_row.get("classificationTypeName")
                ),
                asset_subclass=clean_text(cls_row.get("assetSubclass") or cls_row.get("subType")),
                weight=to_decimal(cls_row.get("percent") or cls_row.get("weight")),
            )
        )
    reported_total = to_optional_decimal(sp_data.get("holdingsTotalValue"))
    total_val = (
        reported_total
        if reported_total is not None
        else sum((h.value for h in holdings), Decimal(0))
    )
    return HoldingsSnapshot(
        holdings=holdings,
        classifications=tuple(slices),
        total_value=total_val,
    )


def parse_security_matches(sp_data: dict[str, Any]) -> tuple[SecurityMatch, ...]:
    """Parse spData from `/invest/searchSecurity`."""
    rows = as_dict_list(sp_data.get("securities") or sp_data.get("results"))
    return tuple(
        SecurityMatch(
            ticker=clean_text(item.get("ticker") or item.get("symbol")),
            cusip=clean_text(item.get("cusip")),
            description=clean_text(item.get("description") or item.get("name")),
            security_type=clean_text(item.get("type") or item.get("securityType")),
            exchange=clean_text(item.get("exchange")),
            raw=dict(item),
        )
        for item in rows
    )


def parse_performance_snapshot(sp_data: dict[str, Any]) -> PerformanceSnapshot:
    """Parse spData from `/account/getPerformanceHistories`."""
    inv_points: list[PerformancePoint] = []
    for row in as_dict_list(sp_data.get("performanceHistory") or sp_data.get("histories")):
        dt = to_optional_date(row.get("date"))
        if dt is None:
            continue
        aggregate = to_optional_decimal(row.get("aggregatePerformance") or row.get("performance"))
        if aggregate is not None:
            inv_points.append(
                PerformancePoint(
                    entry_date=dt,
                    user_account_id=None,
                    cumulative_percent=aggregate,
                )
            )
        for k, v in row.items():
            acct_id = to_optional_int(k)
            if acct_id is None:
                continue
            pct = to_optional_decimal(v)
            if pct is not None:
                inv_points.append(
                    PerformancePoint(
                        entry_date=dt,
                        user_account_id=acct_id,
                        cumulative_percent=pct,
                    )
                )

    bench_points: list[BenchmarkPoint] = []
    for row in as_dict_list(sp_data.get("benchmarkPerformanceHistory")):
        dt = to_optional_date(row.get("date"))
        if dt is None:
            continue
        for k, v in row.items():
            if k == "date" or k.endswith("Annotation"):
                continue
            pct = to_optional_decimal(v)
            if pct is not None:
                bench_points.append(
                    BenchmarkPoint(entry_date=dt, symbol=clean_text(k), cumulative_percent=pct)
                )

    summaries: list[AccountPerformanceSummary] = []
    for item in as_dict_list(sp_data.get("accountSummaries")):
        summaries.append(
            AccountPerformanceSummary(
                user_account_id=to_int(item.get("userAccountId")),
                account_name=clean_text(item.get("accountName") or item.get("siteName")),
                ending_balance=to_decimal(item.get("currentBalance") or item.get("endingBalance")),
                percent_change=to_optional_decimal(
                    item.get("dateRangePerformance") or item.get("percentChange")
                ),
                value_change=to_optional_decimal(item.get("dateRangePerformanceValueChange")),
                cash_flow=to_optional_decimal(item.get("cashFlow")),
                income=to_optional_decimal(item.get("income")),
                expense=to_optional_decimal(item.get("expense")),
            )
        )

    inv_points.sort(key=lambda p: (p.entry_date, p.user_account_id or 0))
    bench_points.sort(key=lambda p: (p.entry_date, p.symbol))
    return PerformanceSnapshot(
        investments=tuple(inv_points),
        benchmarks=tuple(bench_points),
        account_summaries=tuple(summaries),
    )


def parse_quotes_snapshot(sp_data: dict[str, Any]) -> QuotesSnapshot:
    """Parse spData from `/invest/getQuotes`."""
    pvb: list[PortfolioVsBenchmarkPoint] = []
    histories_raw = sp_data.get("histories")
    if is_str_dict(histories_raw):
        you_rows = as_dict_list(histories_raw.get("YOU"))
        inx_by_date: dict[date, Decimal] = {}
        for inx_row in as_dict_list(histories_raw.get("^INX") or histories_raw.get("INX")):
            dt = to_optional_date(inx_row.get("date"))
            val = to_optional_decimal(inx_row.get("percentChange") or inx_row.get("close"))
            if dt is not None and val is not None:
                inx_by_date[dt] = val
        for you_row in you_rows:
            dt = to_optional_date(you_row.get("date"))
            you_val = to_optional_decimal(you_row.get("percentChange") or you_row.get("close"))
            if dt is not None and you_val is not None:
                pvb.append(
                    PortfolioVsBenchmarkPoint(
                        entry_date=dt,
                        portfolio_percent=you_val,
                        benchmark_percent=inx_by_date.get(dt, Decimal(0)),
                    )
                )
    elif is_obj_list(histories_raw):
        for row in as_dict_list(histories_raw):
            dt = to_optional_date(row.get("date"))
            if dt is None:
                continue
            pvb.append(
                PortfolioVsBenchmarkPoint(
                    entry_date=dt,
                    portfolio_percent=to_decimal(row.get("YOU") or row.get("you")),
                    benchmark_percent=to_decimal(row.get("^INX") or row.get("benchmark")),
                )
            )
    pvb.sort(key=lambda p: p.entry_date)

    quotes: list[MarketQuote] = []
    you_last = Decimal(0)
    you_change = Decimal(0)
    you_pct = Decimal(0)

    for q_row in as_dict_list(sp_data.get("quotes") or sp_data.get("latestPortfolioQuotes")):
        ticker = clean_text(q_row.get("ticker"))
        last_val = to_decimal(q_row.get("last") or q_row.get("price"))
        chg_val = to_decimal(q_row.get("change"))
        pct_val = to_decimal(q_row.get("percentChange"))
        if ticker.upper() == "YOU":
            you_last = last_val
            you_change = chg_val
            you_pct = pct_val
            continue
        quotes.append(
            MarketQuote(
                ticker=ticker,
                description=clean_text(q_row.get("longName") or q_row.get("description")),
                last_price=last_val,
                change=chg_val,
                percent_change=pct_val,
                as_of_date=to_optional_date(q_row.get("date")),
            )
        )

    return QuotesSnapshot(
        portfolio_vs_benchmark=tuple(pvb),
        market_quotes=tuple(quotes),
        you_last=you_last,
        you_change=you_change,
        you_percent_change=you_pct,
    )


def parse_equity_grants(sp_data: dict[str, Any]) -> tuple[EquityGrant, ...]:
    """Parse spData from `/esog/getGrantHistories`."""
    rows = as_dict_list(sp_data.get("grants") or sp_data.get("grantHistories"))
    return tuple(
        EquityGrant(
            grant_id=clean_text(item.get("grantId")) or str(to_int(item.get("grantId"))),
            user_account_id=to_int(item.get("userAccountId")),
            company_name=clean_text(item.get("companyName")),
            ticker=clean_text(item.get("ticker")),
            grant_type=clean_text(item.get("grantType") or item.get("type")),
            total_shares=to_decimal(item.get("totalShares") or item.get("sharesGranted")),
            vested_shares=to_decimal(item.get("vestedShares")),
            exercise_price=to_optional_decimal(item.get("exercisePrice") or item.get("grantPrice")),
            raw=dict(item),
        )
        for item in rows
    )
