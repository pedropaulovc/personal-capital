"""Investment holdings, classifications, quotes, performance, checkup, and grants models."""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal
from typing import TYPE_CHECKING, Any

from personal_capital._typing import (
    empty_any_dict,
    empty_decimal_dict,
    is_obj_list,
    is_str_dict,
)
from personal_capital.enums import HoldingPositionFlag
from personal_capital.models.common import (
    as_dict_list,
    clean_text,
    extract_unmapped_fields,
    first_dict_list,
    first_present,
    to_decimal,
    to_id_str,
    to_int,
    to_optional_date,
    to_optional_decimal,
    to_optional_int,
)

if TYPE_CHECKING:
    from datetime import date

_HOLDING_POSITION_FLAG_MAP: tuple[tuple[str, HoldingPositionFlag], ...] = (
    ("isCash", HoldingPositionFlag.CASH),
    ("isShort", HoldingPositionFlag.SHORT),
)

_HOLDING_CONSUMED_KEYS: frozenset[str] = frozenset(
    {
        "userAccountId",
        "holdingId",
        "userHoldingId",
        "sourceAssetId",
        "ticker",
        "originalTicker",
        "cusip",
        "originalCusip",
        "description",
        "originalDescription",
        "accountName",
        "firmName",
        "quantity",
        "price",
        "value",
        "costBasis",
        "holdingPercentage",
        "oneDayValueChange",
        "oneDayPercentChange",
        "feesPerYear",
        "fundFees",
        "source",
        "priceSource",
        "holdingType",
        "type",
        "isCash",
        "isShort",
    }
)

_CLASSIFICATION_CONSUMED_KEYS: frozenset[str] = frozenset(
    {
        "ticker",
        "assetClass",
        "classificationTypeName",
        "assetSubclass",
        "subType",
        "percent",
        "weight",
        "value",
    }
)

_HOLDINGS_SNAPSHOT_CONSUMED_KEYS: frozenset[str] = frozenset(
    {
        "holdings",
        "classifications",
        "holdingsTotalValue",
    }
)

_SECURITY_CONSUMED_KEYS: frozenset[str] = frozenset(
    {
        "ticker",
        "symbol",
        "cusip",
        "description",
        "name",
        "type",
        "securityType",
        "exchange",
    }
)

_PERF_ACCOUNT_SUMMARY_CONSUMED_KEYS: frozenset[str] = frozenset(
    {
        "userAccountId",
        "accountName",
        "siteName",
        "currentBalance",
        "endingBalance",
        "balanceAsOfEndDate",
        "percentOfTotal",
        "dateRangePerformance",
        "percentChange",
        "dateRangePerformanceValueChange",
        "oneDayPerformanceValueChange",
        "oneDayBalanceValueChange",
        "oneDayBalancePercentageChange",
        "dateRangeBalanceValueChange",
        "dateRangeBalancePercentageChange",
        "cashFlow",
        "income",
        "expense",
        "closedDate",
    }
)

_QUOTE_ROW_CONSUMED_KEYS: frozenset[str] = frozenset(
    {
        "ticker",
        "longName",
        "description",
        "last",
        "price",
        "change",
        "percentChange",
        "date",
        "bid",
        "ask",
        "volume",
    }
)

_GRANT_CONSUMED_KEYS: frozenset[str] = frozenset(
    {
        "grantId",
        "userAccountId",
        "companyName",
        "ticker",
        "grantType",
        "type",
        "totalShares",
        "sharesGranted",
        "vestedShares",
        "exercisePrice",
        "grantPrice",
    }
)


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
    firm_name: str = ""
    security_type: str = ""
    original_ticker: str = ""
    original_cusip: str = ""
    original_description: str = ""
    holding_percentage: Decimal | None = None
    position_flags: tuple[HoldingPositionFlag, ...] = ()
    extra_fields: dict[str, Any] = field(default_factory=empty_any_dict)
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class AssetClassificationSlice:
    """Asset allocation classification slice for a security or portfolio."""

    ticker: str
    asset_class: str
    asset_subclass: str
    weight: Decimal
    value: Decimal | None = None
    extra_fields: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class HoldingsSnapshot:
    """Current investment positions, asset-class breakdowns, and total portfolio market value."""

    holdings: tuple[Holding, ...]
    classifications: tuple[AssetClassificationSlice, ...]
    total_value: Decimal
    extra_fields: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class SecurityMatch:
    """Security lookup hit from `/invest/searchSecurity`."""

    ticker: str
    cusip: str
    description: str
    security_type: str
    exchange: str
    extra_fields: dict[str, Any] = field(default_factory=empty_any_dict)
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class PerformancePoint:
    """Cumulative investment return percentage point on a given date."""

    entry_date: date
    user_account_id: int | None
    cumulative_percent: Decimal
    annotation: str = ""
    composite_inception_return: Decimal | None = None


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
    site_name: str = ""
    percent_of_total: Decimal | None = None
    balance_as_of_end_date: Decimal | None = None
    one_day_performance_value_change: Decimal | None = None
    one_day_balance_value_change: Decimal | None = None
    one_day_balance_percent_change: Decimal | None = None
    date_range_balance_value_change: Decimal | None = None
    date_range_balance_percent_change: Decimal | None = None
    closed_date: date | None = None
    extra_fields: dict[str, Any] = field(default_factory=empty_any_dict)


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
    last_price: Decimal | None
    change: Decimal
    percent_change: Decimal
    as_of_date: date | None = None
    bid: Decimal | None = None
    ask: Decimal | None = None
    volume: Decimal | None = None
    extra_fields: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class PortfolioVsBenchmarkPoint:
    """Daily You-Index vs market indices (`^INX`, `^DJI`, `^IXIC`) from `/invest/getQuotes`."""

    entry_date: date
    portfolio_percent: Decimal
    benchmark_percent: Decimal
    dow_jones_percent: Decimal | None = None
    nasdaq_percent: Decimal | None = None
    extra_series: dict[str, Decimal] = field(default_factory=empty_decimal_dict)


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
    grant_price: Decimal | None = None
    extra_fields: dict[str, Any] = field(default_factory=empty_any_dict)
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


def parse_holding(raw: dict[str, Any]) -> Holding:
    """Parse one position dictionary from `/invest/getHoldings`."""
    holding_id = to_id_str(raw, "holdingId", "userHoldingId", "sourceAssetId")
    flags = tuple(flag for key, flag in _HOLDING_POSITION_FLAG_MAP if raw.get(key) is True)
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
        source=clean_text(first_present(raw, "source", "priceSource")),
        holding_type=clean_text(first_present(raw, "holdingType", "type")),
        source_asset_id=to_id_str(raw, "sourceAssetId"),
        firm_name=clean_text(raw.get("firmName")),
        security_type=clean_text(raw.get("type")),
        original_ticker=clean_text(raw.get("originalTicker")),
        original_cusip=clean_text(raw.get("originalCusip")),
        original_description=clean_text(raw.get("originalDescription")),
        holding_percentage=to_optional_decimal(raw.get("holdingPercentage")),
        position_flags=flags,
        extra_fields=extract_unmapped_fields(raw, _HOLDING_CONSUMED_KEYS),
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
                    first_present(cls_row, "assetClass", "classificationTypeName")
                ),
                asset_subclass=clean_text(first_present(cls_row, "assetSubclass", "subType")),
                weight=to_decimal(first_present(cls_row, "percent", "weight")),
                value=to_optional_decimal(cls_row.get("value")),
                extra_fields=extract_unmapped_fields(cls_row, _CLASSIFICATION_CONSUMED_KEYS),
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
        extra_fields=extract_unmapped_fields(sp_data, _HOLDINGS_SNAPSHOT_CONSUMED_KEYS),
    )


def parse_security_matches(sp_data: dict[str, Any]) -> tuple[SecurityMatch, ...]:
    """Parse spData from `/invest/searchSecurity`."""
    rows = first_dict_list(sp_data, "securities", "results")
    return tuple(
        SecurityMatch(
            ticker=clean_text(first_present(item, "ticker", "symbol")),
            cusip=clean_text(item.get("cusip")),
            description=clean_text(first_present(item, "description", "name")),
            security_type=clean_text(first_present(item, "type", "securityType")),
            exchange=clean_text(item.get("exchange")),
            extra_fields=extract_unmapped_fields(item, _SECURITY_CONSUMED_KEYS),
            raw=dict(item),
        )
        for item in rows
    )


def parse_performance_snapshot(sp_data: dict[str, Any]) -> PerformanceSnapshot:
    """Parse spData from `/account/getPerformanceHistories`."""
    inv_points: list[PerformancePoint] = []
    for row in first_dict_list(sp_data, "performanceHistory", "histories"):
        dt = to_optional_date(row.get("date"))
        if dt is None:
            continue
        aggregate = to_optional_decimal(first_present(row, "aggregatePerformance", "performance"))
        agg_ann = clean_text(row.get("aggregateAnnotation"))
        comp_inc = to_optional_decimal(row.get("compositeInceptionReturn"))
        if aggregate is not None:
            inv_points.append(
                PerformancePoint(
                    entry_date=dt,
                    user_account_id=None,
                    cumulative_percent=aggregate,
                    annotation=agg_ann,
                    composite_inception_return=comp_inc,
                )
            )
        for k, v in row.items():
            acct_id = to_optional_int(k)
            if acct_id is None:
                continue
            pct = to_optional_decimal(v)
            if pct is not None:
                acct_ann = clean_text(row.get(f"{k}Annotation"))
                inv_points.append(
                    PerformancePoint(
                        entry_date=dt,
                        user_account_id=acct_id,
                        cumulative_percent=pct,
                        annotation=acct_ann,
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
                account_name=clean_text(first_present(item, "accountName", "siteName")),
                ending_balance=to_decimal(first_present(item, "currentBalance", "endingBalance")),
                percent_change=to_optional_decimal(
                    first_present(item, "dateRangePerformance", "percentChange")
                ),
                value_change=to_optional_decimal(item.get("dateRangePerformanceValueChange")),
                cash_flow=to_optional_decimal(item.get("cashFlow")),
                income=to_optional_decimal(item.get("income")),
                expense=to_optional_decimal(item.get("expense")),
                site_name=clean_text(item.get("siteName")),
                percent_of_total=to_optional_decimal(item.get("percentOfTotal")),
                balance_as_of_end_date=to_optional_decimal(item.get("balanceAsOfEndDate")),
                one_day_performance_value_change=to_optional_decimal(
                    item.get("oneDayPerformanceValueChange")
                ),
                one_day_balance_value_change=to_optional_decimal(
                    item.get("oneDayBalanceValueChange")
                ),
                one_day_balance_percent_change=to_optional_decimal(
                    item.get("oneDayBalancePercentageChange")
                ),
                date_range_balance_value_change=to_optional_decimal(
                    item.get("dateRangeBalanceValueChange")
                ),
                date_range_balance_percent_change=to_optional_decimal(
                    item.get("dateRangeBalancePercentageChange")
                ),
                closed_date=to_optional_date(item.get("closedDate")),
                extra_fields=extract_unmapped_fields(item, _PERF_ACCOUNT_SUMMARY_CONSUMED_KEYS),
            )
        )

    inv_points.sort(key=lambda p: (p.entry_date, p.user_account_id or 0))
    bench_points.sort(key=lambda p: (p.entry_date, p.symbol))
    return PerformanceSnapshot(
        investments=tuple(inv_points),
        benchmarks=tuple(bench_points),
        account_summaries=tuple(summaries),
    )


def _extract_index_by_date(
    histories_dict: dict[str, Any],
    *keys: str,
) -> dict[date, Decimal]:
    out: dict[date, Decimal] = {}
    for row in first_dict_list(histories_dict, *keys):
        dt = to_optional_date(row.get("date"))
        val = to_optional_decimal(first_present(row, "percentChange", "close"))
        if dt is not None and val is not None:
            out[dt] = val
    return out


def parse_quotes_snapshot(sp_data: dict[str, Any]) -> QuotesSnapshot:
    """Parse spData from `/invest/getQuotes` (supporting both dict and list `histories`)."""
    pvb: list[PortfolioVsBenchmarkPoint] = []
    histories_raw = sp_data.get("histories")
    if is_str_dict(histories_raw):
        you_rows = first_dict_list(histories_raw, "YOU", "you")
        inx_by_date = _extract_index_by_date(histories_raw, "^INX", "INX")
        dji_by_date = _extract_index_by_date(histories_raw, "^DJI", "DJI")
        ixic_by_date = _extract_index_by_date(histories_raw, "^IXIC", "IXIC")
        known_series_keys = {"YOU", "you", "^INX", "INX", "^DJI", "DJI", "^IXIC", "IXIC"}
        other_series_by_key: dict[str, dict[date, Decimal]] = {
            str(sk): _extract_index_by_date(histories_raw, str(sk))
            for sk in histories_raw
            if str(sk) not in known_series_keys
        }
        for you_row in you_rows:
            dt = to_optional_date(you_row.get("date"))
            you_val = to_optional_decimal(first_present(you_row, "percentChange", "close"))
            if dt is not None and you_val is not None:
                extra_pt = {
                    sk: series_map[dt]
                    for sk, series_map in other_series_by_key.items()
                    if dt in series_map
                }
                pvb.append(
                    PortfolioVsBenchmarkPoint(
                        entry_date=dt,
                        portfolio_percent=you_val,
                        benchmark_percent=inx_by_date.get(dt, Decimal(0)),
                        dow_jones_percent=dji_by_date.get(dt),
                        nasdaq_percent=ixic_by_date.get(dt),
                        extra_series=extra_pt,
                    )
                )
    elif is_obj_list(histories_raw):
        known_row_keys = {
            "date",
            "YOU",
            "you",
            "^INX",
            "INX",
            "benchmark",
            "^DJI",
            "DJI",
            "^IXIC",
            "IXIC",
        }
        for row in as_dict_list(histories_raw):
            dt = to_optional_date(row.get("date"))
            if dt is None:
                continue
            you_opt = to_optional_decimal(first_present(row, "YOU", "you"))
            inx_opt = to_optional_decimal(first_present(row, "^INX", "INX", "benchmark"))
            dji_opt = to_optional_decimal(first_present(row, "^DJI", "DJI"))
            ixic_opt = to_optional_decimal(first_present(row, "^IXIC", "IXIC"))
            extra_pt: dict[str, Decimal] = {}
            for rk, rv in row.items():
                if rk in known_row_keys:
                    continue
                dec = to_optional_decimal(rv)
                if dec is not None:
                    extra_pt[str(rk)] = dec
            if (
                you_opt is None
                and inx_opt is None
                and dji_opt is None
                and ixic_opt is None
                and not extra_pt
            ):
                continue
            pvb.append(
                PortfolioVsBenchmarkPoint(
                    entry_date=dt,
                    portfolio_percent=you_opt if you_opt is not None else Decimal(0),
                    benchmark_percent=inx_opt if inx_opt is not None else Decimal(0),
                    dow_jones_percent=dji_opt,
                    nasdaq_percent=ixic_opt,
                    extra_series=extra_pt,
                )
            )
    pvb.sort(key=lambda p: p.entry_date)

    you_last = Decimal(0)
    you_change = Decimal(0)
    you_pct = Decimal(0)
    latest_portfolio_raw = sp_data.get("latestPortfolio")
    if is_str_dict(latest_portfolio_raw):
        you_last = to_decimal(first_present(latest_portfolio_raw, "last", "price"))
        you_change = to_decimal(latest_portfolio_raw.get("change"))
        you_pct = to_decimal(latest_portfolio_raw.get("percentChange"))

    quotes: list[MarketQuote] = []
    for q_row in first_dict_list(sp_data, "latestQuotes", "quotes", "latestPortfolioQuotes"):
        ticker = clean_text(q_row.get("ticker"))
        last_opt = to_optional_decimal(first_present(q_row, "last", "price"))
        chg_opt = to_optional_decimal(q_row.get("change"))
        pct_opt = to_optional_decimal(q_row.get("percentChange"))
        if ticker.upper() == "YOU":
            if last_opt is not None:
                you_last = last_opt
            if chg_opt is not None:
                you_change = chg_opt
            if pct_opt is not None:
                you_pct = pct_opt
            continue
        if not ticker and last_opt is None:
            continue
        quotes.append(
            MarketQuote(
                ticker=ticker,
                description=clean_text(first_present(q_row, "longName", "description")),
                last_price=last_opt,
                change=chg_opt if chg_opt is not None else Decimal(0),
                percent_change=pct_opt if pct_opt is not None else Decimal(0),
                as_of_date=to_optional_date(q_row.get("date")),
                bid=to_optional_decimal(q_row.get("bid")),
                ask=to_optional_decimal(q_row.get("ask")),
                volume=to_optional_decimal(q_row.get("volume")),
                extra_fields=extract_unmapped_fields(q_row, _QUOTE_ROW_CONSUMED_KEYS),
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
    rows = first_dict_list(sp_data, "grants", "grantHistories")
    return tuple(
        EquityGrant(
            grant_id=to_id_str(item, "grantId"),
            user_account_id=to_int(item.get("userAccountId")),
            company_name=clean_text(item.get("companyName")),
            ticker=clean_text(item.get("ticker")),
            grant_type=clean_text(first_present(item, "grantType", "type")),
            total_shares=to_decimal(first_present(item, "totalShares", "sharesGranted")),
            vested_shares=to_decimal(item.get("vestedShares")),
            exercise_price=to_optional_decimal(first_present(item, "exercisePrice", "grantPrice")),
            grant_price=to_optional_decimal(item.get("grantPrice")),
            extra_fields=extract_unmapped_fields(item, _GRANT_CONSUMED_KEYS),
            raw=dict(item),
        )
        for item in rows
    )
