"""Investments, holdings, quotes, performance, checkup, fees, and equity grants service."""

from __future__ import annotations

from decimal import Decimal
from typing import TYPE_CHECKING, Any

from personal_capital.domain._validation import (
    call_mapping_mutation,
    encode_account_ids,
    encode_positive_ids,
    format_finite_decimal,
    require_enum_member,
    require_non_empty_text,
    require_positive_int,
    validate_date_range,
)
from personal_capital.enums import ConsolidationMode
from personal_capital.exceptions import EmpowerConfigurationError
from personal_capital.models.investments import (
    EquityGrant,
    HoldingsSnapshot,
    PerformanceSnapshot,
    QuotesSnapshot,
    SecurityMatch,
    parse_equity_grants,
    parse_holdings_snapshot,
    parse_performance_snapshot,
    parse_quotes_snapshot,
    parse_security_matches,
)
from personal_capital.models.mutations import MutationReceipt, build_mutation_receipt

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from datetime import date

    from personal_capital.rpc import RpcClient


def _compute_position_value(
    *,
    quantity: Decimal,
    price: Decimal,
    explicit_value: Decimal | None,
) -> str:
    if explicit_value is not None:
        return format_finite_decimal(explicit_value, field_name="value")
    try:
        derived = quantity * price
    except ArithmeticError as exc:
        raise EmpowerConfigurationError(
            f"Derived holding value (quantity * price) overflowed: {exc}"
        ) from exc
    return format_finite_decimal(derived, field_name="value")


class InvestmentsService:
    """High-level interface to Empower investment holdings, quotes, performance, and grants."""

    def __init__(self, rpc: RpcClient) -> None:
        self._rpc = rpc

    def list_holdings(
        self,
        *,
        account_ids: Sequence[int] | None = None,
        consolidation: ConsolidationMode = ConsolidationMode.PER_ACCOUNT,
    ) -> HoldingsSnapshot:
        """Fetch current investment positions and market values (`/invest/getHoldings`)."""
        valid_cons = require_enum_member(
            consolidation,
            ConsolidationMode,
            field_name="consolidation",
        )
        consolidate_str = "true" if valid_cons == ConsolidationMode.CONSOLIDATED else "false"
        env = self._rpc.call(
            "/invest/getHoldings",
            {
                "userAccountIds": encode_account_ids(account_ids),
                "classificationStyles": '["none"]',
                "consolidateMultipleAccounts": consolidate_str,
            },
        )
        return parse_holdings_snapshot(env.data)

    def list_classified_holdings(
        self,
        *,
        account_ids: Sequence[int] | None = None,
    ) -> HoldingsSnapshot:
        """Fetch holdings with asset-class breakdown.

        Uses the dashboard's own request. Empower answers `/invest/getClassifiedHoldings` with a
        redirect to its sign-in page.
        """
        env = self._rpc.call(
            "/invest/getHoldings",
            {
                "userAccountIds": encode_account_ids(account_ids),
                "classificationStyles": '["allocation"]',
            },
        )
        return parse_holdings_snapshot(env.data)

    def list_holdings_by_type(
        self,
        *,
        account_ids: Sequence[int] | None = None,
    ) -> dict[str, Any]:
        """Fetch holdings grouped by security/asset type (`/invest/getHoldingsByType`)."""
        return self._rpc.call(
            "/invest/getHoldingsByType",
            {"userAccountIds": encode_account_ids(account_ids)},
        ).data

    def get_asset_classification(self, ticker: str) -> dict[str, Any]:
        """Fetch asset classification for a ticker (`/invest/getAssetClassification`)."""
        clean_ticker = require_non_empty_text(ticker, field_name="ticker").upper()
        return self._rpc.call(
            "/invest/getAssetClassification",
            {"ticker": clean_ticker},
        ).data

    def search_securities(self, query: str) -> tuple[SecurityMatch, ...]:
        """Search tickers, mutual funds, and CUSIPs (`/invest/searchSecurity`)."""
        clean_q = require_non_empty_text(query, field_name="query")
        env = self._rpc.call(
            "/invest/searchSecurity",
            {"searchTerm": clean_q},
        )
        return parse_security_matches(env.data)

    def get_performance(
        self,
        start_date: date,
        end_date: date,
        *,
        account_ids: Sequence[int],
    ) -> PerformanceSnapshot:
        """Fetch cumulative investment return, benchmarks, and account summaries."""
        start_iso, end_iso = validate_date_range(start_date, end_date)
        env = self._rpc.call(
            "/account/getPerformanceHistories",
            {
                "startDate": start_iso,
                "endDate": end_iso,
                "interval": "DAY",
                "requireBenchmark": "true",
                "userAccountIds": encode_positive_ids(
                    account_ids,
                    field_name="account_ids",
                    item_label="Account ID",
                ),
            },
        )
        return parse_performance_snapshot(env.data)

    def get_quotes(
        self,
        start_date: date,
        end_date: date,
        *,
        account_ids: Sequence[int] | None = None,
    ) -> QuotesSnapshot:
        """Fetch You-Index vs benchmark curve and market quotes (`/invest/getQuotes`)."""
        start_iso, end_iso = validate_date_range(start_date, end_date)
        env = self._rpc.call(
            "/invest/getQuotes",
            {
                "userAccountIds": encode_account_ids(account_ids),
                "startDate": start_iso,
                "endDate": end_iso,
                "intervalType": "DAY",
                "includeHistory": "true",
                "includeYOUHistory": "true",
            },
        )
        return parse_quotes_snapshot(env.data)

    def get_market_movers(self) -> dict[str, Any]:
        """Fetch daily market movers (`/invest/getMarketMovers`)."""
        return self._rpc.call("/invest/getMarketMovers").data

    def get_gains(self, *, account_ids: Sequence[int] | None = None) -> dict[str, Any]:
        """Fetch unrealized gain/loss details (`/invest/getGains`)."""
        return self._rpc.call(
            "/invest/getGains",
            {"userAccountIds": encode_account_ids(account_ids)},
        ).data

    def get_investment_checkup(self) -> dict[str, Any]:
        """Fetch portfolio allocation and risk analysis (`/invest/getInvestmentCheckup2`)."""
        return self._rpc.call("/invest/getInvestmentCheckup2").data

    def get_401k_fund_fees(self) -> dict[str, Any]:
        """Fetch 401(k) plan expense ratio analysis (`/fundfee/get401kFundFees`)."""
        return self._rpc.call("/fundfee/get401kFundFees").data

    def get_fee_projection(self) -> dict[str, Any]:
        """Fetch multi-year fund fee drag projection (`/fundfee/getFeeProjectionData`)."""
        return self._rpc.call("/fundfee/getFeeProjectionData").data

    def list_equity_grants(self) -> tuple[EquityGrant, ...]:
        """Fetch employee stock option and RSU grant histories (`/esog/getGrantHistories`)."""
        env = self._rpc.call("/esog/getGrantHistories")
        return parse_equity_grants(env.data)

    def list_grant_companies(self) -> dict[str, Any]:
        """Fetch companies associated with stock option grants (`/esog/getCompanies`)."""
        return self._rpc.call("/esog/getCompanies").data

    def add_manual_holding(
        self,
        *,
        user_account_id: int,
        ticker: str,
        description: str,
        quantity: Decimal,
        price: Decimal,
        value: Decimal | None = None,
        cost_basis: Decimal | None = None,
        cusip: str = "",
        source_asset_id: str = "",
    ) -> MutationReceipt:
        """Add a manual holding position to a manual portfolio (`/account/addHolding`)."""
        valid_acct = require_positive_int(user_account_id, field_name="user_account_id")
        clean_ticker = require_non_empty_text(ticker, field_name="ticker")
        clean_desc = require_non_empty_text(description, field_name="description")
        qty_str = format_finite_decimal(quantity, field_name="quantity")
        price_str = format_finite_decimal(price, field_name="price")
        val_str = _compute_position_value(
            quantity=quantity,
            price=price,
            explicit_value=value,
        )

        payload: dict[str, str] = {
            "userAccountId": str(valid_acct),
            "ticker": clean_ticker,
            "description": clean_desc,
            "quantity": qty_str,
            "price": price_str,
            "value": val_str,
            "source": "USER",
        }
        if cost_basis is not None:
            payload["costBasis"] = format_finite_decimal(cost_basis, field_name="cost_basis")
        if cusip.strip():
            payload["cusip"] = cusip.strip()
        if source_asset_id.strip():
            payload["sourceAssetId"] = source_asset_id.strip()
        env = self._rpc.call("/account/addHolding", payload)
        return build_mutation_receipt(env)

    def update_manual_holding(
        self,
        *,
        user_account_id: int,
        ticker: str,
        quantity: Decimal,
        price: Decimal,
        value: Decimal | None = None,
        cost_basis: Decimal | None = None,
        holding_id: str = "",
        description: str = "",
        source_asset_id: str = "",
    ) -> MutationReceipt:
        """Update share quantity, price, or cost basis on a manual holding."""
        valid_acct = require_positive_int(user_account_id, field_name="user_account_id")
        clean_ticker = require_non_empty_text(ticker, field_name="ticker")
        qty_str = format_finite_decimal(quantity, field_name="quantity")
        price_str = format_finite_decimal(price, field_name="price")
        val_str = _compute_position_value(
            quantity=quantity,
            price=price,
            explicit_value=value,
        )

        payload: dict[str, str] = {
            "userAccountId": str(valid_acct),
            "ticker": clean_ticker,
            "quantity": qty_str,
            "price": price_str,
            "value": val_str,
            "source": "USER",
        }
        if holding_id.strip():
            payload["holdingId"] = holding_id.strip()
        if description.strip():
            payload["description"] = description.strip()
        if cost_basis is not None:
            payload["costBasis"] = format_finite_decimal(cost_basis, field_name="cost_basis")
        if source_asset_id.strip():
            payload["sourceAssetId"] = source_asset_id.strip()
        env = self._rpc.call("/account/updateHolding", payload)
        return build_mutation_receipt(env)

    def update_manual_cash_balance(
        self,
        *,
        user_account_id: int,
        cash_amount: Decimal,
    ) -> MutationReceipt:
        """Update cash position inside a manual investment portfolio (`USER_DESCR_Cash`)."""
        _ = format_finite_decimal(cash_amount, field_name="cash_amount")
        return self.update_manual_holding(
            user_account_id=user_account_id,
            ticker="Cash",
            description="Cash",
            quantity=cash_amount,
            price=Decimal("1.00"),
            value=cash_amount,
            source_asset_id="USER_DESCR_Cash",
        )

    def remove_manual_holding(
        self,
        *,
        user_account_id: int,
        holding_id: str = "",
        ticker: str = "",
        source_asset_id: str = "",
    ) -> MutationReceipt:
        """Remove a manual holding from a manual portfolio (`/account/removeHolding`)."""
        valid_acct = require_positive_int(user_account_id, field_name="user_account_id")
        if not holding_id.strip() and not ticker.strip() and not source_asset_id.strip():
            raise EmpowerConfigurationError(
                "remove_manual_holding requires at least one of holding_id, ticker, "
                "or source_asset_id."
            )
        payload: dict[str, str] = {"userAccountId": str(valid_acct)}
        if holding_id.strip():
            payload["holdingId"] = holding_id.strip()
        if ticker.strip():
            payload["ticker"] = ticker.strip()
        if source_asset_id.strip():
            payload["sourceAssetId"] = source_asset_id.strip()
        env = self._rpc.call("/account/removeHolding", payload)
        return build_mutation_receipt(env)

    def update_asset_classification(
        self,
        *,
        ticker: str,
        classifications: Mapping[str, Any],
    ) -> MutationReceipt:
        """Override asset allocation classification for a security."""
        clean_ticker = require_non_empty_text(ticker, field_name="ticker").upper()
        return call_mapping_mutation(
            self._rpc,
            "/invest/updateAssetClassification",
            classifications,
            field_name="classifications",
            fixed_fields={"ticker": clean_ticker},
        )

    def add_equity_grant(self, payload: Mapping[str, Any]) -> MutationReceipt:
        """Add an employee stock option or RSU grant (`/esog/addGrant`)."""
        return call_mapping_mutation(self._rpc, "/esog/addGrant", payload, field_name="payload")

    def update_equity_grant(self, grant_id: str, payload: Mapping[str, Any]) -> MutationReceipt:
        """Update an employee stock option or RSU grant (`/esog/updateGrant`)."""
        clean_id = require_non_empty_text(grant_id, field_name="grant_id")
        return call_mapping_mutation(
            self._rpc,
            "/esog/updateGrant",
            payload,
            field_name="payload",
            fixed_fields={"grantId": clean_id},
        )

    def remove_equity_grant(self, grant_id: str) -> MutationReceipt:
        """Remove an employee stock option or RSU grant (`/esog/removeGrant`)."""
        clean_id = require_non_empty_text(grant_id, field_name="grant_id")
        env = self._rpc.call("/esog/removeGrant", {"grantId": clean_id})
        return build_mutation_receipt(env)
