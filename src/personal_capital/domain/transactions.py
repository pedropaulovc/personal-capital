"""Transactions domain service (read operations; mutations added in M4)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from personal_capital.domain._validation import (
    encode_account_ids,
    require_non_negative_int,
    require_rows_per_page,
    validate_date_range,
)
from personal_capital.enums import SortOrder
from personal_capital.models.transactions import (
    TransactionsSnapshot,
    parse_transactions_snapshot,
)

if TYPE_CHECKING:
    from collections.abc import Sequence
    from datetime import date

    from personal_capital.rpc import RpcClient


class TransactionsService:
    """High-level interface to Empower account and investment transactions."""

    def __init__(self, rpc: RpcClient) -> None:
        self._rpc = rpc

    def list_transactions(
        self,
        start_date: date,
        end_date: date,
        *,
        account_ids: Sequence[int] | None = None,
        sort_order: SortOrder = SortOrder.DESCENDING,
        page: int = 0,
        rows_per_page: int = -1,
    ) -> TransactionsSnapshot:
        """Fetch transactions across `start_date..end_date` with deterministic client sorting."""
        start_iso, end_iso = validate_date_range(start_date, end_date)
        valid_page = require_non_negative_int(page, field_name="page")
        valid_rows = require_rows_per_page(rows_per_page)

        sort_rev = "true" if sort_order == SortOrder.DESCENDING else "false"
        payload: dict[str, str] = {
            "sort_cols": "transactionTime",
            "sort_rev": sort_rev,
            "page": str(valid_page),
            "rows_per_page": str(valid_rows),
            "startDate": start_iso,
            "endDate": end_iso,
            "component": "DATAGRID",
        }
        if account_ids:
            payload["userAccountIds"] = encode_account_ids(account_ids)

        env = self._rpc.call("/transaction/getUserTransactions", payload)
        return parse_transactions_snapshot(env.data, sort_order=sort_order)

    def list_top_cashflow_transactions(
        self,
        start_date: date,
        end_date: date,
    ) -> dict[str, Any]:
        """Fetch top inflow/outflow transactions (`/transaction/getTopCashFlowTransactions`)."""
        start_iso, end_iso = validate_date_range(start_date, end_date)
        return self._rpc.call(
            "/transaction/getTopCashFlowTransactions",
            {
                "startDate": start_iso,
                "endDate": end_iso,
            },
        ).data

    def list_transaction_types(self) -> dict[str, Any]:
        """Fetch system transaction type definitions (`/transaction/getTransactionTypes`)."""
        return self._rpc.call("/transaction/getTransactionTypes").data
