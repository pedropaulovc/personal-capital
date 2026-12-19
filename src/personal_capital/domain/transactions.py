"""Transactions domain service (read operations; mutations added in M4)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from personal_capital.domain._validation import encode_account_ids, validate_date_range
from personal_capital.enums import SortOrder
from personal_capital.exceptions import EmpowerConfigurationError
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
        validate_date_range(start_date, end_date)
        if isinstance(page, bool) or page < 0:
            raise EmpowerConfigurationError(f"page must be >= 0, got {page!r}.")
        if isinstance(rows_per_page, bool) or (rows_per_page != -1 and rows_per_page <= 0):
            raise EmpowerConfigurationError(
                f"rows_per_page must be -1 (all) or > 0, got {rows_per_page!r}."
            )

        sort_rev = "true" if sort_order == SortOrder.DESCENDING else "false"
        payload: dict[str, str] = {
            "sort_cols": "transactionTime",
            "sort_rev": sort_rev,
            "page": str(page),
            "rows_per_page": str(rows_per_page),
            "startDate": start_date.isoformat(),
            "endDate": end_date.isoformat(),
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
        validate_date_range(start_date, end_date)
        return self._rpc.call(
            "/transaction/getTopCashFlowTransactions",
            {
                "startDate": start_date.isoformat(),
                "endDate": end_date.isoformat(),
            },
        ).data

    def list_transaction_types(self) -> dict[str, Any]:
        """Fetch system transaction type definitions (`/transaction/getTransactionTypes`)."""
        return self._rpc.call("/transaction/getTransactionTypes").data
