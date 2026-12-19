"""Transactions domain service (read + manual create, single/bulk update, splits, cancel)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from personal_capital.domain._validation import (
    encode_account_ids,
    encode_positive_ids,
    format_finite_decimal,
    require_enum_member,
    require_iso_date,
    require_non_empty_text,
    require_non_negative_int,
    require_positive_int,
    require_rows_per_page,
    validate_date_range,
)
from personal_capital.enums import (
    CashflowDirection,
    CashManagerInclusion,
    DuplicateHandling,
    SortOrder,
)
from personal_capital.exceptions import EmpowerConfigurationError
from personal_capital.models.mutations import (
    MutationReceipt,
    TransactionSplitSpec,
    build_mutation_receipt,
)
from personal_capital.models.transactions import (
    TransactionsSnapshot,
    parse_transactions_snapshot,
)

if TYPE_CHECKING:
    from collections.abc import Sequence
    from datetime import date
    from decimal import Decimal

    from personal_capital.rpc import RpcClient


def _encode_one_tag_obj(raw_item: object) -> int | str:
    if isinstance(raw_item, bool):
        raise EmpowerConfigurationError("Tag item must be an int ID or string name, not bool.")
    if isinstance(raw_item, int):
        return require_positive_int(raw_item, field_name="tag_id")
    if isinstance(raw_item, str):
        return require_non_empty_text(raw_item, field_name="tag")
    raise EmpowerConfigurationError(f"Tag item must be an int ID or string name, got {raw_item!r}.")


def _encode_tags(tags: Sequence[int | str]) -> str:
    if isinstance(tags, (str, bytes, bytearray)):
        raise EmpowerConfigurationError(
            f"tags must be a sequence of tag IDs/names, not a bare {type(tags).__name__}."
        )
    normalized = [_encode_one_tag_obj(item) for item in tags]
    return json.dumps(normalized, separators=(",", ":"))


def _apply_common_transaction_updates(
    payload: dict[str, str],
    *,
    category_id: int | None,
    description: str | None,
    merchant: str | None,
    tags: Sequence[int | str] | None,
    cash_manager_inclusion: CashManagerInclusion | None,
) -> None:
    if category_id is not None:
        payload["categoryId"] = str(require_positive_int(category_id, field_name="category_id"))
    if description is not None:
        payload["description"] = require_non_empty_text(description, field_name="description")
    if merchant is not None:
        payload["merchant"] = merchant.strip()
    if tags is not None:
        payload["customTags"] = _encode_tags(tags)
    if cash_manager_inclusion is not None:
        valid_cm = require_enum_member(
            cash_manager_inclusion,
            CashManagerInclusion,
            field_name="cash_manager_inclusion",
        )
        payload["includeInCashManager"] = (
            "true" if valid_cm == CashManagerInclusion.INCLUDED else "false"
        )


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
        valid_order = require_enum_member(sort_order, SortOrder, field_name="sort_order")
        valid_page = require_non_negative_int(page, field_name="page")
        valid_rows = require_rows_per_page(rows_per_page)

        sort_rev = "true" if valid_order == SortOrder.DESCENDING else "false"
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
        return parse_transactions_snapshot(env.data, sort_order=valid_order)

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

    def create_manual_transaction(
        self,
        *,
        user_account_id: int,
        transaction_date: date,
        amount: Decimal,
        description: str,
        category_id: int | None = None,
        merchant: str = "",
        direction: CashflowDirection = CashflowDirection.OUTFLOW,
        cash_manager_inclusion: CashManagerInclusion = CashManagerInclusion.INCLUDED,
    ) -> MutationReceipt:
        """Create a manual transaction on an account (`/transaction/createUserTransaction`)."""
        valid_acct = require_positive_int(user_account_id, field_name="user_account_id")
        clean_desc = require_non_empty_text(description, field_name="description")
        amt_str = format_finite_decimal(amount, field_name="amount")
        valid_dir = require_enum_member(direction, CashflowDirection, field_name="direction")
        valid_cm = require_enum_member(
            cash_manager_inclusion,
            CashManagerInclusion,
            field_name="cash_manager_inclusion",
        )
        is_cash_in = "true" if valid_dir == CashflowDirection.INFLOW else "false"
        is_cash_out = "true" if valid_dir == CashflowDirection.OUTFLOW else "false"
        include_cm = "true" if valid_cm == CashManagerInclusion.INCLUDED else "false"
        payload: dict[str, str] = {
            "userAccountId": str(valid_acct),
            "transactionDate": require_iso_date(transaction_date, field_name="transaction_date"),
            "amount": amt_str,
            "description": clean_desc,
            "isCashIn": is_cash_in,
            "isCashOut": is_cash_out,
            "includeInCashManager": include_cm,
        }
        if category_id is not None:
            payload["categoryId"] = str(require_positive_int(category_id, field_name="category_id"))
        if merchant.strip():
            payload["merchant"] = merchant.strip()
        env = self._rpc.call("/transaction/createUserTransaction", payload)
        return build_mutation_receipt(env)

    def update_transaction(
        self,
        user_transaction_id: int,
        *,
        user_account_id: int | None = None,
        transaction_date: date | None = None,
        amount: Decimal | None = None,
        description: str | None = None,
        category_id: int | None = None,
        merchant: str | None = None,
        tags: Sequence[int | str] | None = None,
        cash_manager_inclusion: CashManagerInclusion | None = None,
        duplicate_handling: DuplicateHandling | None = None,
    ) -> MutationReceipt:
        """Edit one transaction's category, description, tags, amount, or flags."""
        valid_txn = require_positive_int(user_transaction_id, field_name="user_transaction_id")
        payload: dict[str, str] = {
            "userTransactionId": str(valid_txn),
            "userTransactionIds": json.dumps([valid_txn], separators=(",", ":")),
        }
        if user_account_id is not None:
            payload["userAccountId"] = str(
                require_positive_int(user_account_id, field_name="user_account_id")
            )
        if transaction_date is not None:
            payload["transactionDate"] = require_iso_date(
                transaction_date,
                field_name="transaction_date",
            )
        if amount is not None:
            payload["amount"] = format_finite_decimal(amount, field_name="amount")
        _apply_common_transaction_updates(
            payload,
            category_id=category_id,
            description=description,
            merchant=merchant,
            tags=tags,
            cash_manager_inclusion=cash_manager_inclusion,
        )
        if duplicate_handling is not None:
            valid_dup = require_enum_member(
                duplicate_handling,
                DuplicateHandling,
                field_name="duplicate_handling",
            )
            payload["isDuplicate"] = (
                "true" if valid_dup == DuplicateHandling.MARK_DUPLICATE else "false"
            )
        if len(payload) == 2:
            raise EmpowerConfigurationError(
                "update_transaction requires at least one field to modify."
            )
        env = self._rpc.call("/transaction/updateUserTransaction2", payload)
        return build_mutation_receipt(env)

    def bulk_update_transactions(
        self,
        user_transaction_ids: Sequence[int],
        *,
        category_id: int | None = None,
        description: str | None = None,
        merchant: str | None = None,
        tags: Sequence[int | str] | None = None,
        cash_manager_inclusion: CashManagerInclusion | None = None,
    ) -> MutationReceipt:
        """Bulk-update category, description, merchant, or tags across multiple transactions."""
        encoded_ids = encode_positive_ids(
            user_transaction_ids,
            field_name="user_transaction_ids",
        )
        payload: dict[str, str] = {"userTransactionIds": encoded_ids}
        _apply_common_transaction_updates(
            payload,
            category_id=category_id,
            description=description,
            merchant=merchant,
            tags=tags,
            cash_manager_inclusion=cash_manager_inclusion,
        )
        if len(payload) == 1:
            raise EmpowerConfigurationError(
                "bulk_update_transactions requires at least one field to modify."
            )
        env = self._rpc.call("/transaction/updateUserTransactions2", payload)
        return build_mutation_receipt(env)

    def update_transaction_splits(
        self,
        user_transaction_id: int,
        splits: Sequence[TransactionSplitSpec],
    ) -> MutationReceipt:
        """Split a transaction into categorized child line items."""
        valid_txn = require_positive_int(user_transaction_id, field_name="user_transaction_id")
        if isinstance(splits, (str, bytes, bytearray)):
            raise EmpowerConfigurationError("splits must be a sequence of TransactionSplitSpec.")
        split_list = list(splits)
        if not split_list:
            raise EmpowerConfigurationError("splits must contain at least one split item.")
        wire_splits = [
            {
                "amount": format_finite_decimal(sp.amount, field_name="split.amount"),
                "categoryId": require_positive_int(sp.category_id, field_name="split.category_id"),
                "description": sp.description.strip(),
            }
            for sp in split_list
        ]
        env = self._rpc.call(
            "/transaction/updateTransactionSplits",
            {
                "userTransactionId": str(valid_txn),
                "splits": json.dumps(wire_splits, separators=(",", ":")),
            },
        )
        return build_mutation_receipt(env)

    def cancel_transaction(self, user_transaction_id: int) -> MutationReceipt:
        """Delete or cancel a manual transaction (`/transaction/cancelTransaction`)."""
        valid_txn = require_positive_int(user_transaction_id, field_name="user_transaction_id")
        env = self._rpc.call(
            "/transaction/cancelTransaction",
            {"userTransactionId": str(valid_txn)},
        )
        return build_mutation_receipt(env)
