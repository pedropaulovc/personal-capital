"""Spending, user/category budgets, savings targets, annual cashflow, and transfer queries."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from personal_capital.domain._validation import (
    call_mapping_mutation,
    encode_account_ids,
    format_finite_decimal,
    require_calendar_year,
    require_enum_member,
    require_non_empty_text,
    require_positive_int,
    validate_date_range,
    validate_mutation_mapping,
)
from personal_capital.enums import EmptyMappingPolicy, SpendingInterval
from personal_capital.exceptions import EmpowerConfigurationError
from personal_capital.models.cashflow import (
    CategoryBudget,
    SavingsTargetSummary,
    SpendingPeriodSummary,
    TransferSummary,
    UserBudgetSummary,
    parse_category_budgets,
    parse_savings_target,
    parse_spending_summaries,
    parse_transfers,
    parse_user_budget,
)
from personal_capital.models.mutations import MutationReceipt, build_mutation_receipt

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from datetime import date
    from decimal import Decimal

    from personal_capital.rpc import RpcClient


class CashflowService:
    """High-level interface to Empower spending, budgets, cashflow, savings, and transfer views."""

    def __init__(self, rpc: RpcClient) -> None:
        self._rpc = rpc

    def get_user_spending(
        self,
        start_date: date,
        end_date: date,
        *,
        intervals: Sequence[SpendingInterval] = (
            SpendingInterval.WEEK,
            SpendingInterval.MONTH,
            SpendingInterval.YEAR,
        ),
    ) -> tuple[SpendingPeriodSummary, ...]:
        """Fetch user spending vs target summaries (`/account/getUserSpending`)."""
        start_iso, end_iso = validate_date_range(start_date, end_date)
        if isinstance(intervals, (str, bytes, bytearray)):
            raise EmpowerConfigurationError("intervals must be a sequence of SpendingInterval.")
        materialized = list(intervals)
        resolved = (
            tuple(
                require_enum_member(iv, SpendingInterval, field_name="interval")
                for iv in materialized
            )
            if materialized
            else (SpendingInterval.MONTH,)
        )
        payload = {
            "startDate": start_iso,
            "endDate": end_iso,
            "intervals": json.dumps([iv.value for iv in resolved], separators=(",", ":")),
        }
        env = self._rpc.call("/account/getUserSpending", payload)
        return parse_spending_summaries(env.data)

    def set_target_spending(
        self,
        target_amount: Decimal,
        *,
        interval: SpendingInterval = SpendingInterval.MONTH,
    ) -> MutationReceipt:
        """Configure spending budget target (`/account/setTargetSpending`)."""
        amt_str = format_finite_decimal(target_amount, field_name="target_amount")
        valid_iv = require_enum_member(interval, SpendingInterval, field_name="interval")
        env = self._rpc.call(
            "/account/setTargetSpending",
            {"amount": amt_str, "target": amt_str, "intervalType": valid_iv.value},
        )
        return build_mutation_receipt(env)

    def get_user_budget(self) -> UserBudgetSummary:
        """Fetch monthly user budget configuration (`/userBudget/getUserBudget`)."""
        env = self._rpc.call("/userBudget/getUserBudget")
        return parse_user_budget(env.data)

    def add_user_budget(
        self,
        amount: Decimal,
        *,
        account_ids: Sequence[int] | None = None,
        extra_fields: Mapping[str, Any] | None = None,
    ) -> MutationReceipt:
        """Create a monthly user budget (`/userBudget/addUserBudget`)."""
        amt_str = format_finite_decimal(amount, field_name="amount")
        reserved = frozenset(
            {"amount", "userAccountIds"} if account_ids is not None else {"amount"}
        )
        payload: dict[str, Any] = (
            validate_mutation_mapping(
                extra_fields,
                field_name="extra_fields",
                reserved_keys=reserved,
                empty_policy=EmptyMappingPolicy.ALLOW_EMPTY,
            )
            if extra_fields is not None
            else {}
        )
        payload["amount"] = amt_str
        if account_ids is not None:
            payload["userAccountIds"] = encode_account_ids(account_ids)
        env = self._rpc.call("/userBudget/addUserBudget", payload)
        return build_mutation_receipt(env)

    def update_user_budget(
        self,
        amount: Decimal,
        *,
        user_budget_guid: str = "",
        account_ids: Sequence[int] | None = None,
        extra_fields: Mapping[str, Any] | None = None,
    ) -> MutationReceipt:
        """Update monthly user budget amount or accounts (`/userBudget/updateUserBudget`)."""
        amt_str = format_finite_decimal(amount, field_name="amount")
        reserved_set = {"amount"}
        if user_budget_guid.strip():
            reserved_set.add("userBudgetGuid")
        if account_ids is not None:
            reserved_set.add("userAccountIds")
        payload: dict[str, Any] = (
            validate_mutation_mapping(
                extra_fields,
                field_name="extra_fields",
                reserved_keys=frozenset(reserved_set),
                empty_policy=EmptyMappingPolicy.ALLOW_EMPTY,
            )
            if extra_fields is not None
            else {}
        )
        payload["amount"] = amt_str
        if user_budget_guid.strip():
            payload["userBudgetGuid"] = user_budget_guid.strip()
        if account_ids is not None:
            payload["userAccountIds"] = encode_account_ids(account_ids)
        env = self._rpc.call("/userBudget/updateUserBudget", payload)
        return build_mutation_receipt(env)

    def list_category_budgets(self) -> tuple[CategoryBudget, ...]:
        """Fetch per-category spending budgets (`/categoryBudget/getCategoryBudgets`)."""
        env = self._rpc.call("/categoryBudget/getCategoryBudgets")
        source: dict[str, Any] | list[Any] = list(env.items) if env.items else env.data
        return parse_category_budgets(source)

    def get_category_budget(self, budget_id: str) -> dict[str, Any]:
        """Fetch a single per-category budget (`/categoryBudget/getCategoryBudget`)."""
        clean_id = require_non_empty_text(budget_id, field_name="budget_id")
        return self._rpc.call(
            "/categoryBudget/getCategoryBudget",
            {"categoryBudgetId": clean_id},
        ).data

    def add_category_budget(
        self,
        *,
        category_id: int,
        amount: Decimal,
        extra_fields: Mapping[str, Any] | None = None,
    ) -> MutationReceipt:
        """Create a per-category spending budget (`/categoryBudget/addCategoryBudget`)."""
        valid_cat = require_positive_int(category_id, field_name="category_id")
        amt_str = format_finite_decimal(amount, field_name="amount")
        payload: dict[str, Any] = (
            validate_mutation_mapping(
                extra_fields,
                field_name="extra_fields",
                reserved_keys=frozenset({"categoryId", "amount"}),
                empty_policy=EmptyMappingPolicy.ALLOW_EMPTY,
            )
            if extra_fields is not None
            else {}
        )
        payload["categoryId"] = str(valid_cat)
        payload["amount"] = amt_str
        env = self._rpc.call("/categoryBudget/addCategoryBudget", payload)
        return build_mutation_receipt(env)

    def update_category_budget(
        self,
        budget_id: str,
        *,
        amount: Decimal,
        category_id: int | None = None,
        extra_fields: Mapping[str, Any] | None = None,
    ) -> MutationReceipt:
        """Update a per-category spending budget (`/categoryBudget/updateCategoryBudget`)."""
        clean_id = require_non_empty_text(budget_id, field_name="budget_id")
        amt_str = format_finite_decimal(amount, field_name="amount")
        reserved = (
            frozenset({"categoryBudgetId", "amount", "categoryId"})
            if category_id is not None
            else frozenset({"categoryBudgetId", "amount"})
        )
        payload: dict[str, Any] = (
            validate_mutation_mapping(
                extra_fields,
                field_name="extra_fields",
                reserved_keys=reserved,
                empty_policy=EmptyMappingPolicy.ALLOW_EMPTY,
            )
            if extra_fields is not None
            else {}
        )
        payload["categoryBudgetId"] = clean_id
        payload["amount"] = amt_str
        if category_id is not None:
            payload["categoryId"] = str(require_positive_int(category_id, field_name="category_id"))
        env = self._rpc.call("/categoryBudget/updateCategoryBudget", payload)
        return build_mutation_receipt(env)

    def delete_category_budget(self, budget_id: str) -> MutationReceipt:
        """Delete a per-category spending budget (`/categoryBudget/deleteCategoryBudget`)."""
        clean_id = require_non_empty_text(budget_id, field_name="budget_id")
        env = self._rpc.call(
            "/categoryBudget/deleteCategoryBudget",
            {"categoryBudgetId": clean_id},
        )
        return build_mutation_receipt(env)

    def get_savings_target(self) -> SavingsTargetSummary:
        """Fetch configured annual/monthly savings target (`/account/getTargetSaving`)."""
        env = self._rpc.call("/account/getTargetSaving")
        return parse_savings_target(env.data)

    def set_target_saving(self, target_amount: Decimal) -> MutationReceipt:
        """Configure annual/monthly savings target (`/account/setTargetSaving`)."""
        amt_str = format_finite_decimal(target_amount, field_name="target_amount")
        env = self._rpc.call(
            "/account/setTargetSaving",
            {"targetSaving": amt_str, "amount": amt_str},
        )
        return build_mutation_receipt(env)

    def get_annual_cashflow(self, *, year: int | None = None) -> dict[str, Any]:
        """Fetch annual cashflow breakdown (`/account/getAnnualCashFlow`)."""
        payload: dict[str, str] = {}
        if year is not None:
            payload["year"] = str(require_calendar_year(year))
        return self._rpc.call("/account/getAnnualCashFlow", payload or None).data

    def get_annual_cashflow_what_if(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """Fetch annual cashflow what-if scenario (`/account/getAnnualCashFlowWithWhatIf`)."""
        return self._rpc.call("/account/getAnnualCashFlowWithWhatIf", payload).data

    def get_retirement_cashflow(self) -> dict[str, Any]:
        """Fetch retirement cashflow projections (`/account/getRetirementCashFlow`)."""
        return self._rpc.call("/account/getRetirementCashFlow").data

    def set_retirement_cashflow(self, payload: Mapping[str, Any]) -> MutationReceipt:
        """Save retirement cashflow assumptions (`/account/setRetirementCashFlow`)."""
        return call_mapping_mutation(self._rpc, "/account/setRetirementCashFlow", payload)

    def update_retirement_cashflow(self, payload: Mapping[str, Any]) -> MutationReceipt:
        """Update retirement cashflow assumptions (`/account/updateRetirementCashFlow`)."""
        return call_mapping_mutation(self._rpc, "/account/updateRetirementCashFlow", payload)

    def list_transfers(self) -> tuple[TransferSummary, ...]:
        """Fetch read-only transfer records (`/transfer/getTransfers`)."""
        env = self._rpc.call("/transfer/getTransfers")
        return parse_transfers(env.data)

    def list_transfers_v3(self) -> tuple[TransferSummary, ...]:
        """Fetch v3 read-only transfer records (`/transfer/getTransfersV3`)."""
        env = self._rpc.call("/transfer/getTransfersV3")
        return parse_transfers(env.data)

    def list_recent_transfers(self) -> tuple[TransferSummary, ...]:
        """Fetch recent read-only transfer records (`/transfer/getRecentTransfers`)."""
        env = self._rpc.call("/transfer/getRecentTransfers")
        return parse_transfers(env.data)

    def get_transfer_instructions(self) -> dict[str, Any]:
        """Fetch read-only standing transfer instructions (`/transfer/getTransferInstructions`)."""
        return self._rpc.call("/transfer/getTransferInstructions").data
