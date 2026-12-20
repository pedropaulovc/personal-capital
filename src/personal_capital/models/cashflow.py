"""Spending intervals, category/user budgets, savings targets, and read-only transfer models."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from personal_capital._typing import empty_any_dict, is_obj_list, is_str_dict
from personal_capital.enums import BudgetMigrationState, SpendingInterval
from personal_capital.models.common import (
    as_dict_list,
    clean_text,
    extract_unmapped_fields,
    first_dict_list,
    first_present,
    merge_nested_record,
    to_decimal,
    to_id_str,
    to_int,
    to_optional_date,
    to_optional_decimal,
    to_optional_int,
)

if TYPE_CHECKING:
    from datetime import date
    from decimal import Decimal

_SPENDING_CONSUMED_KEYS: frozenset[str] = frozenset(
    {
        "type",
        "intervalType",
        "current",
        "amount",
        "target",
        "average",
        "details",
    }
)

_SAVINGS_CONSUMED_KEYS: frozenset[str] = frozenset(
    {
        "targetSaving",
        "targetAmount",
        "target",
        "currentSaving",
        "currentAmount",
        "current",
    }
)

_TRANSFER_CONSUMED_KEYS: frozenset[str] = frozenset(
    {
        "transferId",
        "id",
        "status",
        "amount",
        "scheduledDate",
        "transferDate",
        "date",
        "fromAccountName",
        "sourceAccount",
        "toAccountName",
        "destinationAccount",
    }
)

_USER_BUDGET_CONSUMED_KEYS: frozenset[str] = frozenset(
    {
        "userBudgetGuid",
        "budgetId",
        "id",
        "userGuid",
        "amount",
        "targetAmount",
        "userAccountIds",
        "isExistingBudgetMigrated",
    }
)

_CATEGORY_BUDGET_CONSUMED_KEYS: frozenset[str] = frozenset(
    {
        "categoryBudgetId",
        "budgetId",
        "id",
        "categoryId",
        "transactionCategoryId",
        "categoryName",
        "name",
        "amount",
        "budgetAmount",
        "spentAmount",
    }
)


@dataclass(frozen=True, slots=True)
class SpendingPeriodSummary:
    """Spending progress for one interval (WEEK, MONTH, YEAR) from `/account/getUserSpending`."""

    interval: SpendingInterval
    current_amount: Decimal
    target_amount: Decimal | None
    average_amount: Decimal | None
    details: tuple[tuple[date, Decimal], ...] = ()
    extra_fields: dict[str, Any] = field(default_factory=empty_any_dict)
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class SavingsTargetSummary:
    """Savings target state from `/account/getTargetSaving`."""

    target_amount: Decimal | None
    current_amount: Decimal | None
    extra_fields: dict[str, Any] = field(default_factory=empty_any_dict)
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class UserBudgetSummary:
    """Overall monthly user budget configuration from `/userBudget/getUserBudget`."""

    user_budget_guid: str
    amount: Decimal
    user_account_ids: tuple[int, ...] = ()
    user_guid: str = ""
    migration_state: BudgetMigrationState = BudgetMigrationState.UNMIGRATED
    extra_fields: dict[str, Any] = field(default_factory=empty_any_dict)
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class CategoryBudget:
    """Per-category spending budget from `/categoryBudget/getCategoryBudgets`."""

    budget_id: str
    category_id: int
    category_name: str
    amount: Decimal
    spent_amount: Decimal | None = None
    extra_fields: dict[str, Any] = field(default_factory=empty_any_dict)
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
    extra_fields: dict[str, Any] = field(default_factory=empty_any_dict)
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
                extra_fields=extract_unmapped_fields(item, _SPENDING_CONSUMED_KEYS),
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
        extra_fields=extract_unmapped_fields(sp_data, _SAVINGS_CONSUMED_KEYS),
        raw=dict(sp_data),
    )


def parse_user_budget(sp_data: dict[str, Any]) -> UserBudgetSummary:
    """Parse `/userBudget/getUserBudget` spData."""
    source = merge_nested_record(sp_data, "userBudget")
    raw_ids = source.get("userAccountIds")
    acct_ids: list[int] = []
    if is_obj_list(raw_ids):
        for raw_id in raw_ids:
            parsed_id = to_optional_int(raw_id)
            if parsed_id is not None and parsed_id > 0:
                acct_ids.append(parsed_id)
    mig = (
        BudgetMigrationState.MIGRATED
        if source.get("isExistingBudgetMigrated") is True
        else BudgetMigrationState.UNMIGRATED
    )
    return UserBudgetSummary(
        user_budget_guid=to_id_str(source, "userBudgetGuid", "budgetId", "id"),
        amount=to_decimal(first_present(source, "amount", "targetAmount")),
        user_account_ids=tuple(acct_ids),
        user_guid=to_id_str(source, "userGuid"),
        migration_state=mig,
        extra_fields=extract_unmapped_fields(
            source,
            _USER_BUDGET_CONSUMED_KEYS | frozenset({"userBudget"}),
        ),
        raw=dict(sp_data),
    )


def parse_category_budgets(
    sp_data: dict[str, Any] | list[Any],
) -> tuple[CategoryBudget, ...]:
    """Parse `/categoryBudget/getCategoryBudgets` spData."""
    rows = (
        first_dict_list(sp_data, "categoryBudgets", "budgets", "items")
        if is_str_dict(sp_data)
        else as_dict_list(sp_data)
    )
    results = [
        CategoryBudget(
            budget_id=to_id_str(item, "categoryBudgetId", "budgetId", "id"),
            category_id=to_int(first_present(item, "categoryId", "transactionCategoryId")),
            category_name=clean_text(first_present(item, "categoryName", "name")),
            amount=to_decimal(first_present(item, "amount", "budgetAmount")),
            spent_amount=to_optional_decimal(item.get("spentAmount")),
            extra_fields=extract_unmapped_fields(item, _CATEGORY_BUDGET_CONSUMED_KEYS),
            raw=dict(item),
        )
        for item in rows
    ]
    results.sort(key=lambda b: (b.category_id, b.budget_id))
    return tuple(results)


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
            extra_fields=extract_unmapped_fields(item, _TRANSFER_CONSUMED_KEYS),
            raw=dict(item),
        )
        for item in rows
    )
