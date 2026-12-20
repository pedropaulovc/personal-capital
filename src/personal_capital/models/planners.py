"""Retirement (`myLife`), Emergency Fund goal, and Financial Planner domain models."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from personal_capital._typing import empty_any_dict, is_obj_list, is_str_dict
from personal_capital.models.common import (
    clean_text,
    extract_unmapped_fields,
    first_dict_list,
    first_present,
    to_decimal,
    to_id_str,
    to_optional_datetime,
    to_optional_decimal,
    to_optional_int,
)

if TYPE_CHECKING:
    from datetime import datetime
    from decimal import Decimal

_PLAN_CONSUMED_KEYS: frozenset[str] = frozenset(
    {
        "planId",
        "name",
        "planName",
        "probabilityOfSuccess",
        "successProbability",
        "retirementAge",
        "retirementSpending",
        "annualSpending",
        "status",
    }
)

_GOAL_CONSUMED_KEYS: frozenset[str] = frozenset(
    {
        "goalId",
        "name",
        "description",
        "type",
        "goalType",
        "amount",
        "annualAmount",
        "startYear",
        "endYear",
    }
)

_FP_OVERVIEW_CONSUMED_KEYS: frozenset[str] = frozenset(
    {
        "emergencySavingsBalance",
        "currentEmergencySavings",
        "minEmergencySavingsTarget",
        "maxEmergencySavingsTarget",
        "totalDebt",
        "debtTotal",
    }
)

_EMERGENCY_FUND_CONSUMED_KEYS: frozenset[str] = frozenset(
    {
        "goalGuid",
        "id",
        "userGuid",
        "type",
        "targetAmount",
        "goalAmount",
        "depositedAmount",
        "currentAmount",
        "cashUserAccountId",
        "linkedAccounts",
    }
)


@dataclass(frozen=True, slots=True)
class RetirementPlanSummary:
    """Retirement scenario summary from `/invest/getMyLifePlans` or `/invest/getMyLife2`."""

    plan_id: str
    name: str
    success_probability: Decimal | None
    retirement_age: int | None
    annual_spending: Decimal | None
    status: str = ""
    extra_fields: dict[str, Any] = field(default_factory=empty_any_dict)
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class RetirementGoal:
    """Life/spending goal entry from `/invest/getMyLifeGoals`."""

    goal_id: str
    name: str
    goal_type: str
    amount: Decimal
    start_year: int | None
    end_year: int | None
    extra_fields: dict[str, Any] = field(default_factory=empty_any_dict)
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class FinancialPlannerOverview:
    """Top-level snapshot from `/financialplanner/getFinancialPlanner`."""

    emergency_fund_balance: Decimal | None
    emergency_fund_min_target: Decimal | None
    emergency_fund_max_target: Decimal | None
    total_debt_balance: Decimal | None
    extra_fields: dict[str, Any] = field(default_factory=empty_any_dict)
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class EmergencyFundGoal:
    """Dedicated Emergency Fund goal from `/emergencyFund/api/getEmergencyFund`."""

    goal_guid: str
    target_amount: Decimal
    deposited_amount: Decimal
    goal_type: str = ""
    user_guid: str = ""
    cash_user_account_id: int | None = None
    linked_user_account_ids: tuple[int, ...] = ()
    linked_accounts_last_refreshed_at: datetime | None = None
    extra_fields: dict[str, Any] = field(default_factory=empty_any_dict)
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


def parse_retirement_plans(sp_data: dict[str, Any]) -> tuple[RetirementPlanSummary, ...]:
    """Parse `/invest/getMyLifePlans` or `/invest/getMyLife2` spData."""
    rows = first_dict_list(sp_data, "plans", "myLifePlans")
    if not rows and first_present(sp_data, "planId") is not None:
        rows = [sp_data]
    return tuple(
        RetirementPlanSummary(
            plan_id=to_id_str(item, "planId"),
            name=clean_text(first_present(item, "name", "planName")),
            success_probability=to_optional_decimal(
                first_present(item, "probabilityOfSuccess", "successProbability")
            ),
            retirement_age=to_optional_int(item.get("retirementAge")),
            annual_spending=to_optional_decimal(
                first_present(item, "retirementSpending", "annualSpending")
            ),
            status=clean_text(item.get("status")),
            extra_fields=extract_unmapped_fields(item, _PLAN_CONSUMED_KEYS),
            raw=dict(item),
        )
        for item in rows
    )


def parse_retirement_goals(sp_data: dict[str, Any]) -> tuple[RetirementGoal, ...]:
    """Parse `/invest/getMyLifeGoals` spData."""
    rows = first_dict_list(sp_data, "goals", "myLifeGoals")
    return tuple(
        RetirementGoal(
            goal_id=to_id_str(item, "goalId"),
            name=clean_text(first_present(item, "name", "description")),
            goal_type=clean_text(first_present(item, "type", "goalType")),
            amount=to_decimal(first_present(item, "amount", "annualAmount")),
            start_year=to_optional_int(item.get("startYear")),
            end_year=to_optional_int(item.get("endYear")),
            extra_fields=extract_unmapped_fields(item, _GOAL_CONSUMED_KEYS),
            raw=dict(item),
        )
        for item in rows
    )


def parse_financial_planner_overview(sp_data: dict[str, Any]) -> FinancialPlannerOverview:
    """Parse `/financialplanner/getFinancialPlanner` spData."""
    return FinancialPlannerOverview(
        emergency_fund_balance=to_optional_decimal(
            first_present(sp_data, "emergencySavingsBalance", "currentEmergencySavings")
        ),
        emergency_fund_min_target=to_optional_decimal(sp_data.get("minEmergencySavingsTarget")),
        emergency_fund_max_target=to_optional_decimal(sp_data.get("maxEmergencySavingsTarget")),
        total_debt_balance=to_optional_decimal(first_present(sp_data, "totalDebt", "debtTotal")),
        extra_fields=extract_unmapped_fields(sp_data, _FP_OVERVIEW_CONSUMED_KEYS),
        raw=dict(sp_data),
    )


def parse_emergency_fund(sp_data: dict[str, Any]) -> EmergencyFundGoal:
    """Parse `/emergencyFund/api/getEmergencyFund` spData (including nested `goal`)."""
    nested_goal = sp_data.get("goal")
    goal_src = nested_goal if is_str_dict(nested_goal) else sp_data

    linked_raw = sp_data.get("linkedAccounts") or goal_src.get("linkedAccounts")
    linked_ids: list[int] = []
    last_refreshed = None
    if is_str_dict(linked_raw):
        last_refreshed = to_optional_datetime(linked_raw.get("lastRefreshed"))
        accts_raw = linked_raw.get("userAccounts")
        if is_obj_list(accts_raw):
            for entry in accts_raw:
                if is_str_dict(entry):
                    aid = to_optional_int(entry.get("userAccountId"))
                else:
                    aid = to_optional_int(entry)
                if aid is not None and aid > 0:
                    linked_ids.append(aid)

    merged_raw = dict(sp_data)
    if is_str_dict(nested_goal):
        for k, v in nested_goal.items():
            merged_raw.setdefault(k, v)

    return EmergencyFundGoal(
        goal_guid=to_id_str(merged_raw, "goalGuid", "id"),
        target_amount=to_decimal(first_present(merged_raw, "targetAmount", "goalAmount")),
        deposited_amount=to_decimal(first_present(merged_raw, "depositedAmount", "currentAmount")),
        goal_type=clean_text(merged_raw.get("type")),
        user_guid=to_id_str(merged_raw, "userGuid"),
        cash_user_account_id=to_optional_int(merged_raw.get("cashUserAccountId")),
        linked_user_account_ids=tuple(linked_ids),
        linked_accounts_last_refreshed_at=last_refreshed,
        extra_fields=extract_unmapped_fields(
            merged_raw,
            _EMERGENCY_FUND_CONSUMED_KEYS | frozenset({"goal"}),
        ),
        raw=dict(sp_data),
    )
