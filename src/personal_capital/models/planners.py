"""Retirement (`myLife`) and Financial Planner domain models."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from personal_capital._typing import empty_any_dict
from personal_capital.models.common import (
    as_dict_list,
    clean_text,
    to_decimal,
    to_int,
    to_optional_decimal,
    to_optional_int,
)

if TYPE_CHECKING:
    from decimal import Decimal


@dataclass(frozen=True, slots=True)
class RetirementPlanSummary:
    """Retirement scenario summary from `/invest/getMyLifePlans` or `/invest/getMyLife2`."""

    plan_id: str
    name: str
    success_probability: Decimal | None
    retirement_age: int | None
    annual_spending: Decimal | None
    status: str = ""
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
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class FinancialPlannerOverview:
    """Top-level snapshot from `/financialplanner/getFinancialPlanner`."""

    emergency_fund_balance: Decimal | None
    emergency_fund_min_target: Decimal | None
    emergency_fund_max_target: Decimal | None
    total_debt_balance: Decimal | None
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


def parse_retirement_plans(sp_data: dict[str, Any]) -> tuple[RetirementPlanSummary, ...]:
    """Parse `/invest/getMyLifePlans` or `/invest/getMyLife2` spData."""
    rows = as_dict_list(sp_data.get("plans") or sp_data.get("myLifePlans"))
    if not rows and sp_data.get("planId") is not None:
        rows = [sp_data]
    return tuple(
        RetirementPlanSummary(
            plan_id=clean_text(item.get("planId")) or str(to_int(item.get("planId"))),
            name=clean_text(item.get("name") or item.get("planName")),
            success_probability=to_optional_decimal(
                item.get("probabilityOfSuccess") or item.get("successProbability")
            ),
            retirement_age=to_optional_int(item.get("retirementAge")),
            annual_spending=to_optional_decimal(
                item.get("retirementSpending") or item.get("annualSpending")
            ),
            status=clean_text(item.get("status")),
            raw=dict(item),
        )
        for item in rows
    )


def parse_retirement_goals(sp_data: dict[str, Any]) -> tuple[RetirementGoal, ...]:
    """Parse `/invest/getMyLifeGoals` spData."""
    rows = as_dict_list(sp_data.get("goals") or sp_data.get("myLifeGoals"))
    return tuple(
        RetirementGoal(
            goal_id=clean_text(item.get("goalId")) or str(to_int(item.get("goalId"))),
            name=clean_text(item.get("name") or item.get("description")),
            goal_type=clean_text(item.get("type") or item.get("goalType")),
            amount=to_decimal(item.get("amount") or item.get("annualAmount")),
            start_year=to_optional_int(item.get("startYear")),
            end_year=to_optional_int(item.get("endYear")),
            raw=dict(item),
        )
        for item in rows
    )


def parse_financial_planner_overview(sp_data: dict[str, Any]) -> FinancialPlannerOverview:
    """Parse `/financialplanner/getFinancialPlanner` spData."""
    return FinancialPlannerOverview(
        emergency_fund_balance=to_optional_decimal(
            sp_data.get("emergencySavingsBalance") or sp_data.get("currentEmergencySavings")
        ),
        emergency_fund_min_target=to_optional_decimal(sp_data.get("minEmergencySavingsTarget")),
        emergency_fund_max_target=to_optional_decimal(sp_data.get("maxEmergencySavingsTarget")),
        total_debt_balance=to_optional_decimal(
            sp_data.get("totalDebt") or sp_data.get("debtTotal")
        ),
        raw=dict(sp_data),
    )
