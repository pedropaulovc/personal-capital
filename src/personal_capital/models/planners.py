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
    merge_nested_record,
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


def _parse_linked_account_entry(entry: object) -> tuple[int | None, dict[str, Any] | None]:
    if not is_str_dict(entry):
        aid = to_optional_int(entry)
        return (aid if aid is not None and aid > 0 else None), None
    consumed = {"userAccountId"}
    aid = to_optional_int(entry.get("userAccountId"))
    if aid is None or aid <= 0:
        fallback_aid = to_optional_int(entry.get("accountId"))
        if fallback_aid is not None and fallback_aid > 0:
            aid = fallback_aid
            consumed.add("accountId")
    valid_aid = aid if aid is not None and aid > 0 else None
    acct_extra = extract_unmapped_fields(entry, frozenset(consumed))
    extra_record = {"userAccountId": valid_aid, **acct_extra} if acct_extra else None
    return valid_aid, extra_record


def _collect_linked_account_list(
    accts_raw: list[Any],
) -> tuple[tuple[int, ...], list[dict[str, Any]]]:
    linked_ids: list[int] = []
    account_extras: list[dict[str, Any]] = []
    for entry in accts_raw:
        aid, extra_rec = _parse_linked_account_entry(entry)
        if aid is not None:
            linked_ids.append(aid)
        if extra_rec is not None:
            account_extras.append(extra_rec)
    return tuple(linked_ids), account_extras


def _extract_linked_accounts_info(
    linked_raw: object,
) -> tuple[tuple[int, ...], datetime | None, dict[str, Any]]:
    if is_obj_list(linked_raw):
        linked_ids, account_extras = _collect_linked_account_list(linked_raw)
        extra_out: dict[str, Any] = {"userAccounts": account_extras} if account_extras else {}
        return linked_ids, None, extra_out
    if not is_str_dict(linked_raw):
        return (), None, {}
    last_refreshed = to_optional_datetime(linked_raw.get("lastRefreshed"))
    accts_raw = linked_raw.get("userAccounts")
    consumed_linked = (
        frozenset({"lastRefreshed", "userAccounts"})
        if accts_raw is None or is_obj_list(accts_raw)
        else frozenset({"lastRefreshed"})
    )
    linked_extra = extract_unmapped_fields(linked_raw, consumed_linked)
    if not is_obj_list(accts_raw):
        return (), last_refreshed, linked_extra

    linked_ids_tuple, account_extras = _collect_linked_account_list(accts_raw)
    if account_extras:
        linked_extra["userAccounts"] = account_extras
    return linked_ids_tuple, last_refreshed, linked_extra


def parse_emergency_fund(sp_data: dict[str, Any]) -> EmergencyFundGoal:
    """Parse `/emergencyFund/api/getEmergencyFund` spData (including nested `goal`)."""
    merged_raw = merge_nested_record(sp_data, "goal")
    raw_linked = merged_raw.get("linkedAccounts")
    linked_ids, last_refreshed, linked_extra = _extract_linked_accounts_info(raw_linked)
    is_structured_linked = raw_linked is None or is_str_dict(raw_linked) or is_obj_list(raw_linked)
    base_consumed = _EMERGENCY_FUND_CONSUMED_KEYS | frozenset({"goal"})
    consumed = (
        base_consumed if is_structured_linked else (base_consumed - frozenset({"linkedAccounts"}))
    )
    extra = extract_unmapped_fields(merged_raw, consumed)
    if linked_extra:
        extra["linkedAccounts"] = linked_extra

    return EmergencyFundGoal(
        goal_guid=to_id_str(merged_raw, "goalGuid", "id"),
        target_amount=to_decimal(first_present(merged_raw, "targetAmount", "goalAmount")),
        deposited_amount=to_decimal(first_present(merged_raw, "depositedAmount", "currentAmount")),
        goal_type=clean_text(merged_raw.get("type")),
        user_guid=to_id_str(merged_raw, "userGuid"),
        cash_user_account_id=to_optional_int(merged_raw.get("cashUserAccountId")),
        linked_user_account_ids=linked_ids,
        linked_accounts_last_refreshed_at=last_refreshed,
        extra_fields=extra,
        raw=dict(sp_data),
    )
