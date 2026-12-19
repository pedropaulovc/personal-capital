"""Retirement (`myLife`) and Financial Planner domain service (read + scenario/goal writes)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from personal_capital.domain._validation import require_non_empty_text
from personal_capital.exceptions import EmpowerConfigurationError
from personal_capital.models.mutations import MutationReceipt, build_mutation_receipt
from personal_capital.models.planners import (
    FinancialPlannerOverview,
    RetirementGoal,
    RetirementPlanSummary,
    parse_financial_planner_overview,
    parse_retirement_goals,
    parse_retirement_plans,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from personal_capital.rpc import RpcClient


class PlannersService:
    """High-level interface to Empower Retirement Planner, Financial Planner, and Risk Strategy."""

    def __init__(self, rpc: RpcClient) -> None:
        self._rpc = rpc

    def get_retirement_overview(self) -> dict[str, Any]:
        """Fetch primary retirement planner dashboard model (`/invest/getMyLife2`)."""
        return self._rpc.call("/invest/getMyLife2").data

    def get_retirement_inputs(self) -> dict[str, Any]:
        """Fetch master retirement planner assumptions (`/invest/getMyLifeInput`)."""
        return self._rpc.call("/invest/getMyLifeInput").data

    def list_retirement_plans(self) -> tuple[RetirementPlanSummary, ...]:
        """Fetch saved retirement scenarios (`/invest/getMyLifePlans`)."""
        env = self._rpc.call("/invest/getMyLifePlans")
        return parse_retirement_plans(env.data)

    def get_retirement_plan(self, plan_id: str) -> dict[str, Any]:
        """Fetch Monte Carlo output for a specific retirement plan (`/invest/getMyLifePlan`)."""
        clean_id = require_non_empty_text(plan_id, field_name="plan_id")
        return self._rpc.call("/invest/getMyLifePlan", {"planId": clean_id}).data

    def list_retirement_goals(self) -> tuple[RetirementGoal, ...]:
        """Fetch retirement income and spending goals (`/invest/getMyLifeGoals`)."""
        env = self._rpc.call("/invest/getMyLifeGoals")
        return parse_retirement_goals(env.data)

    def get_retirement_income(self) -> dict[str, Any]:
        """Fetch social security and retirement income events (`/invest/getRetirementIncome`)."""
        return self._rpc.call("/invest/getRetirementIncome").data

    def get_retirement_plan_check(self) -> dict[str, Any]:
        """Fetch retirement plan diagnostic check (`/invest/getRetirementPlanCheckData`)."""
        return self._rpc.call("/invest/getRetirementPlanCheckData").data

    def save_retirement_plan(self, payload: Mapping[str, Any]) -> MutationReceipt:
        """Create or update a retirement plan scenario (`/invest/saveMyLifePlan`)."""
        if not payload:
            raise EmpowerConfigurationError("payload must not be empty.")
        env = self._rpc.call("/invest/saveMyLifePlan", dict(payload))
        return build_mutation_receipt(env)

    def clone_retirement_plan(self, plan_id: str, *, name: str = "") -> MutationReceipt:
        """Clone an existing retirement plan scenario (`/invest/cloneMyLifePlan`)."""
        clean_id = require_non_empty_text(plan_id, field_name="plan_id")
        payload: dict[str, str] = {"planId": clean_id}
        if name.strip():
            payload["name"] = name.strip()
        env = self._rpc.call("/invest/cloneMyLifePlan", payload)
        return build_mutation_receipt(env)

    def delete_retirement_plan(self, plan_id: str) -> MutationReceipt:
        """Delete a retirement plan scenario (`/invest/deleteMyLifePlan`)."""
        clean_id = require_non_empty_text(plan_id, field_name="plan_id")
        env = self._rpc.call("/invest/deleteMyLifePlan", {"planId": clean_id})
        return build_mutation_receipt(env)

    def change_retirement_plan_status(self, plan_id: str, *, status: str) -> MutationReceipt:
        """Activate or update status of a retirement plan (`/invest/changeMyLifePlanStatus`)."""
        clean_id = require_non_empty_text(plan_id, field_name="plan_id")
        clean_status = require_non_empty_text(status, field_name="status")
        env = self._rpc.call(
            "/invest/changeMyLifePlanStatus",
            {"planId": clean_id, "status": clean_status},
        )
        return build_mutation_receipt(env)

    def save_retirement_goals(self, goals: Sequence[Mapping[str, Any]]) -> MutationReceipt:
        """Save retirement spending or income goals (`/invest/saveMyLifeGoals`)."""
        if not goals or any(not g for g in goals):
            raise EmpowerConfigurationError("goals must be a non-empty sequence of goal mappings.")
        serialized = json.dumps([dict(g) for g in goals], separators=(",", ":"))
        env = self._rpc.call("/invest/saveMyLifeGoals", {"goals": serialized})
        return build_mutation_receipt(env)

    def remove_retirement_goals(self, goal_ids: Sequence[str]) -> MutationReceipt:
        """Remove retirement goals (`/invest/removeMyLifeGoals`)."""
        cleaned = [require_non_empty_text(gid, field_name="goal_id") for gid in goal_ids]
        if not cleaned:
            raise EmpowerConfigurationError("goal_ids must not be empty.")
        env = self._rpc.call(
            "/invest/removeMyLifeGoals",
            {"goalIds": json.dumps(cleaned, separators=(",", ":"))},
        )
        return build_mutation_receipt(env)

    def get_financial_planner(self) -> FinancialPlannerOverview:
        """Fetch Emergency Fund and Debt overview (`/financialplanner/getFinancialPlanner`)."""
        env = self._rpc.call("/financialplanner/getFinancialPlanner")
        return parse_financial_planner_overview(env.data)

    def get_emergency_savings_history(self) -> dict[str, Any]:
        """Fetch Emergency Fund history (`/financialplanner/getEmergencySavingsHistory`)."""
        return self._rpc.call("/financialplanner/getEmergencySavingsHistory").data

    def get_debt_payment_history(self) -> dict[str, Any]:
        """Fetch debt paydown history (`/financialplanner/getDebtPaymentHistory`)."""
        return self._rpc.call("/financialplanner/getDebtPaymentHistory").data

    def get_cashflow_planner_input(self) -> dict[str, Any]:
        """Fetch cashflow planner inputs (`/financialplanner/getCashFlowPlannerInput`)."""
        return self._rpc.call("/financialplanner/getCashFlowPlannerInput").data

    def run_cashflow_planner(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """Run cashflow planner projection (`/financialplanner/runCashFlowPlanner`)."""
        return self._rpc.call("/financialplanner/runCashFlowPlanner", payload).data

    def save_cashflow_planner(self, payload: Mapping[str, Any]) -> MutationReceipt:
        """Save cashflow planner configuration (`/financialplanner/saveCashFlowPlanner`)."""
        if not payload:
            raise EmpowerConfigurationError("payload must not be empty.")
        env = self._rpc.call("/financialplanner/saveCashFlowPlanner", dict(payload))
        return build_mutation_receipt(env)

    def get_college_planner_input(self) -> dict[str, Any]:
        """Fetch college savings planner inputs (`/financialplanner/getCollegePlannerInput`)."""
        return self._rpc.call("/financialplanner/getCollegePlannerInput").data

    def search_colleges(self, query: str) -> dict[str, Any]:
        """Search colleges and tuition profiles (`/financialplanner/searchCollege`)."""
        clean_q = require_non_empty_text(query, field_name="query")
        return self._rpc.call(
            "/financialplanner/searchCollege",
            {"searchTerm": clean_q},
        ).data

    def get_state_average_tuitions(self) -> dict[str, Any]:
        """Fetch state college tuition benchmarks (`/financialplanner/getStateAverageTuitions`)."""
        return self._rpc.call("/financialplanner/getStateAverageTuitions").data

    def save_college_planner(self, payload: Mapping[str, Any]) -> MutationReceipt:
        """Save college planner configuration (`/financialplanner/saveCollegePlanner`)."""
        if not payload:
            raise EmpowerConfigurationError("payload must not be empty.")
        env = self._rpc.call("/financialplanner/saveCollegePlanner", dict(payload))
        return build_mutation_receipt(env)

    def save_insurance_planner(self, payload: Mapping[str, Any]) -> MutationReceipt:
        """Save insurance planner configuration (`/financialplanner/saveInsurancePlanner`)."""
        if not payload:
            raise EmpowerConfigurationError("payload must not be empty.")
        env = self._rpc.call("/financialplanner/saveInsurancePlanner", dict(payload))
        return build_mutation_receipt(env)

    def save_estate_planner(self, payload: Mapping[str, Any]) -> MutationReceipt:
        """Save estate planner configuration (`/financialplanner/saveEstatePlanner`)."""
        if not payload:
            raise EmpowerConfigurationError("payload must not be empty.")
        env = self._rpc.call("/financialplanner/saveEstatePlanner", dict(payload))
        return build_mutation_receipt(env)

    def save_401k_planner(self, payload: Mapping[str, Any]) -> MutationReceipt:
        """Save 401(k) planner configuration (`/financialplanner/save401kPlanner`)."""
        if not payload:
            raise EmpowerConfigurationError("payload must not be empty.")
        env = self._rpc.call("/financialplanner/save401kPlanner", dict(payload))
        return build_mutation_receipt(env)

    def get_risk_tolerance_input(self) -> dict[str, Any]:
        """Fetch risk tolerance questionnaire state (`/strategy/getRiskToleranceInput`)."""
        return self._rpc.call("/strategy/getRiskToleranceInput").data

    def run_risk_tolerance(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """Run risk tolerance recommendation (`/strategy/runRiskToleranceRec`)."""
        return self._rpc.call("/strategy/runRiskToleranceRec", payload).data

    def save_risk_tolerance(self, payload: Mapping[str, Any]) -> MutationReceipt:
        """Save risk tolerance profile (`/strategy/saveRiskToleranceRec`)."""
        if not payload:
            raise EmpowerConfigurationError("payload must not be empty.")
        env = self._rpc.call("/strategy/saveRiskToleranceRec", dict(payload))
        return build_mutation_receipt(env)
