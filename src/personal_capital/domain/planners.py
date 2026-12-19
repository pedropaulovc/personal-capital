"""Retirement (`myLife`) and Financial Planner read domain service."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from personal_capital.models.planners import (
    FinancialPlannerOverview,
    RetirementGoal,
    RetirementPlanSummary,
    parse_financial_planner_overview,
    parse_retirement_goals,
    parse_retirement_plans,
)

if TYPE_CHECKING:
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
        return self._rpc.call("/invest/getMyLifePlan", {"planId": plan_id.strip()}).data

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

    def get_college_planner_input(self) -> dict[str, Any]:
        """Fetch college savings planner inputs (`/financialplanner/getCollegePlannerInput`)."""
        return self._rpc.call("/financialplanner/getCollegePlannerInput").data

    def search_colleges(self, query: str) -> dict[str, Any]:
        """Search colleges and tuition profiles (`/financialplanner/searchCollege`)."""
        return self._rpc.call(
            "/financialplanner/searchCollege",
            {"searchTerm": query.strip()},
        ).data

    def get_state_average_tuitions(self) -> dict[str, Any]:
        """Fetch state college tuition benchmarks (`/financialplanner/getStateAverageTuitions`)."""
        return self._rpc.call("/financialplanner/getStateAverageTuitions").data

    def get_risk_tolerance_input(self) -> dict[str, Any]:
        """Fetch risk tolerance questionnaire state (`/strategy/getRiskToleranceInput`)."""
        return self._rpc.call("/strategy/getRiskToleranceInput").data

    def run_risk_tolerance(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """Run risk tolerance recommendation (`/strategy/runRiskToleranceRec`)."""
        return self._rpc.call("/strategy/runRiskToleranceRec", payload).data
