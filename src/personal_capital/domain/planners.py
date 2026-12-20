"""Retirement (`myLife`) and Financial Planner domain service (read + scenario/goal writes)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from personal_capital.domain._validation import (
    call_mapping_mutation,
    encode_non_empty_texts,
    encode_positive_ids,
    encode_wire_json,
    format_finite_decimal,
    require_non_empty_text,
    require_positive_int,
    validate_date_range,
    validate_mutation_mapping,
)
from personal_capital.exceptions import EmpowerConfigurationError
from personal_capital.models.mutations import MutationReceipt, build_mutation_receipt
from personal_capital.models.planners import (
    EmergencyFundGoal,
    FinancialPlannerOverview,
    RetirementGoal,
    RetirementPlanSummary,
    parse_emergency_fund,
    parse_financial_planner_overview,
    parse_retirement_goals,
    parse_retirement_plans,
)

if TYPE_CHECKING:
    from collections.abc import Sequence
    from datetime import date
    from decimal import Decimal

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
        return call_mapping_mutation(self._rpc, "/invest/saveMyLifePlan", payload)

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
        if isinstance(goals, (str, bytes, bytearray, Mapping)):
            raise EmpowerConfigurationError(
                "goals must be a sequence of goal mappings, not a single mapping or string."
            )
        goal_list = list(goals)
        if not goal_list:
            raise EmpowerConfigurationError("goals must be a non-empty sequence of goal mappings.")
        validated_goals = [validate_mutation_mapping(item, field_name="goal") for item in goal_list]
        serialized = encode_wire_json(validated_goals, field_name="goals")
        env = self._rpc.call("/invest/saveMyLifeGoals", {"goals": serialized})
        return build_mutation_receipt(env)

    def remove_retirement_goals(self, goal_ids: Sequence[str]) -> MutationReceipt:
        """Remove retirement goals (`/invest/removeMyLifeGoals`)."""
        encoded = encode_non_empty_texts(goal_ids, field_name="goal_ids")
        env = self._rpc.call("/invest/removeMyLifeGoals", {"goalIds": encoded})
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
        return call_mapping_mutation(self._rpc, "/financialplanner/saveCashFlowPlanner", payload)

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
        return call_mapping_mutation(self._rpc, "/financialplanner/saveCollegePlanner", payload)

    def save_insurance_planner(self, payload: Mapping[str, Any]) -> MutationReceipt:
        """Save insurance planner configuration (`/financialplanner/saveInsurancePlanner`)."""
        return call_mapping_mutation(self._rpc, "/financialplanner/saveInsurancePlanner", payload)

    def save_estate_planner(self, payload: Mapping[str, Any]) -> MutationReceipt:
        """Save estate planner configuration (`/financialplanner/saveEstatePlanner`)."""
        return call_mapping_mutation(self._rpc, "/financialplanner/saveEstatePlanner", payload)

    def save_401k_planner(self, payload: Mapping[str, Any]) -> MutationReceipt:
        """Save 401(k) planner configuration (`/financialplanner/save401kPlanner`)."""
        return call_mapping_mutation(self._rpc, "/financialplanner/save401kPlanner", payload)

    def get_risk_tolerance_input(self) -> dict[str, Any]:
        """Fetch risk tolerance questionnaire state (`/strategy/getRiskToleranceInput`)."""
        return self._rpc.call("/strategy/getRiskToleranceInput").data

    def run_risk_tolerance(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """Run risk tolerance recommendation (`/strategy/runRiskToleranceRec`)."""
        return self._rpc.call("/strategy/runRiskToleranceRec", payload).data

    def save_risk_tolerance(self, payload: Mapping[str, Any]) -> MutationReceipt:
        """Save risk tolerance profile (`/strategy/saveRiskToleranceRec`)."""
        return call_mapping_mutation(self._rpc, "/strategy/saveRiskToleranceRec", payload)

    def get_emergency_fund(self) -> EmergencyFundGoal:
        """Fetch dedicated Emergency Fund goal (`/emergencyFund/api/getEmergencyFund`)."""
        env = self._rpc.call("/emergencyFund/api/getEmergencyFund")
        return parse_emergency_fund(env.data)

    def save_emergency_fund(
        self,
        *,
        goal_amount: Decimal,
        user_guid: str = "",
        goal_guid: str = "",
        linked_account_ids: Sequence[int] | None = None,
        cash_user_account_id: int | None = None,
    ) -> MutationReceipt:
        """Save Emergency Fund goal configuration (`/emergencyFund/api/saveEmergencyFund`)."""
        amt_str = format_finite_decimal(goal_amount, field_name="goal_amount")
        payload: dict[str, str] = {"goalAmount": amt_str}
        if user_guid.strip():
            payload["userGuid"] = user_guid.strip()
        if goal_guid.strip():
            payload["goalGuid"] = goal_guid.strip()
        if linked_account_ids is not None:
            if isinstance(linked_account_ids, (str, bytes, bytearray)):
                raise EmpowerConfigurationError(
                    "linked_account_ids must be a sequence of positive account IDs."
                )
            ids_list = list(linked_account_ids)
            if ids_list:
                _ = encode_positive_ids(
                    ids_list,
                    field_name="linked_account_ids",
                    item_label="Account ID",
                )
                payload["linkedUserAccountIdList"] = ",".join(str(i) for i in ids_list)
        if cash_user_account_id is not None:
            payload["cashUserAccountId"] = str(
                require_positive_int(cash_user_account_id, field_name="cash_user_account_id")
            )
        env = self._rpc.call("/emergencyFund/api/saveEmergencyFund", payload)
        return build_mutation_receipt(env)

    def get_user_debt_info(
        self,
        *,
        start_date: date | None = None,
        end_date: date | None = None,
    ) -> dict[str, Any]:
        """Fetch debt management breakdown (`/userDebt/getUserDebtInfo`)."""
        if (start_date is None) != (end_date is None):
            raise EmpowerConfigurationError(
                "get_user_debt_info requires either both start_date and end_date or neither."
            )
        if start_date is not None and end_date is not None:
            start_iso, end_iso = validate_date_range(start_date, end_date)
            return self._rpc.call(
                "/userDebt/getUserDebtInfo",
                {"startDate": start_iso, "endDate": end_iso},
            ).data
        return self._rpc.call("/userDebt/getUserDebtInfo").data

    def get_tax_status(self) -> dict[str, Any]:
        """Fetch tax filing status (`/taxfiling/getTaxStatus`)."""
        return self._rpc.call("/taxfiling/getTaxStatus").data
