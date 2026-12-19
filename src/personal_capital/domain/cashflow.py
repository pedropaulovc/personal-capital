"""Spending, budgets, savings targets, annual cashflow, and read-only transfer queries."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from personal_capital.domain._validation import (
    call_mapping_mutation,
    format_finite_decimal,
    require_calendar_year,
    require_enum_member,
    validate_date_range,
)
from personal_capital.enums import SpendingInterval
from personal_capital.exceptions import EmpowerConfigurationError
from personal_capital.models.cashflow import (
    SavingsTargetSummary,
    SpendingPeriodSummary,
    TransferSummary,
    parse_savings_target,
    parse_spending_summaries,
    parse_transfers,
)
from personal_capital.models.mutations import MutationReceipt, build_mutation_receipt

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from datetime import date
    from decimal import Decimal

    from personal_capital.rpc import RpcClient


class CashflowService:
    """High-level interface to Empower spending, cashflow, savings, and read-only transfer views."""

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
