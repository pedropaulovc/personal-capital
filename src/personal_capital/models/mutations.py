"""Typed mutation receipts and split specifications for dashboard write endpoints."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from personal_capital._typing import empty_any_dict

if TYPE_CHECKING:
    from decimal import Decimal

    from personal_capital.enums import CashManagerInclusion, ExecutionStatus
    from personal_capital.rpc import RpcEnvelope


@dataclass(frozen=True, slots=True)
class MutationReceipt:
    """Outcome of a policy-gated dashboard write under DRY_RUN or LIVE_WRITE."""

    endpoint: str
    execution_status: ExecutionStatus
    data: dict[str, Any] = field(default_factory=empty_any_dict)
    items: tuple[Any, ...] = ()
    redacted_request_payload: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class TransactionSplitSpec:
    """One child line item when splitting a transaction (`/transaction/updateTransactionSplits`)."""

    amount: Decimal
    category_id: int
    description: str = ""
    tags: tuple[int | str, ...] = ()
    cash_manager_inclusion: CashManagerInclusion | None = None


def build_mutation_receipt(envelope: RpcEnvelope) -> MutationReceipt:
    """Project an `RpcEnvelope` into a `MutationReceipt`."""
    return MutationReceipt(
        endpoint=envelope.endpoint,
        execution_status=envelope.execution_status,
        data=dict(envelope.data),
        items=envelope.items,
        redacted_request_payload=dict(envelope.redacted_request_payload),
    )
